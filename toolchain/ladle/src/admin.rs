use anyhow::Context as _;
use clap::{ArgMatches, Command, arg};
use lyquor_primitives::{LyquidID, NodeID};
use lyquor_proto::{
    admin::v1::{HostLyquidRequest, hosting_service_client::HostingServiceClient},
    node::v1::{GetNodeInfoRequest, node_service_client::NodeServiceClient},
};
use std::path::PathBuf;

pub fn command() -> Command {
    Command::new("admin")
        .about("Authenticated node administration")
        .subcommand_required(true)
        .arg(arg!(-e --endpoint <ENDPOINT> "Node API endpoint").default_value("ws://localhost:10087/ws"))
        .arg(
            arg!(-k --key <KEY> "Operator PKCS#8 PEM key")
                .default_value("operator.key")
                .value_parser(clap::value_parser!(PathBuf)),
        )
        .arg(
            arg!(--node <NODE_ID> "Expected target NodeID")
                .value_parser(|s: &str| s.parse::<NodeID>().map_err(|e| format!("{e:?}"))),
        )
        .arg(
            arg!(--ttl <SECS> "Token lifetime in seconds")
                .default_value("60")
                .value_parser(clap::value_parser!(u64)),
        )
        .arg(arg!(--scope <SCOPE> "Requested scope (repeatable)").action(clap::ArgAction::Append))
        .arg(arg!(--insecure "Allow bearer tokens over non-loopback plain HTTP"))
        .subcommand(
            Command::new("keygen")
                .about("Create an operator key and print node configuration")
                .arg(
                    arg!(-o --output <KEY> "New key file")
                        .default_value("operator.key")
                        .value_parser(clap::value_parser!(PathBuf)),
                ),
        )
        .subcommand(
            Command::new("host")
                .about("Host a Lyquid and its dependency closure")
                .arg(
                    arg!(<LYQUID_ID> "Lyquid to host")
                        .value_parser(|s: &str| s.parse::<LyquidID>().map_err(|e| format!("{e:?}"))),
                ),
        )
}

pub async fn run(matches: &ArgMatches) -> anyhow::Result<()> {
    let (command, args) = matches.subcommand().expect("subcommand required");
    if command == "keygen" {
        let public_key = lyquor_tls::auth::generate_key(args.get_one::<PathBuf>("output").unwrap())?;
        println!("[[admin.operators]]\nname = \"operator\"\npublic_key = \"{public_key}\"\nscopes = [\"*\"]");
        return Ok(());
    }
    let endpoint = lyquor_cli::grpc_api_endpoint(matches.get_one::<String>("endpoint").unwrap())?;
    let url = url::Url::parse(&endpoint)?;
    let host = url
        .host_str()
        .unwrap_or_default()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let loopback =
        host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
    anyhow::ensure!(
        url.scheme() != "http" || loopback || matches.get_flag("insecure"),
        "refusing to send an operator token over non-loopback HTTP; use HTTPS or --insecure"
    );
    let key = lyquor_tls::auth::load_key(matches.get_one::<PathBuf>("key").unwrap())?;
    let (_, channel) = lyquor_cli::connect_grpc_api_channel(&endpoint, "admin services").await?;
    let node_id = match matches.get_one::<NodeID>("node") {
        Some(id) => *id,
        None => NodeServiceClient::new(channel.clone())
            .get_node_info(GetNodeInfoRequest {})
            .await?
            .into_inner()
            .node_id
            .context("node returned no identity")?
            .try_into()?,
    };
    let scopes: Vec<String> = matches
        .get_many::<String>("scope")
        .map_or_else(|| vec!["admin:hosting".into()], |values| values.cloned().collect());
    let token = lyquor_tls::auth::mint(&key, node_id, &scopes, *matches.get_one::<u64>("ttl").unwrap())?;
    let authorization = format!("Bearer {token}").parse()?;
    let id = *args.get_one::<LyquidID>("LYQUID_ID").unwrap();
    let mut request = tonic::Request::new(HostLyquidRequest {
        lyquid_id: Some(id.into()),
    });
    request.metadata_mut().insert("authorization", authorization);
    HostingServiceClient::new(channel).host_lyquid(request).await?;
    println!("Hosted {id}");
    Ok(())
}
