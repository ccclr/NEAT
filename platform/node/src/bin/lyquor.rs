use std::path::{Path, PathBuf};
use std::sync::Arc;

use alloy_node_bindings::{Anvil, AnvilInstance};
use serde_json::{Map, Value};
use tokio::signal::unix::{SignalKind, signal};

use lyquor_api::anyhow::{self, Context as _};
use lyquor_api::log::LogClass;
use lyquor_config::{
    config::{DB, NodeConfig},
    profile::NetworkType,
};
use lyquor_lib::node::{LyquorNode, NodeArgs, anvil_state_path};

static ANVIL_PID: std::sync::OnceLock<u32> = std::sync::OnceLock::new();

fn generate_unused_port() -> anyhow::Result<u16> {
    let listener = std::net::TcpListener::bind("0.0.0.0:0").context("Failed to bind to local address.")?;
    let port = listener.local_addr().context("Failed to get local address.")?.port();
    Ok(port)
}

fn start_devnet_anvil(state_file: Option<&Path>, state_interval_secs: u64) -> anyhow::Result<AnvilInstance> {
    let anvil_port = generate_unused_port()?;
    // Mask SIGINT so Anvil is terminated only when this owner drops it.
    use nix::sys::signal::{self, SigSet, SigmaskHow, Signal};
    let mut sigset = SigSet::empty();
    sigset.add(Signal::SIGINT);
    let mut old_mask = SigSet::empty();
    signal::sigprocmask(SigmaskHow::SIG_BLOCK, Some(&sigset), Some(&mut old_mask))
        .context("Failed to mask SIGINT for anvil.")?;

    let mut anvil_builder = Anvil::new().port(anvil_port).keep_stdout();
    if let Some(state_file) = state_file {
        if let Some(state_dir) = state_file.parent() {
            std::fs::create_dir_all(state_dir)?;
        }
        anvil_builder = anvil_builder.arg("--state").arg(state_file.as_os_str());
        if state_interval_secs > 0 {
            anvil_builder = anvil_builder
                .arg("--state-interval")
                .arg(state_interval_secs.to_string());
        }
    }
    let mut anvil = anvil_builder.try_spawn()?;

    let stdout_reader = std::io::BufReader::new(
        anvil
            .child_mut()
            .stdout
            .take()
            .context("Failed to read from anvil stdout.")?,
    );
    tokio::task::spawn_blocking(move || {
        use std::io::BufRead;
        for line in stdout_reader.lines() {
            tracing::debug!(
                target: "lyquor_anvil",
                line = %line.unwrap_or_else(|_| String::new()),
                "Anvil output"
            );
        }
    });

    tracing::info!(anvil_port, "Anvil started");
    signal::sigprocmask(SigmaskHow::SIG_SETMASK, Some(&old_mask), None)
        .context("Failed to restore old signal mask for anvil.")?;
    Ok(anvil)
}

fn parse_override_value(raw: &str) -> Value {
    if let Ok(value) = raw.parse::<bool>() {
        return Value::from(value);
    }
    if let Ok(value) = raw.parse::<u64>() {
        return Value::from(value);
    }
    if let Ok(value) = raw.parse::<i64>() {
        return Value::from(value);
    }
    if let Ok(value) = raw.parse::<f64>() {
        return Value::from(value);
    }
    Value::from(raw.to_string())
}

fn insert_override_path(overrides: &mut Map<String, Value>, key: &str, value: Value) -> anyhow::Result<()> {
    let mut segments = key.split('.').peekable();
    let mut current = overrides;

    while let Some(segment) = segments.next() {
        if segments.peek().is_none() {
            current.insert(segment.to_string(), value);
            return Ok(());
        }

        let entry = current
            .entry(segment.to_string())
            .or_insert_with(|| Value::Object(Map::<String, Value>::new()));
        match entry {
            Value::Object(dict) => current = dict,
            _ => anyhow::bail!("Override path '{key}' conflicts with non-table value."),
        }
    }

    Ok(())
}

fn build_config_overrides(matches: &clap::ArgMatches) -> anyhow::Result<Map<String, Value>> {
    let mut overrides = Map::new();
    if let Some(entries) = matches.get_many::<String>("config-override") {
        for entry in entries {
            let (key, value) = entry
                .split_once('=')
                .ok_or_else(|| anyhow::anyhow!("Invalid --config-override '{entry}', expected key=value"))?;
            insert_override_path(&mut overrides, key, parse_override_value(value))?;
        }
    }
    Ok(overrides)
}

const NODE_RUNTIME_THREAD_NAME: &str = "lyquor-node";
const VM_RUNTIME_THREAD_NAME: &str = "lyquor-vm";

fn build_node_runtime(worker_threads: usize) -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(worker_threads)
        .thread_name(NODE_RUNTIME_THREAD_NAME)
        .build()
}

fn build_vm_runtime(worker_threads: usize) -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(worker_threads)
        .thread_name(VM_RUNTIME_THREAD_NAME)
        .build()
}

fn load_config_from_args() -> anyhow::Result<NodeConfig> {
    let matches = clap::command!()
        .version(lyquor_cli::build_version!())
        .propagate_version(true)
        .arg(clap::arg!(--config <PATH> "Path to the Lyquor config file (toml, yaml, json)."))
        .arg(
            clap::arg!(--"config-override" <KEY_VALUE> "Override config with key=value (repeatable).")
                .action(clap::ArgAction::Append)
                .value_parser(clap::builder::NonEmptyStringValueParser::new()),
        )
        .get_matches();

    let config_path = matches.get_one::<String>("config").map(PathBuf::from);
    NodeConfig::load(config_path, build_config_overrides(&matches)?)
}

fn main() -> anyhow::Result<()> {
    std::panic::set_hook(Box::new(|_| {
        if let Some(&pid) = ANVIL_PID.get() {
            tracing::warn!(
                process_id = pid,
                class = %LogClass::CoreRuntime,
                "panic detected; stopping Anvil"
            );
            use nix::sys::signal::{Signal, kill};
            let _ = kill(nix::unistd::Pid::from_raw(pid as i32), Signal::SIGTERM);
        }
    }));

    lyquor_cli::setup_tracing()?;
    println!("{}", lyquor_cli::format_logo_banner(lyquor_cli::build_version!()));

    let config = load_config_from_args()?;
    let runtime = build_node_runtime(config.runtime.node_threads).context("Failed to build node Tokio runtime")?;
    let vm_runtime = build_vm_runtime(config.runtime.execution_threads).context("Failed to build VM Tokio runtime")?;
    let vm_runtime_handle = vm_runtime.handle().clone();

    let result = runtime.block_on(run_node(config, vm_runtime_handle));
    vm_runtime.shutdown_background();
    result
}

async fn run_node(config: NodeConfig, vm_runtime: tokio::runtime::Handle) -> anyhow::Result<()> {
    let mut anvil: Option<AnvilInstance> = None;
    let seq_eth_url = match config.profile.base {
        NetworkType::Devnet => match config.profile.sequencer.as_deref() {
            None => {
                let state_file = match &config.storage.db {
                    DB::RocksDb { .. } => Some(anvil_state_path(
                        &config.resolved_db_dir(),
                        config.profile.base.as_str(),
                    )),
                    DB::MemDb => None,
                };
                let instance = start_devnet_anvil(state_file.as_deref(), config.flush_interval_secs)?;
                ANVIL_PID.set(instance.child().id()).ok();
                let endpoint = instance.ws_endpoint();
                anvil = Some(instance);
                endpoint
            }
            Some(url) => url.to_string(),
        },
        _ => anyhow::bail!("Network is not supported."),
    };
    let profile = Arc::new(config.profile.resolve(seq_eth_url.clone())?);
    let node_seed = config.node_key.seed_bytes()?;
    let (_, tls_config) = lyquor_tls::generator::single_node_config_with_seed(&node_seed, profile.network_domain());

    // Install handlers before startup so a signal received while the node is becoming ready is
    // observed as soon as startup completes.
    let mut sigint = signal(SignalKind::interrupt()).context("Failed to register SIGINT handler")?;
    let mut sigterm = signal(SignalKind::terminate()).context("Failed to register SIGTERM handler")?;

    let node = LyquorNode::start(NodeArgs {
        config: Arc::new(config),
        profile,
        seq_eth_url,
        tls_config,
        started_anvil: anvil.is_some(),
        vm_runtime,
    })
    .await?;

    tokio::select! {
        _ = sigint.recv() => {
            tracing::info!("received SIGINT");
        }
        _ = sigterm.recv() => {
            tracing::info!("received SIGTERM");
        }
        () = node.finished() => {
            tracing::info!("all node subsystems finished");
        }
    }
    node.shutdown().await;
    Ok(())
}
