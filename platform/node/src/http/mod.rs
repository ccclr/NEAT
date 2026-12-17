use axum::{Router, middleware};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use lyquor_api::{
    log::LogClass,
    subsys::{SpawnResult, TaskGroup},
};
use lyquor_image_store::OciDistributionStore;
use lyquor_jsonrpc::client::ClientHandle;
use lyquor_primitives::{NodeID, SequenceBackendID, hex};
use lyquor_tls::auth::{OperatorKeys, Verifier, now_unix};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

mod admin;
/// ACME-backed TLS certificate state and renewal for the node HTTPS listener.
pub mod httptls;
mod jsonrpc;
mod lyquid;
mod lyquid_site;
mod node;
/// NNS node admin gRPC API (issue #1553).
pub mod node_admin;
mod oci;

pub use self::lyquid::LyquidServiceContext;
pub use self::node::NodeServiceContext;
pub(crate) use oci::MAX_BLOB_UPLOAD_CHUNK_BYTES;

fn sequence_backend_id_to_hex(id: SequenceBackendID) -> String {
    let bytes: [u8; 32] = id.into();
    format!("0x{}", hex::encode(bytes.as_slice()))
}

/// Inputs required to run the node HTTP API server.
pub struct HttpServerConfig {
    pub listener: TcpListener,
    pub client: ClientHandle,
    pub fco: lyquor_seq::fco::FCOHandle,
    pub process_manager: lyquor_hosting::ProcessManagerHandle,
    pub registry: lyquor_hosting::LyquidRegistry,
    pub node_service_context: NodeServiceContext,
    pub oci_store: Arc<dyn OciDistributionStore>,
    pub http_tls: Option<httptls::HttpsTlsRuntime>,
    /// Optional NNS adoption handle for node admin API (issue #1553).
    pub node_adoption: Option<crate::node_name_adoption::NodeNameAdoptionHandle>,
}

impl HttpServerConfig {
    /// Build all routes, start the HTTP listener, and return the task group that owns its work.
    ///
    /// The accept loop, every accepted connection, and JSON-RPC helper work share the same task group,
    /// so shutdown first stops intake and then drains every in-flight task before its dependent
    /// services are stopped.
    pub async fn spawn(self) -> SpawnResult<()> {
        let task_group = TaskGroup::default();
        let Self {
            listener,
            client,
            fco,
            process_manager,
            registry,
            node_service_context,
            oci_store,
            http_tls,
            node_adoption,
        } = self;

        let local_addr = listener.local_addr()?.to_string();
        let node_base_url = configured_node_base_url(
            &node_service_context.config,
            node_service_context.network.get_id(),
            http_tls.is_some(),
        );
        let shutdown = task_group.shutdown_token().clone();
        let node_id = node_service_context.network.get_id();
        let admin_verifier = Arc::new(Verifier::new(
            OperatorKeys::new(&node_service_context.config.admin)?,
            node_id,
            node_service_context.config.admin.max_token_ttl_secs,
            Arc::new(now_unix),
        ));
        let admin_router = admin::build_router(
            admin::hosting::HostingGrpcService {
                registry: registry.clone(),
                process_manager: process_manager.clone(),
                fco: fco.clone(),
            },
            node_adoption
                .as_ref()
                .map(|handle| node_admin::NodeAdminGrpcService { handle: handle.clone() }),
        );

        // NNS accepted node names for vhost routing (issue #1553, Block 3)
        #[allow(clippy::redundant_closure_for_method_calls, clippy::map_unwrap_or)]
        let accepted_node_names = node_adoption
            .as_ref()
            .map(|handle| handle.live_names())
            .unwrap_or_else(|| {
                let (tx, rx) = tokio::sync::watch::channel(std::collections::HashSet::new());
                drop(tx); // Channel never updates if no adoption worker
                rx
            });

        let router = build_router(
            jsonrpc::JsonRpcRouteState::new(jsonrpc::JsonRpcContext::new(client, registry.clone(), fco), &task_group),
            Arc::new(LyquidServiceContext::new(process_manager.clone(), registry)),
            Arc::new(node_service_context),
            process_manager,
            oci::OciRouteState::new(oci_store),
            node_base_url,
            shutdown,
            accepted_node_names,
        )
        .merge(admin_router)
        .layer(middleware::from_fn_with_state(admin_verifier, admin::authenticate));

        let cert_state_rx = http_tls.as_ref().map(httptls::HttpsTlsRuntime::cert_state_receiver);
        task_group.spawn(run_http_server(listener, router, cert_state_rx, task_group.clone()));

        tracing::info!(local_addr = %local_addr, "HTTP API listening");
        Ok(((), task_group))
    }
}

#[allow(clippy::too_many_arguments)]
fn build_router(
    jsonrpc_state: jsonrpc::JsonRpcRouteState, lyquid_service_context: Arc<lyquid::LyquidServiceContext>,
    node_service_context: Arc<node::NodeServiceContext>, process_manager: lyquor_hosting::ProcessManagerHandle,
    oci_state: oci::OciRouteState, node_base_url: String, shutdown: CancellationToken,
    accepted_node_names: tokio::sync::watch::Receiver<std::collections::HashSet<String>>,
) -> Router {
    let router = jsonrpc::build_jsonrpc_router(jsonrpc_state.clone());
    let lyquid_site_state = lyquid_site::LyquidSiteRouteState::new(
        node_service_context.network.get_id().as_dns_label(),
        node_base_url,
        jsonrpc_state,
        process_manager,
        accepted_node_names,
    );

    // Keep top-level router composition in mod.rs so adding REST APIs later only
    // extends this function.
    router
        .merge(oci::build_oci_router(oci_state))
        .merge(node::build_node_router(node_service_context))
        .merge(lyquid::build_lyquid_router(lyquid_service_context, shutdown))
        .layer(middleware::from_fn_with_state(lyquid_site_state, lyquid_site::route))
}

fn configured_node_base_url(config: &lyquor_config::config::NodeConfig, node_id: NodeID, https: bool) -> String {
    let scheme = if https { "https" } else { "http" };
    // `node_base_url` is browser-facing hosted-site metadata, so prefer the
    // serving DNS name. DNS publication and ACME also target this name when
    // enabled; if it is unreachable, browser hosting is not reachable either,
    // and `external_host` would point clients outside the serving contract.
    let host = config
        .resolved_serving_dns_suffix()
        .ok()
        .map(|dns_suffix| barstrainer_client::fqdn_for_node(&node_id, &dns_suffix, None))
        .or_else(|| {
            config
                .network
                .external_host
                .as_deref()
                .filter(|host| !host.trim().is_empty())
                .map(host_authority_for_url)
        })
        .unwrap_or_else(|| config.network.api_addr.clone());
    format!("{scheme}://{host}")
}

fn host_authority_for_url(host: &str) -> String {
    let host = host.trim().trim_end_matches('.');
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(addr)) => format!("[{addr}]"),
        Ok(addr) => addr.to_string(),
        Err(_) => host.to_ascii_lowercase(),
    }
}

async fn serve_connection<I>(i: I, app: Router, shutdown: CancellationToken)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let service = TowerToHyperService::new(app);
    let builder = auto::Builder::new(TokioExecutor::new());
    let mut connection = std::pin::pin!(builder.serve_connection_with_upgrades(TokioIo::new(i), service));
    let result = tokio::select! {
        biased;
        _ = shutdown.cancelled() => {
            // Hyper requires its connection future to remain polled after graceful_shutdown().
            tracing::debug!("shutting down HTTP connection");
            connection.as_mut().graceful_shutdown();
            connection.await
        }
        result = connection.as_mut() => result,
    };
    if let Err(error) = result {
        tracing::trace!(error = ?error, "HTTP API connection failed");
    }
}

async fn run_http_server(
    listener: TcpListener, router: Router, cert_state_rx: Option<httptls::HttpsCertReceiver>, task_group: TaskGroup,
) {
    loop {
        let (socket, _remote) = tokio::select! {
            biased;
            _ = task_group.shutdown_token().cancelled() => break,
            result = listener.accept() => match result {
                Ok(pair) => pair,
                Err(error) => {
                    tracing::warn!(
                        class = %LogClass::NodeExternal,
                        error = ?error,
                        "failed to accept HTTP API connection"
                    );
                    continue;
                }
            },
        };

        if task_group.shutdown_token().is_cancelled() {
            break;
        }

        let tls = cert_state_rx.as_ref().map(httptls::HttpsCertReceiver::acceptor);
        let app = router.clone();
        let connection_shutdown = task_group.shutdown_token().clone();

        task_group.spawn(async move {
            if let Some(tls) = tls {
                let tls_shutdown = connection_shutdown.clone();
                tokio::select! {
                    biased;
                    _ = tls_shutdown.cancelled() => {}
                    result = tls.accept(socket) => match result {
                    Ok(tls_stream) => serve_connection(tls_stream, app, connection_shutdown).await,
                    Err(error) => {
                        tracing::trace!(error = ?error, "HTTPS handshake failed");
                    }
                }
                }
            } else {
                serve_connection(socket, app, connection_shutdown).await;
            }
        });
    }
}
