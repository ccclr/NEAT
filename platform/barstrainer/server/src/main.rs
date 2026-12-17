use std::sync::Arc;

use barstrainer_server::Barstrainer;
use barstrainer_server::config::{Config, DnsBackendKind};
use barstrainer_server::dns::{DnsBackend, inmemory::InMemoryDnsBackend};
use barstrainer_server::grpc::BarstrainerService;
use tonic::transport::Server;
use tower_http::trace::{DefaultMakeSpan, DefaultOnFailure, DefaultOnResponse, TraceLayer};
use tracing::Level;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    lyquor_cli::setup_tracing()?;

    let config = Config::from_env()?;

    let backend: Arc<dyn DnsBackend> = match &config.dns_backend {
        DnsBackendKind::InMemory => Arc::new(InMemoryDnsBackend::new()),
        DnsBackendKind::Gcp(_cfg) => {
            #[cfg(feature = "gcp")]
            {
                Arc::new(
                    barstrainer_server::dns::gcp::GcpCloudDnsBackend::new(
                        _cfg.project.clone(),
                        _cfg.managed_zone.clone(),
                    )
                    .await?,
                )
            }
            #[cfg(not(feature = "gcp"))]
            {
                return Err(barstrainer_server::config::ConfigError::GcpFeatureDisabled.into());
            }
        }
    };

    let core = Arc::new(Barstrainer::new(config.clone(), backend));

    tracing::info!(local_addr = %config.listen_addr, "barstrainer listening");

    let trace_layer = TraceLayer::new_for_http()
        .make_span_with(DefaultMakeSpan::new().level(Level::INFO))
        .on_response(DefaultOnResponse::new().level(Level::INFO))
        .on_failure(DefaultOnFailure::new().level(Level::WARN));

    Server::builder()
        .layer(trace_layer)
        .add_service(BarstrainerService::server(core))
        .serve(config.listen_addr)
        .await?;

    Ok(())
}
