use crate::inbound::ConnectionInfo;
use crate::peermanager::PeerManager;
use lyquor_api::{log::LogClass, subsys::TaskGroup};
use std::net::SocketAddr as StdSocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

/// Bind a TLS listener and start accepting peer connections.
///
/// `scope` owns the accept loop and all in-progress TLS handshakes. Once a peer is authenticated,
/// its connection worker is spawned on that peer's task group by [`PeerManager`].
pub async fn spawn(
    tls_config: Arc<rustls::ServerConfig>, addr: String, scope: TaskGroup, peer_manager: Arc<PeerManager>,
) -> anyhow::Result<String> {
    let listener = TcpListener::bind(&addr).await?;
    let bind_addr = listener.local_addr()?.to_string();
    scope.clone().spawn(listener_loop(
        listener,
        tokio_rustls::TlsAcceptor::from(tls_config),
        peer_manager,
        scope,
    ));
    Ok(bind_addr)
}

async fn listener_loop(
    listener: TcpListener, acceptor: tokio_rustls::TlsAcceptor, peer_manager: Arc<PeerManager>, scope: TaskGroup,
) -> anyhow::Result<()> {
    loop {
        tokio::select! {
            biased;
            _ = scope.shutdown_token().cancelled() => break,
            result = listener.accept() => {
                match result {
                    Ok((socket, addr)) => {
                        tracing::debug!(peer_addr = %addr, "accepted peer connection");
                        scope.spawn(
                            handle_accepted_connection(
                                socket,
                                addr,
                                acceptor.clone(),
                                peer_manager.clone(),
                                scope.shutdown_token().clone(),
                            )
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            class = %LogClass::NodeExternal,
                            error = ?e,
                            "peer listener accept failed"
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

async fn handle_accepted_connection(
    socket: TcpStream, addr: StdSocketAddr, acceptor: tokio_rustls::TlsAcceptor, peer_manager: Arc<PeerManager>,
    shutdown: CancellationToken,
) {
    let stream = tokio::select! {
        biased;
        _ = shutdown.cancelled() => return,
        result = tokio::time::timeout(DEFAULT_TLS_HANDSHAKE_TIMEOUT, acceptor.accept(socket)) => {
            match result {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    tracing::info!(
                        peer_addr = %addr,
                        class = %LogClass::Client,
                        error = ?err,
                        "peer TLS handshake rejected"
                    );
                    return;
                }
                Err(_) => {
                    tracing::info!(
                        peer_addr = %addr,
                        timeout_ms = DEFAULT_TLS_HANDSHAKE_TIMEOUT.as_millis() as u64,
                        class = %LogClass::Client,
                        "peer TLS handshake timed out"
                    );
                    return;
                }
            }
        }
    };

    let (_, conn) = stream.get_ref();
    let certs = conn.peer_certificates();
    match lyquor_tls::get_nodeid_from_cert(certs) {
        Some(id) => {
            tracing::info!(node_id = %id, peer_addr = %addr, "peer connected");
            let c_info = ConnectionInfo { id, stream, addr };
            let _ = peer_manager.add_inbound(c_info).await;
        }
        None => {
            tracing::info!(
                peer_addr = %addr,
                class = %LogClass::Client,
                "peer certificate rejected"
            );
        }
    };
}
