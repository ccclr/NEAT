use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use lyquor_api::{log::LogClass, subsys::TaskGroup};
use lyquor_primitives::NodeID;
use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::Arc;
use thiserror::Error;
use tokio::{
    net::TcpStream,
    sync::watch,
    time::{Duration, sleep},
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use typed_builder::TypedBuilder;

type ClientStream = tokio_rustls::client::TlsStream<TcpStream>;
type BoxError = Box<dyn std::error::Error + Send + Sync>;
type OutboundBody = http_body_util::combinators::UnsyncBoxBody<Bytes, BoxError>;

// Use localhost to disable SNI
const SERVER_NAME: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);

/// Dormant configuration for one outbound HTTP/2 connection pool.
///
/// The pool keeps at most one transport connection alive and retries it after disconnects.
#[derive(TypedBuilder)]
pub(crate) struct OutboundConfig {
    /// The address to connect to, in the format "host:port"
    addr: String,
    /// The NodeID of the peer to connect to
    node_id: NodeID,
    /// The TLS configuration for the connection
    tls_config: Arc<rustls::ClientConfig>,
    /// The number of connection retry attempts.
    /// - 0: No retries, attempt connection only once
    /// - u32::MAX: Infinite retries, attempt connection indefinitely
    #[builder(default = u32::MAX)]
    retry: u32,
    #[builder(default = Duration::from_secs(60))]
    timeout: Duration,
}

impl OutboundConfig {
    /// Start one outbound pool in its composition-owned task group.
    pub(crate) fn spawn(self, task_group: &TaskGroup) -> Outbound {
        let (state_tx, state) = watch::channel(OutboundState::Disconnected(None));
        let outbound = Outbound {
            endpoint: Arc::from(self.addr.as_str()),
            timeout: self.timeout,
            state,
        };
        task_group.spawn_cancellable(|shutdown| OutboundWorker { config: self, state_tx }.run(shutdown));

        outbound
    }
}

/// Errors that can occur during connection establishment.
#[derive(Error, Debug)]
pub enum ConnectionError {
    /// Underlying IO error
    #[error("io error: {0}")]
    IoError(std::io::Error),
    /// HTTP/2 protocol error
    #[error("protocol error: {0}")]
    ProtocolError(#[from] hyper::Error),
    /// TLS error
    #[error("TLS error: {0}")]
    TlsError(std::io::Error),
    /// Peer ID mismatch
    #[error("mismatched node id from peer: got {got:?}, expected {expected:?}")]
    PeerIdMismatch { got: NodeID, expected: NodeID },
    /// Invalid peer tls certificate
    #[error("invalid peer tls certificate")]
    PeerTlsCertificateError,
}

/// Errors that can occur when sending a request.
#[derive(Error, Debug)]
pub enum RequestError {
    /// The pool is not connected to the server
    #[error("not connected")]
    NotConnected,
    /// Error during request transmission
    #[error("transport error")]
    TransportError(#[from] hyper::Error),
    /// Transmission Timeout
    #[error("timeout")]
    Timeout,
    /// The request URI could not be normalized for transport.
    #[error("invalid request URI: {0}")]
    InvalidUri(String),
}

/// Internal state of one outbound pool.
#[derive(Debug)]
enum OutboundState {
    /// The pool is disconnected, with optional error information
    #[allow(dead_code)]
    Disconnected(Option<ConnectionError>),
    /// The pool is currently attempting to establish a connection
    Connecting,
    /// The pool is connected and ready to send requests
    Connected { sender: http2::SendRequest<OutboundBody> },
}

/// Dial a peer and verify that its TLS certificate encodes `expected_node_id`.
pub(crate) async fn dial_and_validate_expected_id(
    tls_config: Arc<rustls::ClientConfig>, addr: &str, expected_node_id: NodeID,
) -> std::result::Result<ClientStream, ConnectionError> {
    let connector = TlsConnector::from(tls_config);

    let stream = TcpStream::connect(addr).await.map_err(ConnectionError::IoError)?;
    let stream = connector
        .connect(SERVER_NAME.into(), stream)
        .await
        .map_err(ConnectionError::TlsError)?;

    // Verify NodeID
    let (_, conn) = stream.get_ref();
    let peer_node_id = lyquor_tls::get_nodeid_from_cert(conn.peer_certificates());
    match peer_node_id {
        Some(peer) if peer == expected_node_id => {}
        Some(peer) => {
            return Err(ConnectionError::PeerIdMismatch {
                got: peer,
                expected: expected_node_id,
            });
        }
        None => {
            return Err(ConnectionError::PeerTlsCertificateError);
        }
    }
    Ok(stream)
}

/// Private execution boundary for one outbound pool.
struct OutboundWorker {
    config: OutboundConfig,
    state_tx: watch::Sender<OutboundState>,
}

impl OutboundWorker {
    async fn run_connection(
        state_tx: &watch::Sender<OutboundState>, stream: ClientStream, addr: &str, shutdown: &CancellationToken,
    ) -> bool {
        let io = TokioIo::new(stream);
        let exec = TokioExecutor::new();
        let conn = tokio::select! {
            _ = shutdown.cancelled() => {
                state_tx.send_replace(OutboundState::Disconnected(None));
                return true;
            }
            result = http2::handshake::<TokioExecutor, TokioIo<ClientStream>, OutboundBody>(exec, io) => {
                match result {
                    Ok((sender, conn)) => {
                        tracing::info!(peer_addr = %addr, "peer connected");
                        state_tx.send_replace(OutboundState::Connected { sender });
                        conn
                    }
                    Err(err) => {
                        if shutdown.is_cancelled() {
                            tracing::debug!(peer_addr = %addr, error = ?err, "peer handshake aborted");
                            state_tx.send_replace(OutboundState::Disconnected(None));
                        } else {
                            tracing::warn!(
                                peer_addr = %addr,
                                class = %LogClass::NodeExternal,
                                error = ?err,
                                "peer handshake failed"
                            );
                            state_tx.send_replace(OutboundState::Disconnected(Some(ConnectionError::ProtocolError(err))));
                        }
                        return false;
                    }
                }
            }
        };

        tokio::pin!(conn);
        let result = tokio::select! {
            _ = shutdown.cancelled() => {
                state_tx.send_replace(OutboundState::Disconnected(None));
                return true;
            }
            result = conn.as_mut() => result,
        };

        if let Err(err) = result {
            if err.is_closed() || err.is_canceled() {
                tracing::info!(peer_addr = %addr, reason = ?err, "peer disconnected");
                state_tx.send_replace(OutboundState::Disconnected(None));
            } else {
                tracing::warn!(
                    peer_addr = %addr,
                    class = %LogClass::NodeExternal,
                    error = ?err,
                    "peer protocol failed"
                );
                state_tx.send_replace(OutboundState::Disconnected(Some(ConnectionError::ProtocolError(err))));
            }
        } else {
            state_tx.send_replace(OutboundState::Disconnected(None));
        }
        false
    }

    async fn try_connect(
        state_tx: &watch::Sender<OutboundState>, tls_config: Arc<rustls::ClientConfig>, addr: String, node_id: NodeID,
        shutdown: &CancellationToken,
    ) -> bool {
        if shutdown.is_cancelled() {
            state_tx.send_replace(OutboundState::Disconnected(None));
            return true;
        }

        state_tx.send_replace(OutboundState::Connecting);
        tracing::trace!(peer_addr = %addr, "connecting to peer");

        let stream = tokio::select! {
            _ = shutdown.cancelled() => {
                state_tx.send_replace(OutboundState::Disconnected(None));
                return true;
            }
            result = dial_and_validate_expected_id(tls_config, &addr, node_id) => {
                match result {
                    Ok(stream) => stream,
                    Err(err) => {
                        if shutdown.is_cancelled() {
                            tracing::debug!(
                                peer_addr = %addr,
                                error = ?err,
                                "peer connection attempt aborted"
                            );
                            state_tx.send_replace(OutboundState::Disconnected(None));
                        } else {
                            tracing::warn!(
                                peer_addr = %addr,
                                class = %LogClass::NodeExternal,
                                error = ?err,
                                "peer connection attempt failed"
                            );
                            state_tx.send_replace(OutboundState::Disconnected(Some(err)));
                        }
                        return false;
                    }
                }
            }
        };

        Self::run_connection(state_tx, stream, &addr, shutdown).await
    }

    #[tracing::instrument(name = "outbound_peer", skip_all, fields(node_id = %self.config.node_id))]
    async fn run(self, shutdown: CancellationToken) {
        let mut retries = 0u32;
        loop {
            if Self::try_connect(
                &self.state_tx,
                self.config.tls_config.clone(),
                self.config.addr.clone(),
                self.config.node_id,
                &shutdown,
            )
            .await
            {
                return;
            }
            if self.config.retry != u32::MAX && retries == self.config.retry {
                return;
            }
            retries = retries.saturating_add(1);
            tokio::select! {
                _ = sleep(Duration::from_millis(500)) => {}
                _ = shutdown.cancelled() => {
                    self.state_tx.send_replace(OutboundState::Disconnected(None));
                    return;
                }
            }
        }
    }
}

/// Cloneable request service for one outbound pool.
#[derive(Clone)]
pub struct Outbound {
    endpoint: Arc<str>,
    timeout: Duration,
    state: watch::Receiver<OutboundState>,
}

impl Outbound {
    pub(crate) fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Wait until this outbound has an established transport connection.
    pub async fn wait_for_connection(&mut self) -> Result<(), watch::error::RecvError> {
        self.state
            .wait_for(|state| matches!(state, OutboundState::Connected { .. }))
            .await?;
        Ok(())
    }

    /// Wait until this outbound's transport connection state changes.
    pub async fn connection_changed(&mut self) -> Result<(), watch::error::RecvError> {
        self.state.changed().await
    }

    async fn connected_sender(&self) -> std::result::Result<http2::SendRequest<OutboundBody>, RequestError> {
        let mut state = self.state.clone();
        let state = state
            .wait_for(|state| matches!(state, OutboundState::Connected { .. }))
            .await
            .map_err(|_| RequestError::NotConnected)?;
        match &*state {
            OutboundState::Connected { sender } => Ok(sender.clone()),
            _ => Err(RequestError::NotConnected),
        }
    }

    async fn send<B>(
        &self, req: hyper::Request<B>,
    ) -> std::result::Result<hyper::Response<hyper::body::Incoming>, RequestError>
    where
        B: hyper::body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError> + Send + Sync + 'static,
    {
        let req = req.map(|body| body.map_err(Into::into).boxed_unsync());
        let mut sender = self.connected_sender().await?;

        tokio::time::timeout(self.timeout, sender.send_request(req))
            .await
            .map_err(|_| RequestError::Timeout)?
            .map_err(RequestError::TransportError)
    }

    fn normalize_rpc_request<B>(&self, req: http::Request<B>) -> std::result::Result<http::Request<B>, RequestError> {
        let mut req = req;
        if let Some(ctype) = req.headers().get(http::header::CONTENT_TYPE) {
            let content_type = ctype.to_str().unwrap_or_default();
            if content_type.starts_with("application/grpc") &&
                (req.uri().scheme().is_none() || req.uri().authority().is_none())
            {
                let mut parts = req.uri().clone().into_parts();
                if parts.scheme.is_none() {
                    parts.scheme = Some(http::uri::Scheme::HTTPS);
                }
                if parts.authority.is_none() {
                    let authority = self
                        .endpoint
                        .as_ref()
                        .parse::<http::uri::Authority>()
                        .map_err(|err| RequestError::InvalidUri(err.to_string()))?;
                    parts.authority = Some(authority);
                }
                if parts.path_and_query.is_none() {
                    parts.path_and_query = Some(http::uri::PathAndQuery::from_static("/"));
                }
                let normalized =
                    hyper::Uri::from_parts(parts).map_err(|err| RequestError::InvalidUri(err.to_string()))?;
                *req.uri_mut() = normalized;
            }
        }
        Ok(req)
    }
}

impl<B> tower::Service<http::Request<B>> for Outbound
where
    B: hyper::body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError> + Send + Sync + 'static,
{
    type Response = hyper::Response<hyper::body::Incoming>;
    type Error = RequestError;
    type Future = Pin<Box<dyn Future<Output = std::result::Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(
        &mut self, _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::result::Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<B>) -> Self::Future {
        let outbound = self.clone();
        let result = self.normalize_rpc_request(req);
        Box::pin(async move {
            let req = result?;
            outbound.send(req).await
        })
    }
}
