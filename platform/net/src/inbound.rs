use bytes::Bytes;
use http_body_util::Full;
use hyper::{StatusCode, body::Incoming, server::conn::http2, service::Service as HyperService};
use hyper_util::rt::{TokioExecutor, TokioIo};
use lyquor_api::{log::LogClass, subsys::TaskGroup};
use lyquor_primitives::NodeID;
use std::net::SocketAddr as StdSocketAddr;
use std::{convert::Infallible, future::Future};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::Duration;
use tokio_util::sync::CancellationToken;
use tonic::service::Routes;
use tower::{ServiceExt, util::BoxCloneSyncService};

/// Incoming HTTP/2 request type used by peer services.
pub type Request = hyper::Request<Incoming>;
/// Outgoing response type used by peer services.
pub type Response = hyper::Response<tonic::body::Body>;
/// Boxed error type accepted by network services.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
/// Cloneable boxed handler used by inbound connections.
pub(crate) type Handler = BoxCloneSyncService<Request, Response, BoxError>;

pub fn peer_id_from_extensions(extensions: &http::Extensions) -> Option<NodeID> {
    extensions.get::<NodeID>().copied()
}

/// Return the TLS-authenticated peer identity attached by `lyquor-net`.
pub fn peer_id<B>(request: &http::Request<B>) -> Option<NodeID> {
    peer_id_from_extensions(request.extensions())
}

/// Create a watched handler channel initialized with an unavailable response handler.
pub(crate) fn handler_channel() -> (watch::Sender<Handler>, watch::Receiver<Handler>) {
    watch::channel(unavailable_handler())
}

type ServerStream = tokio_rustls::server::TlsStream<TcpStream>;

/// Helpers for constructing simple network responses.
pub(crate) struct ResponseBuilder();

impl ResponseBuilder {
    /// Build a response with an explicit HTTP status and text body.
    pub fn build(he: StatusCode, msg: &str) -> Response {
        response_from_full(
            hyper::Response::builder()
                .status(he)
                .body(Full::from(Bytes::from(String::from(msg))))
                .unwrap(),
        )
    }

    /// Build an HTTP 200 response with a text body.
    #[allow(dead_code)]
    pub fn response(msg: &str) -> Response {
        Self::build(StatusCode::OK, msg)
    }

    /// Build a service-unavailable response with a text body.
    pub fn unavailable(msg: &str) -> Response {
        Self::build(StatusCode::SERVICE_UNAVAILABLE, msg)
    }
}

/// Convert a full-byte Hyper response into the network response body type.
pub fn response_from_full(response: hyper::Response<Full<Bytes>>) -> Response {
    response.map(tonic::body::Body::new)
}

/// Per-connection Hyper service that dispatches requests to the registered inbound or RPC handler.
struct InboundRequestRouter {
    peer_id: NodeID,
    inbound_service: watch::Receiver<Handler>,
    rpc_routes: watch::Receiver<Routes>,
}

/// Verified metadata for a new inbound peer connection.
#[derive(Debug)]
pub(crate) struct ConnectionInfo {
    pub(crate) id: NodeID,
    pub(crate) stream: ServerStream,
    pub(crate) addr: StdSocketAddr,
}

/// Running inbound HTTP/2 connection for one peer.
pub(crate) struct InboundConnection {
    /// Child token used to replace this connection without cancelling its peer task group.
    shutdown: CancellationToken,
}

impl InboundConnection {
    /// Start serving requests on a verified inbound connection under its peer task group.
    ///
    /// The task group owns the connection task. This handle only retains a child token for
    /// signalling replacement of this specific connection.
    pub(crate) fn spawn(
        task_group: &TaskGroup, inbound_service: watch::Receiver<Handler>, rpc_routes: watch::Receiver<Routes>,
        c_info: ConnectionInfo,
    ) -> Self {
        let io = TokioIo::new(c_info.stream);
        let executor = TokioExecutor::new();
        let service = InboundRequestRouter {
            peer_id: c_info.id,
            inbound_service,
            rpc_routes,
        };
        let shutdown = task_group.spawn_child(|shutdown| async move {
            let conn = http2::Builder::new(executor).serve_connection(io, service);
            tokio::pin!(conn);

            let result = tokio::select! {
                _ = shutdown.cancelled() => {
                    tracing::debug!(
                        node_id = %c_info.id,
                        peer_addr = %c_info.addr,
                        "peer connection closing"
                    );
                    None
                },
                req = conn.as_mut() => Some(req),
            };

            if let Some(req) = result {
                if let Err(err) = req {
                    if err.is_closed() || err.is_canceled() {
                        tracing::debug!(node_id = %c_info.id, peer_addr = %c_info.addr, error = ?err, "peer connection closed");
                    } else {
                        tracing::warn!(
                            node_id = %c_info.id,
                            peer_addr = %c_info.addr,
                            class = %LogClass::NodeExternal,
                            error = ?err,
                            "peer connection failed"
                        );
                    }
                }
                return;
            }

            conn.as_mut().graceful_shutdown();
            match tokio::time::timeout(Duration::from_secs(2), conn.as_mut()).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => tracing::debug!(
                    node_id = %c_info.id,
                    peer_addr = %c_info.addr,
                    error = ?err,
                    "peer connection closed during shutdown"
                ),
                Err(_) => {
                    tracing::warn!(
                        node_id = %c_info.id,
                        peer_addr = %c_info.addr,
                        timeout_ms = 2_000,
                        class = %LogClass::CoreRuntime,
                        "peer connection shutdown timed out"
                    );
                }
            }
        });
        Self { shutdown }
    }

    /// Signal this connection to stop without cancelling its peer task group.
    ///
    /// The peer task group continues tracking the task until it drains.
    pub(crate) fn disconnect(self) {
        self.shutdown.cancel();
    }
}

impl HyperService<Request> for InboundRequestRouter {
    type Response = Response;
    type Error = Infallible;
    type Future = std::pin::Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn call(&self, mut req: Request) -> Self::Future {
        req.extensions_mut().insert(self.peer_id);

        let is_rpc = req
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("application/grpc"));

        if is_rpc {
            let routes = self.rpc_routes.borrow().clone();
            return Box::pin(async move {
                match routes.oneshot(req).await {
                    Ok(response) => Ok(response),
                    Err(error) => match error {},
                }
            });
        }

        let service = self.inbound_service.borrow().clone();
        Box::pin(async move {
            let response = service.oneshot(req).await.unwrap_or_else(|err| {
                tracing::warn!(
                    class = %LogClass::CoreRuntime,
                    error = ?err,
                    "inbound peer service failed"
                );
                ResponseBuilder::unavailable("")
            });
            Ok(response)
        })
    }
}

/// Box an HTTP/2 peer service as an inbound handler.
pub(crate) fn boxed_handler<S>(service: S) -> Handler
where
    S: tower::Service<Request, Response = Response> + Clone + Send + Sync + 'static,
    S::Future: Send + 'static,
    S::Error: Into<BoxError> + Send + Sync + 'static,
{
    BoxCloneSyncService::new(service.map_err(Into::into))
}

fn unavailable_handler() -> Handler {
    boxed_handler(tower::service_fn(|_req: Request| async {
        Ok::<_, BoxError>(ResponseBuilder::unavailable(""))
    }))
}
