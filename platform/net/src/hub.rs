use crate::inbound::{self, boxed_handler, handler_channel};
use crate::listener;
use crate::outbound::{ConnectionError, Outbound};
use crate::peermanager::{PeerManager, PeerObserver};
use lyquor_api::subsys::{SpawnResult, TaskGroup};
use lyquor_primitives::NodeID;
use lyquor_tls::TlsConfig;
use std::{convert::Infallible, sync::Arc};
use thiserror::Error;
use tokio::sync::watch;

/// Errors returned by peer registration, connection, and routing operations.
#[derive(Debug, Error)]
pub enum HubError {
    #[error("failed to bind listener on {addr}: {source}")]
    BindAddr {
        addr: String,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("peer not exist")]
    PeerNotExist,
    #[error("mismatched node id from peer: got {got:?}, expected {expected:?}")]
    PeerIdMismatch { got: NodeID, expected: NodeID },
    #[error("invalid peer TLS certificate")]
    PeerTlsCertificateError,
    #[error("address {addr} is already mapped to {existing:?}, cannot map to {requested:?}")]
    AddressConflict {
        addr: String,
        existing: NodeID,
        requested: NodeID,
    },
    #[error("self connection is not allowed")]
    SelfConnection,
    #[error("connection error: {0}")]
    ConnectionError(#[source] ConnectionError),
    #[error("TLS error: {0}")]
    TlsError(#[from] lyquor_tls::TlsError),
    #[error("Outbound is not ready")]
    OutboundError,
    #[error("unknown error")]
    Unknown,
}

type Result<T> = std::result::Result<T, HubError>;

/// Dormant construction inputs for a network hub.
pub struct HubConfig {
    pub tls_config: TlsConfig,
    pub listen_addr: String,
}

/// Network hub capability for local TLS identity and peer connections.
pub struct Hub {
    id: NodeID,
    listening_address: String,
    peer_manager: Arc<PeerManager>,
    inbound_service: watch::Sender<inbound::Handler>,
    rpc_routes: watch::Sender<tonic::service::Routes>,
    tls_config: TlsConfig,
}

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hub")
            .field("id", &self.get_id())
            .finish_non_exhaustive()
    }
}

impl HubConfig {
    /// Start the network hub and return its capability handle and owning task group.
    ///
    /// The task group tracks the listener scope and each independently owned peer task group.
    /// Shutting it down cancels and drains all network tasks.
    #[tracing::instrument(level = "trace", skip_all)]
    pub async fn spawn(self) -> SpawnResult<Arc<Hub>> {
        let Self {
            tls_config,
            listen_addr,
        } = self;
        let id = tls_config.node_id();
        let server_config = tls_config.server_config().map_err(HubError::TlsError)?;
        let client_config = tls_config.client_config().map_err(HubError::TlsError)?;
        let (inbound_service, inbound_receiver) = handler_channel();
        let (rpc_routes, rpc_receiver) = watch::channel(tonic::service::Routes::default());
        let task_group = TaskGroup::default();
        let peer_manager = Arc::new(PeerManager::new(
            id,
            client_config,
            task_group.clone(),
            inbound_receiver,
            rpc_receiver,
        ));
        let listener_scope = task_group.child();
        let listening_address =
            match listener::spawn(server_config, listen_addr, listener_scope, peer_manager.clone()).await {
                Ok(address) => address,
                Err(error) => {
                    task_group.shutdown().await;
                    return Err(error);
                }
            };
        let hub = Arc::new(Hub {
            id,
            listening_address,
            peer_manager,
            inbound_service,
            rpc_routes,
            tls_config,
        });

        Ok((hub, task_group))
    }
}

impl Hub {
    /// Return the local node identity.
    pub fn get_id(&self) -> NodeID {
        self.id
    }

    pub fn get_listening_addr(&self) -> &str {
        &self.listening_address
    }

    /// Subscribe to snapshots of the outbound-managed peer set.
    pub fn observe_peers(&self) -> PeerObserver {
        self.peer_manager.observe_peers()
    }

    /// Return the node signing key associated with the local TLS identity.
    pub fn signing_key(&self) -> Arc<lyquor_tls::NodeSigningKey> {
        self.tls_config.signing_key()
    }

    /// Add or replace an outbound connection to `id` at `addr`.
    /// An existing connection is cancelled before its replacement is created.
    #[tracing::instrument(level = "trace", ret, err)]
    pub async fn add_peer(&self, id: &NodeID, addr: &str) -> Result<()> {
        tracing::debug!(
            node_id = %id,
            peer_addr = %addr,
            "adding outbound peer"
        );
        self.peer_manager.add_outbound(id, addr).await
    }

    /// Remove all inbound and outbound state for `id`, then shut down and drain its peer task group.
    #[tracing::instrument(level = "trace", ret, err(level = "debug"))]
    pub async fn remove_peer(&self, id: &NodeID) -> Result<()> {
        self.peer_manager.remove_peer(id).await
    }

    /// Return the outbound pool for a peer.
    #[tracing::instrument(level = "trace", err(level = "debug"))]
    pub fn outbound(&self, id: &NodeID) -> Result<Outbound> {
        self.peer_manager.outbound(id)
    }

    /// Register the shared non-RPC inbound service used by inbound peer connections.
    ///
    /// The service can read the TLS-authenticated caller with [`inbound::peer_id`].
    #[tracing::instrument(level = "trace", skip(service))]
    pub fn serve_inbound<S>(&self, service: S)
    where
        S: tower::Service<inbound::Request, Response = inbound::Response> + Clone + Send + Sync + 'static,
        S::Future: Send + 'static,
        S::Error: Into<inbound::BoxError> + Send + Sync + 'static,
    {
        self.inbound_service.send_replace(boxed_handler(service));
    }

    /// Add an RPC service to the combined tonic router used by inbound peer connections.
    ///
    /// Registering the same tonic service name more than once is an invariant violation.
    #[tracing::instrument(level = "trace", skip(service))]
    pub fn serve_rpc<S>(&self, service: S)
    where
        S: tower::Service<http::Request<tonic::body::Body>, Response = inbound::Response, Error = Infallible>
            + tonic::server::NamedService
            + Clone
            + Send
            + Sync
            + 'static,
        S::Future: Send + 'static,
    {
        self.rpc_routes.send_modify(move |routes| {
            *routes = routes.clone().add_service(service);
        });
    }

    /// Return the set of currently known peer IDs.
    pub async fn get_peers(&self) -> Vec<NodeID> {
        self.peer_manager.get_peers().await
    }
}
