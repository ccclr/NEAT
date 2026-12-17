use std::{
    collections::HashMap,
    sync::{Arc, Weak},
    time::Duration,
};

use lyquor_api::{
    anyhow,
    log::LogClass,
    subsys::{SpawnResult, TaskGroup},
};
use lyquor_net::{Hub, PeerHandle, PeerObserver, outbound::Outbound};
use lyquor_primitives::NodeID;
use tokio_util::sync::CancellationToken;

use lyquor_proto::internal::v1::{
    AdvertiseRequest, AdvertiseResponse,
    net_service_client::NetServiceClient,
    net_service_server::{NetService, NetServiceServer},
};

const NODE_VERSION: &str = lyquor_cli::build_version!();
const ADVERTISE_RETRY_DELAY: Duration = Duration::from_secs(10);

/// Dormant configuration for reciprocal peer discovery.
pub(crate) struct PeerDiscoveryConfig {
    pub(crate) external_host: Option<String>,
    pub(crate) hub: Arc<Hub>,
}

/// Authenticated RPC surface for reciprocal peer connections.
#[derive(Clone)]
pub(crate) struct PeerDiscoveryService {
    hub: Weak<Hub>,
}

impl PeerDiscoveryConfig {
    pub(crate) fn spawn(self) -> SpawnResult<NetServiceServer<PeerDiscoveryService>> {
        let Self { external_host, hub } = self;
        let advertised_address =
            node_address(external_host.as_deref(), hub.get_listening_addr()).unwrap_or_else(|error| {
                tracing::warn!(
                    class = %LogClass::NodeConfig,
                    error = ?error,
                    "external peer address unavailable; inter-peer behavior limited"
                );
                None
            });
        let service = NetServiceServer::new(PeerDiscoveryService {
            hub: Arc::downgrade(&hub),
        });
        let task_group = TaskGroup::default();
        let worker = PeerDiscoveryWorker {
            peers: hub.observe_peers(),
            local_id: hub.get_id(),
            advertised_address,
            task_group: task_group.clone(),
            workers: HashMap::new(),
        };
        task_group.spawn(worker.run());
        Ok((service, task_group))
    }
}

/// Private execution boundary for peer observation and advertisement workers.
struct PeerDiscoveryWorker {
    peers: PeerObserver,
    local_id: NodeID,
    advertised_address: Option<String>,
    task_group: TaskGroup,
    workers: HashMap<NodeID, (PeerHandle, CancellationToken)>,
}

impl PeerDiscoveryWorker {
    async fn run(mut self) {
        let shutdown = self.task_group.shutdown_token().clone();
        let Some(advertised_address) = self.advertised_address.take() else {
            shutdown.cancelled().await;
            return;
        };
        loop {
            let current = self.peers.peers();
            self.workers.retain(|peer_id, (worker, worker_shutdown)| {
                let retained = current.get(peer_id).is_some_and(|peer| peer.same_instance(worker));
                if !retained {
                    worker_shutdown.cancel();
                }
                retained
            });

            for (peer_id, peer) in current {
                if self
                    .workers
                    .get(&peer_id)
                    .is_some_and(|(worker, _)| peer.same_instance(worker))
                {
                    continue;
                }
                let tracked = peer.clone();
                let advertised_address = advertised_address.clone();
                let local_id = self.local_id;
                let worker_shutdown = self
                    .task_group
                    .spawn_child(move |shutdown| Self::run_peer(peer, local_id, advertised_address, shutdown));
                self.workers.insert(peer_id, (tracked, worker_shutdown));
            }

            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                peer_change = self.peers.changed() => {
                    if peer_change.is_err() {
                        break;
                    }
                }
            }
        }
    }

    async fn run_peer(peer: PeerHandle, local_id: NodeID, advertised_address: String, shutdown: CancellationToken) {
        let peer_id = peer.id();
        let mut outbound_rx = peer.outbound().clone();
        loop {
            let outbound = tokio::select! {
                biased;
                _ = shutdown.cancelled() => return,
                result = outbound_rx.wait_for(std::option::Option::is_some) => {
                    result.ok().and_then(|outbound| outbound.clone())
                }
            };
            let Some(outbound) = outbound else {
                return;
            };

            // Outbound change interrupts run_outbound.
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return,
                changed = outbound_rx.changed() => {
                    if changed.is_err() {
                        return;
                    }
                },
                _ = Self::run_outbound(outbound, local_id, peer_id, advertised_address.clone(), &shutdown) => {},
            }
        }
    }

    async fn run_outbound(
        mut outbound: Outbound, local_id: NodeID, peer_id: NodeID, advertised_address: String,
        shutdown: &CancellationToken,
    ) {
        loop {
            // Sending waits for a connection; a state change interrupts an attempt tied to the old connection.
            let advertise_outbound = outbound.clone();
            let result = tokio::select! {
                biased;
                _ = shutdown.cancelled() => return,
                changed = outbound.connection_changed() => {
                    if changed.is_err() {
                        return;
                    }
                    continue;
                },
                result = Self::send_advertise(advertise_outbound, local_id, advertised_address.clone()) => result,
            };

            let retry = match result {
                Ok(()) => false,
                Err(error) => {
                    tracing::debug!(node_id = %peer_id, error = ?error, "failed to advertise to peer; retrying");
                    true
                }
            };

            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return,
                changed = outbound.connection_changed() => {
                    if changed.is_err() {
                        return;
                    }
                },
                _ = tokio::time::sleep(ADVERTISE_RETRY_DELAY), if retry => {},
            }
        }
    }

    async fn send_advertise(outbound: Outbound, local_id: NodeID, advertised_address: String) -> anyhow::Result<()> {
        let mut client = NetServiceClient::new(outbound);
        let response = client
            .advertise(AdvertiseRequest {
                node_version: NODE_VERSION.to_owned(),
                node_id: Some(local_id.into()),
                endpoint: vec![advertised_address],
            })
            .await
            .map_err(|error| anyhow::anyhow!("failed to send peer discovery RPC: {error}"))?
            .into_inner();
        if response.node_version != NODE_VERSION {
            tracing::warn!(
                node_version = %response.node_version,
                local_node_version = NODE_VERSION,
                class = %LogClass::NodeExternal,
                "peer advertises unsupported node version"
            );
        }
        Ok(())
    }
}

// TODO: external_host does not include a port. A node behind a proxy may need a separate external port.
fn node_address(external_host: Option<&str>, listening_address: &str) -> anyhow::Result<Option<String>> {
    let listening_address = listening_address.parse::<std::net::SocketAddr>()?;
    let port = listening_address.port();
    let Some(external_host) = external_host else {
        return Ok((!listening_address.ip().is_unspecified()).then(|| listening_address.to_string()));
    };
    let external_ip = external_host.parse::<std::net::IpAddr>().ok();
    Ok(Some(match external_ip {
        Some(ip) => std::net::SocketAddr::new(ip, port).to_string(),
        None => format!("{external_host}:{port}"),
    }))
}

#[tonic::async_trait]
impl NetService for PeerDiscoveryService {
    async fn advertise(
        &self, request: tonic::Request<AdvertiseRequest>,
    ) -> Result<tonic::Response<AdvertiseResponse>, tonic::Status> {
        let expected_id = lyquor_net::inbound::peer_id_from_extensions(request.extensions())
            .ok_or_else(|| tonic::Status::unauthenticated("unauthorized request"))?;
        let req = request.into_inner();
        if req.node_version != NODE_VERSION {
            tracing::info!(
                node_id = %expected_id,
                node_version = %req.node_version,
                local_node_version = NODE_VERSION,
                class = %LogClass::Client,
                "peer requested discovery with unsupported node version"
            );
        }
        let node_id = req
            .node_id
            .ok_or_else(|| tonic::Status::invalid_argument("invalid node id.".to_string()))?;
        let id: NodeID = node_id.try_into()?;

        if expected_id != id {
            return Err(tonic::Status::invalid_argument("invalid advertised connection data"));
        }

        let endpoint = req
            .endpoint
            .first()
            .ok_or_else(|| tonic::Status::invalid_argument("missing advertised endpoint"))?;
        self.hub
            .upgrade()
            .ok_or_else(|| tonic::Status::unavailable("network hub is shutting down"))?
            .add_peer(&id, endpoint)
            .await
            .map_err(|error| tonic::Status::unavailable(error.to_string()))?;
        Ok(tonic::Response::new(AdvertiseResponse {
            node_version: NODE_VERSION.to_owned(),
        }))
    }
}
