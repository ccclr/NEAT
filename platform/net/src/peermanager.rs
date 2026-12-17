use crate::hub::HubError;
use crate::inbound::{ConnectionInfo, Handler};
use crate::outbound::Outbound;
use crate::peer::{PeerConfig, PeerHandle};
use lyquor_api::subsys::TaskGroup;
use lyquor_primitives::NodeID;
use scc::HashMap as ConcurrentHashMap;
use std::{collections::HashMap, sync::Arc};
use tokio::sync::watch;
use tonic::service::Routes;

type Result<T> = std::result::Result<T, HubError>;

pub(crate) type Peers = HashMap<NodeID, Arc<PeerEntry>>;

pub(crate) struct PeerEntry {
    handle: Arc<PeerHandle>,
    task_group: TaskGroup,
}

/// Subscription to the authoritative outbound-managed peer registry.
pub struct PeerObserver {
    peers: watch::Receiver<Peers>,
}

impl PeerObserver {
    /// Return the currently managed peers.
    pub fn peers(&mut self) -> HashMap<NodeID, PeerHandle> {
        self.peers
            .borrow_and_update()
            .iter()
            .map(|(id, entry)| (*id, entry.handle.as_ref().clone()))
            .collect()
    }

    /// Return the currently managed peer IDs.
    pub fn peer_ids(&mut self) -> Vec<NodeID> {
        self.peers.borrow_and_update().keys().copied().collect()
    }

    /// Wait until the managed peer registry changes.
    pub async fn changed(&mut self) -> std::result::Result<(), watch::error::RecvError> {
        self.peers.changed().await
    }
}

/// Coordinates peer actors, connection commands, and peer membership.
///
/// `peers` is the authoritative outbound-managed registry shared with observers.
/// `inbound_only_peers` owns peers accepted by the listener until outbound management promotes
/// their entry into `peers`.
pub(crate) struct PeerManager {
    local_id: NodeID,
    client_config: Arc<rustls::ClientConfig>,
    task_group: TaskGroup,
    peers: watch::Sender<Peers>,
    inbound_only_peers: ConcurrentHashMap<NodeID, Arc<PeerEntry>>,
    inbound_service: watch::Receiver<Handler>,
    rpc_routes: watch::Receiver<Routes>,
}

impl PeerManager {
    fn peer(&self, id: &NodeID) -> Result<Arc<PeerHandle>> {
        self.peers
            .borrow()
            .get(id)
            .map(|entry| entry.handle.clone())
            .ok_or(HubError::PeerNotExist)
    }

    fn spawn_peer(&self, id: NodeID) -> Result<Arc<PeerEntry>> {
        let task_group = self.task_group.child();
        let peer = PeerConfig {
            id,
            client_config: self.client_config.clone(),
            inbound_service: self.inbound_service.clone(),
            rpc_routes: self.rpc_routes.clone(),
            local_node_id: self.local_id,
        }
        .spawn_in(task_group.clone())?;
        Ok(Arc::new(PeerEntry {
            handle: Arc::new(peer),
            task_group,
        }))
    }

    fn peer_or_insert(&self, id: NodeID) -> Result<Arc<PeerHandle>> {
        match self.inbound_only_peers.entry_sync(id) {
            scc::hash_map::Entry::Occupied(inbound_entry) => {
                let peer_entry = inbound_entry.get().clone();
                let peer = peer_entry.handle.clone();
                self.peers.send_modify(|peers| {
                    peers.insert(id, peer_entry);
                });
                let _ = inbound_entry.remove_entry();
                Ok(peer)
            }
            scc::hash_map::Entry::Vacant(inbound_entry) => {
                if let Some(peer) = self.peers.borrow().get(&id) {
                    return Ok(peer.handle.clone());
                }

                let peer_entry = self.spawn_peer(id)?;
                let peer = peer_entry.handle.clone();
                self.peers.send_modify(|peers| {
                    peers.insert(id, peer_entry);
                });
                drop(inbound_entry);
                Ok(peer)
            }
        }
    }

    fn inbound_peer_or_insert(&self, id: NodeID) -> Result<Arc<PeerHandle>> {
        match self.inbound_only_peers.entry_sync(id) {
            scc::hash_map::Entry::Occupied(entry) => Ok(entry.get().handle.clone()),
            scc::hash_map::Entry::Vacant(entry) => {
                if let Some(peer) = self.peers.borrow().get(&id) {
                    return Ok(peer.handle.clone());
                }

                let peer_entry = self.spawn_peer(id)?;
                let peer = peer_entry.handle.clone();
                entry.insert_entry(peer_entry);
                Ok(peer)
            }
        }
    }

    /// Create an empty peer manager whose peer task groups are cancelled and drained with `task_group`.
    pub fn new(
        local_id: NodeID, client_config: Arc<rustls::ClientConfig>, task_group: TaskGroup,
        inbound_service: watch::Receiver<Handler>, rpc_routes: watch::Receiver<Routes>,
    ) -> Self {
        Self {
            local_id,
            client_config,
            task_group,
            peers: watch::channel(HashMap::new()).0,
            inbound_only_peers: ConcurrentHashMap::new(),
            inbound_service,
            rpc_routes,
        }
    }

    /// Subscribe to the authoritative outbound-managed peer set.
    pub(crate) fn observe_peers(&self) -> PeerObserver {
        PeerObserver {
            peers: self.peers.subscribe(),
        }
    }

    /// Add or replace the outbound connection for id.
    pub async fn add_outbound(&self, id: &NodeID, addr: &str) -> Result<()> {
        let peer = self.peer_or_insert(*id)?;
        peer.set_desired_outbound(addr.to_owned()).await
    }

    /// Install a verified inbound connection, signalling any prior inbound connection for the peer.
    pub async fn add_inbound(&self, connection: ConnectionInfo) -> Result<()> {
        let id = connection.id;
        self.inbound_peer_or_insert(id)?.install_inbound(connection).await
    }

    /// Remove a peer and shut down its shared inbound and outbound task group.
    pub async fn remove_peer(&self, id: &NodeID) -> Result<()> {
        let removed = match self.inbound_only_peers.entry_sync(*id) {
            scc::hash_map::Entry::Occupied(entry) => Some(entry.remove_entry().1),
            scc::hash_map::Entry::Vacant(entry) => {
                let mut removed = None;
                self.peers.send_if_modified(|peers| {
                    removed = peers.remove(id);
                    removed.is_some()
                });
                drop(entry);
                removed
            }
        };
        if let Some(peer) = removed {
            peer.task_group.clone().shutdown().await;
        }
        Ok(())
    }

    /// Return the outbound pool for a peer.
    pub fn outbound(&self, id: &NodeID) -> Result<Outbound> {
        let peer = self.peer(id)?;
        let outbound = peer.outbound().borrow().clone();
        outbound.ok_or(HubError::OutboundError)
    }

    /// Return all peer IDs currently tracked by the manager.
    pub async fn get_peers(&self) -> Vec<NodeID> {
        self.peers.borrow().keys().copied().collect()
    }
}
