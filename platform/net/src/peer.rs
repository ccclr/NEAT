use crate::hub::HubError;
use crate::inbound::{ConnectionInfo, Handler, InboundConnection};
use crate::outbound::{Outbound, OutboundConfig};
use lyquor_api::subsys::TaskGroup;
use lyquor_primitives::NodeID;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot, watch};
use tonic::service::Routes;

type Result<T> = std::result::Result<T, HubError>;

const PEER_COMMAND_CAPACITY: usize = 64;

/// Dormant construction inputs for one peer actor.
pub(crate) struct PeerConfig {
    pub(crate) id: NodeID,
    pub(crate) client_config: Arc<rustls::ClientConfig>,
    pub(crate) inbound_service: watch::Receiver<Handler>,
    pub(crate) rpc_routes: watch::Receiver<Routes>,
    pub(crate) local_node_id: NodeID,
}

/// Handle for observing and commanding one peer actor instance.
#[derive(Clone)]
pub struct PeerHandle {
    id: NodeID,
    commands: mpsc::Sender<PeerCommand>,
    outbound: watch::Receiver<Option<Outbound>>,
}

impl PeerConfig {
    /// Start the peer actor in its caller-owned task group.
    pub(crate) fn spawn_in(self, task_group: TaskGroup) -> Result<PeerHandle> {
        let Self {
            id,
            client_config,
            inbound_service,
            rpc_routes,
            local_node_id,
        } = self;
        if id == local_node_id {
            return Err(HubError::SelfConnection);
        }

        let (commands, command_rx) = mpsc::channel(PEER_COMMAND_CAPACITY);
        let (outbound_tx, outbound) = watch::channel(None);
        let actor = PeerActor {
            id,
            client_config,
            task_group: task_group.clone(),
            inbound_service,
            rpc_routes,
            inbound_connection: None,
            outbound: None,
            outbound_task_group: None,
            outbound_tx,
        };
        task_group.spawn(actor.run(command_rx));

        Ok(PeerHandle { id, commands, outbound })
    }
}

enum PeerCommand {
    SetDesiredOutbound {
        endpoint: String,
        applied: oneshot::Sender<()>,
    },
    InstallInbound {
        connection: Box<ConnectionInfo>,
        applied: oneshot::Sender<()>,
    },
}

struct PeerActor {
    id: NodeID,
    client_config: Arc<rustls::ClientConfig>,
    task_group: TaskGroup,
    inbound_service: watch::Receiver<Handler>,
    rpc_routes: watch::Receiver<Routes>,
    inbound_connection: Option<InboundConnection>,
    outbound: Option<Outbound>,
    outbound_task_group: Option<TaskGroup>,
    outbound_tx: watch::Sender<Option<Outbound>>,
}

impl PeerActor {
    async fn run(mut self, mut commands: mpsc::Receiver<PeerCommand>) {
        let shutdown = self.task_group.shutdown_token().clone();
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                command = commands.recv() => {
                    let Some(command) = command else {
                        break;
                    };
                    self.apply(command);
                }
            }
        }
    }

    fn apply(&mut self, command: PeerCommand) {
        match command {
            PeerCommand::SetDesiredOutbound { endpoint, applied } => {
                let endpoint_changed = self
                    .outbound
                    .as_ref()
                    .is_none_or(|outbound| outbound.endpoint() != endpoint);
                if endpoint_changed {
                    self.reconcile_outbound(endpoint);
                }
                let _ = applied.send(());
            }
            PeerCommand::InstallInbound { connection, applied } => {
                let new_connection = InboundConnection::spawn(
                    &self.task_group,
                    self.inbound_service.clone(),
                    self.rpc_routes.clone(),
                    *connection,
                );
                if let Some(old_connection) = self.inbound_connection.replace(new_connection) {
                    old_connection.disconnect();
                }
                let _ = applied.send(());
            }
        }
    }

    fn reconcile_outbound(&mut self, endpoint: String) {
        let config = OutboundConfig::builder()
            .tls_config(self.client_config.clone())
            .addr(endpoint)
            .node_id(self.id)
            .build();
        let task_group = self.task_group.child();
        let outbound = config.spawn(&task_group);
        let old_task_group = self.outbound_task_group.replace(task_group);
        self.outbound = Some(outbound);
        self.outbound_tx.send_replace(self.outbound.clone());
        if let Some(old_task_group) = old_task_group {
            old_task_group.shutdown_token().cancel();
        }
    }
}

impl PeerHandle {
    /// Return the peer node ID.
    pub fn id(&self) -> NodeID {
        self.id
    }

    /// Return whether other refers to the same peer actor.
    pub fn same_instance(&self, other: &Self) -> bool {
        self.outbound.same_channel(&other.outbound)
    }

    /// Observe the peer's current outbound pool and any replacements.
    pub fn outbound(&self) -> &watch::Receiver<Option<Outbound>> {
        &self.outbound
    }

    pub(crate) async fn set_desired_outbound(&self, endpoint: String) -> Result<()> {
        let (applied, applied_rx) = oneshot::channel();
        self.commands
            .send(PeerCommand::SetDesiredOutbound { endpoint, applied })
            .await
            .map_err(|_| HubError::PeerNotExist)?;
        applied_rx.await.map_err(|_| HubError::PeerNotExist)
    }

    pub(crate) async fn install_inbound(&self, connection: ConnectionInfo) -> Result<()> {
        debug_assert_eq!(connection.id, self.id);
        let (applied, applied_rx) = oneshot::channel();
        self.commands
            .send(PeerCommand::InstallInbound {
                connection: Box::new(connection),
                applied,
            })
            .await
            .map_err(|_| HubError::PeerNotExist)?;
        applied_rx.await.map_err(|_| HubError::PeerNotExist)
    }
}
