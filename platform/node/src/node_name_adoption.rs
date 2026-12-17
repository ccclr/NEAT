//! Node-side NNS node-name adoption (issue #1553, Block 2).
//!
//! "Adopting" a name is purely local, node-side bookkeeping: it records that this node intends
//! to also claim the name on-chain (via LNS's `claim_node_name`) and wants requests addressed to
//! that name treated the same as requests addressed to its own NodeID label. Adoption itself
//! never touches the chain. This worker periodically (and immediately on command) re-resolves
//! every adopted name through LNS and classifies it as [`NodeNameState::Live`] (claimed by this
//! node), [`NodeNameState::Unclaimed`], or [`NodeNameState::BoundElsewhere`] (claimed by another
//! node). The `Live` subset is published for `http::lyquid_site`'s virtual-host routing
//! (Block 3) to accept.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::time::Duration;

use lyquor_api::{
    anyhow::{self, Context as _},
    store::{KVStore, Key},
    subsys::{SpawnResult, TaskGroup},
};
use lyquor_hosting::ProcessManagerHandle;
use lyquor_primitives::NodeID;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::lns_lookup;

/// Single KV key holding the postcard-free (JSON) encoded set of adopted names. Adoption is
/// operator-driven and low-cardinality, so one blob is simpler than per-name entries.
const ADOPTED_NAMES_KEY: [u8; 1] = [0x00];

/// Charset/length rule for node names: `[a-z0-9-]{3,32}`, no leading/trailing `-`. Mirrors
/// `ldk/lns::contract::validate_name`'s charset check (see also
/// `platform/barstrainer/server/src/nns.rs::is_name_shaped`); `platform/` cannot depend on the
/// `ldk/` guest crate (see `NNS-DESIGN.md` §7), hence this local copy.
fn is_name_shaped(name: &str) -> bool {
    (3..=32).contains(&name.len()) &&
        !name.starts_with('-') &&
        !name.ends_with('-') &&
        name.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Classification of an adopted name against LNS's on-chain record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NodeNameState {
    /// LNS resolves the name's target to this node: accepted for virtual-host routing.
    Live,
    /// LNS has no record for the name yet (or LNS itself is unreachable/unconfigured).
    Unclaimed,
    /// LNS resolves the name's target to a different node.
    BoundElsewhere,
}

/// Snapshot of one adopted name's current classification.
#[derive(Clone, Debug)]
pub struct AdoptedNameStatus {
    pub name: String,
    pub state: NodeNameState,
}

/// Inputs required to start the node-name adoption worker.
pub struct NodeNameAdoptionConfig {
    /// KV store scoped to this component (caller wraps it in a `PrefixedKVStore`).
    pub store: Arc<dyn KVStore>,
    pub process_manager: ProcessManagerHandle,
    pub self_node_id: NodeID,
    pub poll_interval: Duration,
}

enum AdoptionCommand {
    Adopt(String, oneshot::Sender<anyhow::Result<()>>),
    Drop(String, oneshot::Sender<anyhow::Result<()>>),
}

impl NodeNameAdoptionConfig {
    /// Load persisted adopted names, block on one full resolution pass so the initial log lines
    /// and published state reflect reality immediately, then start the background poll worker.
    pub async fn spawn(self) -> SpawnResult<NodeNameAdoptionHandle> {
        let Self {
            store,
            process_manager,
            self_node_id,
            poll_interval,
        } = self;

        let names = load_adopted_names(store.as_ref()).await?;
        let statuses = recompute_all(&process_manager, self_node_id, &names).await;
        log_status_changes(&[], &statuses);

        let live_tx_init = live_names_from_statuses(&statuses);
        let (live_tx, live_rx) = watch::channel(live_tx_init);
        let (status_tx, status_rx) = watch::channel(statuses);
        let (cmd_tx, cmd_rx) = mpsc::channel(16);

        let task_group = TaskGroup::default();
        task_group.spawn_cancellable(move |shutdown| {
            AdoptionWorker {
                store,
                process_manager,
                self_node_id,
                poll_interval,
                names,
                live_tx,
                status_tx,
                cmd_rx,
            }
            .run(shutdown)
        });

        Ok((
            NodeNameAdoptionHandle {
                live_rx,
                status_rx,
                cmd_tx,
            },
            task_group,
        ))
    }
}

/// Cloneable handle to the running node-name adoption worker.
#[derive(Clone)]
pub struct NodeNameAdoptionHandle {
    live_rx: watch::Receiver<HashSet<String>>,
    status_rx: watch::Receiver<Vec<AdoptedNameStatus>>,
    cmd_tx: mpsc::Sender<AdoptionCommand>,
}

impl NodeNameAdoptionHandle {
    /// Live-name set accepted for virtual-host routing (consumed by `http::lyquid_site`).
    pub fn live_names(&self) -> watch::Receiver<HashSet<String>> {
        self.live_rx.clone()
    }

    /// Snapshot of every adopted name's current classification.
    pub fn statuses(&self) -> Vec<AdoptedNameStatus> {
        self.status_rx.borrow().clone()
    }

    /// Adopt `name` locally and block until its state has been (re)resolved at least once.
    pub async fn adopt(&self, name: String) -> anyhow::Result<()> {
        self.send_command(|tx| AdoptionCommand::Adopt(name, tx)).await
    }

    /// Drop a previously adopted name and block until the live set no longer contains it.
    pub async fn drop_name(&self, name: String) -> anyhow::Result<()> {
        self.send_command(|tx| AdoptionCommand::Drop(name, tx)).await
    }

    async fn send_command(
        &self, make: impl FnOnce(oneshot::Sender<anyhow::Result<()>>) -> AdoptionCommand,
    ) -> anyhow::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(make(tx))
            .await
            .map_err(|_| anyhow::anyhow!("node-name adoption worker is not running"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("node-name adoption worker dropped the request"))?
    }
}

/// Private execution boundary owning the persisted adopted-name set and its poll loop.
struct AdoptionWorker {
    store: Arc<dyn KVStore>,
    process_manager: ProcessManagerHandle,
    self_node_id: NodeID,
    poll_interval: Duration,
    names: BTreeSet<String>,
    live_tx: watch::Sender<HashSet<String>>,
    status_tx: watch::Sender<Vec<AdoptedNameStatus>>,
    cmd_rx: mpsc::Receiver<AdoptionCommand>,
}

impl AdoptionWorker {
    async fn run(mut self, shutdown: CancellationToken) {
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return,
                cmd = self.cmd_rx.recv() => {
                    let Some(cmd) = cmd else { return };
                    self.handle_command(cmd).await;
                }
                () = tokio::time::sleep(self.poll_interval) => {
                    self.recompute_and_publish().await;
                }
            }
        }
    }

    async fn handle_command(&mut self, cmd: AdoptionCommand) {
        match cmd {
            AdoptionCommand::Adopt(name, reply) => {
                let result = self.adopt(name).await;
                self.recompute_and_publish().await;
                let _ = reply.send(result);
            }
            AdoptionCommand::Drop(name, reply) => {
                let result = self.drop_name(&name);
                self.recompute_and_publish().await;
                let _ = reply.send(result);
            }
        }
    }

    async fn adopt(&mut self, name: String) -> anyhow::Result<()> {
        if !is_name_shaped(&name) {
            anyhow::bail!("'{name}' is not a validly-shaped node name ([a-z0-9-]{{3,32}})");
        }
        if !self.names.insert(name) {
            return Ok(());
        }
        self.persist()
    }

    fn drop_name(&mut self, name: &str) -> anyhow::Result<()> {
        self.names.remove(name);
        self.persist()
    }

    fn persist(&self) -> anyhow::Result<()> {
        save_adopted_names(self.store.as_ref(), &self.names)
    }

    async fn recompute_and_publish(&self) {
        let statuses = recompute_all(&self.process_manager, self.self_node_id, &self.names).await;
        log_status_changes(&self.status_tx.borrow(), &statuses);
        self.live_tx.send_replace(live_names_from_statuses(&statuses));
        self.status_tx.send_replace(statuses);
    }
}

/// Resolve every adopted name's on-chain state in one pass, reusing a single `lns_id` lookup.
async fn recompute_all(
    process_manager: &ProcessManagerHandle, self_node_id: NodeID, names: &BTreeSet<String>,
) -> Vec<AdoptedNameStatus> {
    let lns_id = lns_lookup::lookup_lns_id(process_manager).await;
    let mut statuses = Vec::with_capacity(names.len());
    for name in names {
        let state = match lns_id {
            None => NodeNameState::Unclaimed,
            Some(lns_id) => match lns_lookup::lookup_node_name_record(process_manager, lns_id, name).await {
                None => NodeNameState::Unclaimed,
                Some(record) if record.target == self_node_id => NodeNameState::Live,
                Some(_) => NodeNameState::BoundElsewhere,
            },
        };
        statuses.push(AdoptedNameStatus {
            name: name.clone(),
            state,
        });
    }
    statuses
}

fn live_names_from_statuses(statuses: &[AdoptedNameStatus]) -> HashSet<String> {
    statuses
        .iter()
        .filter(|status| status.state == NodeNameState::Live)
        .map(|status| status.name.clone())
        .collect()
}

/// Log only the names whose state actually changed since the previous snapshot, so a steady
/// state doesn't spam the log on every poll tick.
fn log_status_changes(previous: &[AdoptedNameStatus], current: &[AdoptedNameStatus]) {
    for status in current {
        let unchanged = previous
            .iter()
            .any(|prev| prev.name == status.name && prev.state == status.state);
        if !unchanged {
            tracing::info!(name = %status.name, state = ?status.state, "adopted node name state");
        }
    }
}

async fn load_adopted_names(store: &dyn KVStore) -> anyhow::Result<BTreeSet<String>> {
    let key: Key = ADOPTED_NAMES_KEY.into();
    match store
        .get(key)
        .await
        .context("Failed to read adopted node names from store.")?
    {
        Some(bytes) => serde_json::from_slice(&bytes).context("Failed to decode adopted node names."),
        None => Ok(BTreeSet::new()),
    }
}

fn save_adopted_names(store: &dyn KVStore, names: &BTreeSet<String>) -> anyhow::Result<()> {
    let key: Key = ADOPTED_NAMES_KEY.into();
    let value = serde_json::to_vec(names).context("Failed to encode adopted node names.")?;
    store
        .atomic_write(Box::new(std::iter::once((key, Some(value.into())))))
        .context("Failed to persist adopted node names.")
}
