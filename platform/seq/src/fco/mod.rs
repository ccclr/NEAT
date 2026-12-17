use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::{fmt, time::Duration};

use thiserror::Error;
use tokio::sync::{mpsc, oneshot, watch};
use tower::ServiceExt;

use super::{AtomicFlowOutcome, ExecuteItemResult, ExecuteItemService, SequenceBackend, Slot};
use crate::side_effects::{SideEffectProviderHandle, SideEffectStore};
use bootstrap::Bootstrap;
use coordinator::{Coordinator, ReadySlot, SlotKey};
use execution::{ExecutionTracker, Executor, InterCallPlan, InterCallRequest, SlotCompletion, SlotQueue};
use ingest::BackendIngest;
use ledger::InterCallLedger;
pub use lyquor_api::interface::OnInterCall;
use lyquor_api::interface::{FetchOracleInfo, OracleInfoService, SubmitCall, SubmitService};
use lyquor_api::{
    log::LogClass,
    store::{KVStore, KVStoreError, Key, PrefixedKVStore},
    subkey_builder,
    subsys::{SpawnResult, TaskGroup},
};
use lyquor_primitives::{
    Bytes, ChainPos, LyquidID, decode_object, encode_object,
    oracle::{OracleCert, OracleServiceTarget},
};

/// An EVM receiver transport. The local chain shares its sequencing submitter.
pub struct RemoteEvmDestination {
    pub oracle: crate::eth::OracleService,
    pub submitter: Arc<lyquor_eth::EthSubmitter>,
}

mod bootstrap;
mod coordinator;
mod execution;
mod ingest;
mod ledger;
mod provider;

use provider::Provider;

pub use execution::FlowControl;

subkey_builder!(RootSubKey(
    ([0xff])-metadata(&u8) => Key,
    ([0x00])-lyquid(&LyquidID) => LyquidSubkey,
));

subkey_builder!(LyquidSubkey(
    ([0x00])-fco() => Key,
    ([0x01])-backend() => Key,
));

subkey_builder!(FCOSubkey(
    ([0xff])-metadata(&u8) => Key,
));

fn subkey() -> &'static RootSubKey {
    static KEY: std::sync::OnceLock<RootSubKey> = std::sync::OnceLock::new();
    KEY.get_or_init(|| RootSubKey::new(Bytes::new().into()))
}

const META_SAFE_CUT: u8 = 0x00;

fn fco_subkey() -> &'static FCOSubkey {
    static KEY: std::sync::OnceLock<FCOSubkey> = std::sync::OnceLock::new();
    KEY.get_or_init(|| FCOSubkey::new(Bytes::new().into()))
}

const FCO_META_NEXT_EXECUTE: u8 = 0x00;
const HOSTED_SET_UPDATE_RETRY_DELAY: Duration = Duration::from_millis(300);
const COMMAND_CHANNEL_CAPACITY: usize = 128;
/// Errors returned by FCO worker commands and persistence.
#[derive(Debug, Error)]
pub enum Error {
    #[error("Store: {0}")]
    Store(#[from] KVStoreError),
    #[error("Corrupted state from the data store.")]
    InvalidStoreState,
    #[error("Invalid sequence handle.")]
    InvalidSequence,
    #[error("Lyquid is already managed.")]
    LyquidAlreadyManaged,
    #[error("Lyquid is not managed.")]
    LyquidNotManaged,
    #[error("Chain position overflow for lyquid={lyquid:?} at pos={pos:?}")]
    ChainPosOverflow { lyquid: LyquidID, pos: ChainPos },
    #[error("Self inter-lyquid call is not supported for lyquid={lyquid:?}")]
    SelfInterCall { lyquid: LyquidID },
    #[error("Backend: {0}")]
    Backend(#[from] anyhow::Error),
    #[error("FCO worker is unavailable")]
    WorkerUnavailable,
}

/// Per-Lyquid state.
struct State {
    /// Catch-up state while this lyquid is joining behind FCO's progress.
    bootstrap: Option<Bootstrap>,
    /// Inbound replay lower bound for provider snapshots. Records below this position were already
    /// admitted into FCO for the current hosted lifetime.
    inbound_replay_from: ChainPos,

    /// Service used to submit calls for this lyquid.
    submit_call: SubmitService,
    /// Pull-style local LVM oracle epoch endpoint for this lyquid.
    oracle: Option<OracleInfoService>,
    /// VM service, slot queue, flow control, and atomic-flow gate for this lyquid.
    slot_queue: SlotQueue,
}

/// FCO's per-Lyquid handle for the backend to provide slot information.
#[derive(Clone)]
pub struct Sequence {
    fc: Arc<FlowControl>,
    command_tx: mpsc::Sender<Command>,
    id: LyquidID,
}

/// Dormant construction inputs for Fate-Constrained Ordering.
///
/// [`Self::spawn`] creates the worker and returns its cloneable command handle together with the
/// task group that owns all of its work.
pub struct FCOConfig {
    backend: Box<dyn SequenceBackend>,
    solana: Option<Arc<lyquor_solana::SolanaAdapters>>,
    remote_evm: HashMap<u64, Arc<RemoteEvmDestination>>,
    store: Arc<dyn KVStore>,
    default_pos: Option<ChainPos>,
    side_effect_provider: SideEffectProviderHandle,
    archive_inbound_store: Option<Arc<SideEffectStore>>,
}

/// Cloneable command handle for the FCO worker.
#[derive(Clone)]
pub struct FCOHandle {
    command_tx: mpsc::Sender<Command>,
    progress_updates: watch::Sender<ProgressUpdate>,
}

/// Fate-Constrained Ordering mutable runtime state owned by the worker task.
/// When a lyquid is added, FCO checks the lyquid's local progress against FCO's
///   safe cut target (max(safe_cut, last_advance)).
/// This check is necessary because safe_cut represents the exclusive upper
///   bound of block numbers for which all preceding blocks have already been
///   executed by every Lyquid managed by FCO.
/// If a lyquid is behind safe cut target, then we call this lyquid a bootstrapping
///   lyquid and we use bootstrap module to "catch up" the progress(safe cut) while
///   we also pin the safe cut until there is no any bootstrapping lyquid.
/// Refer bootstrap.rs for bootstrapping details.
struct FCOWorker {
    /// Internal command channel used by background tasks to enqueue worker events.
    command_tx: mpsc::Sender<Command>,
    /// Shared owner of cancellation and every task started by this worker.
    task_group: TaskGroup,
    /// Keep the state of all lyquids.
    lyquids: HashMap<LyquidID, State>,

    /// Backend slot ingestion: per-lyquid gap resolution, fetch frontiers, and the ready heap.
    ingest: BackendIngest,
    /// VM, side-effect, and archival execution preparation.
    executor: Executor,
    /// Global execution identifiers and the running frontier that bounds the safe cut.
    execution_tracker: ExecutionTracker,
    /// Side-effect provider ownership and its single-flight FCO advance protocol.
    provider: Provider,
    /// Highest chain position whose ready slots have been applied to the coordinator.
    last_advance: ChainPos,
    /// ProgressUpdate subscriptions.
    progress_updates: watch::Sender<ProgressUpdate>,
    last_progress_update: u64,
    /// Safe cut of progress for all managed Lyquids. This is the exclusive upper bound of the
    /// block number, meaning all blocks *prior to* this have been executed.
    safe_cut: u64,
    /// Sequencing origin captured when this store was opened. A lyquid with no cursor starts
    /// here. The live safe cut is already past a deployment by the time bartender's registration
    /// log is observed, so starting at that frontier would skip the deployment slot.
    origin_block: u64,
    /// Coordinator implements the pure coordination algorithm that assumes a complete flow of
    /// slots for all participating lyquids. However such purity doesn't exist in real world. Thus,
    /// FCO has to bookkeep the backend slot retrieval progress for all lyquids that it currently
    /// manages and make sure slots are sent to the coordinator progressively **without omission**.
    coordinator: Coordinator,
    /// Inter-call sequence numbers, replay dedup, and archive staging (see [`ledger`]).
    ledger: InterCallLedger,
    store: Arc<dyn KVStore>,
    backend: Box<dyn SequenceBackend>,
    solana: Option<Arc<lyquor_solana::SolanaAdapters>>,
    remote_evm: HashMap<u64, Arc<RemoteEvmDestination>>,
    /// Pull-style backend epoch query endpoint.
    fetch_oracle_info: OracleInfoService,
}

impl fmt::Debug for FCOConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FCOConfig").finish_non_exhaustive()
    }
}

impl fmt::Debug for FCOWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FCOWorker")
            .field("last_advance", &self.last_advance)
            .finish_non_exhaustive()
    }
}

enum Command {
    AddLyquid {
        msg: AddLyquid,
        reply: oneshot::Sender<Result<Option<u64>, Error>>,
    },
    InitDeps {
        msg: InitDeps,
    },
    OnInterCall {
        msg: lyquor_api::interface::OnInterCall,
        reply: oneshot::Sender<anyhow::Result<Vec<u8>>>,
    },
    SubmitCall {
        msg: SubmitCall,
        reply: oneshot::Sender<anyhow::Result<Vec<u8>>>,
    },
    FetchOracleInfo {
        msg: FetchOracleInfo,
        reply: oneshot::Sender<Option<lyquor_primitives::oracle::OracleEpochInfo>>,
    },
    Commit {
        reply: oneshot::Sender<Result<(), KVStoreError>>,
    },
    SequenceFillSlots {
        id: LyquidID,
        slots: Vec<Slot>,
        reply: oneshot::Sender<Result<(), Error>>,
    },
    SequenceNextBlock {
        id: LyquidID,
        reply: oneshot::Sender<Result<u64, Error>>,
    },
    SequenceSetNextBlock {
        id: LyquidID,
        bn: u64,
        reply: oneshot::Sender<Result<(), Error>>,
    },
    Provider(provider::Event),
    SlotCompletion(SlotCompletion),
}

impl FCOHandle {
    /// Subscribe to FCO safe-cut progress updates.
    pub fn subscribe_progress(&self) -> watch::Receiver<ProgressUpdate> {
        self.progress_updates.subscribe()
    }

    async fn request_with_reply<R>(
        &self, make_command: impl FnOnce(oneshot::Sender<R>) -> Command,
    ) -> Result<R, Error> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.command_tx
            .send(make_command(reply_tx))
            .await
            .map_err(|_| Error::WorkerUnavailable)?;
        reply_rx.await.map_err(|_| Error::WorkerUnavailable)
    }

    /// Add a Lyquid to FCO management and backend tracking.
    pub async fn add_lyquid(&self, msg: AddLyquid) -> Result<Option<u64>, Error> {
        self.request_with_reply(|reply| Command::AddLyquid { msg, reply })
            .await?
    }

    /// Initialize dependency information for a hosted Lyquid.
    pub async fn init_deps(&self, msg: InitDeps) -> Result<(), Error> {
        self.command_tx
            .send(Command::InitDeps { msg })
            .await
            .map_err(|_| Error::WorkerUnavailable)
    }

    /// Submit an inbound inter-Lyquid call to the FCO worker.
    pub async fn on_inter_call(&self, msg: lyquor_api::interface::OnInterCall) -> anyhow::Result<Vec<u8>> {
        self.request_with_reply(|reply| Command::OnInterCall { msg, reply })
            .await
            .map_err(anyhow::Error::from)?
    }

    /// Submit an external call through the managed Lyquid backend.
    pub async fn submit_call(&self, msg: SubmitCall) -> anyhow::Result<Vec<u8>> {
        self.request_with_reply(|reply| Command::SubmitCall { msg, reply })
            .await
            .map_err(anyhow::Error::from)?
    }

    /// Fetch backend oracle epoch information through FCO.
    pub async fn fetch_oracle_info(
        &self, msg: FetchOracleInfo,
    ) -> Result<Option<lyquor_primitives::oracle::OracleEpochInfo>, Error> {
        self.request_with_reply(|reply| Command::FetchOracleInfo { msg, reply })
            .await
    }

    /// Persist the FCO safe-cut metadata.
    pub async fn commit(&self) -> Result<(), KVStoreError> {
        self.request_with_reply(|reply| Command::Commit { reply })
            .await
            .map_err(|e| KVStoreError::from(anyhow::anyhow!(e)))?
    }
}

impl tower::Service<lyquor_api::interface::OnInterCall> for FCOHandle {
    type Response = Vec<u8>;
    type Error = anyhow::Error;
    type Future = futures::future::BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: lyquor_api::interface::OnInterCall) -> Self::Future {
        let handle = self.clone();
        Box::pin(async move { handle.on_inter_call(req).await })
    }
}

impl tower::Service<SubmitCall> for FCOHandle {
    type Response = Vec<u8>;
    type Error = anyhow::Error;
    type Future = futures::future::BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: SubmitCall) -> Self::Future {
        let handle = self.clone();
        Box::pin(async move { handle.submit_call(req).await })
    }
}

impl tower::Service<FetchOracleInfo> for FCOHandle {
    type Response = Option<lyquor_primitives::oracle::OracleEpochInfo>;
    type Error = anyhow::Error;
    type Future = futures::future::BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: FetchOracleInfo) -> Self::Future {
        let handle = self.clone();
        Box::pin(async move { handle.fetch_oracle_info(req).await.map_err(anyhow::Error::from) })
    }
}

impl FCOConfig {
    /// Create dormant Fate-Constrained Ordering construction inputs.
    ///
    /// `default_pos` will only be used when it's not `None` and FCO is initialized for the first time.
    /// Once initialized in the store, FCO will disregard this value.
    pub fn new<S: SequenceBackend + 'static>(
        backend: S, store: Arc<dyn KVStore>, default_pos: Option<ChainPos>,
        side_effect_provider: SideEffectProviderHandle, archive_inbound_store: Option<Arc<SideEffectStore>>,
    ) -> Self {
        Self {
            backend: Box::new(backend),
            solana: None,
            remote_evm: HashMap::new(),
            store,
            default_pos,
            side_effect_provider,
            archive_inbound_store,
        }
    }

    /// Attach a destination transport without changing the sequencing backend.
    pub fn with_solana(mut self, submitter: Option<Arc<lyquor_solana::SolanaAdapters>>) -> Self {
        self.solana = submitter;
        self
    }

    /// Attach EVM destinations keyed by their chain IDs.
    pub fn with_remote_evm(mut self, destinations: HashMap<u64, Arc<RemoteEvmDestination>>) -> Self {
        self.remote_evm = destinations;
        self
    }

    /// Initialize FCO and start its worker on a new task group.
    pub async fn spawn(self) -> SpawnResult<FCOHandle, Error> {
        let Self {
            backend,
            solana,
            remote_evm,
            store,
            default_pos,
            side_effect_provider,
            archive_inbound_store,
        } = self;
        let fetch_oracle_info = backend.fetch_oracle_info();
        // We use this block number as the safe starting point for all Lyquids.
        let safe_cut: u64 = match store.get(subkey().metadata(&META_SAFE_CUT)).await? {
            Some(s) => decode_object(&s).ok_or(Error::InvalidStoreState)?,
            None => {
                let init = default_pos.as_ref().unwrap_or(&ChainPos::ZERO).block();
                tracing::info!(block_number = init, "initializing FCO store");
                let changes = [(subkey().metadata(&META_SAFE_CUT), Some(encode_object(&init).into()))];
                store.atomic_write(Box::new(changes.into_iter()))?;
                init
            }
        };

        let (progress_updates, _) = watch::channel(ProgressUpdate { bn: safe_cut });
        let (command_tx, command_rx) = mpsc::channel(COMMAND_CHANNEL_CAPACITY);
        let task_group = TaskGroup::default();
        let handle = FCOHandle {
            command_tx: command_tx.clone(),
            progress_updates: progress_updates.clone(),
        };

        task_group.spawn(
            FCOWorker {
                command_tx,
                task_group: task_group.clone(),
                lyquids: HashMap::new(),
                ingest: BackendIngest::new(),
                executor: Executor::new(side_effect_provider.clone()),
                execution_tracker: ExecutionTracker::new(),
                provider: Provider::new(side_effect_provider),
                last_advance: ChainPos::new(safe_cut, 0),
                progress_updates,
                last_progress_update: 0,
                safe_cut,
                origin_block: safe_cut,
                coordinator: Coordinator::new(),
                ledger: InterCallLedger::new(archive_inbound_store),
                store,
                backend,
                fetch_oracle_info,
                solana,
                remote_evm,
            }
            .run(command_rx),
        );

        Ok((handle, task_group))
    }
}

impl FCOWorker {
    fn spawn<F>(&self, task: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.task_group.spawn_cancellable(|shutdown| async move {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {}
                _ = task => {}
            }
        });
    }

    /// Schedule an internal command after a delay without blocking the owner loop.
    ///
    /// This must stay spawned: sleeping inline in the worker loop would pause command handling and
    /// can stall progress (including retries and inter-call completions).
    fn spawn_delay_send(&self, delay: Duration, command: Command) {
        let tx = self.command_tx.clone();
        self.spawn(async move {
            tokio::time::sleep(delay).await;
            let _ = tx.send(command).await;
        });
    }

    /// Run a future and feed its resulting command back to the owner loop asynchronously.
    ///
    /// This must stay spawned: awaiting these futures inline can deadlock because the awaited work
    /// may depend on the owner loop continuing to process commands (for example inter-call paths
    /// during slot execution).
    fn spawn_send_future<F>(&self, future: F)
    where
        F: std::future::Future<Output = Command> + Send + 'static,
    {
        let tx = self.command_tx.clone();
        self.spawn(async move {
            let command = future.await;
            let _ = tx.send(command).await;
        });
    }

    fn notify_provider_hosted_set_change(&mut self) {
        let hosted_lyquids = self.lyquids.keys().copied().collect::<Vec<_>>();
        if let Some(action) = self.provider.hosted_set_changed(hosted_lyquids, self.last_advance) {
            self.run_provider_action(action);
        }
        self.check_advance();
    }

    /// Persist FCO's conservative "next block to execute" frontier for the
    /// given lyquids after execution at `pos` has durably completed.
    ///
    /// Root atomic-flow completion may advance multiple touched lyquids
    /// together, while standalone items usually advance only one.
    fn persist_execution_progress(
        &self, ids: impl IntoIterator<Item = LyquidID>, pos: ChainPos,
    ) -> Result<(), KVStoreError> {
        let value: lyquor_api::store::Value = encode_object(&pos.block()).into();
        let changes = ids.into_iter().filter(|id| self.lyquids.contains_key(id)).map(|id| {
            (
                subkey()
                    .lyquid(&id)
                    .fco()
                    .append(&fco_subkey().metadata(&FCO_META_NEXT_EXECUTE)),
                Some(value.clone()),
            )
        });
        self.store.atomic_write(Box::new(changes))
    }

    fn finish_execution(&mut self, id: LyquidID, slot_key: SlotKey) {
        for (id, ready) in self.coordinator.finish_execution(&id, slot_key) {
            self.buffer_slots(&id, ready, None);
        }
        let finished_bootstrap = self.finish_bootstrap(&id, Some(slot_key));

        self.update_safe_cut();
        if self.safe_cut > self.last_progress_update {
            self.last_progress_update = self.safe_cut;
            let _ = self.progress_updates.send_replace(ProgressUpdate { bn: self.safe_cut });
        }

        if finished_bootstrap && !self.any_bootstrapping() {
            self.request_advance();
        }
    }

    /// Sequence the next slot permitted by the Lyquid dispatch gate.
    fn sequence_next(&mut self, id: LyquidID) {
        let Some(request) = self.lyquids.get_mut(&id).and_then(|state| state.slot_queue.next(id)) else {
            return;
        };
        let execution = self.executor.prepare_slot(request);
        self.spawn_send_future(async move { Command::SlotCompletion(execution.run().await) });
    }

    fn complete_successful_execution(&mut self, id: LyquidID, execution_id: u64, slot_key: SlotKey) {
        if let Some(lyquid) = self.lyquids.get_mut(&id) {
            lyquid.slot_queue.complete();
        }
        self.execution_tracker.finish(execution_id);
        self.finish_execution(id, slot_key);
        self.sequence_next(id);
    }

    async fn handle_slot_completion(&mut self, completion: SlotCompletion) {
        let SlotCompletion {
            id,
            execution_id,
            slot_key,
            expected_pos,
            was_root_slot,
            execute_atomic_flow,
            result,
        } = completion;

        let Some(state) = self.lyquids.get_mut(&id) else {
            tracing::warn!(
                lyquid_id = %id,
                execution_id,
                class = %LogClass::CoreInvariant,
                "ignoring completion for unmanaged Lyquid"
            );
            self.execution_tracker.finish(execution_id);
            return;
        };
        state.slot_queue.on_completion();

        match result {
            Ok(Some(ExecuteItemResult::Detached)) => {
                if let Some(handle) = execute_atomic_flow.as_ref() {
                    handle.abort();
                    self.ledger.drop_archive(handle.id());
                }
                if let Err(e) = self.handle_detach_lyquid(id) {
                    tracing::error!(
                        lyquid_id = %id,
                        class = %LogClass::CoreRuntime,
                        error = ?e,
                        "failed to detach sequencing consumer"
                    );
                }
            }
            Ok(Some(ExecuteItemResult::Staged(pos))) => {
                if pos != expected_pos {
                    tracing::error!(
                        lyquid_id = %id,
                        execution_id,
                        expected_chain_pos = %expected_pos,
                        chain_pos = %pos,
                        class = %LogClass::CoreInvariant,
                        "consumer returned unexpected staged position"
                    );
                }
                self.complete_successful_execution(id, execution_id, slot_key);
            }
            Ok(Some(ExecuteItemResult::Committed(pos))) => {
                if pos != expected_pos {
                    tracing::error!(
                        lyquid_id = %id,
                        execution_id,
                        expected_chain_pos = %expected_pos,
                        chain_pos = %pos,
                        class = %LogClass::CoreInvariant,
                        "consumer returned unexpected committed position"
                    );
                }
                if was_root_slot {
                    let mut progress_ids = vec![id];
                    if let Some(handle) = execute_atomic_flow.as_ref() {
                        let touched = handle.touched_lyquids();
                        match handle.outcome() {
                            Some(AtomicFlowOutcome::Committed) => {
                                if let Err(e) = self.ledger.commit_archive(handle.id()).await {
                                    tracing::error!(
                                        lyquid_id = %id,
                                        execution_id,
                                        atomic_flow_id = handle.id(),
                                        class = %LogClass::NodeStorage,
                                        error = ?e,
                                        "failed to persist inbound archive for atomic flow"
                                    );
                                    if let Some(state) = self.lyquids.get_mut(&id) {
                                        state.slot_queue.suspend(execution_id);
                                    } else {
                                        tracing::error!(
                                            lyquid_id = %id,
                                            execution_id,
                                            class = %LogClass::CoreInvariant,
                                            "cannot suspend completion for unmanaged Lyquid"
                                        );
                                        self.execution_tracker.finish(execution_id);
                                    }
                                    return;
                                }
                            }
                            Some(AtomicFlowOutcome::Aborted | AtomicFlowOutcome::Failed) | None => {
                                self.ledger.drop_archive(handle.id());
                            }
                        }
                        progress_ids.extend(touched.iter().copied().filter(|lyquid_id| *lyquid_id != id));
                        if let Err(e) = self.persist_execution_progress(progress_ids.iter().copied(), pos) {
                            tracing::error!(
                                lyquid_id = %id,
                                execution_id,
                                chain_pos = %pos,
                                class = %LogClass::NodeStorage,
                                error = ?e,
                                "failed to persist top-level execution progress"
                            );
                        }
                        for lyquid_id in touched {
                            if let Some(state) = self.lyquids.get_mut(&lyquid_id) {
                                state.slot_queue.close_atomic_flow(handle.id());
                            }
                        }
                        for lyquid_id in progress_ids.into_iter().filter(|lyquid_id| *lyquid_id != id) {
                            self.sequence_next(lyquid_id);
                        }
                    }
                } else if let Err(e) = self.persist_execution_progress(std::iter::once(id), pos) {
                    tracing::error!(
                        lyquid_id = %id,
                        execution_id,
                        chain_pos = %pos,
                        class = %LogClass::NodeStorage,
                        error = ?e,
                        "failed to persist Lyquid execution progress"
                    );
                }

                self.complete_successful_execution(id, execution_id, slot_key);
            }
            terminal_result @ (Ok(Some(ExecuteItemResult::FlowFailed) | None) | Err(_)) => {
                // This is a terminal execution/invariant failure, not a recoverable atomic abort.
                // Deliberately retain the root's execution pin and every touched Lyquid's
                // `open_blue` gate: clearing or rescheduling either would allow participants to
                // advance past an outcome FCO cannot prove.
                if let Some(handle) = execute_atomic_flow.as_ref() {
                    self.ledger.drop_archive(handle.id());
                }
                match terminal_result {
                    Err(error) => tracing::error!(
                        lyquid_id = %id,
                        execution_id,
                        class = %LogClass::CoreRuntime,
                        error = ?error,
                        "execution failure left sequencing pinned"
                    ),
                    Ok(_) => tracing::error!(
                        lyquid_id = %id,
                        execution_id,
                        class = %LogClass::CoreRuntime,
                        "execution failure left sequencing pinned"
                    ),
                }
                if let Some(state) = self.lyquids.get_mut(&id) {
                    state.slot_queue.suspend(execution_id);
                } else {
                    tracing::error!(
                        lyquid_id = %id,
                        execution_id,
                        class = %LogClass::CoreInvariant,
                        "cannot suspend completion for unmanaged Lyquid"
                    );
                    self.execution_tracker.finish(execution_id);
                }
            }
        }
    }

    /// Buffer coordinator-ready slots and start the next permitted execution.
    fn buffer_slots(&mut self, id: &LyquidID, slots: Vec<ReadySlot>, atomic_flow: Option<super::AtomicFlowHandle>) {
        tracing::debug!(lyquid_id = %id, slot_count = slots.len(), "buffering slots for dispatch");
        let Some(state) = self.lyquids.get_mut(id) else {
            tracing::warn!(
                lyquid_id = %id,
                class = %LogClass::CoreInvariant,
                "discarding buffered slots for unmanaged Lyquid"
            );
            return;
        };
        for ready in slots {
            let execution_id = self.execution_tracker.track(ready.item.pos());
            state.slot_queue.buffer(execution_id, ready, atomic_flow.clone());
        }
        self.sequence_next(*id);
    }

    fn request_advance(&mut self) {
        self.provider.request();
        self.check_advance();
    }

    fn apply_ready_step(
        &mut self, advance_until: ChainPos, inbound_calls: Vec<crate::InboundInterCall>,
        queried: &mut HashSet<LyquidID>,
    ) {
        let mut ready_slots = BTreeMap::new();
        let queried_lyquids = queried.clone();
        let inbound_replay_applied = self.collect_inbound_inter_calls(inbound_calls, &mut ready_slots, queried);
        self.collect_ready_backend_slots(advance_until, &mut ready_slots);
        // Buffer the ready slots to the consumer.
        for (id, ready) in &mut ready_slots {
            ready.sort_by_key(|slot| slot.key);
            let ready = std::mem::take(ready);
            self.buffer_slots(id, ready, None);
        }
        if inbound_replay_applied {
            self.advance_inbound_replay_cursors(advance_until, queried_lyquids);
        }
    }

    fn advance_inbound_replay_cursors(&mut self, advance_until: ChainPos, queried: HashSet<LyquidID>) {
        for id in queried {
            if let Some(state) = self.lyquids.get_mut(&id) {
                state.inbound_replay_from = std::cmp::max(state.inbound_replay_from, advance_until);
            }
        }
        let replay_from_by_lyquid = self
            .lyquids
            .iter()
            .map(|(id, state)| (*id, state.inbound_replay_from))
            .collect::<HashMap<_, _>>();
        self.ledger.prune_applied(&replay_from_by_lyquid);
    }

    fn collect_inbound_inter_calls(
        &mut self, inbound_calls: Vec<crate::InboundInterCall>, ready_slots: &mut BTreeMap<LyquidID, Vec<ReadySlot>>,
        queried: &mut HashSet<LyquidID>,
    ) -> bool {
        let mut last_order_key = None;
        let mut applied = true;
        for inbound in inbound_calls {
            if let Some(prev) = last_order_key {
                debug_assert!(
                    inbound.order_key >= prev,
                    "Inbound inter-call records are out of order: prev={prev:?} curr={:?}",
                    inbound.order_key
                );
            }
            last_order_key = Some(inbound.order_key);

            let call = inbound.call;
            let callee = call.callee;
            let pos = call.pos;
            if !self.lyquids.contains_key(&callee) {
                continue;
            }
            if self.ledger.is_applied(callee, inbound.order_key) {
                continue;
            }
            let inter_call_seq = inbound.order_key.seq;

            // We found one side effect slot, then remove because leftovers will be matured after return.
            queried.remove(&callee);
            if let Some(bootstrap) = self.lyquids.get_mut(&callee).and_then(|state| state.bootstrap.as_mut()) {
                bootstrap.update_intercall_highmark(pos, inter_call_seq);
            }
            match self.coordinator.inject_inbound(call, inter_call_seq) {
                Ok(ready) => {
                    self.ledger.observe_inbound_seq(callee, pos, inter_call_seq);
                    self.ledger.mark_applied(callee, inbound.order_key);
                    ready_slots.entry(callee).or_default().extend(ready);
                }
                Err(coordinator::Error::LyquidNotFound) => {
                    // Non-fatal in selective hosting: the callee may not be hosted on this node,
                    // so we skip it.
                    tracing::debug!(callee = %callee, "skipping inbound inter-call for unhosted callee");
                }
                Err(e) => {
                    tracing::warn!(
                        callee = %callee,
                        chain_pos = %pos,
                        class = %LogClass::CoreRuntime,
                        error = ?e,
                        "failed to inject inbound inter-call"
                    );
                    applied = false;
                }
            }
        }
        applied
    }

    fn collect_ready_backend_slots(
        &mut self, advance_until: ChainPos, ready_slots: &mut BTreeMap<LyquidID, Vec<ReadySlot>>,
    ) {
        let slots = self.ingest.pop_ready_until(advance_until);
        if slots.is_empty() {
            return;
        }
        for (id, ready) in self.coordinator.advance(slots) {
            ready_slots.entry(id).or_default().extend(ready);
        }
    }

    fn check_advance(&mut self) {
        // Don't query side effects until all participating Lyquids have their backend slots.
        let lyquids_for_query = self
            .lyquids
            .iter()
            .filter(|(_, state)| {
                state
                    .bootstrap
                    .as_ref()
                    .is_none_or(|bootstrap| !bootstrap.is_fetching_backend())
            })
            .map(|(id, state)| (*id, state.inbound_replay_from))
            .collect::<Vec<_>>();
        let Some(action) = self
            .provider
            .start_query(self.last_advance, self.ingest.next_to_sync(), lyquids_for_query)
        else {
            return;
        };
        self.run_provider_action(action);
    }
    /// Update the maximum progress that all active lyquids have made so far (in block number). All
    /// operations with block number *less than* the returned block number are guaranteed to be
    /// executed.
    fn update_safe_cut(&mut self) {
        if self.any_bootstrapping() {
            return;
        }
        self.safe_cut = std::cmp::max(
            self.safe_cut,
            self.execution_tracker
                .lowest_running_chainpos()
                .map_or_else(|| self.last_advance.block(), |pos| pos.block()),
        );
    }

    fn finish_bootstrap(&mut self, id: &LyquidID, executed: Option<SlotKey>) -> bool {
        let Some(state) = self.lyquids.get_mut(id) else {
            return false;
        };
        let finished = state
            .bootstrap
            .as_ref()
            .is_some_and(|bootstrap| bootstrap.finished(executed));
        if finished {
            state.bootstrap = None;
        }
        finished
    }

    fn any_bootstrapping(&self) -> bool {
        self.lyquids.values().any(|state| state.bootstrap.is_some())
    }

    async fn handle_add_lyquid(&mut self, msg: AddLyquid) -> Result<Option<u64>, Error> {
        if self.lyquids.contains_key(&msg.id) {
            return Err(Error::LyquidAlreadyManaged);
        }

        let lyquid_subkey = subkey().lyquid(&msg.id);
        let fco_store = PrefixedKVStore::new(self.store.clone(), lyquid_subkey.fco());
        let backend_store = Arc::new(PrefixedKVStore::new(self.store.clone(), lyquid_subkey.backend()));
        let fc = Arc::new(FlowControl::new(msg.high_mark, msg.low_mark));
        let seq = Sequence {
            fc: fc.clone(),
            command_tx: self.command_tx.clone(),
            id: msg.id,
        };

        // The conservative per-lyquid execution progress. This marks the next block to execute
        // (which could be partially executed historically, just to be on a safer end).
        // TODO: also store and sanity check SlotNumber just in case?
        let next_execute: u64 = match fco_store.get(fco_subkey().metadata(&FCO_META_NEXT_EXECUTE)).await? {
            Some(s) => decode_object(&s).ok_or(Error::InvalidStoreState)?,
            None => {
                // No stored cursor yet. Start at the sequencing origin captured when this
                // store was opened. On a fresh store that origin is the configured init block.
                // Discovery observes the registration only after that block has executed, and
                // the live safe cut has already moved past the deployment slot.
                let init = self.origin_block;
                let changes = [(
                    fco_subkey().metadata(&FCO_META_NEXT_EXECUTE),
                    Some(encode_object(&init).into()),
                )];
                fco_store.atomic_write(Box::new(changes.into_iter()))?;
                init
            }
        };

        // self.safe_cut keeps the conservative starting point for the alreadyed managed lyquids,
        // so it doesn't include this lyquid. We need to use the smaller of the two as the actual
        // starting point so there is no missing history.
        let safe_cut = std::cmp::min(self.safe_cut, next_execute);
        let last_executed_bn = if safe_cut > 0 { Some(safe_cut - 1) } else { None };
        let backend_client = self.backend.start_lyquid(&msg.id, seq, backend_store).await?;
        let bootstrap_target = std::cmp::max(ChainPos::new(self.safe_cut, 0), self.last_advance);
        let bootstrap = (safe_cut < bootstrap_target.block()).then(|| Bootstrap::new(bootstrap_target));
        let state = State {
            bootstrap,
            inbound_replay_from: ChainPos::new(safe_cut, 0),
            submit_call: backend_client.submit,
            oracle: msg.oracle,
            slot_queue: SlotQueue::new(fc, msg.consumer),
        };
        self.lyquids.insert(msg.id, state);
        self.coordinator.ensure_lyquid(msg.id);
        self.ingest.add(msg.id, safe_cut);
        self.notify_provider_hosted_set_change();
        tracing::info!(
            lyquid_id = %msg.id,
            block_number = safe_cut,
            "Lyquid attached to sequencing"
        );
        Ok(last_executed_bn)
    }

    fn handle_detach_lyquid(&mut self, id: LyquidID) -> Result<(), Error> {
        if !self.lyquids.contains_key(&id) {
            return Err(Error::LyquidNotManaged);
        }
        self.backend.stop_lyquid(&id).map_err(Error::Backend)?;
        if let Some(state) = self.lyquids.remove(&id) {
            for execution_id in state.slot_queue.tracked_execution_ids() {
                self.execution_tracker.finish(execution_id);
            }
        };

        self.ingest.remove(&id);
        for (ready_id, ready) in self.coordinator.detach_lyquid(&id) {
            self.buffer_slots(&ready_id, ready, None);
        }
        self.notify_provider_hosted_set_change();
        self.update_safe_cut();
        if self.safe_cut > self.last_progress_update {
            self.last_progress_update = self.safe_cut;
            let _ = self.progress_updates.send_replace(ProgressUpdate { bn: self.safe_cut });
        }
        self.request_advance();
        tracing::info!(lyquid_id = %id, "Lyquid detached from sequencing");
        Ok(())
    }

    fn handle_init_deps(&mut self, msg: InitDeps) {
        self.coordinator.set_dependencies(msg.lyquid, msg.deps.into_iter());
    }

    fn handle_on_inter_call(
        &mut self, msg: lyquor_api::interface::OnInterCall, reply: oneshot::Sender<anyhow::Result<Vec<u8>>>,
    ) {
        if msg.caller == msg.callee {
            let _ = reply.send(Err(Error::SelfInterCall { lyquid: msg.caller }.into()));
            return;
        }

        let callee = msg.callee;
        let caller = msg.caller;
        let pos = msg.pos;
        let inter_call_seq = self.ledger.next_seq(callee, pos);
        let callee_hosted = self
            .lyquids
            .get(&callee)
            .filter(|state| state.bootstrap.is_none())
            .is_some();
        let atomic_flow = callee_hosted
            .then(|| {
                self.lyquids
                    .get(&caller)
                    .and_then(|state| state.slot_queue.current_atomic_flow())
            })
            .flatten();
        let inbound = crate::InboundInterCall {
            order_key: crate::CallOrderKey::new(pos, inter_call_seq),
            call: msg.clone(),
        };
        let request = InterCallRequest {
            callee_hosted,
            msg,
            inter_call_seq,
            atomic_flow,
        };

        match self.executor.prepare_inter_call(request, &mut self.coordinator) {
            Ok(InterCallPlan::Admitted(admission)) => {
                self.ledger.mark_applied(callee, inbound.order_key);
                let direct_archive = self
                    .ledger
                    .record_outbound(admission.atomic_flow.as_ref().map(super::AtomicFlowHandle::id), inbound);
                self.buffer_slots(&admission.callee, admission.ready, admission.atomic_flow);
                self.spawn(async move {
                    let result = async {
                        let output = admission.response.await.map_err(anyhow::Error::from)?;
                        if let Some(archive) = direct_archive {
                            archive.run().await?;
                        }
                        Ok(output)
                    }
                    .await;
                    let _ = reply.send(result);
                });
            }
            Ok(InterCallPlan::Resolve(execution)) => {
                self.spawn(async move {
                    let result = execution.run().await;
                    let _ = reply.send(result);
                });
            }
            Err(execution::PrepareError::SideEffectUnavailable) => {
                let _ = reply.send(Err(Error::LyquidNotManaged.into()));
            }
            Err(error) => {
                let _ = reply.send(Err(anyhow::Error::new(error)));
            }
        }
    }

    fn handle_submit_call(&self, msg: SubmitCall, reply: oneshot::Sender<anyhow::Result<Vec<u8>>>) {
        let lyquid = msg.lyquid;
        let Some(state) = self.lyquids.get(&lyquid) else {
            let _ = reply.send(Err(Error::LyquidNotManaged.into()));
            return;
        };

        if !msg.signed &&
            let Some(envelope) = lyquor_primitives::decode_by_fields!(
                msg.params.input.as_ref(), cert: OracleCert, input_raw: Bytes
            )
        {
            let _ = envelope.input_raw;
            match envelope.cert.header.target.target {
                OracleServiceTarget::SVM { .. } => {
                    let solana = self.solana.clone();
                    self.spawn(async move {
                        let result = match solana {
                            Some(solana) => solana
                                .submit_certified_call(msg.params)
                                .await
                                .map(|signature| signature.to_vec()),
                            None => Err(anyhow::anyhow!("Solana destination transport is not configured")),
                        };
                        let _ = reply.send(result);
                    });
                    return;
                }
                OracleServiceTarget::RemoteEvm {
                    chain_id, eth_contract, ..
                } => {
                    let Some(destination) = self.remote_evm.get(&chain_id).cloned() else {
                        let _ = reply.send(Err(anyhow::anyhow!(
                            "EVM destination chain {chain_id} is not configured"
                        )));
                        return;
                    };
                    self.spawn(async move {
                        let result = destination
                            .submitter
                            .submit_certified_call(eth_contract, msg.params)
                            .await
                            .map(|hash| <[u8; 32]>::from(hash).to_vec())
                            .map_err(anyhow::Error::from);
                        let _ = reply.send(result);
                    });
                    return;
                }
                OracleServiceTarget::LVM(_) | OracleServiceTarget::EVM { .. } => {}
            }
        }
        let submit_call = state.submit_call.clone();
        self.spawn(async move {
            let _ = reply.send(submit_call.oneshot(msg).await);
        });
    }

    fn handle_fetch_oracle_info(
        &self, msg: FetchOracleInfo, reply: oneshot::Sender<Option<lyquor_primitives::oracle::OracleEpochInfo>>,
    ) {
        match msg.target.target {
            OracleServiceTarget::SVM { .. } => {
                let solana = self.solana.clone();
                self.spawn(async move {
                    let info = match solana {
                        Some(solana) => {
                            match solana.fetch_oracle_info(&msg.topic, &msg.target, msg.full_config).await {
                                Ok(info) => info,
                                Err(error) => {
                                    tracing::warn!(class = %LogClass::NodeExternal, error = ?error, "Solana oracle query failed");
                                    None
                                }
                            }
                        }
                        None => None,
                    };
                    let _ = reply.send(info);
                });
            }
            OracleServiceTarget::LVM(id) => {
                let local = self.lyquids.get(&id).and_then(|s| s.oracle.clone());
                self.spawn(async move {
                    let info = match local {
                        Some(local) => match local.oneshot(msg).await {
                            Ok(info) => info,
                            Err(err) => {
                                tracing::warn!(
                                    lyquid_id = %id,
                                    class = %LogClass::Guest,
                                    error = ?err,
                                    "local oracle service failed"
                                );
                                None
                            }
                        },
                        None => None,
                    };
                    let _ = reply.send(info);
                });
            }
            OracleServiceTarget::RemoteEvm { chain_id, .. } => {
                let Some(destination) = self.remote_evm.get(&chain_id) else {
                    let _ = reply.send(None);
                    return;
                };
                let oracle = destination.oracle.clone();
                self.spawn(async move {
                    let info = oracle.oneshot(msg).await.ok().flatten();
                    let _ = reply.send(info);
                });
            }
            OracleServiceTarget::EVM { .. } => {
                // FCO is per-backend; backend handles EVM oracle epoch queries.
                let query = self.fetch_oracle_info.clone();
                self.spawn(async move {
                    let info = match query.oneshot(msg).await {
                        Ok(info) => info,
                        Err(err) => {
                            tracing::warn!(
                                class = %LogClass::NodeExternal,
                                error = ?err,
                                "backend oracle service failed"
                            );
                            None
                        }
                    };
                    let _ = reply.send(info);
                });
            }
        }
    }

    fn handle_commit(&self) -> Result<(), KVStoreError> {
        self.store.atomic_write(Box::new(
            [(
                subkey().metadata(&META_SAFE_CUT),
                Some(encode_object(&self.safe_cut).into()),
            )]
            .into_iter(),
        ))
    }

    fn handle_sequence_fill_slots(&mut self, id: LyquidID, slots: Vec<Slot>) -> Result<(), Error> {
        let state = self.lyquids.get_mut(&id).ok_or(Error::LyquidNotManaged)?;
        let outcome = match state.bootstrap.as_mut() {
            Some(bootstrap) => bootstrap.buffer_slots(&mut self.ingest, id, slots, self.last_advance),
            None => Some(self.ingest.fill(id, slots, None)),
        };
        let Some(outcome) = outcome else {
            return Ok(());
        };
        if outcome.ready > 0 {
            self.request_advance();
        }
        outcome.result
    }

    fn handle_sequence_next_block(&self, id: LyquidID) -> Result<u64, Error> {
        self.ingest.next_block(&id).ok_or(Error::LyquidNotManaged)
    }

    fn handle_sequence_set_next_block(&mut self, id: LyquidID, bn: u64) -> Result<(), Error> {
        if !self.lyquids.contains_key(&id) {
            return Err(Error::LyquidNotManaged);
        }
        if self.ingest.frontier_would_move_backwards(&id, bn) {
            tracing::error!(
                lyquid_id = %id,
                block_number = bn,
                class = %LogClass::CoreInvariant,
                "backend attempted to move block frontier backwards"
            );
            return Ok(());
        }

        let outcome = match self.lyquids.get_mut(&id).and_then(|state| state.bootstrap.as_mut()) {
            Some(bootstrap) => bootstrap.backend_ready(&mut self.ingest, id, bn, self.last_advance),
            None => None,
        };
        if let Some(outcome) = outcome {
            if outcome.ready > 0 {
                self.request_advance();
            }
            outcome.result?;
        }

        self.ingest.set_fetch_frontier(id, bn);
        self.request_advance();
        Ok(())
    }

    fn handle_provider_event(&mut self, event: provider::Event) {
        let hosted_lyquids = self.lyquids.keys().copied().collect();
        match self.provider.handle_event(event, self.last_advance, hosted_lyquids) {
            provider::Outcome::Ignored => {}
            provider::Outcome::CheckAdvance => self.check_advance(),
            provider::Outcome::Apply {
                advance_until,
                inbound_calls,
                mut queried,
            } => {
                self.apply_ready_step(advance_until, inbound_calls, &mut queried);
                self.last_advance = advance_until;

                for id in queried {
                    self.finish_bootstrap(&id, None);
                }
                self.check_advance();
            }
            provider::Outcome::Dispatch(action) => self.run_provider_action(action),
            provider::Outcome::RetryHostedSetUpdate { token } => {
                self.spawn_delay_send(
                    HOSTED_SET_UPDATE_RETRY_DELAY,
                    Command::Provider(provider::Event::RetryHostedSetUpdate { token }),
                );
            }
        }
    }

    fn run_provider_action(&self, action: provider::Action) {
        let future = self.provider.action_future(action);
        self.spawn_send_future(async move { Command::Provider(future.await) });
    }

    async fn run(mut self, mut command_rx: mpsc::Receiver<Command>) {
        let shutdown = self.task_group.shutdown_token().clone();
        let mut provider_subscription = self.provider.subscribe();
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                maybe_command = command_rx.recv() => {
                    let Some(command) = maybe_command else {
                        break;
                    };
                    match command {
                        Command::AddLyquid { msg, reply } => {
                            let _ = reply.send(self.handle_add_lyquid(msg).await);
                        }
                        Command::InitDeps { msg } => self.handle_init_deps(msg),
                        Command::OnInterCall { msg, reply } => self.handle_on_inter_call(msg, reply),
                        Command::SubmitCall { msg, reply } => self.handle_submit_call(msg, reply),
                        Command::FetchOracleInfo { msg, reply } => self.handle_fetch_oracle_info(msg, reply),
                        Command::Commit { reply } => {
                            let _ = reply.send(self.handle_commit());
                        }
                        Command::SequenceFillSlots { id, slots, reply } => {
                            let _ = reply.send(self.handle_sequence_fill_slots(id, slots));
                        }
                        Command::SequenceNextBlock { id, reply } => {
                            let _ = reply.send(self.handle_sequence_next_block(id));
                        }
                        Command::SequenceSetNextBlock { id, bn, reply } => {
                            let _ = reply.send(self.handle_sequence_set_next_block(id, bn));
                        }
                        Command::Provider(event) => self.handle_provider_event(event),
                        Command::SlotCompletion(completion) => {
                            self.handle_slot_completion(completion).await;
                        }
                    }
                },
                advance_update = async {
                    match provider_subscription.as_mut() {
                        Some(subscription) => subscription.changed().await,
                        None => std::future::pending().await,
                    }
                }, if provider_subscription.is_some() => {
                    match advance_update {
                        Ok(_) => self.request_advance(),
                        Err(e) => {
                            tracing::warn!(
                                class = %LogClass::CoreRuntime,
                                error = ?e,
                                "provider advance notification stream closed"
                            );
                            provider_subscription = None;
                        }
                    }
                }
            }
        }

        let lyquids = std::mem::take(&mut self.lyquids);
        for lyquid_id in lyquids.keys() {
            if let Err(e) = self.backend.stop_lyquid(lyquid_id) {
                tracing::error!(
                    lyquid_id = %lyquid_id,
                    class = %LogClass::CoreRuntime,
                    error = ?e,
                    "failed to stop sequencing backend actor"
                );
            }
        }
    }
}

/// Start sequencing slots for the given lyquid.
///
/// To keep outbound execution fully local, add this lyquid's dependencies before adding the
/// lyquid itself. If some dependencies are still unhosted, outbound calls may still make progress
/// through side-effect fallback/prefill, but liveness then depends on that external side-effect
/// path rather than on the local hosted closure alone.
///
/// For outbound calls, hosted dependencies should ideally be added *before* this lyquid is added.
/// Otherwise their results may need to be recovered from the archival/side-effect provider until
/// those dependencies are hosted too. Once both sides are hosted, the calls are directly injected
/// locally.
///
/// TODO: Add a bulk dependency-loading path that registers a Lyquid and all dependencies before
/// starting backend slot retrieval, so dependency loading does not consult the archival node mid-flight.
pub struct AddLyquid {
    pub id: LyquidID,
    pub high_mark: usize,
    pub low_mark: usize,
    pub consumer: ExecuteItemService,
    /// Pull-style local LVM oracle epoch endpoint for this lyquid.
    pub oracle: Option<OracleInfoService>,
}

impl fmt::Debug for AddLyquid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddLyquid")
            .field("id", &self.id)
            .field("high_mark", &self.high_mark)
            .field("low_mark", &self.low_mark)
            .finish_non_exhaustive()
    }
}

/// Dependency initialization message for a managed Lyquid.
#[derive(Debug)]
pub struct InitDeps {
    pub lyquid: LyquidID,
    pub deps: Vec<LyquidID>,
}

/// Safe-cut progress update emitted by FCO.
#[derive(Clone, Copy, Debug)]
pub struct ProgressUpdate {
    pub bn: u64,
}

impl Sequence {
    async fn request_with_reply<R>(
        &self, make_command: impl FnOnce(oneshot::Sender<R>) -> Command,
    ) -> Result<R, Error> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.command_tx
            .send(make_command(reply_tx))
            .await
            .map_err(|_| Error::InvalidSequence)?;
        reply_rx.await.map_err(|_| Error::InvalidSequence)
    }

    /// Submit some slots discovered by the backend. This function should be typically invoked by
    /// the backend upon block (or on-chain event) discovery.
    ///
    /// The first slot of the first invocation of this function will determine the starting point
    /// of the stream of backend slots (the first SlotNumber seen will be used as the smallest
    /// index). After that, [Sequence] will defer the processing of the filled slots until there is
    /// no "gap" in-between them. So FCO consider the "ready" slots as a continous flow of slots
    /// starting from the first slot without any gaps.
    ///
    /// After the first slot, all slots filled with this function don't have to continuously follow
    /// the previous slots (although it's encouraged so to have better efficiency).
    pub async fn fill_slots(&self, slots: Vec<Slot>) -> Result<(), Error> {
        self.request_with_reply(|reply| Command::SequenceFillSlots {
            id: self.id,
            slots,
            reply,
        })
        .await?
    }

    /// Get the starting position to look for slots.
    ///
    /// Typically, a backend may be a chain that carries Lyquid slots in some of its blocks. This
    /// means the slots are not necessarily continuous blocks in the sequencing backend. The
    /// backend can use this method to know where to continue scanning for new slots.
    pub async fn next_block(&self) -> Result<u64, Error> {
        self.request_with_reply(|reply| Command::SequenceNextBlock { id: self.id, reply })
            .await?
    }

    /// Tell FCO that all slots are submitted prior to the given block.
    ///
    /// When called, the backend is telling FCO that all blocks **prior to** the given block have
    /// been filled in with [Self::fill_slots]. FCO can then consider to schedule the slots to be
    /// later executed, without any omission. The backend should still invoke this function if no
    /// slots are found up to its current sync progress of the chain.
    ///
    /// As a sanity check, FCO will refrain from considering the slots if any gaps in [SlotNumber]
    /// still present. However, FCO can't effectively detect omission if the backend invokes this
    /// method too early where there are still some slots to be filled prior to the block. Thus
    /// backend *has to* ensure this function is called *after* all slots are filled properly.
    pub async fn set_next_block(&self, bn: u64) -> Result<(), Error> {
        tracing::debug!(lyquid_id = %self.id, block_number = bn, "backend advancing block frontier");
        self.request_with_reply(|reply| Command::SequenceSetNextBlock { id: self.id, bn, reply })
            .await?
    }

    /// Get the flow control handle.
    pub fn flow_control(&self) -> &Arc<FlowControl> {
        &self.fc
    }
}
