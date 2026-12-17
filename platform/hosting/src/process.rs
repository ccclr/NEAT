use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap, binary_heap::PeekMut};
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use futures::future::BoxFuture;
use thiserror::Error;
use tokio::sync::{RwLock, broadcast, mpsc, oneshot, watch};
use tokio::time::MissedTickBehavior;
use tower::{Service, ServiceExt, util::BoxCloneSyncService};
use tracing::{Instrument as _, instrument};
use typed_builder::TypedBuilder;

use crate::console::{ConsoleConfig, ConsoleHandle, ConsoleUpdate};
use crate::http_routes::{HttpExportResponse, HttpRouteTable};
use crate::image::{ImageResolver, ResolvedImage};
use crate::log::LyquidLogHandle;
use crate::lvm::{Instance, Trigger, TriggerService, VmRuntime};
use crate::manager::ProcessFactoryDeps;
use crate::trigger;
use lyquor_api::{
    anyhow,
    interface::OracleInfoService,
    log::LogClass,
    store::{KVStore, KVStoreError, Key, PrefixedKVStore, SortedMapping, StoreFuture},
    subkey_builder,
    subsys::TaskGroup,
};
use lyquor_image_store::Error as ImageRepoError;
use lyquor_primitives::{Address, B256, Bytes, ChainPos, DeployStatus, LyquidID, LyteLog, SequenceBackendID};
use lyquor_seq::{
    AtomicFlowHandle, AtomicFlowOutcome, ExecuteItem, ExecuteItemResult, InterCallSlot, NextContractID, SequenceItem,
    side_effects::{EventOutputs, InterCallOutputKey, SideEffectKey, SideEffectStore, SideEffectStoreError},
};
pub use lyquor_vm::LyquidNumber;

type ExecuteItemFuture = std::pin::Pin<Box<dyn std::future::Future<Output = Result<ExecuteOutcome, Error>> + Send>>;
pub(crate) type ImageAdmissionService = BoxCloneSyncService<(ChainPos, B256), bool, anyhow::Error>;

#[derive(Clone)]
pub(crate) struct ImageAdmissionGate {
    pub(crate) service: ImageAdmissionService,
    pub(crate) exempt_digest: B256,
}
type LyquidAssetMap = Arc<BTreeMap<String, Bytes>>;
type LyquidAssetSnapshot = Option<LyquidAssetMap>;
type LyquidHttpRouteSnapshot = Option<Arc<HttpRouteTable>>;

enum ExecuteOutcome {
    Committed(LyquidNumber),
    RootResolved {
        ln: LyquidNumber,
        handle: AtomicFlowHandle,
        outcome: AtomicFlowOutcome,
        // Status deltas observed on this sequenced slot (None = unchanged).
        image_digest: Option<B256>,
        backend_contract: Option<Address>,
    },
    BlueStaged {
        handle: AtomicFlowHandle,
        output_key: InterCallOutputKey,
        output: Option<Vec<u8>>,
        failed: bool,
    },
}

// Per-lyquid staged state for the currently open blue segment. The shared
// AtomicFlowHandle decides when it may commit/abort; this session keeps the
// local outputs and status needed to finalize that decision on this lyquid.
struct BlueSession {
    // Shared root-to-intercall flow token for this blue segment.
    handle: AtomicFlowHandle,
    // Parent chain position used when finalizing this lyquid's committed ln.
    pos: ChainPos,
    // Inter-call outputs collected while the blue segment is staged locally.
    pending_outputs: Vec<(InterCallOutputKey, Option<Vec<u8>>)>,
    // Whether local execution has already made this blue segment ineligible
    // to commit because of failed calls.
    must_abort: bool,
}

#[derive(Clone)]
struct LyquidAssetState {
    rx: watch::Receiver<LyquidAssetSnapshot>,
}

impl LyquidAssetState {
    fn load_asset(&self, asset_name: &str) -> Option<Bytes> {
        let assets = self.rx.borrow();
        assets.as_ref()?.get(asset_name).cloned()
    }
}

#[derive(Clone)]
struct LyquidHttpRouteState {
    rx: watch::Receiver<LyquidHttpRouteSnapshot>,
}

impl LyquidHttpRouteState {
    fn snapshot(&self) -> LyquidHttpRouteSnapshot {
        self.rx.borrow().clone()
    }
}

/// Errors returned by hosted Lyquid process lifecycle and execution APIs.
#[derive(Debug, Error)]
pub enum Error {
    #[error("Lyquid handle is no longer valid.")]
    InvalidLyquid,
    #[error("Lyquid is not hosted.")]
    LyquidNotHosted,
    #[error("The latest Lyquid deployment is not hostable: {0:?}.")]
    DeploymentNotHostable(DeployStatus),
    #[error("LyquidProcess stopped too early.")]
    StoppedTooEarly,
    #[error("Store: {0}")]
    Store(#[from] KVStoreError),
    #[error("Side-effect store: {0}")]
    SideEffectStore(#[from] SideEffectStoreError),
    #[error("FCO: {0}")]
    FCO(#[source] anyhow::Error),
    #[error("Log: {0}")]
    Log(#[from] crate::log::LyquidLogHandleError),
    #[error("VM: {0}")]
    VM(#[from] lyquor_vm::Error),
    #[error("VM runtime: {0}")]
    VmRuntime(#[from] crate::lvm::VmRuntimeError),
    #[error("Image repository: {0}")]
    ImageRepo(#[from] ImageRepoError),
    #[error("Image resolution: {0}")]
    ImageResolution(#[from] crate::image::Error),
    #[error("Atomic flow handle is required for sequenced slot execution.")]
    MissingAtomicFlowForSlot,
}

fn process_error_class(error: &Error) -> LogClass {
    match error {
        Error::InvalidLyquid | Error::LyquidNotHosted | Error::DeploymentNotHostable(_) => LogClass::Client,
        Error::Store(_) |
        Error::SideEffectStore(SideEffectStoreError::Store(_)) |
        Error::Log(crate::log::LyquidLogHandleError::Store(_)) |
        Error::ImageRepo(ImageRepoError::Provider(_)) |
        Error::ImageResolution(crate::image::Error::ImageRepoWrite(_)) => LogClass::NodeStorage,
        Error::SideEffectStore(_) => LogClass::CoreCorruption,
        Error::ImageResolution(crate::image::Error::NoCandidates(_) | crate::image::Error::ResolveFailed { .. }) => {
            LogClass::NodeExternal
        }
        Error::StoppedTooEarly |
        Error::FCO(_) |
        Error::Log(crate::log::LyquidLogHandleError::Unavailable) |
        Error::VM(_) |
        Error::VmRuntime(_) |
        Error::ImageRepo(_) |
        Error::ImageResolution(crate::image::Error::ImageRepo(_)) |
        Error::MissingAtomicFlowForSlot => LogClass::CoreRuntime,
    }
}

subkey_builder!(RootSubkey(
    ([0x00])-ln_map() => Key,
));

fn subkey() -> &'static RootSubkey {
    static KEY: std::sync::OnceLock<RootSubkey> = std::sync::OnceLock::new();
    KEY.get_or_init(|| RootSubkey::new(lyquor_primitives::Bytes::new().into()))
}

/// Store the mapping from [ChainPos] to [LyquidNumber].
pub type LyquidNumberMap = Arc<dyn SortedMapping<ChainPos, LyquidNumber>>;
/// Factory for per-Lyquid chain-position to LyquidNumber maps.
pub type LyquidNumberMapFactory =
    Arc<dyn Fn(Arc<dyn KVStore>, NonZeroUsize) -> StoreFuture<Result<LyquidNumberMap, KVStoreError>> + Send + Sync>;

/// Simplified serving status of a hosted Lyquid, published by the hosting layer so
/// node-facing surfaces can read one snapshot instead of reconstructing it from
/// process, VM, and registry queries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LyquidStatus {
    pub lyquid_id: LyquidID,
    pub lyquid_number: LyquidNumber,
    pub image_digest: Option<B256>,
    pub sequence_backend: SequenceBackendID,
    pub backend_contract: Option<Address>,
}

/// Clonable handle for a running Lyquid process.
pub struct Lyquid {
    id: LyquidID,
    instance: Instance,
    pub(crate) proc: LyquidProcessHandle,
    pub(crate) console: ConsoleHandle,
    status: watch::Receiver<Option<LyquidStatus>>,
}

impl Clone for Lyquid {
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            instance: self.instance.clone(),
            proc: self.proc.clone(),
            console: self.console.clone(),
            status: self.status.clone(),
        }
    }
}

impl Lyquid {
    /// Get the unique identifier of the Lyquid.
    pub fn id(&self) -> &LyquidID {
        &self.id
    }

    /// Request an asynchronous flush of instance state.
    pub fn flush_instance(&self) {
        self.proc.request_flush();
    }

    /// Subscribe to console output from this hosted Lyquid.
    pub fn subscribe_console(&self) -> broadcast::Receiver<ConsoleUpdate> {
        self.console.subscribe()
    }

    /// Latest published status snapshot, or `None` until hosting binds the registry.
    pub fn status(&self) -> Option<LyquidStatus> {
        self.status.borrow().clone()
    }

    /// Watch status updates of this hosted Lyquid. The channel closes when the process stops.
    pub fn watch_status(&self) -> watch::Receiver<Option<LyquidStatus>> {
        self.status.clone()
    }

    /// Call an instance function and return encoded output bytes.
    pub async fn call_instance_func(
        &self, version: LyquidNumber, params: lyquor_api::call::CallParams, options: lyquor_vm::scheduler::RunOptions,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, lyquor_vm::instance::Error>> + Send + 'static {
        self.instance.call_instance_func(version, params, options).await
    }

    /// Call an instance function and decode its typed output.
    pub async fn call_instance_func_decoded<O: for<'a> lyquor_primitives::Deserialize<'a> + Send + 'static>(
        &self, version: LyquidNumber, params: lyquor_api::call::CallParams, options: lyquor_vm::scheduler::RunOptions,
    ) -> impl std::future::Future<Output = Result<O, lyquor_vm::instance::Error>> + Send + 'static {
        self.instance.call_instance_func_decoded(version, params, options).await
    }

    /// Return the latest committed Lyquid number.
    pub async fn latest_number(&self) -> LyquidNumber {
        self.instance.latest_number().await
    }

    /// Return the image digest recorded for a Lyquid version, if available.
    pub async fn image_digest(&self, version: LyquidNumber) -> Result<Option<B256>, Error> {
        Ok(self
            .instance
            .image_digest(version)
            .await
            .map_err(lyquor_vm::Error::from)?)
    }

    /// Load a static asset from the currently resolved Lyquid image.
    pub fn load_asset(&self, asset_name: &str) -> Option<Bytes> {
        self.proc.load_asset(asset_name)
    }

    /// Serve a request through the cached HTTP export route table, or return it unchanged when no route matches.
    pub async fn serve_http_export(&self, req: axum::extract::Request) -> HttpExportResponse {
        let Some(table) = self.proc.http_route_table() else {
            return HttpExportResponse::NotMatched(req);
        };
        table.serve(&self.instance, req).await
    }

    /// Return the maximum persisted Lyquid number in the VM store.
    pub async fn max_number(&self) -> Option<LyquidNumber> {
        self.instance.max_number().await
    }

    /// Wait until the lyquid has sequenced past the given ChainPos.
    pub async fn wait_until(&self, ln: LyquidNumber) -> Result<(), Error> {
        self.proc.wait_until(ln).await
    }

    /// Get the network state version ([LyquidNumber]) as of the given chain position. It returns
    /// the version identifer for the state after the last sequenced calls at or before
    /// the chain position.
    pub async fn get_lyquid_number(&self, pos: ChainPos) -> Result<Option<LyquidNumber>, Error> {
        self.proc.get_lyquid_number(pos).await
    }
}

/// Runtime ownership envelope kept by ProcessManager while a process is hosted.
pub(crate) struct HostedLyquid {
    pub(crate) lyquid: Lyquid,
    /// Write side of the status snapshot; the manager worker is the only writer.
    pub(crate) status_tx: watch::Sender<Option<LyquidStatus>>,
    pub(crate) task_group: TaskGroup,
}

/// Process-level hosting configuration.
#[derive(TypedBuilder, Clone, Debug)]
pub struct LyquidConfig {
    #[builder(default = Duration::from_secs(10))]
    pub flush_period: Duration,
    #[builder(default = 1000)]
    pub console_size: usize,
    #[builder(default = 1000.try_into().unwrap())]
    pub pos_map_cache_size: std::num::NonZeroUsize,
}

/// Glues together the data flow for a Lyquid process.
pub(crate) struct LyquidProcess {
    // State variables.
    last_pos: (LyquidNumber, ChainPos),
    waiting_lns: BinaryHeap<ProgressWaiter<LyquidNumber>>,
    waiting_positions: BinaryHeap<ProgressWaiter<ChainPos>>,
    blue_session: Option<BlueSession>,

    // Clonable handles from other subsystems.
    instance: Option<Instance>,
    ln_map: LyquidNumberMap,
    asset_tx: watch::Sender<LyquidAssetSnapshot>,
    http_route_tx: watch::Sender<LyquidHttpRouteSnapshot>,
    status_tx: watch::Sender<Option<LyquidStatus>>,
    image_admission: Option<ImageAdmissionGate>,
    image_resolver: Arc<ImageResolver>,
    side_effect_store: Arc<SideEffectStore>,
    log_hub: LyquidLogHandle,

    config: LyquidConfig,
    span: tracing::Span,
    id: LyquidID,

    lvm: Arc<RwLock<VmRuntime>>,
    cmd_tx: mpsc::Sender<ProcessCommand>,
    task_group: TaskGroup,

    trigger_manager: trigger::TriggerManager,
    trigger_handle: trigger::TriggerHandle,
}

impl fmt::Debug for LyquidProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(f, "LyquidProcess(id = {})", self.id)
    }
}

#[derive(Debug)]
struct FinalizeBlue {
    handle_id: u64,
    outcome: AtomicFlowOutcome,
}

const PROCESS_COMMAND_CHANNEL_CAPACITY: usize = 256;

enum ProcessCommand {
    SetInstance {
        instance: Instance,
        ack: oneshot::Sender<()>,
    },
    WaitUntil {
        ln: LyquidNumber,
        waiter: oneshot::Sender<()>,
    },
    WaitUntilPosition {
        pos: ChainPos,
        waiter: oneshot::Sender<()>,
    },
    ExecuteItem {
        msg: Box<ExecuteItem>,
        reply: oneshot::Sender<Option<ExecuteItemResult>>,
    },
    FlushInstance,
    FinalizeBlue(FinalizeBlue),
}

async fn record_committed_ln(
    ln_map: &dyn SortedMapping<ChainPos, LyquidNumber>, pos: ChainPos, ln: LyquidNumber,
) -> Result<bool, KVStoreError> {
    let should_record = match ln_map.max_key().await {
        Some(max) if pos < max => {
            let existing = ln_map.get(pos).await?;
            if existing != Some(ln) {
                return Err(anyhow::anyhow!("out-of-order committed position {pos:?} -> {ln:?}").into());
            }
            false
        }
        Some(_) | None => true,
    };
    if should_record {
        ln_map.append_or_update_max(pos, ln).await?;
    }
    Ok(should_record)
}

/// Cloneable command handle for a running Lyquid process.
#[derive(Clone)]
pub(crate) struct LyquidProcessHandle {
    cmd_tx: mpsc::Sender<ProcessCommand>,
    trigger_tx: mpsc::Sender<Trigger>,
    ln_map: LyquidNumberMap,
    asset_state: LyquidAssetState,
    http_route_state: LyquidHttpRouteState,
}

impl LyquidProcessHandle {
    async fn bind_instance(&self, instance: Instance) -> Result<(), Error> {
        let (ack, rx) = oneshot::channel();
        self.cmd_tx
            .send(ProcessCommand::SetInstance { instance, ack })
            .await
            .map_err(|_| Error::InvalidLyquid)?;
        rx.await.map_err(|_| Error::InvalidLyquid)?;
        Ok(())
    }

    fn request_flush(&self) {
        if let Err(e) = self.cmd_tx.try_send(ProcessCommand::FlushInstance) {
            match e {
                mpsc::error::TrySendError::Full(_) => {
                    tracing::warn!(
                        queue_state = "full",
                        class = %LogClass::CoreRuntime,
                        "dropping queued Lyquid flush"
                    );
                }
                mpsc::error::TrySendError::Closed(_) => {
                    tracing::debug!(queue_state = "closed", "dropping queued Lyquid flush");
                }
            }
        }
    }

    async fn wait_until(&self, ln: LyquidNumber) -> Result<(), Error> {
        let (waiter, rx) = oneshot::channel();
        self.cmd_tx
            .send(ProcessCommand::WaitUntil { ln, waiter })
            .await
            .map_err(|_| Error::InvalidLyquid)?;
        rx.await.map_err(|_| Error::InvalidLyquid)?;
        Ok(())
    }

    pub(crate) async fn wait_until_position(&self, pos: ChainPos) -> Result<(), Error> {
        let (waiter, rx) = oneshot::channel();
        self.cmd_tx
            .send(ProcessCommand::WaitUntilPosition { pos, waiter })
            .await
            .map_err(|_| Error::InvalidLyquid)?;
        rx.await.map_err(|_| Error::InvalidLyquid)?;
        Ok(())
    }

    async fn get_lyquid_number(&self, pos: ChainPos) -> Result<Option<LyquidNumber>, Error> {
        self.ln_map.get_le(pos).await.map_err(Error::Store)
    }

    fn load_asset(&self, asset_name: &str) -> Option<Bytes> {
        self.asset_state.load_asset(asset_name)
    }

    fn http_route_table(&self) -> LyquidHttpRouteSnapshot {
        self.http_route_state.snapshot()
    }

    async fn execute_item(&self, msg: ExecuteItem) -> Result<Option<ExecuteItemResult>, Error> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ProcessCommand::ExecuteItem {
                msg: Box::new(msg),
                reply,
            })
            .await
            .map_err(|_| Error::InvalidLyquid)?;
        rx.await.map_err(|_| Error::InvalidLyquid)
    }

    async fn trigger(&self, msg: Trigger) -> Result<(), Error> {
        self.trigger_tx.send(msg).await.map_err(|_| Error::InvalidLyquid)?;
        Ok(())
    }

    fn execute_service(&self) -> lyquor_seq::ExecuteItemService {
        lyquor_seq::ExecuteItemService::new(LyquidProcessExecuteService { handle: self.clone() })
    }

    fn trigger_service(&self) -> TriggerService {
        TriggerService::new(LyquidProcessTriggerService { handle: self.clone() })
    }
}

#[derive(Clone)]
struct LyquidProcessExecuteService {
    handle: LyquidProcessHandle,
}

impl Service<ExecuteItem> for LyquidProcessExecuteService {
    type Response = Option<ExecuteItemResult>;
    type Error = anyhow::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, msg: ExecuteItem) -> Self::Future {
        let handle = self.handle.clone();
        Box::pin(async move {
            handle
                .execute_item(msg)
                .await
                .map_err(|e| anyhow::anyhow!("LyquidProcess execute failed: {e}"))
        })
    }
}

#[derive(Clone)]
struct LyquidProcessTriggerService {
    handle: LyquidProcessHandle,
}

impl Service<Trigger> for LyquidProcessTriggerService {
    type Response = ();
    type Error = anyhow::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, msg: Trigger) -> Self::Future {
        let handle = self.handle.clone();
        Box::pin(async move {
            handle
                .trigger(msg)
                .await
                .map_err(|e| anyhow::anyhow!("LyquidProcess trigger failed: {e}"))
        })
    }
}

impl LyquidProcess {
    async fn run(mut self, mut command_rx: mpsc::Receiver<ProcessCommand>) {
        tracing::info!("Lyquid process started");
        let mut flush = tokio::time::interval(self.config.flush_period);
        flush.set_missed_tick_behavior(MissedTickBehavior::Skip);
        flush.tick().await;

        loop {
            tokio::select! {
                biased;
                _ = self.task_group.shutdown_token().cancelled() => {
                    break;
                }
                maybe_cmd = command_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        break;
                    };
                    self.handle_command(cmd).await;
                }
                _ = flush.tick() => {
                    self.flush_instance_inner().await;
                }
            }
        }

        self.shutdown_process().await;
        tracing::info!("Lyquid process stopped");
    }

    async fn handle_command(&mut self, cmd: ProcessCommand) {
        match cmd {
            ProcessCommand::SetInstance { instance, ack } => {
                self.trigger_manager.bind_instance(instance.clone());
                self.instance = Some(instance);
                let _ = ack.send(());
            }
            ProcessCommand::WaitUntil { ln, waiter } => {
                if self.last_pos.0 >= ln {
                    let _ = waiter.send(());
                } else {
                    self.waiting_lns.push(ProgressWaiter { p: ln, waiter });
                }
            }
            ProcessCommand::WaitUntilPosition { pos, waiter } => {
                // `last_pos` is replay-local and resets on restart; the position
                // map is the durable committed frontier.
                if self.ln_map.max_key().await.is_some_and(|committed| committed >= pos) {
                    let _ = waiter.send(());
                } else {
                    self.waiting_positions.push(ProgressWaiter { p: pos, waiter });
                }
            }
            ProcessCommand::ExecuteItem { msg, reply } => {
                let span = msg.span.clone();
                let shutdown = self.task_group.shutdown_token().clone();
                async {
                    tokio::select! {
                        biased;

                        _ = shutdown.cancelled() => {
                            let _ = reply.send(None);
                        }
                        result = self.handle_execute_item(*msg) => {
                            let _ = reply.send(result);
                        }
                    }
                }
                .instrument(span)
                .await;
            }
            ProcessCommand::FlushInstance => {
                self.flush_instance_inner().await;
            }
            ProcessCommand::FinalizeBlue(msg) => self.handle_finalize_blue(msg).await,
        }
    }

    fn spawn_blue_finalizer(
        task_group: &TaskGroup, cmd_tx: mpsc::Sender<ProcessCommand>, wait_handle: AtomicFlowHandle,
    ) {
        task_group.spawn_cancellable(move |shutdown| async move {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {}
                outcome = wait_handle.wait_outcome() => {
                    let _ = cmd_tx
                        .send(ProcessCommand::FinalizeBlue(FinalizeBlue {
                            handle_id: wait_handle.id(),
                            outcome,
                        }))
                        .await;
                }
            }
        });
    }

    async fn handle_finalize_blue(&mut self, msg: FinalizeBlue) {
        let Some(session) = self.blue_session.take() else {
            return;
        };
        if session.handle.id() != msg.handle_id {
            self.blue_session = Some(session);
            return;
        }

        let id = self.id;
        let pos = session.pos;
        let handle = session.handle.clone();
        let pending_outputs = session.pending_outputs;
        let must_abort = session.must_abort;
        let instance = self.instance.clone().expect("Instance should not be empty.");
        let side_effect_store = self.side_effect_store.clone();
        let log_hub = self.log_hub.clone();

        let result = async move {
            match msg.outcome {
                AtomicFlowOutcome::Committed if !must_abort => {
                    let commit = instance
                        .commit_sequenced_batch()
                        .await
                        .map_err(lyquor_vm::Error::Instance)?;
                    Self::publish_committed_logs(log_hub, id, commit.number, commit.logs).await?;
                    for (output_key, output) in pending_outputs {
                        side_effect_store.upsert_inter_call_output(output_key, output).await?;
                    }
                    Ok::<Option<LyquidNumber>, Error>(Some(commit.number))
                }
                AtomicFlowOutcome::Committed | AtomicFlowOutcome::Aborted | AtomicFlowOutcome::Failed => {
                    instance.abort_sequenced_batch().await;
                    Ok(None)
                }
            }
        }
        .instrument(self.span.clone())
        .await;

        match result {
            Ok(Some(ln)) => {
                // Blue (inter-call) commits never change the image or contract.
                if let Err(e) = self.record_committed_ln(pos, ln, None, None).await {
                    tracing::error!(
                        chain_pos = %pos,
                        class = %process_error_class(&e),
                        error = ?e,
                        "blue finalization failed"
                    );
                    handle.fail(id);
                    return;
                }
                handle.blue_done(id);
            }
            Ok(None) => {
                handle.blue_done(id);
            }
            Err(e) => {
                tracing::error!(
                    chain_pos = %pos,
                    class = %process_error_class(&e),
                    error = ?e,
                    "blue finalization failed"
                );
                handle.fail(id);
            }
        }
    }

    async fn handle_execute_item(&mut self, msg: ExecuteItem) -> Option<ExecuteItemResult> {
        if msg.lyquid != self.id {
            tracing::error!(
                expected = %self.id,
                actual = %msg.lyquid,
                "slot execution request reached the wrong Lyquid process"
            );
            return None;
        }
        if let SequenceItem::Slot(slot) = &msg.item &&
            let Some(hash) = slot.load_image &&
            let digest = B256::from(hash) &&
            let Some(image_admission) = self.image_admission.clone() &&
            // A first deployment may be certified after its own image slot, so
            // startup explicitly exempts its immutable digest. Every other digest
            // is an upgrade and must have been admitted by its slot.
            image_admission.exempt_digest != digest
        {
            match image_admission.service.oneshot((slot.pos, digest)).await {
                Ok(true) => {}
                Ok(false) => return Some(ExecuteItemResult::Detached),
                Err(e) => {
                    tracing::error!(
                        image_digest = %digest,
                        class = %LogClass::CoreRuntime,
                        error = ?e,
                        "failed to resolve image admission"
                    );
                    return None;
                }
            }
        }

        let pos = msg.item.pos();
        assert!(pos >= self.last_pos.1);
        self.last_pos.1 = pos;
        let atomic_flow = msg.atomic_flow.clone();
        let is_root_slot = matches!(msg.item, SequenceItem::Slot(_)) && atomic_flow.is_some();
        let open_new_blue_batch =
            matches!(msg.item, SequenceItem::InterCall(_)) && atomic_flow.is_some() && self.blue_session.is_none();

        let result = self
            .execute_item(msg.item, atomic_flow.clone(), open_new_blue_batch)
            .await;

        match result {
            Ok(ExecuteOutcome::Committed(ln)) => {
                if let Err(e) = self.record_committed_ln(pos, ln, None, None).await {
                    tracing::error!(
                        class = %process_error_class(&e),
                        error = ?e,
                        "sequenced execution finalization failed"
                    );
                    return None;
                }
                Some(ExecuteItemResult::Committed(pos))
            }
            Ok(ExecuteOutcome::RootResolved {
                ln,
                handle,
                outcome,
                image_digest,
                backend_contract,
            }) => {
                // Image and contract changes apply only when the slot commits.
                let (image_digest, backend_contract) = if matches!(outcome, AtomicFlowOutcome::Committed) {
                    (image_digest, backend_contract)
                } else {
                    (None, None)
                };
                if let Err(e) = self.record_committed_ln(pos, ln, image_digest, backend_contract).await {
                    tracing::error!(
                        class = %process_error_class(&e),
                        error = ?e,
                        "atomic-flow execution finalization failed"
                    );
                    handle.fail(self.id);
                    return Some(ExecuteItemResult::FlowFailed);
                }
                match outcome {
                    AtomicFlowOutcome::Committed => handle.commit(),
                    AtomicFlowOutcome::Aborted => handle.abort(),
                    AtomicFlowOutcome::Failed => {}
                }
                match handle.wait_all_done().await {
                    AtomicFlowOutcome::Committed | AtomicFlowOutcome::Aborted => {
                        Some(ExecuteItemResult::Committed(pos))
                    }
                    AtomicFlowOutcome::Failed => Some(ExecuteItemResult::FlowFailed),
                }
            }
            Ok(ExecuteOutcome::BlueStaged {
                handle,
                output_key,
                output,
                failed,
            }) => {
                if open_new_blue_batch {
                    handle.mark_blue(self.id);
                    self.blue_session = Some(BlueSession {
                        handle: handle.clone(),
                        pos,
                        pending_outputs: Vec::new(),
                        must_abort: false,
                    });
                    let wait_handle = handle.clone();
                    let cmd_tx = self.cmd_tx.clone();
                    Self::spawn_blue_finalizer(&self.task_group, cmd_tx, wait_handle);
                }
                let Some(session) = self.blue_session.as_mut() else {
                    tracing::error!(
                        atomic_flow_id = handle.id(),
                        class = %LogClass::CoreInvariant,
                        "blue execution session missing"
                    );
                    handle.fail(self.id);
                    return None;
                };
                if session.handle.id() != handle.id() {
                    tracing::error!(
                        atomic_flow_id = handle.id(),
                        active_atomic_flow_id = session.handle.id(),
                        class = %LogClass::CoreInvariant,
                        "blue execution session conflict"
                    );
                    handle.fail(self.id);
                    return None;
                }
                session.pending_outputs.push((output_key, output));
                session.must_abort |= failed;
                Some(ExecuteItemResult::Staged(pos))
            }
            Err(e) => {
                tracing::error!(
                    class = %process_error_class(&e),
                    error = ?e,
                    "sequenced execution failed"
                );
                if is_root_slot && atomic_flow.is_some() {
                    return Some(ExecuteItemResult::FlowFailed);
                }
                None
            }
        }
    }

    async fn flush_instance_inner(&self) {
        let instance = self.instance.clone();
        let span = self.span.clone();
        let result = async move {
            if let Some(instance) = instance {
                instance
                    .flush_instance_state()
                    .await
                    .map_err(lyquor_vm::Error::Instance)?;
            }
            Ok::<(), Error>(())
        }
        .instrument(span)
        .await;
        if let Err(e) = result {
            tracing::error!(
                class = %process_error_class(&e),
                error = ?e,
                "failed to flush Lyquid instance"
            );
        }
    }

    async fn shutdown_process(self) {
        self.task_group.shutdown_token().cancel();
        let _ = self.asset_tx.send(None);
        let _ = self.http_route_tx.send(None);

        // Trigger runs already inside `create_func_run` are intentionally non-cancellable and retain
        // their `Arc<Instance>`. Deregistering the instance stops new UPC work while those runs finish.
        self.lvm.write().await.remove_instance(&self.id);
    }
}

impl LyquidProcess {
    async fn publish_committed_logs(
        log_hub: LyquidLogHandle, id: LyquidID, ln: LyquidNumber, logs: Vec<LyteLog>,
    ) -> Result<(), Error> {
        if logs.is_empty() {
            return Ok(());
        }
        log_hub.publish_logs(id, ln, logs).await?;
        Ok(())
    }

    async fn record_committed_ln(
        &mut self, pos: ChainPos, ln: LyquidNumber, image_digest: Option<B256>, backend_contract: Option<Address>,
    ) -> Result<(), Error> {
        let should_record = record_committed_ln(&*self.ln_map, pos, ln).await?;
        self.publish_status(ln, image_digest, backend_contract);
        if should_record {
            tracing::debug!(
                version = %ln,
                chain_pos = %pos,
                "sequenced execution committed"
            );
        }
        // TODO: restore the last committed LyquidNumber on process resumption so this
        // post-commit activation check compares against the resumed baseline.
        if ln > self.last_pos.0 {
            self.trigger_handle.activate_post_commit(ln);
        } else {
            self.trigger_handle.clear_post_commit();
        }
        self.last_pos.0 = ln;
        while let Some(top) = self.waiting_lns.peek_mut() {
            if self.last_pos.0 < top.p {
                break;
            }
            let top = PeekMut::pop(top);
            top.waiter.send(()).ok();
        }
        while let Some(top) = self.waiting_positions.peek_mut() {
            if pos < top.p {
                break;
            }
            let top = PeekMut::pop(top);
            top.waiter.send(()).ok();
        }
        Ok(())
    }

    /// Update the published status snapshot after a commit. `image_digest` and
    /// `backend_contract` carry the deltas observed on the committed slot (None =
    /// unchanged) and override the previously published values when present. This
    /// is a no-op until the initial status is seeded in [`Self::start`], since a
    /// commit alone does not know the Lyquid id or sequence backend id.
    fn publish_status(&self, ln: LyquidNumber, image_digest: Option<B256>, backend_contract: Option<Address>) {
        self.status_tx.send_if_modified(|current| {
            let Some(prev) = current.as_ref() else {
                return false;
            };
            if ln < prev.lyquid_number {
                return false;
            }
            let next = LyquidStatus {
                lyquid_id: prev.lyquid_id,
                lyquid_number: ln,
                image_digest: image_digest.or(prev.image_digest),
                sequence_backend: prev.sequence_backend,
                backend_contract: backend_contract.or(prev.backend_contract),
            };
            if *prev == next {
                return false;
            }
            *current = Some(next);
            true
        });
    }

    async fn http_route_table(instance: Instance, version: LyquidNumber) -> LyquidHttpRouteSnapshot {
        match instance.funcs(version).await {
            Ok(funcs) => Some(Arc::new(HttpRouteTable::from_funcs(&funcs))),
            Err(err) => {
                tracing::warn!(
                    version = %version,
                    class = %LogClass::CoreRuntime,
                    error = ?err,
                    "failed to build Lyquid HTTP export route table"
                );
                None
            }
        }
    }

    fn execute_item(
        &self, item: lyquor_seq::SequenceItem, atomic_flow: Option<AtomicFlowHandle>, open_new_blue_batch: bool,
    ) -> ExecuteItemFuture {
        match item {
            lyquor_seq::SequenceItem::Slot(slot) => {
                let Some(handle) = atomic_flow else {
                    return Box::pin(async { Err(Error::MissingAtomicFlowForSlot) });
                };
                Box::pin(self.execute_sequenced_slot(slot, handle))
            }
            lyquor_seq::SequenceItem::InterCall(slot) => match atomic_flow {
                Some(handle) => Box::pin(self.execute_blue_slot(slot, handle, open_new_blue_batch)),
                // Prefilled/selective-hosting catch-up may replay a historical inbound inter-call
                // after its original root slot has already finished elsewhere, so there is no live
                // root handle to inherit here. This path is still correct as long as the prefilled
                // source only feeds committed history: in that case we are just catching local
                // state up to an already-settled history, not re-entering the original atomic flow.
                None => Box::pin(self.execute_inter_call_slot(slot)),
            },
        }
    }

    /// Apply a sequenced slot's calls to the lyquid's network state by calling network functions.
    fn execute_sequenced_slot(
        &self, slot: lyquor_seq::Slot, handle: AtomicFlowHandle,
    ) -> impl Future<Output = Result<ExecuteOutcome, Error>> + 'static {
        let id = self.id;
        let pos = slot.pos;
        let side_effect_key = SideEffectKey::sequenced(id, pos);

        let image_resolver = self.image_resolver.clone();
        let instance = self.instance.clone().expect("Instance should not be empty.");
        let side_effect_store = self.side_effect_store.clone();
        let log_hub = self.log_hub.clone();
        let finalize_handle = handle.clone();
        let asset_tx = self.asset_tx.clone();
        let http_route_tx = self.http_route_tx.clone();

        let switch_contract = match slot.switch_contract {
            NextContractID::Eth(addr) => Some(addr),
            NextContractID::None => None,
        };

        tracing::debug!("processing sequenced slot");
        async move {
            let mut error_outcome = AtomicFlowOutcome::Aborted;
            let result = async {
                let mut image_digest = None;

                // Lock the instance to make sure the state change is atomic for each slot.
                let (call_outputs, assets, commit) = match slot.load_image {
                    Some(hash) => {
                        let image = image_resolver.resolve_with_pull_retry(hash.into()).await?;
                        image_digest = Some(image.wasm_digest);
                        match instance
                            .new_image_batch(
                                lyquor_vm::instance::ImageSource {
                                    wasm: image.wasm,
                                    digest: image.wasm_digest,
                                },
                                slot.calls,
                                pos,
                            )
                            .await
                        {
                            Ok(outputs) => (outputs, Some(Arc::new(image.assets)), true),
                            Err(lyquor_vm::instance::Error::ConstructorExecution(e)) => {
                                tracing::debug!(
                                    slot_sequence = slot.sn,
                                    error = ?e,
                                    "reverting sequenced slot after constructor failure"
                                );
                                (Vec::new(), None, false)
                            }
                            Err(e) => return Err(lyquor_vm::Error::Instance(e).into()),
                        }
                    }
                    None => {
                        instance
                            .new_sequenced_batch()
                            .await
                            .map_err(lyquor_vm::Error::Instance)?;

                        let mut call_outputs = Vec::with_capacity(slot.calls.len());
                        let mut commit = true;
                        for event in slot.calls {
                            match instance.sequence_call(event, pos).await {
                                Ok(output) => {
                                    // Record slot side-effects in the exact call order.
                                    call_outputs.push(output);
                                }
                                Err(e) => {
                                    tracing::debug!(
                                        slot_sequence = slot.sn,
                                        error = ?e,
                                        "reverting sequenced slot after guest failure"
                                    );
                                    commit = false;
                                    break;
                                }
                            }
                        }
                        (call_outputs, None, commit)
                    }
                };

                if commit {
                    let commit = instance
                        .commit_sequenced_batch()
                        .await
                        .map_err(lyquor_vm::Error::Instance)?;
                    Self::publish_committed_logs(log_hub, id, commit.number, commit.logs).await?;
                    let ln = commit.number;

                    error_outcome = AtomicFlowOutcome::Committed;

                    let mut event_outputs = HashMap::new();
                    event_outputs.insert(side_effect_key, EventOutputs::new(call_outputs));
                    side_effect_store.write_outputs(event_outputs).await?;
                    if let Some(assets) = assets {
                        let routes = Self::http_route_table(instance.clone(), ln).await;
                        let _ = asset_tx.send(Some(assets));
                        let _ = http_route_tx.send(routes);
                    }
                    Ok(ExecuteOutcome::RootResolved {
                        ln,
                        handle,
                        outcome: AtomicFlowOutcome::Committed,
                        image_digest,
                        backend_contract: switch_contract,
                    })
                } else {
                    // Abort the entire slot: no image or contract change is committed.
                    instance.abort_sequenced_batch().await;
                    Ok(ExecuteOutcome::RootResolved {
                        ln: instance.latest_number().await,
                        handle,
                        outcome: AtomicFlowOutcome::Aborted,
                        image_digest: None,
                        backend_contract: None,
                    })
                }
            }
            .await;

            if result.is_err() {
                match error_outcome {
                    AtomicFlowOutcome::Committed | AtomicFlowOutcome::Failed => finalize_handle.fail(id),
                    AtomicFlowOutcome::Aborted => finalize_handle.abort(),
                }
                let _ = finalize_handle.wait_all_done().await;
            }
            result
        }
    }

    /// Apply one injected inter-call to the lyquid's network state.
    fn execute_inter_call_slot(
        &self, slot: InterCallSlot,
    ) -> impl Future<Output = Result<ExecuteOutcome, Error>> + 'static {
        let id = self.id;
        let pos = slot.pos;
        let inter_call_key = InterCallOutputKey::new(id, pos, slot.sn);

        let instance = self.instance.clone().expect("Instance should not be empty.");
        let side_effect_store = self.side_effect_store.clone();
        let log_hub = self.log_hub.clone();

        tracing::debug!(slot_sequence = slot.sn, "processing inbound inter-call");
        async move {
            instance
                .new_sequenced_batch()
                .await
                .map_err(lyquor_vm::Error::Instance)?;

            match instance.sequence_call(slot.call, pos).await {
                Ok(output) => {
                    let commit = instance
                        .commit_sequenced_batch()
                        .await
                        .map_err(lyquor_vm::Error::Instance)?;
                    Self::publish_committed_logs(log_hub, id, commit.number, commit.logs).await?;
                    side_effect_store
                        .upsert_inter_call_output(inter_call_key, output)
                        .await?;
                    return Ok(ExecuteOutcome::Committed(commit.number));
                }
                Err(e) => {
                    tracing::debug!(
                        slot_sequence = slot.sn,
                        error = ?e,
                        "reverting inbound inter-call"
                    );
                    instance.abort_sequenced_batch().await;
                }
            }
            Ok(ExecuteOutcome::Committed(instance.latest_number().await))
        }
    }

    /// Stage one blue inter-call under the currently open atomic-flow handle.
    fn execute_blue_slot(
        &self, slot: InterCallSlot, handle: AtomicFlowHandle, open_new_blue_batch: bool,
    ) -> impl Future<Output = Result<ExecuteOutcome, Error>> + 'static {
        let id = self.id;
        let pos = slot.pos;
        let output_key = InterCallOutputKey::new(id, pos, slot.sn);
        let instance = self.instance.clone().expect("Instance should not be empty.");

        tracing::debug!(slot_sequence = slot.sn, "processing blue inter-call");
        async move {
            if open_new_blue_batch {
                instance
                    .new_sequenced_batch()
                    .await
                    .map_err(lyquor_vm::Error::Instance)?;
            }

            match instance.sequence_call(slot.call, pos).await {
                Ok(output) => Ok(ExecuteOutcome::BlueStaged {
                    handle,
                    output_key,
                    output,
                    failed: false,
                }),
                Err(e) => {
                    tracing::debug!(
                        slot_sequence = slot.sn,
                        error = ?e,
                        "reverting blue inter-call"
                    );
                    Ok(ExecuteOutcome::BlueStaged {
                        handle,
                        output_key,
                        output: None,
                        failed: true,
                    })
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn add_instance_or_shutdown(
        task_group: &TaskGroup, lvm: &RwLock<VmRuntime>, id: LyquidID, stores: lyquor_vm::InstanceStores,
        console: Option<mpsc::Sender<crate::lvm::ConsoleOutput>>, bartender: Option<crate::lvm::Bartender>,
        trigger: Option<TriggerService>, image_source: Option<lyquor_vm::instance::ImageSource>,
    ) -> Result<Instance, Error> {
        // Keep the guard scoped to instance creation: failure cleanup drains the process task,
        // whose shutdown path must reacquire this write lock.
        let instance_result = {
            let mut lvm = lvm.write().await;
            lvm.add_instance(id, stores, console, bartender, trigger, image_source)
                .await
        };
        match instance_result {
            Ok(instance) => Ok(instance),
            Err(error) => {
                task_group.clone().shutdown().await;
                Err(error.into())
            }
        }
    }

    /// Start a hosted Lyquid process, its VM instance, console, and trigger runtime.
    #[allow(clippy::too_many_arguments)]
    #[instrument(name = "lyquid_process", level = "info", skip_all, fields(lyquid_id = %id))]
    pub(crate) async fn start(
        id: LyquidID, task_group: TaskGroup, lvm: Arc<RwLock<VmRuntime>>, setup: ProcessFactoryDeps,
        bartender: Option<crate::lvm::Bartender>, oracle_info: Option<OracleInfoService>,
        image_admission: Option<ImageAdmissionGate>, preloaded_image: Option<ResolvedImage>,
        sequence_backend: Option<SequenceBackendID>, initial_backend_contract: Option<Address>,
    ) -> Result<HostedLyquid, Error> {
        // The store factory namespaces versioned, simple, and aux state for this Lyquid.
        let stores = (setup.store_factory)(id).await?;

        let ln_map_store: Arc<dyn KVStore> = Arc::new(PrefixedKVStore::new(stores.progress.clone(), subkey().ln_map()));
        let ln_map = (setup.lyquid_number_map_factory)(ln_map_store, setup.config.pos_map_cache_size).await?;
        let console = ConsoleConfig {
            max_lines: setup.config.console_size,
        }
        .spawn(&task_group);
        let console_tx = console.output_sender();
        let trigger_manager = trigger::TriggerManager::new(&task_group);
        let trigger_handle = trigger_manager.handle();
        let (cmd_tx, cmd_rx) = mpsc::channel(PROCESS_COMMAND_CHANNEL_CAPACITY);

        let (asset_tx, _) = watch::channel(None);
        let asset_tx_for_restore = asset_tx.clone();
        let (http_route_tx, _) = watch::channel(None);
        let http_route_tx_for_restore = http_route_tx.clone();
        // The process is the sole writer of its status snapshot; `status_tx` is
        // retained here to seed the initial status once `ln` is known below, and
        // handed to the manager (via HostedLyquid) for the bartender's late seed.
        let (status_tx, status_rx) = watch::channel(None);
        let process = Self {
            last_pos: (LyquidNumber::ZERO, ChainPos::ZERO),
            waiting_lns: BinaryHeap::new(),
            waiting_positions: BinaryHeap::new(),
            blue_session: None,

            instance: None,
            ln_map,
            asset_tx,
            http_route_tx,
            status_tx: status_tx.clone(),
            image_admission,
            image_resolver: setup.image_resolver,
            side_effect_store: setup.side_effect_store,
            log_hub: setup.log_hub,

            config: setup.config,
            span: tracing::Span::current(),
            id,
            lvm: lvm.clone(),
            cmd_tx: cmd_tx.clone(),
            task_group: task_group.clone(),
            trigger_manager,
            trigger_handle,
        };
        let proc = LyquidProcessHandle {
            cmd_tx: process.cmd_tx.clone(),
            trigger_tx: process.trigger_manager.trigger_sender(),
            ln_map: process.ln_map.clone(),
            asset_state: LyquidAssetState {
                rx: process.asset_tx.subscribe(),
            },
            http_route_state: LyquidHttpRouteState {
                rx: process.http_route_tx.subscribe(),
            },
        };
        let process_span = process.span.clone();
        task_group.spawn(process.run(cmd_rx).instrument(process_span));

        let image_source = preloaded_image.as_ref().map(|image| lyquor_vm::instance::ImageSource {
            wasm: image.wasm.clone(),
            digest: image.wasm_digest,
        });
        let instance = Self::add_instance_or_shutdown(
            &task_group,
            lvm.as_ref(),
            id,
            stores.vm,
            Some(console_tx),
            bartender,
            Some(proc.trigger_service()),
            image_source,
        )
        .await?;

        if let Err(e) = proc.bind_instance(instance.clone()).await {
            task_group.clone().shutdown().await;
            return Err(e);
        }

        // FCO registration is intentionally one-way: it returns the authoritative frontier used
        // to reset VM state below. A later reset failure makes this Lyquid terminal for the current
        // node runtime; there is no in-process rollback or retry path. Do not split registration
        // into a read/confirm handshake or add deregistration solely to make that failure retryable.
        let last_executed_pos = match setup
            .fco
            .add_lyquid(lyquor_seq::fco::AddLyquid {
                id,
                high_mark: 20,
                low_mark: 10,
                consumer: proc.execute_service(),
                oracle: oracle_info,
            })
            .in_current_span()
            .await
        {
            Ok(pos) => pos,
            Err(e) => {
                task_group.clone().shutdown().await;
                return Err(Error::FCO(e.into()));
            }
        };

        // Set the starting point of the VM execution.
        let (ln, reset_pos) = match last_executed_pos {
            Some(bn) => {
                let pos = ChainPos::new(bn, u32::MAX);
                let Ok(ln) = proc.get_lyquid_number(pos).await else {
                    task_group.clone().shutdown().await;
                    return Err(Error::StoppedTooEarly);
                };
                match ln {
                    Some(ln) => (ln, pos),
                    None => (LyquidNumber::ZERO, ChainPos::ZERO),
                }
            }
            None => (LyquidNumber::ZERO, ChainPos::ZERO),
        };
        if let Err(error) = instance.reset_last_committed(ln, reset_pos).await {
            task_group.clone().shutdown().await;
            return Err(lyquor_vm::Error::from(error).into());
        }
        if ln.image > 0 &&
            let Some(image) = preloaded_image
        {
            match instance.image_digest(ln).await {
                Ok(Some(digest)) if digest == image.wasm_digest => {
                    let routes = Self::http_route_table(instance.clone(), ln).await;
                    let _ = asset_tx_for_restore.send(Some(Arc::new(image.assets)));
                    let _ = http_route_tx_for_restore.send(routes);
                }
                Ok(Some(digest)) => {
                    tracing::debug!(
                        image_digest = %digest,
                        preloaded_image_digest = %image.wasm_digest,
                        reason = "image digest changed",
                        "skipping asset restore"
                    );
                }
                Ok(None) => {
                    tracing::debug!(reason = "committed image digest missing", "skipping asset restore");
                }
                Err(e) => {
                    tracing::debug!(
                        reason = "image digest lookup failed",
                        error = ?e,
                        "skipping asset restore"
                    );
                }
            }
        }
        tracing::info!(
            version = %ln,
            chain_pos = %reset_pos,
            last_executed_chain_pos = ?last_executed_pos,
            "Lyquid VM resumed"
        );

        // Seed the initial status snapshot once the registry-derived inputs are
        // available (sequence backend id + the initially resolved backend contract).
        // The bartender starts before the registry binds, so it passes None here
        // and is seeded later by the manager on BindRegistry. Thereafter the
        // committed image slot updates the digest and contract together with the
        // image's assets and HTTP routes.
        // The resolved contract is published even before the first image executes:
        // the deploy that establishes it is sequenced separately from the image
        // load, so this initial resolve is the only source until that slot lands.
        if let Some(sequence_backend) = sequence_backend {
            let current = instance.latest_number().await;
            let image_digest = instance.image_digest(current).await.ok().flatten();
            status_tx.send_replace(Some(LyquidStatus {
                lyquid_id: id,
                lyquid_number: current,
                image_digest,
                sequence_backend,
                backend_contract: initial_backend_contract,
            }));
        }

        Ok(HostedLyquid {
            lyquid: Lyquid {
                id,
                instance,
                proc,
                console,
                status: status_rx,
            },
            status_tx,
            task_group,
        })
    }
}

struct ProgressWaiter<T: Eq + Ord> {
    p: T,
    waiter: oneshot::Sender<()>,
}

impl<T: Eq + Ord> PartialEq for ProgressWaiter<T> {
    fn eq(&self, other: &Self) -> bool {
        self.p == other.p
    }
}

impl<T: Eq + Ord> Eq for ProgressWaiter<T> {}

impl<T: Eq + Ord> Ord for ProgressWaiter<T> {
    fn cmp(&self, other: &Self) -> Ordering {
        other.p.cmp(&self.p)
    }
}

impl<T: Eq + Ord> PartialOrd for ProgressWaiter<T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
