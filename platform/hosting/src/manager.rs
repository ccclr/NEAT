use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::{RwLock, mpsc, oneshot, watch};
use tower::{service_fn, util::BoxCloneSyncService};

use crate::console::GetConsoleBufferResult;
use crate::image::ImageResolver;
use crate::log::LyquidLogHandle;
use crate::lvm::{ProcessStoreFactory, VmRuntime};
use crate::process::{
    Error, HostedLyquid, ImageAdmissionGate, Lyquid, LyquidConfig, LyquidNumberMapFactory, LyquidProcess, LyquidStatus,
};
use crate::registry::LyquidRegistry;
use lyquor_api::{
    anyhow,
    call::CallParams,
    interface::{FetchOracleInfo, OracleInfoService},
    log::LogClass,
    subsys::{SpawnResult, TaskGroup},
};
use lyquor_primitives::{Address, DeployStatus, LyquidID, encode_by_fields};
use lyquor_seq::{fco::FCOHandle, side_effects::SideEffectStore};
use lyquor_vm::scheduler::{RunOptions, RunSource};

const PROCESS_MANAGER_COMMAND_CHANNEL_CAPACITY: usize = 256;

/// Runtime setup shared by hosted Lyquid processes.
#[derive(Clone)]
pub struct ProcessFactoryDeps {
    pub fco: FCOHandle,
    pub store_factory: ProcessStoreFactory,
    pub lyquid_number_map_factory: LyquidNumberMapFactory,
    pub image_resolver: Arc<ImageResolver>,
    pub side_effect_store: Arc<SideEffectStore>,
    pub log_hub: LyquidLogHandle,
    pub config: LyquidConfig,
}

/// Factory that starts bartender and registered Lyquid processes.
#[derive(Clone)]
pub struct ProcessFactory {
    lvm: Arc<RwLock<VmRuntime>>,
    deps: ProcessFactoryDeps,
}

impl ProcessFactory {
    /// Create a process factory from VM runtime and shared dependencies.
    pub fn new(lvm: VmRuntime, deps: ProcessFactoryDeps) -> Self {
        Self {
            lvm: Arc::new(RwLock::new(lvm)),
            deps,
        }
    }

    async fn start_bartender(
        &self, bartender_id: LyquidID, task_group: TaskGroup, oracle_info: OracleInfoService,
    ) -> Result<HostedLyquid, Error> {
        // The bartender is the network's init process: it declares no Lyquid dependencies,
        // and no Lyquid may depend on it (`register` rejects that). Once its self-registration
        // is loaded, `init_deps` gives it the normal self-only `DependencyGraph` entry. This
        // preserves its own slot ordering without introducing inter-Lyquid dependency edges.
        //
        // The bartender is hosted before the registry binds, so it has no sequence
        // backend id or contract yet; the manager seeds its status on BindRegistry.
        // It does get the oracle info service so its own oracle topics (the
        // availability rail) can complete epoch rounds.
        LyquidProcess::start(
            bartender_id,
            task_group,
            self.lvm.clone(),
            self.deps.clone(),
            None,
            Some(oracle_info),
            None,
            None,
            None,
            None,
        )
        .await
    }

    #[tracing::instrument(skip_all, fields(lyquid_id = %id))]
    async fn start_registered_lyquid(
        &self, id: LyquidID, task_group: TaskGroup, registry: LyquidRegistry, process_manager: ProcessManagerHandle,
    ) -> Result<HostedLyquid, Error> {
        // Availability gate: never host a deployment unless the registry can
        // confirm its latest deployment has flipped Live. This chokepoint
        // covers discovery (initial load and live registration logs) and the
        // HostingService.HostLyquid RPC alike.
        tracing::debug!("retrieving latest Lyquid deployment");
        let metadata = registry
            .get_latest_lyquid_deployment_info(id)
            .await?
            .ok_or(Error::InvalidLyquid)?;
        if metadata.status != DeployStatus::Live {
            return Err(Error::DeploymentNotHostable(metadata.status));
        }

        if let Some(repo_hint) = metadata.repo_hint.as_deref() {
            self.deps
                .image_resolver
                .remember_repository_hint(metadata.image_digest, repo_hint);
        }
        tracing::debug!(image_digest = %metadata.image_digest, "resolving Lyquid image");
        let preloaded_image = match self.deps.image_resolver.resolve(metadata.image_digest).await {
            Ok(image) => Some(image),
            Err(e) => {
                tracing::debug!(
                    image_digest = %metadata.image_digest,
                    error = ?e,
                    "skipping Lyquid image preload"
                );
                None
            }
        };
        // Seed the status with the latest deployment's contract (the one-shot
        // registry resolve at start); subsequent contract changes arrive on the
        // sequence backend's `switch_contract` slots.
        let initial_backend_contract = Some(metadata.contract);
        tracing::debug!("retrieving Lyquid hosting base");
        let hosting_base = registry.get_hosting_base(id).await?.ok_or(Error::InvalidLyquid)?;
        tracing::debug!(version = %hosting_base, "retrieving hosting-base deployment");
        let hosting_base_image_digest = registry
            .get_lyquid_deployment_info(id, hosting_base)
            .await?
            .ok_or(Error::InvalidLyquid)?
            .image_digest;

        let bartender = Some(registry.bartender_env());
        let oracle_info = Some(process_manager.oracle_info_service());
        let admission_registry = registry.clone();
        let image_admission = ImageAdmissionGate {
            service: BoxCloneSyncService::new(service_fn(move |(pos, digest)| {
                let registry = admission_registry.clone();
                async move {
                    registry
                        .is_image_admitted(pos, digest)
                        .await
                        .map_err(anyhow::Error::from)
                }
            })),
            exempt_digest: hosting_base_image_digest,
        };
        tracing::debug!("starting Lyquid process");
        LyquidProcess::start(
            id,
            task_group,
            self.lvm.clone(),
            self.deps.clone(),
            bartender,
            oracle_info,
            Some(image_admission),
            preloaded_image,
            Some(registry.sequence_backend_id()),
            initial_backend_contract,
        )
        .await
    }
}

/// Dormant configuration for the hosted Lyquid pool worker.
pub struct ProcessManagerConfig {
    bartender_id: LyquidID,
    factory: ProcessFactory,
}

/// Cloneable command handle for the hosted Lyquid process manager.
#[derive(Clone)]
pub struct ProcessManagerHandle {
    command_tx: mpsc::Sender<ProcessManagerCommand>,
    hosted: watch::Receiver<Arc<HashMap<LyquidID, Lyquid>>>,
    bartender_id: LyquidID,
}

lyquor_primitives::debug_struct_name!(ProcessManagerConfig);

impl ProcessManagerConfig {
    /// Configure a process manager that will immediately host the bartender Lyquid.
    pub fn new(bartender_id: LyquidID, factory: ProcessFactory) -> Self {
        Self { bartender_id, factory }
    }

    /// Start the process manager and return its handle and task group.
    pub async fn spawn(self) -> SpawnResult<ProcessManagerHandle, Error> {
        let Self { bartender_id, factory } = self;

        // The handle is created before bartender starts so bartender's process
        // can capture the oracle info service; commands only flow once the
        // worker spawns below.
        let task_group = TaskGroup::default();
        let (command_tx, command_rx) = mpsc::channel(PROCESS_MANAGER_COMMAND_CHANNEL_CAPACITY);
        let (hosted_tx, hosted_rx) = watch::channel(Arc::new(HashMap::new()));
        let handle = ProcessManagerHandle {
            command_tx: command_tx.clone(),
            hosted: hosted_rx,
            bartender_id,
        };

        let process_task_group = task_group.child();
        let bartender = match factory
            .start_bartender(bartender_id, process_task_group, handle.oracle_info_service())
            .await
        {
            Ok(bartender) => bartender,
            Err(error) => {
                task_group.shutdown().await;
                return Err(error);
            }
        };

        let mut pool = HashMap::new();
        pool.insert(bartender_id, bartender);

        let worker = ProcessManagerWorker {
            pool,
            pending_process_starts: HashMap::new(),
            bartender_id,
            factory,
            registry: None,
            handle: handle.clone(),
            command_rx,
            task_group: task_group.clone(),
            hosted_tx,
        };
        worker.publish_hosted_snapshot();

        task_group.spawn(worker.run());
        Ok((handle, task_group))
    }
}

impl ProcessManagerHandle {
    /// Return a service wrapper for hosted Lyquid oracle info queries.
    pub fn oracle_info_service(&self) -> OracleInfoService {
        let handle = self.clone();
        BoxCloneSyncService::new(service_fn(move |msg: FetchOracleInfo| {
            let handle = handle.clone();
            async move { handle.fetch_oracle_info(msg).await.map_err(anyhow::Error::from) }
        }))
    }

    /// Bind the registry used to start registered Lyquids.
    pub async fn bind_registry(&self, registry: LyquidRegistry) -> Result<(), Error> {
        let (reply, rx) = oneshot::channel();
        self.command_tx
            .send(ProcessManagerCommand::BindRegistry { registry, reply })
            .await
            .map_err(|_| Error::InvalidLyquid)?;
        rx.await.map_err(|_| Error::InvalidLyquid)
    }

    /// Fetch oracle info from the hosted snapshot on the caller's task.
    #[tracing::instrument(level = "trace", skip(self, msg))]
    pub async fn fetch_oracle_info(
        &self, msg: FetchOracleInfo,
    ) -> Result<Option<lyquor_primitives::oracle::OracleEpochInfo>, Error> {
        let id = match msg.target.target {
            lyquor_primitives::oracle::OracleServiceTarget::LVM(id) => id,
            lyquor_primitives::oracle::OracleServiceTarget::EVM { .. } |
            lyquor_primitives::oracle::OracleServiceTarget::SVM { .. } |
            lyquor_primitives::oracle::OracleServiceTarget::RemoteEvm { .. } => return Ok(None),
        };
        let Some(lyquid) = self.hosted.borrow().get(&id).cloned() else {
            return Ok(None);
        };
        let Some(ln) = lyquid.get_lyquid_number(msg.pos).await.ok().flatten() else {
            return Ok(None);
        };
        let topic = msg.topic;
        let call = lyquid
            .call_instance_func_decoded(
                ln,
                CallParams::builder()
                    .caller(Address::ZERO)
                    .method("__lyquor_oracle_dest_epoch_info".into())
                    .input(encode_by_fields!(topic: String = topic.clone(), full_config: bool = msg.full_config).into())
                    .build(),
                RunOptions::new(RunSource::InstanceCall),
            )
            .await;
        let (epoch, config_hash, change_count, config_raw): (
            u64,
            lyquor_primitives::B256,
            u32,
            lyquor_primitives::Bytes,
        ) = match call.await {
            Ok(info) => info,
            Err(error) => {
                tracing::warn!(
                    lyquid_id = %id,
                    topic = %topic,
                    class = %LogClass::Guest,
                    error = ?error,
                    "oracle epoch query failed"
                );
                return Ok(None);
            }
        };
        let Ok(epoch) = u32::try_from(epoch) else {
            return Ok(None);
        };
        let config = if config_raw.is_empty() {
            None
        } else {
            lyquor_primitives::decode_object(config_raw.as_ref())
        };
        Ok(Some(lyquor_primitives::oracle::OracleEpochInfo {
            epoch,
            config_hash: <[u8; 32]>::from(config_hash).into(),
            change_count,
            config,
        }))
    }

    /// Return the hosted bartender Lyquid handle.
    pub async fn get_bartender(&self) -> Result<Lyquid, Error> {
        self.hosted
            .borrow()
            .get(&self.bartender_id)
            .cloned()
            .ok_or(Error::LyquidNotHosted)
    }

    /// Return a hosted Lyquid handle when it is currently hosted.
    pub async fn get_lyquid(&self, id: LyquidID) -> Result<Option<Lyquid>, Error> {
        Ok(self.hosted.borrow().get(&id).cloned())
    }

    /// Return all currently hosted Lyquid IDs.
    pub async fn get_hosted_lyquid_list(&self) -> Result<Vec<LyquidID>, Error> {
        Ok(self.hosted.borrow().keys().copied().collect())
    }

    /// Read buffered console output for a hosted Lyquid.
    pub async fn get_console_buffer(
        &self, id: LyquidID, sink: lyquor_primitives::ConsoleSink, row_limits: Option<lyquor_primitives::Range<isize>>,
        id_limits: Option<lyquor_primitives::Range<usize>>,
    ) -> Result<Option<GetConsoleBufferResult>, Error> {
        let Some(lyquid) = self.hosted.borrow().get(&id).cloned() else {
            return Ok(None);
        };
        Ok(lyquid.console.get_buffer(sink, row_limits, id_limits).await.ok())
    }

    /// Ensure a registered Lyquid is hosted, gated on its latest deployment being `Live`.
    ///
    /// Concurrent requests for the same Lyquid are serialized. Success is returned only after the
    /// process is present in the hosted snapshot; if the active attempt fails, concurrent waiters
    /// return [`Error::LyquidNotHosted`]. Hosting order is not a contract; FCO gates execution on
    /// its dependency graph.
    pub async fn ensure_hosted(&self, id: LyquidID) -> Result<(), Error> {
        let (reply, rx) = oneshot::channel();
        self.command_tx
            .send(ProcessManagerCommand::EnsureProcess { id, reply })
            .await
            .map_err(|_| Error::InvalidLyquid)?;
        rx.await.map_err(|_| Error::InvalidLyquid)?
    }
}

type EnsureProcessReply = oneshot::Sender<Result<(), Error>>;

enum ProcessManagerCommand {
    BindRegistry {
        registry: LyquidRegistry,
        reply: oneshot::Sender<()>,
    },
    EnsureProcess {
        id: LyquidID,
        reply: EnsureProcessReply,
    },
    ProcessStartCompleted {
        id: LyquidID,
        result: Result<HostedLyquid, Error>,
    },
}

struct PendingProcessStart {
    active: EnsureProcessReply,
    waiting: Vec<EnsureProcessReply>,
}

impl PendingProcessStart {
    fn complete_success(self) {
        let _ = self.active.send(Ok(()));
        for reply in self.waiting {
            let _ = reply.send(Ok(()));
        }
    }

    fn complete_deployment_rejection(self, status: DeployStatus) {
        let _ = self.active.send(Err(Error::DeploymentNotHostable(status)));
        for reply in self.waiting {
            let _ = reply.send(Err(Error::DeploymentNotHostable(status)));
        }
    }

    fn complete_failure(self, error: Error) {
        let _ = self.active.send(Err(error));
        for reply in self.waiting {
            let _ = reply.send(Err(Error::LyquidNotHosted));
        }
    }
}

struct ProcessManagerWorker {
    pool: HashMap<LyquidID, HostedLyquid>,
    pending_process_starts: HashMap<LyquidID, PendingProcessStart>,
    bartender_id: LyquidID,
    factory: ProcessFactory,
    registry: Option<LyquidRegistry>,
    handle: ProcessManagerHandle,
    command_rx: mpsc::Receiver<ProcessManagerCommand>,
    task_group: TaskGroup,
    hosted_tx: watch::Sender<Arc<HashMap<LyquidID, Lyquid>>>,
}

impl ProcessManagerWorker {
    async fn run(mut self) {
        loop {
            tokio::select! {
                biased;
                _ = self.task_group.shutdown_token().cancelled() => {
                    break;
                }
                maybe_cmd = self.command_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        break;
                    };
                    self.handle_command(cmd).await;
                }
            }
        }

        self.command_rx.close();
        self.pending_process_starts.clear();
        for (_, hosted) in self.pool.drain() {
            hosted.task_group.shutdown_token().cancel();
        }
        self.publish_hosted_snapshot();
    }

    async fn handle_command(&mut self, cmd: ProcessManagerCommand) {
        match cmd {
            ProcessManagerCommand::BindRegistry { registry, reply } => {
                if self.registry.is_none() {
                    // The bartender was hosted before the registry existed, so seed its
                    // status now that the sequence backend id and its contract are
                    // resolvable. Every other Lyquid seeds itself at start.
                    self.seed_bartender_status(&registry).await;
                    self.registry = Some(registry);
                }
                let _ = reply.send(());
            }
            ProcessManagerCommand::EnsureProcess { id, reply } => {
                self.ensure_process(id, reply);
            }
            ProcessManagerCommand::ProcessStartCompleted { id, result } => {
                self.handle_process_start_completion(id, result);
            }
        }
    }

    fn ensure_process(&mut self, id: LyquidID, reply: EnsureProcessReply) {
        if self.pool.contains_key(&id) {
            // Upgrades are driven by their sequenced image slot. The existing
            // process gates its content digest and resolves the image.
            let _ = reply.send(Ok(()));
            return;
        }

        if let Some(pending) = self.pending_process_starts.get_mut(&id) {
            pending.waiting.push(reply);
            return;
        }

        self.pending_process_starts.insert(
            id,
            PendingProcessStart {
                active: reply,
                waiting: Vec::new(),
            },
        );
        self.spawn_process_start(id);
    }

    fn spawn_process_start(&self, id: LyquidID) {
        let registry = self.registry.clone();
        let process_task_group = self.task_group.child();
        let factory = self.factory.clone();
        let handle = self.handle.clone();
        let command_tx = handle.command_tx.clone();
        self.task_group.spawn(async move {
            let result = match registry {
                Some(registry) => {
                    factory
                        .start_registered_lyquid(id, process_task_group, registry, handle)
                        .await
                }
                None => Err(Error::InvalidLyquid),
            };
            let _ = command_tx
                .send(ProcessManagerCommand::ProcessStartCompleted { id, result })
                .await;
        });
    }

    fn handle_process_start_completion(&mut self, id: LyquidID, result: Result<HostedLyquid, Error>) {
        let Some(pending) = self.pending_process_starts.remove(&id) else {
            return;
        };
        match result {
            Ok(entry) => {
                self.pool.insert(id, entry);
                self.publish_hosted_snapshot();
                pending.complete_success();
            }
            Err(Error::DeploymentNotHostable(status)) => pending.complete_deployment_rejection(status),
            Err(error) => pending.complete_failure(error),
        }
    }

    fn publish_hosted_snapshot(&self) {
        let hosted = self
            .pool
            .iter()
            .map(|(id, hosted)| (*id, hosted.lyquid.clone()))
            .collect();
        self.hosted_tx.send_replace(Arc::new(hosted));
    }

    /// Seed the bartender's status snapshot once the registry is bound. The
    /// bartender starts before the registry exists, so unlike every other Lyquid
    /// it cannot resolve its sequence backend id or contract at process start.
    /// This is the only status write the manager performs; thereafter the
    /// bartender process maintains its own snapshot like any other Lyquid.
    async fn seed_bartender_status(&self, registry: &LyquidRegistry) {
        let Some(hosted) = self.pool.get(&self.bartender_id) else {
            return;
        };
        let number = hosted.lyquid.latest_number().await;
        let image_digest = hosted.lyquid.image_digest(number).await.ok().flatten();
        let backend_contract = if number.image == 0 {
            None
        } else {
            registry
                .get_lyquid_deployment_info(self.bartender_id, number.image - 1)
                .await
                .ok()
                .flatten()
                .map(|info| info.contract)
        };
        hosted.status_tx.send_replace(Some(LyquidStatus {
            lyquid_id: self.bartender_id,
            lyquid_number: number,
            image_digest,
            sequence_backend: registry.sequence_backend_id(),
            backend_contract,
        }));
    }
}
