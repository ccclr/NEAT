use super::{ChainPos, LyquidID, SeqCall, Slot};
use async_trait::async_trait;
use futures::future::BoxFuture;
use futures::stream::{FuturesUnordered, StreamExt};
use lyquor_api::call::CallParams;
use lyquor_api::{
    anyhow,
    log::LogClass,
    store::{KVStore, KVStoreError, SortedMapping, StoreFuture},
    subsys::{SpawnResult, TaskGroup},
};
use lyquor_eth::eth;
use lyquor_jsonrpc::client::ClientHandle;
use lyquor_jsonrpc::types::BlockNumber;
use lyquor_primitives::{Address, InputABI, debug_struct_name};
use std::collections::HashMap;
use std::fmt;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tower::util::BoxCloneSyncService;
use tower::{Service, ServiceExt};
use typed_builder::TypedBuilder;

mod crawler;
mod oracle;
use crawler::{SlotCrawler, SlotCrawlerHandle, spawn_head_watcher};
pub use oracle::OracleService;

/// Store the mapping from [ChainPos] to contract index (u32).
pub type ContractMap = Arc<dyn SortedMapping<ChainPos, u32>>;
/// Factory for per-Lyquid deployment-index maps backed by a KV store.
pub type ContractMapFactory =
    Arc<dyn Fn(Arc<dyn KVStore>, NonZeroUsize) -> StoreFuture<Result<ContractMap, KVStoreError>> + Send + Sync>;
const LYQUID_BACKEND_CMD_CAPACITY: usize = 16;

/// Contract-resolution request for a Lyquid deployment.
#[derive(Debug)]
pub struct GetContract {
    pub id: LyquidID,
    /// If Some(n), resolve the nth deployment; if None, resolve latest
    pub idx: Option<u32>,
}

/// Service that resolves Lyquid deployment requests to contract addresses.
pub type ContractRegistry = BoxCloneSyncService<GetContract, Address, anyhow::Error>;

/// Request for the deployment index a fresh host must start from (the
/// Lyquid's first `Live` deployment). Deployments before it never went Live
/// anywhere, so their contracts' slots are skipped entirely.
#[derive(Debug)]
pub struct GetHostingBase {
    pub id: LyquidID,
}

/// Service that resolves the hosting-base deployment index for a Lyquid.
pub type HostingBaseRegistry = BoxCloneSyncService<GetHostingBase, u32, anyhow::Error>;

/// Default fallback when sequencer head notifications are unavailable.
pub const DEFAULT_HEAD_POLL_INTERVAL_MS: u64 = 10_000;

/// Ethereum sequencing backend configuration.
#[derive(TypedBuilder, Clone)]
pub struct Config {
    client: ClientHandle,
    #[builder(default = BlockNumber::Finalized)]
    finality_tag: BlockNumber,
    #[builder(default = NonZeroU64::new(DEFAULT_HEAD_POLL_INTERVAL_MS).unwrap())]
    head_poll_interval_ms: NonZeroU64,
    registry: ContractRegistry,
    hosting_base: HostingBaseRegistry,
    submitter: Arc<lyquor_eth::EthSubmitter>,
    blocks_per_request: NonZeroUsize,
    contract_map_factory: ContractMapFactory,
    #[builder(default = 1000.try_into().unwrap())]
    contract_map_cache_size: NonZeroUsize,
}

struct Contract {
    id: LyquidID,
    addr: Address,
    seq: super::fco::Sequence,
    lyquid: LyquidBackend,
}

impl From<eth::Slot> for Slot {
    fn from(ls: eth::Slot) -> Self {
        let load_image = if ls.image_hash == lyquor_primitives::B256::ZERO {
            None
        } else {
            Some(ls.image_hash.0)
        };
        let calls = ls.calls.into_iter().map(seq_call_from_eth_call_params).collect();
        Self {
            sn: ls.sn.to(),
            pos: ChainPos::ZERO,
            calls,
            load_image,
            switch_contract: if ls.switch_contract == Address::ZERO {
                super::NextContractID::None
            } else {
                super::NextContractID::Eth(ls.switch_contract)
            },
        }
    }
}

fn input_abi_from_eth(abi: eth::ABI) -> InputABI {
    match abi {
        eth::ABI::Eth => InputABI::Eth,
        _ => InputABI::Lyquor,
    }
}

fn seq_call_from_eth_call_params(le: eth::CallParams) -> SeqCall {
    SeqCall {
        params: CallParams::builder()
            .origin(le.origin)
            .caller(le.caller)
            .group(le.group)
            .method(le.method)
            .input(le.input.into())
            .abi(input_abi_from_eth(le.abi_))
            .build(),
        inter_call: Default::default(),
    }
}

// TODO(#700): Drop Clone once backend ownership is explicit enough that only handles are cloned.
/// Sequence slots by watching an Ethereum JSON-RPC compatible chain.
#[derive(Clone)]
pub struct Backend {
    // TODO: to scale, change it to a pool of such crawler (so each crawler will only batch query
    // a subset of contracts).
    slot_crawler: SlotCrawlerHandle,
    config: Config,
    task_group: TaskGroup,
    lyquid_task_groups: Arc<std::sync::Mutex<HashMap<LyquidID, TaskGroup>>>,
}

debug_struct_name!(Backend);

impl Config {
    /// Start the Ethereum sequencing backend and return its capability with its task group.
    pub fn spawn(self) -> SpawnResult<Backend> {
        let client = self.client.clone();
        let task_group = TaskGroup::default();
        let slot_crawler = SlotCrawler::new(client.clone(), self.blocks_per_request.into(), self.finality_tag);
        let slot_crawler_handle = slot_crawler.handle();
        slot_crawler.start(&task_group);
        spawn_head_watcher(
            client,
            slot_crawler_handle.clone(),
            std::time::Duration::from_millis(self.head_poll_interval_ms.get()),
            &task_group,
        );

        Ok((
            Backend {
                slot_crawler: slot_crawler_handle,
                config: self,
                task_group: task_group.clone(),
                lyquid_task_groups: Arc::new(std::sync::Mutex::new(HashMap::new())),
            },
            task_group,
        ))
    }
}

impl Backend {
    /// Return the JSON-RPC client used by this backend.
    pub fn client(&self) -> &ClientHandle {
        &self.config.client
    }
}

#[derive(Clone)]
struct LyquidBackend {
    id: LyquidID,
    cmd_tx: mpsc::Sender<LyquidBackendCommand>,
}

impl fmt::Debug for LyquidBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(f, "LyquidBackend(id = {})", self.id)
    }
}

struct LyquidBackendConfig {
    id: LyquidID,
    registry: ContractRegistry,
    hosting_base: HostingBaseRegistry,
    slot_crawler: SlotCrawlerHandle,
    submitter: Arc<lyquor_eth::EthSubmitter>,
    seq: super::fco::Sequence,
    contract_map: ContractMap,
}

struct SwitchContract {
    pos: ChainPos,
}

enum LyquidBackendCommand {
    SwitchContract {
        msg: SwitchContract,
        reply: oneshot::Sender<anyhow::Result<()>>,
    },
    SubmitCall {
        msg: crate::SubmitCall,
        reply: oneshot::Sender<anyhow::Result<Vec<u8>>>,
    },
}

struct LyquidBackendWorker {
    id: LyquidID,
    registry: ContractRegistry,
    submitter: Arc<lyquor_eth::EthSubmitter>,
    contract_idx: u32,
    contract_map: ContractMap,
}

impl fmt::Debug for LyquidBackendWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(f, "LyquidBackendWorker(id = {})", self.id)
    }
}

impl LyquidBackend {
    async fn switch_contract(&self, pos: ChainPos) -> anyhow::Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(LyquidBackendCommand::SwitchContract {
                msg: SwitchContract { pos },
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("LyquidBackend {} is unavailable", self.id))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("LyquidBackend {} dropped switch_contract reply", self.id))?
    }

    async fn submit_call(&self, msg: crate::SubmitCall) -> anyhow::Result<Vec<u8>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(LyquidBackendCommand::SubmitCall { msg, reply: reply_tx })
            .await
            .map_err(|_| anyhow::anyhow!("LyquidBackend {} is unavailable", self.id))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("LyquidBackend {} dropped submit_call reply", self.id))?
    }
}

impl Service<crate::SubmitCall> for LyquidBackend {
    type Response = Vec<u8>;
    type Error = anyhow::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        // Capacity is enforced in `call()` via `send().await`. A stronger readiness signal here
        // would require reserving and holding a permit across `poll_ready()` and `call()`.
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, msg: crate::SubmitCall) -> Self::Future {
        let handle = self.clone();
        Box::pin(async move { handle.submit_call(msg).await })
    }
}

impl LyquidBackendWorker {
    #[allow(clippy::too_many_arguments)]
    async fn new(
        id: LyquidID, registry: ContractRegistry, hosting_base: HostingBaseRegistry, slot_crawler: SlotCrawlerHandle,
        submitter: Arc<lyquor_eth::EthSubmitter>, seq: super::fco::Sequence, contract_map: ContractMap,
        handle: LyquidBackend,
    ) -> anyhow::Result<Self> {
        let bn = seq
            .next_block()
            .await
            .map_err(|e| anyhow::anyhow!("Failed to obtain next block information from the sequence: {e:?}"))?;

        let pos = ChainPos::new(if bn > 0 { bn - 1 } else { 0 }, u32::MAX);
        // A fresh host (empty contract map) starts at the Lyquid's hosting
        // base — its first Live deployment — never at index 0: deployments
        // before the base never went Live anywhere (voided/pending), so their
        // contracts' slots must not be fetched or executed. FCO indexes
        // backend slots relative to the first sn it sees, so starting at the
        // handed-over slot number is safe.
        let contract_idx = match contract_map.get_le(pos).await? {
            Some(idx) => idx,
            None => hosting_base.oneshot(GetHostingBase { id }).await?,
        };
        tracing::debug!(lyquid_id = %id, contract_index = contract_idx, "initializing Lyquid sequencing backend");

        tracing::debug!(lyquid_id = %id, "retrieving Lyquid contract address");
        let addr = registry
            .clone()
            .oneshot(GetContract {
                id,
                idx: Some(contract_idx),
            })
            .await?;
        tracing::debug!(lyquid_id = %id, address = %addr, "resolved Lyquid contract address");
        let contract = Contract {
            id,
            addr,
            seq: seq.clone(),
            lyquid: handle,
        };
        slot_crawler.add_contract(contract).await?;

        Ok(Self {
            id,
            registry,
            submitter,
            contract_idx,
            contract_map,
        })
    }

    async fn handle_switch_contract(&mut self, msg: SwitchContract) -> anyhow::Result<()> {
        self.contract_idx += 1;
        self.contract_map
            .append(msg.pos, self.contract_idx)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to persist contract index: {e:?}"))?;
        Ok(())
    }

    #[tracing::instrument(level = "trace", skip(registry, submitter))]
    async fn handle_submit_call(
        registry: ContractRegistry, submitter: Arc<lyquor_eth::EthSubmitter>, msg: crate::SubmitCall,
    ) -> anyhow::Result<Vec<u8>> {
        let crate::SubmitCall { lyquid, params, signed } = msg;

        let hash = if signed {
            let raw_tx = params.input.to_vec().into();
            submitter.submit_sender_call(raw_tx).await?
        } else {
            let contract = registry.oneshot(GetContract { id: lyquid, idx: None }).await?;
            submitter.submit_certified_call(contract, params).await?
        };
        Ok(<[u8; 32]>::from(hash).to_vec())
    }

    async fn run(mut self, mut cmd_rx: mpsc::Receiver<LyquidBackendCommand>, shutdown: CancellationToken) {
        let parallel = self.submitter.pipelined_broadcasts_enabled();
        let submissions = FuturesUnordered::new();
        tokio::pin!(submissions);
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                Some(()) = submissions.next(), if !submissions.is_empty() => {}
                cmd = cmd_rx.recv(), if submissions.len() < LYQUID_BACKEND_CMD_CAPACITY => match cmd {
                    Some(LyquidBackendCommand::SwitchContract { msg, reply }) => {
                        while submissions.next().await.is_some() {}
                        let result = self.handle_switch_contract(msg).await;
                        let should_stop = result.is_err();
                        let _ = reply.send(result);
                        if should_stop {
                            shutdown.cancel();
                            break;
                        }
                    }
                    Some(LyquidBackendCommand::SubmitCall { msg, reply }) => {
                        // Preserve barriers for control calls and externally signed transactions.
                        let overlap = parallel && !msg.signed && msg.params.abi == InputABI::Eth;
                        let registry = self.registry.clone();
                        let submitter = self.submitter.clone();
                        let submit = async move {
                            let _ = reply.send(Self::handle_submit_call(registry, submitter, msg).await);
                        };
                        if overlap {
                            submissions.push(submit);
                        } else {
                            while submissions.next().await.is_some() {}
                            submit.await;
                        }
                    }
                    None => break,
                }
            }
        }
        while submissions.next().await.is_some() {}
    }
}

impl LyquidBackendConfig {
    fn spawn(self, parent_task_group: &TaskGroup) -> SpawnResult<LyquidBackend> {
        let (cmd_tx, cmd_rx) = mpsc::channel(LYQUID_BACKEND_CMD_CAPACITY);
        let task_group = parent_task_group.child();
        let handle = LyquidBackend { id: self.id, cmd_tx };

        let fc = self.seq.flow_control().clone();
        let fc_slot_crawler = self.slot_crawler.clone();
        task_group.spawn_cancellable(|shutdown| async move {
            loop {
                if !fc_slot_crawler.wake() {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break,
                    _ = fc.notified() => {}
                }
            }
        });

        let worker_handle = handle.clone();
        task_group.spawn_cancellable(|shutdown| async move {
            let worker_shutdown = shutdown.clone();
            // Initialization and command handlers can await resolver services after their providers stop.
            // Keep the entire worker lifecycle inside the task group's cancellation boundary.
            let worker_lifecycle = async move {
                match LyquidBackendWorker::new(
                    self.id,
                    self.registry,
                    self.hosting_base,
                    self.slot_crawler,
                    self.submitter,
                    self.seq,
                    self.contract_map,
                    worker_handle,
                )
                .await
                {
                    Ok(worker) => worker.run(cmd_rx, worker_shutdown).await,
                    Err(e) => {
                        tracing::error!(
                            lyquid_id = %self.id,
                            class = %LogClass::CoreRuntime,
                            error = ?e,
                            "failed to initialize Lyquid sequencing backend"
                        );
                        worker_shutdown.cancel();
                    }
                }
            };
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {}
                _ = worker_lifecycle => {}
            }
        });

        Ok((handle, task_group))
    }
}

#[async_trait]
impl super::SequenceBackend for Backend {
    fn fetch_oracle_info(&self) -> lyquor_api::interface::OracleInfoService {
        lyquor_api::interface::OracleInfoService::new(OracleService::new(
            self.config.client.clone(),
            self.config.finality_tag,
        ))
    }

    async fn start_lyquid(
        &mut self, lyquid: &LyquidID, seq: super::fco::Sequence, store: Arc<dyn KVStore>,
    ) -> Result<super::LyquidBackendHandle, anyhow::Error> {
        if self.task_group.shutdown_token().is_cancelled() {
            return Err(anyhow::anyhow!("Ethereum backend is shutting down"));
        }
        {
            let lyquid_task_groups = self
                .lyquid_task_groups
                .lock()
                .map_err(|_| anyhow::anyhow!("LyquidBackend session map lock should not be poisoned"))?;
            if lyquid_task_groups.contains_key(lyquid) {
                return Err(anyhow::anyhow!("LyquidBackend for {lyquid} is already started"));
            }
        }

        let contract_map = (self.config.contract_map_factory)(store, self.config.contract_map_cache_size).await?;

        let (handle, task_group) = LyquidBackendConfig {
            id: *lyquid,
            registry: self.config.registry.clone(),
            hosting_base: self.config.hosting_base.clone(),
            slot_crawler: self.slot_crawler.clone(),
            submitter: self.config.submitter.clone(),
            seq,
            contract_map,
        }
        .spawn(&self.task_group)?;
        let submit = lyquor_api::interface::SubmitService::new(handle);
        // TODO: Avoid inserting into `lyquid_task_groups` until LyquidBackendWorker::new succeeds;
        // init is currently asynchronous and a startup failure can leave a non-functional backend entry.
        let mut lyquid_task_groups = self
            .lyquid_task_groups
            .lock()
            .map_err(|_| anyhow::anyhow!("LyquidBackend session map lock should not be poisoned"))?;
        if lyquid_task_groups.contains_key(lyquid) {
            return Err(anyhow::anyhow!("LyquidBackend for {lyquid} is already started"));
        }
        lyquid_task_groups.insert(*lyquid, task_group);
        Ok(super::LyquidBackendHandle { submit })
    }

    fn stop_lyquid(&mut self, lyquid: &LyquidID) -> Result<(), anyhow::Error> {
        let task_group = self
            .lyquid_task_groups
            .lock()
            .map_err(|_| anyhow::anyhow!("LyquidBackend session map lock should not be poisoned"))?
            .remove(lyquid);
        if let Err(e) = self.slot_crawler.remove_contract(*lyquid) &&
            !self.task_group.shutdown_token().is_cancelled()
        {
            tracing::warn!(
                lyquid_id = %lyquid,
                class = %LogClass::CoreRuntime,
                error = ?e,
                "failed to unregister Lyquid from slot crawler"
            );
        }
        if let Some(task_group) = task_group {
            task_group.shutdown_token().cancel();
        }
        Ok(())
    }
}
