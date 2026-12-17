use std::num::NonZeroUsize;
use std::sync::Arc;

use thiserror::Error;
use tokio::sync::RwLock as AsyncRwLock;
use tracing::instrument;

use super::{Bytes, Deserialize, LyquidNumber, RwLock, RwLockReadGuard, RwLockWriteGuard};
use crate::artifact::{Artifact, ArtifactCache};
use crate::mem::LyteMemoryManager;
use crate::scheduler::{FlushDecision, RunOptions, RunSource, Scheduler};
use crate::{InstanceStores, log::LyquidLog};
use lyquor_api::{anyhow, call::CallParams, call::SeqCall, log::LogClass, store::Key, subkey_builder};
use lyquor_primitives::{B256, ChainPos, LyquidID, LyteLog, StateCategory};
use lyquor_state::{
    PrefixedState, ShadowState, SimpleStateStore, State, StateR, VersionedStateStore,
    simple::SimpleStateStoreError,
    versioned::{ReadableStateAtVersion, VersionedStateStoreError},
};

use super::RuntimeEnv;

subkey_builder!(RootSubkey(
    ([0xff])-image() => Key,
    ([0x00])-instance() => Key,
    ([])-network() => Key,
));

fn subkey() -> &'static RootSubkey {
    static KEY: std::sync::OnceLock<RootSubkey> = std::sync::OnceLock::new();
    KEY.get_or_init(|| RootSubkey::new(Bytes::new().into()))
}

const MAX_CACHED_VERSIONS: usize = 16;
const FLUSH_DEFERRAL_WARN_THRESHOLD: u64 = 10;
const FLUSH_DEFERRAL_WARN_INTERVAL: u64 = 100;

/// Shared network and instance state handles used by VM host APIs.
#[derive(Clone)]
pub(crate) struct LyquidState {
    pub network: Arc<RwLock<PrefixedState<ShadowState>>>,
    pub instance: Arc<RwLock<PrefixedState<ShadowState>>>,
}

impl LyquidState {
    /// Borrow the state view for a network or instance category.
    pub fn with_category(&self, cat: StateCategory) -> RwLockReadGuard<'_, PrefixedState<ShadowState>> {
        match cat {
            StateCategory::Network => self.network.read(),
            StateCategory::Instance => self.instance.read(),
        }
    }

    /// Mutably borrow the state view for a network or instance category.
    pub fn with_category_mut(&self, cat: StateCategory) -> RwLockWriteGuard<'_, PrefixedState<ShadowState>> {
        match cat {
            StateCategory::Network => self.network.write(),
            StateCategory::Instance => self.instance.write(),
        }
    }
}

/// Host context attached to each prepared Lyquid barrel.
#[derive(Clone)]
pub struct Host<E: RuntimeEnv + 'static> {
    pub(crate) state: LyquidState,
    pub version: Arc<AsyncRwLock<LyquidNumber>>,
    // NOTE: The network barrel updates this during sequencing to reflect the current call context.
    pub chain_pos: Arc<AsyncRwLock<ChainPos>>,
    pub log: Option<LyquidLog>,
    pub env: E,
    pub category: StateCategory,
}

/// Errors raised while building, restoring, or mutating a Lyquid VM instance.
#[derive(Debug, Error)]
pub enum Error {
    #[error("Barrel: {0}.")]
    Barrel(#[from] crate::barrel::Error),
    #[error("Version not found: {0}.")]
    VersionNotFound(LyquidNumber),
    #[error("Image not found.")]
    ImageNotFound,
    #[error("Invalid image digest format.")]
    InvalidImageDigest,
    #[error("Failed to get artifact.")]
    Artifact(#[source] crate::artifact::Error),
    #[error("Failed to initialize artifact cache.")]
    ArtifactCache(#[source] crate::artifact::Error),
    #[error("Failed to setup.")]
    Setup(#[source] anyhow::Error),
    #[error("Instance state storage: {0}.")]
    InstanceStore(#[source] SimpleStateStoreError),
    #[error("Network state storage: {0}.")]
    NetworkStore(#[from] VersionedStateStoreError),
    #[error("Execution scheduler: {0}.")]
    Scheduler(#[from] crate::scheduler::Error),
    #[error("Existing batch is not yet commited.")]
    BatchNotCommitted,
    #[error("The batch is not yet started.")]
    BatchNotStarted,
    #[error("Constructor execution: {0}.")]
    ConstructorExecution(#[source] ExecutionError),
}

/// Errors returned by VM execution entry points.
#[derive(Debug, Error)]
pub enum ExecutionError {
    #[error(transparent)]
    Execution(#[from] crate::barrel::Error),
    #[error("Execution scheduler: {0}.")]
    Scheduler(#[from] crate::scheduler::Error),
    #[error("Lyquid is not loaded with any code image.")]
    NoImage,
}

/// Result of committing one sequenced execution batch.
#[derive(Debug, Clone)]
pub struct SequencedCommitResult {
    /// Newly committed Lyquid number.
    pub number: LyquidNumber,
    /// Logs emitted by network functions in the committed batch.
    pub logs: Vec<LyteLog>,
}

/// Source WASM image and digest used to warm the artifact cache.
#[derive(Debug, Clone)]
pub struct ImageSource {
    /// Raw source WASM bytes.
    pub wasm: Bytes,
    /// Expected source WASM digest.
    pub digest: B256,
}

/// Barrel type used by [`Instance`] (for both sequencing and instance-call barrels), with [`Host`]
/// as its host context.
pub type Barrel<E> = crate::barrel::Barrel<E, Host<E>>;

/// Builder for restoring and configuring a Lyquid VM instance.
pub struct InstanceBuilder<E: RuntimeEnv + 'static> {
    instance: Instance<E>,
    image_source: Option<ImageSource>,
}

impl<E: RuntimeEnv + 'static> InstanceBuilder<E> {
    /// Provide a source image that can warm or rebuild VM-owned executable artifacts before restore.
    pub fn with_image_source(mut self, image_source: Option<ImageSource>) -> Self {
        self.image_source = image_source;
        self
    }

    /// Register a host API.
    pub fn host_api(mut self, name: &'static str, func: crate::barrel::HostAPIFunc<Host<E>>) -> Self {
        self.instance.host_apis.push((name, func));
        self
    }

    /// Bind unregistered function imports to stubs that trap when invoked.
    pub fn trap_unknown_imports(mut self) -> Self {
        self.instance.trap_unknown_imports = true;
        self
    }

    /// Permit an image without generated state variables to omit their initializer export.
    pub fn allow_missing_state_initializer(mut self) -> Self {
        self.instance.allow_missing_state_initializer = true;
        self
    }

    /// Finalize building the [Instance] object.
    pub async fn build(self) -> Result<Instance<E>, Error> {
        let Self { instance, image_source } = self;
        if let Some(image_source) = image_source {
            instance.preload_image_source(image_source).await?;
        }
        instance.init_sequenced(&mut *instance.inner.write().await).await?;
        Ok(instance)
    }
}

struct InstanceInner<E: RuntimeEnv + 'static> {
    /// Cached Barrels for different versions.
    cached_versions: lru::LruCache<LyquidNumber, Arc<Barrel<E>>>,
    /// The Barrel of the active sequencing execution and the new version number *after* this
    /// staging batch is committed.
    sequenced: Option<(Arc<Barrel<E>>, LyquidNumber, ChainPos)>,
    /// Last committed version.
    last_committed: LyquidNumber,
    /// Chain position at which `last_committed` is observed.
    last_chain_pos: ChainPos,
    /// Keeps key->digest mapping
    image_digests: PrefixedState<ShadowState>,
}

/// An instance running Lyquor Virtual Machine (LVM) for a Lyquid.
///
/// Each Lyquid corresponds to an instance (it's called "instance" because with LyteMemory, it's
/// like a tiny "VM instance" in cloud computing sense). Because the network state for a Lyquid is
/// *versioned*, a [LyquidNumber] uniquely determines an execution environment for any function
/// call.
///
/// In the implementation, [crate::barrel::Barrel] is the final execution unit that corresponds to
/// a given version. All instance calls will try to grab a Barrel from the cached pool of Barrels,
/// whereas the sequencing part keeps its single, dedicated Barrel for efficient sequencing.
pub struct Instance<E: RuntimeEnv + 'static> {
    /// Shared bookkeeping data for network & instance calls.
    inner: AsyncRwLock<InstanceInner<E>>,
    /// LyteMemory hub that manages the shared part of all LyteMemory objects.
    memory_mgr: LyteMemoryManager,
    /// The instance state shared by all Barrel versions.
    instance: Arc<RwLock<PrefixedState<ShadowState>>>,
    /// Keeps all versions of images.
    log: LyquidLog,
    /// The underlying storage backend for the versioned (network) state.
    versioned_store: Arc<dyn VersionedStateStore<LyquidNumber>>,
    /// The underlying storage backend for the unversioned (instance) state.
    simple_store: Arc<dyn SimpleStateStore>,
    artifact_cache: Arc<ArtifactCache>,
    scheduler: Scheduler,
    engine: wasmtime::Engine,
    env: E,
    host_apis: Vec<(&'static str, crate::barrel::HostAPIFunc<Host<E>>)>,
    trap_unknown_imports: bool,
    allow_missing_state_initializer: bool,
    id: LyquidID,
}

macro_rules! _host_api {
    (($host:ident: Host<$E:tt>; $($name:ident: $type:ty),*) $body:block) => {
        _host_api!(($host: Host<$E>; $($name: $type),*) -> () $body)
    };
    (($host:ident: Host<$E:tt>; $($name:ident: $type:ty),*) -> $rt:ty $body:block) => {{
        type Host<E> = $crate::instance::Host<E>;
        fn f<'a, $E>($host: $crate::barrel::HostCall<'a, Host<$E>>) -> $crate::barrel::BoxFuture<'a, (Vec<u8>, $crate::barrel::HostCall<'a, Host<$E>>)> where $E: RuntimeEnv {
            $crate::host_api_body!($host, ($($name: $type),*), $body)
        }
        std::sync::Arc::new(f) as $crate::barrel::HostAPIFunc<Host<$E>>
    }};
}

/// Register the deterministic host APIs shared by VM tests, benchmarks, and guest tests.
///
/// Callers may add purpose-specific mocks separately.
#[doc(hidden)]
pub fn with_default_host_api_mocks<E: RuntimeEnv + 'static>(builder: InstanceBuilder<E>) -> InstanceBuilder<E> {
    builder
        .host_api(
            "eth_contract",
            _host_api!((host: Host<E>;) -> Option<lyquor_primitives::Address> {
                Ok(None::<lyquor_primitives::Address>)
            }),
        )
        .host_api(
            "sequence_backend_id",
            _host_api!((host: Host<E>;) -> lyquor_primitives::SequenceBackendID {
                let sequence_id: lyquor_primitives::SequenceBackendID = [0_u8; 32].into();
                Ok(sequence_id)
            }),
        )
        .host_api(
            "fetch_oracle_info",
            _host_api!((host: Host<E>;
                _topic: String,
                _target: lyquor_primitives::oracle::OracleTarget,
                _full_config: bool) -> Option<lyquor_primitives::oracle::OracleEpochInfo> {
                Ok(None::<lyquor_primitives::oracle::OracleEpochInfo>)
            }),
        )
        .host_api(
            "get_address_by_ed25519",
            _host_api!((host: Host<E>; _public_key: [u8; 32]) -> Option<lyquor_primitives::Address> {
                Ok(None::<lyquor_primitives::Address>)
            }),
        )
        .host_api(
            "get_ed25519_qxy",
            _host_api!((host: Host<E>; _public_key: [u8; 32]) -> (lyquor_primitives::U256, lyquor_primitives::U256) {
                Ok((lyquor_primitives::U256::ZERO, lyquor_primitives::U256::ZERO))
            }),
        )
        .host_api(
            "get_ed25519_by_address",
            _host_api!((host: Host<E>; _address: lyquor_primitives::Address) -> Option<lyquor_primitives::NodeID> {
                Ok(None::<lyquor_primitives::NodeID>)
            }),
        )
        .host_api(
            "universal_procedural_call",
            _host_api!((host: Host<E>;
                _target: lyquor_primitives::LyquidID,
                _group: Option<String>,
                _method: String,
                _input: Vec<u8>,
                _client_params: Option<lyquor_primitives::Bytes>,
                _timeout_ms: Option<u64>) -> Vec<u8> {
                Ok(Vec::<u8>::new())
            }),
        )
        .host_api(
            "verify",
            _host_api!((host: Host<E>;
                _message: lyquor_primitives::Bytes,
                _cipher: lyquor_primitives::Cipher,
                _signature: lyquor_primitives::Bytes,
                _public_key: lyquor_primitives::Bytes) -> bool {
                Ok(false)
            }),
        )
        .host_api(
            "random_bytes",
            _host_api!((host: Host<E>; length: usize) -> Vec<u8> {
                Ok(vec![0_u8; length])
            }),
        )
}

#[macro_export]
macro_rules! host_api {
    (($env:ident: Host<$E:ty>; $($name:ident: $type:ty),*) $body:block) => {
        $crate::host_api!(($env: Host<$E>; $($name: $type),*) -> () $body)
    };
    (($env:ident: Host<$E:ty>; $($name:ident: $type:ty),*) -> $rt:ty $body:block) => {{
        type Host = $crate::instance::Host<$E>;
        fn f(host: $crate::barrel::HostCall<Host>) -> $crate::barrel::BoxFuture<(Vec<u8>, $crate::barrel::HostCall<Host>)> {
            $crate::host_api_body!(host, ($($name: $type),*), {
                let $env = host;
                (async $body).await
            })
        }
        std::sync::Arc::new(f) as $crate::barrel::HostAPIFunc<Host>
    }};
}

impl<E: RuntimeEnv + 'static> Instance<E> {
    /// Create a builder for [Instance].
    pub async fn builder(
        stores: InstanceStores, engine: wasmtime::Engine, runtime: tokio::runtime::Handle, env: E, id: LyquidID,
    ) -> Result<InstanceBuilder<E>, Error> {
        let InstanceStores {
            versioned: versioned_store,
            simple: simple_store,
            artifact: artifact_store,
        } = stores;
        let state_set = _host_api!((host: Host<E>; cat: StateCategory, key: Vec<u8>, value: Option<Vec<u8>>) {
            // NOTE: "network fn" could still change instance state in Lyquid constructor/init logic.
            if let (StateCategory::Instance, StateCategory::Network)  = (host.category, cat) {
                return Err(lyquid::LyquidError::LyquorRuntime(
                    "instance function cannot set network state".into(),
                ));
            }
            host.state
                .with_category_mut(cat)
                .set(key.into(), value.map(std::convert::Into::into));
            Ok(())
        });

        let state_get = _host_api!((host: Host<E>; cat: StateCategory, key: Vec<u8>) -> Vec<u8> {
            if let (StateCategory::Network, StateCategory::Instance)  = (host.category, cat) {
                return Err(lyquid::LyquidError::LyquorRuntime(
                    "network function cannot get instance state".into(),
                ));
            }
            let get = {
                let state = host.state.with_category(cat);
                state.get(key.into())
            };
            Ok(get.await.map(Vec::from))
        });

        let version = _host_api!((host: Host<E>;) -> LyquidNumber {
            Ok(*host.version.read().await)
        });

        let chain_pos = _host_api!((host: Host<E>;) -> ChainPos {
            Ok(*host.chain_pos.read().await)
        });

        let log_ = _host_api!((host: Host<E>; record: LyteLog) {
            if host.category != StateCategory::Network {
                return Err(lyquid::LyquidError::LyquorRuntime(
                    "`log` only allowed in network functions".to_string(),
                ));
            }

            if let Some(log) = host.log.as_ref() {
                log.add(record);
            }
            Ok(())
        });

        let host_apis = vec![
            ("state_set", state_set),
            ("state_get", state_get),
            ("version", version),
            ("chain_pos", chain_pos),
            ("log", log_),
        ];

        let last_committed = {
            match versioned_store.latest_version_id().await {
                Some(v) => v,
                None => {
                    // if latest_version returns None, the versioned store needs to be
                    // initialized for the first time
                    tracing::trace!(lyquid_id = %id, "initializing fresh versioned store");
                    let zero = LyquidNumber::ZERO;
                    versioned_store
                        .atomic_write(None, &zero, Box::new(std::iter::empty()))
                        .await?;
                    zero
                }
            }
        };

        let artifact_cache = Arc::new(ArtifactCache::new(
            engine.clone(),
            crate::LVMWasmtimeConfig::default(),
            artifact_store,
        ));

        let simple = lyquor_state::StateRWrapper(simple_store.clone());
        // although instance and image states are both backed by the same SimpleStateStore, their prefix
        // is different and thus has no conflict. Upon [commit_sequenced_batch] the ShadowState for both will be
        // checked and all changes will be made through a single `atomic_write`
        let image_digests = PrefixedState::new(ShadowState::new(Arc::new(simple.clone())), subkey().image());
        let instance = Arc::new(RwLock::new(PrefixedState::new(
            ShadowState::new(Arc::new(simple)),
            subkey().instance(),
        )));

        let cached_versions = lru::LruCache::new(
            NonZeroUsize::new(MAX_CACHED_VERSIONS)
                .ok_or(Error::Setup(anyhow::anyhow!("Failed to setup barrel cache.")))?,
        );
        let memory_mgr = LyteMemoryManager::new()
            .map_err(|_| Error::Setup(anyhow::anyhow!("Failed to setup LyteMemory manager.")))?;

        Ok(InstanceBuilder {
            instance: Self {
                inner: AsyncRwLock::new(InstanceInner {
                    cached_versions,
                    sequenced: None,
                    last_committed,
                    last_chain_pos: ChainPos::ZERO,
                    image_digests,
                }),
                versioned_store,
                simple_store,
                artifact_cache,
                instance,
                log: LyquidLog::new(),
                memory_mgr,
                scheduler: Scheduler::new(runtime),
                engine,
                env,
                host_apis,
                trap_unknown_imports: false,
                allow_missing_state_initializer: false,
                id,
            },
            image_source: None,
        })
    }

    #[instrument(skip(self, artifact), level = "trace")]
    async fn new_barrel(
        &self, artifact: Artifact, version: LyquidNumber, chain_pos: ChainPos, category: StateCategory,
    ) -> Result<Arc<Barrel<E>>, Error> {
        let state = LyquidState {
            // Create a copy-on-write ShadowState object on top of a versioned state so we can
            // capture the changes made to the network state.
            network: Arc::new(RwLock::new(PrefixedState::new(
                ShadowState::new(Arc::new(ReadableStateAtVersion::new(
                    self.versioned_store.clone(),
                    version,
                ))),
                subkey().network(),
            ))),
            // Use the same instance ShadowState object for all barrel versions because their
            // LyteMemory is also share-mapped for the instance segment.
            instance: self.instance.clone(),
        };

        let log = match category {
            StateCategory::Network => Some(self.log.clone()),
            _ => None,
        };

        // Each Barrel owns exactly one LyteMemory object (and it may load pages from the given `state`).
        let memory = self
            .memory_mgr
            .new_lytememory(state.clone(), category)
            .map_err(|_| Error::Setup(anyhow::anyhow!("Failed to create LyteMemory.")))?;

        let mut builder = Barrel::builder(
            &self.engine,
            artifact,
            memory,
            self.env.clone(),
            Host {
                state,
                log,
                version: Arc::new(AsyncRwLock::new(version)),
                chain_pos: Arc::new(AsyncRwLock::new(chain_pos)),
                env: self.env.clone(),
                category,
            },
        )?;

        for (name, func) in &self.host_apis {
            builder = builder.host_api(name, func.clone())?;
        }
        if self.trap_unknown_imports {
            builder = builder.trap_unknown_imports();
        }
        if self.allow_missing_state_initializer {
            builder = builder.allow_missing_state_initializer();
        }
        Ok(Arc::new(builder.build().await?))
    }

    async fn init_sequenced(&self, inner: &mut InstanceInner<E>) -> Result<(), Error> {
        inner.sequenced = if inner.last_committed == LyquidNumber::ZERO {
            None
        } else {
            let digest = Self::stored_image_digest(inner, inner.last_committed.image)
                .await?
                .ok_or(Error::ImageNotFound)?;
            let artifact = self.artifact_cache.get(digest).await.map_err(Error::Artifact)?;

            let barrel = self
                .new_barrel(
                    artifact,
                    inner.last_committed,
                    inner.last_chain_pos,
                    StateCategory::Network,
                )
                .await?;
            Some((barrel, inner.last_committed, inner.last_chain_pos))
        };
        Ok(())
    }

    async fn stored_image_digest(inner: &InstanceInner<E>, image: u32) -> Result<Option<B256>, Error> {
        let Some(raw) = inner.image_digests.get(image.to_be_bytes().to_vec().into()).await else {
            return Ok(None);
        };
        if raw.len() != 32 {
            return Err(Error::InvalidImageDigest);
        }
        Ok(Some(B256::from_slice(&raw)))
    }

    /// Load or create an instance-call barrel for a committed Lyquid version.
    #[inline]
    pub async fn get_instance_barrel(&self, version: LyquidNumber) -> Result<Arc<Barrel<E>>, Error> {
        crate::scheduler::vote_stage("version_lock_requested");
        let mut inner = self.inner.write().await;
        crate::scheduler::vote_stage("version_lock_acquired");
        if version > inner.last_committed {
            return Err(Error::VersionNotFound(version));
        }
        Ok(match inner.cached_versions.get(&version) {
            Some(b) => b.clone(),
            None => {
                tracing::trace!(
                    lyquid_id = %self.id,
                    version = %version,
                    "loading WASM binary"
                );
                let digest = Self::stored_image_digest(&inner, version.image)
                    .await?
                    .ok_or(Error::ImageNotFound)?;
                let artifact = self.artifact_cache.get(digest).await.map_err(Error::Artifact)?;

                let (version_state, chain_pos) = if version == inner.last_committed {
                    (inner.last_committed, inner.last_chain_pos)
                } else {
                    (version, ChainPos::ZERO)
                };
                let b = self
                    .new_barrel(artifact, version_state, chain_pos, StateCategory::Instance)
                    .await?;
                inner.cached_versions.push(version_state, b.clone());
                b
            }
        })
    }

    /// Returns a standalone task that will execute instance opearations in an environment where
    /// the network state is sandboxed (any changes made by WASM execution will be discarded after
    /// the run).
    ///
    /// This method is used to implement Lyquid instance function calls by external events other
    /// than the sequencer event. Call this method to obtain the returned future (and release the
    /// lock of the Instance if applicable). Then await the future for the actual call execution
    /// (resolving the returned future does not require any lock/access to the instance).
    #[allow(clippy::async_yields_async)]
    #[instrument(skip(self, params), level = "trace")]
    pub async fn call_instance_func_decoded<O: for<'a> Deserialize<'a> + Send + 'static>(
        &self, version: LyquidNumber, params: CallParams, options: RunOptions,
    ) -> impl std::future::Future<Output = Result<O, Error>> + Send + 'static {
        let scheduler = self.scheduler.clone();
        let barrel = self.get_instance_barrel(version).await;
        async move {
            let call = barrel?.call_func_decoded(params, Some((options, &scheduler)));
            Ok(call.await?)
        }
    }

    /// Similar to [Self::call_instance_func] but without encoding/decoding. This is useful for
    /// handling Ethereum API calls and remote calls (such as UPC) through the network/IPC.
    #[allow(clippy::async_yields_async)]
    #[instrument(skip(self, params), level = "trace")]
    pub async fn call_instance_func(
        &self, version: LyquidNumber, params: CallParams, options: RunOptions,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, Error>> + Send + 'static {
        let scheduler = self.scheduler.clone();
        let barrel = self.get_instance_barrel(version).await;
        async move {
            let call = barrel?.call_func_encoded(params, Some((options, &scheduler)));
            Ok(call.await?)
        }
    }

    /// Persist dirty instance-state pages when no VM run is currently mutating them.
    pub async fn flush_instance_state(&self) -> Result<(), Error> {
        match self.scheduler.request_flush() {
            FlushDecision::StartedNow => {
                // Scan dirty pages in the instance segment.
                let result = async {
                    let (inner, mut state) = self
                        .memory_mgr
                        .flush_instance_state(&self.inner, self.instance.as_ref())
                        .await;
                    let changes = {
                        for (_, b) in &inner.cached_versions {
                            b.memory().reset_instance_write_detection();
                        }
                        if let Some((b, _, _)) = inner.sequenced.as_ref() {
                            b.memory().reset_instance_write_detection();
                        }
                        // Take all changes made to the instance key-value state.
                        state.as_inner_mut().take().into_iter()
                    };
                    self.simple_store
                        .atomic_write(Box::new(changes))
                        .map_err(Error::InstanceStore)?;
                    Ok::<(), Error>(())
                }
                .await;
                self.scheduler.finish_flush();
                result
            }
            FlushDecision::DeferredBusy { inflight_runs } => {
                let deferral_count = self.scheduler.snapshot().flush_deferred;
                if deferral_count == FLUSH_DEFERRAL_WARN_THRESHOLD ||
                    deferral_count > FLUSH_DEFERRAL_WARN_THRESHOLD &&
                        (deferral_count - FLUSH_DEFERRAL_WARN_THRESHOLD)
                            .is_multiple_of(FLUSH_DEFERRAL_WARN_INTERVAL)
                {
                    tracing::warn!(
                        lyquid_id = %self.id,
                        inflight_runs,
                        occurrences = deferral_count,
                        class = %LogClass::CoreRuntime,
                        "instance-state flush repeatedly deferred"
                    );
                }
                Ok(())
            }
            FlushDecision::AlreadyActive => Ok(()),
        }
    }

    async fn begin_sequenced_batch(&self) -> Result<tokio::sync::RwLockWriteGuard<'_, InstanceInner<E>>, Error> {
        let inner = self.inner.write().await;
        if let Some((_, v, _)) = inner.sequenced &&
            v != inner.last_committed
        {
            return Err(Error::BatchNotCommitted);
        }
        Ok(inner)
    }

    /// Start a new batch of sequenced calls which update the current image's network state.
    ///
    /// It is required that the invocation of this function should be paired with either
    /// [Self::commit_sequenced_batch] or [Self::abort_sequenced_batch], otherwise it returns an
    /// error.
    pub async fn new_sequenced_batch(&self) -> Result<(), Error> {
        let mut inner = self.begin_sequenced_batch().await?;

        inner.sequenced = match inner.sequenced.take() {
            Some((barrel, mut v, chain_pos)) => {
                v = LyquidNumber {
                    image: v.image,
                    var: v.var + 1,
                };
                Some((barrel, v, chain_pos))
            }
            None => None,
        };
        Ok(())
    }

    /// Start a new batch for an image update and execute its constructor calls when the executable
    /// changes.
    ///
    /// Callers must pair a successful invocation with either [Self::commit_sequenced_batch] or
    /// [Self::abort_sequenced_batch]. Constructor execution errors are wrapped so hosts can abort
    /// the slot while preparation failures continue to propagate.
    pub async fn new_image_batch(
        &self, image_source: ImageSource, calls: Vec<SeqCall>, pos: ChainPos,
    ) -> Result<Vec<Option<Vec<u8>>>, Error> {
        let ImageSource { wasm, digest } = image_source;
        let mut inner = self.begin_sequenced_batch().await?;

        let execution_changed = inner.last_committed == LyquidNumber::ZERO ||
            Self::stored_image_digest(&inner, inner.last_committed.image)
                .await?
                .ok_or(Error::ImageNotFound)? !=
                digest;

        let next_version = LyquidNumber {
            image: inner.last_committed.image + 1,
            var: 0,
        };

        let artifact = self
            .artifact_cache
            .get_or_build(wasm, digest, false)
            .await
            .map_err(Error::Artifact)?;

        inner.image_digests.set(
            next_version.image.to_be_bytes().to_vec().into(),
            Some(digest.to_vec().into()),
        );

        let barrel = self
            .new_barrel(artifact, inner.last_committed, pos, StateCategory::Network)
            .await?;

        // Drop the instance lock before scheduled image-update execution.
        drop(inner);

        if execution_changed {
            // Nuke the entire network state for the new loaded image.
            // TODO: a better way is to temporarily spawn the old barrel and let the new barrel
            // invoke functions to pass on data for migration, before nuking the state.
            let nuke = self
                .scheduler
                .submit_run(RunOptions::new(RunSource::ImageUpdate), {
                    let barrel = barrel.clone();
                    async move { barrel.nuke_state().await }
                })
                .await?;
            nuke?;

            // Now, since all heaps and variables are reinitialized by nuke_state, record the
            // initialized instance state (because unlike network state, it's not flushed every time
            // upon a commit_sequenced_batch).
            // TODO: ensure this must be done (can't be missed).
            // Instance state must be flushed before swapping the barrel so initialized state is not
            // lost during the restart path.
            self.flush_instance_state().await?;
        }
        let mut inner = self.inner.write().await;
        let old = inner.sequenced.replace((barrel, next_version, pos));
        // Put the Barrel to the cache (its ShadowState state is already cleared by
        // `commit_sequenced_batch`).
        if let Some((barrel, v, _)) = old {
            inner.cached_versions.put(v, barrel);
        }
        drop(inner);

        if !execution_changed {
            return Ok(Vec::new());
        }

        let mut outputs = Vec::with_capacity(calls.len());
        for call in calls {
            outputs.push(
                self.sequence_call(call, pos)
                    .await
                    .map_err(Error::ConstructorExecution)?,
            );
        }
        Ok(outputs)
    }

    /// Commit the current batch of updates induced by sequenced calls.
    ///
    /// Upon failure in writing to storage backend, all changes made by this batch are reverted.
    pub async fn commit_sequenced_batch(&self) -> Result<SequencedCommitResult, Error> {
        let mut inner = self.inner.write().await;
        let inner = &mut *inner;
        let Some((barrel, v, p)) = inner.sequenced.as_mut() else {
            return Err(Error::BatchNotStarted);
        };

        let next_version = *v;
        let next_chain_pos = *p;
        *v = inner.last_committed; // Set to the rewinded version in case this commit fails.
        *p = inner.last_chain_pos;

        if next_version == inner.last_committed {
            return Err(Error::BatchNotStarted);
        }

        // Take out all changes and put the instance in a valid `last_committed` state because
        // KVStore writes can fail.
        let image_changes = inner.image_digests.as_inner_mut().take().into_iter();
        barrel.memory().flush_network_state().await;
        let s = &barrel.host().state;
        let network_changes = {
            let mut network_state = s.network.write();
            network_state.as_inner_mut().take().into_iter()
        };

        // It is impossible for network func to change instance state (trigger API will schedule it
        // like a regular instance call, not directly through this sequencing Barrel). The only
        // exception currently is when the image is updated ("nuke state").

        // Write image (if changed)
        self.simple_store
            .atomic_write(Box::new(image_changes))
            .map_err(Error::InstanceStore)?;
        // Write network state
        let logs = match self
            .versioned_store
            .atomic_write(Some(&inner.last_committed), &next_version, Box::new(network_changes))
            .await
        {
            // This is just an re-execution of the sequenced batch.
            Err(VersionedStateStoreError::VersionExist) | Ok(_) => self.log.commit(),
            Err(e) => return Err(e.into()),
        };

        // All KVStore writes are successful, we need to advance the basis of the ShadowState, and
        // also update the version in Host.
        {
            let mut network_state = s.network.write();
            *network_state = PrefixedState::new(
                ShadowState::new(Arc::new(ReadableStateAtVersion::new(
                    self.versioned_store.clone(),
                    next_version,
                ))),
                subkey().network(),
            );
        }

        {
            let mut version = barrel.host().version.write().await;
            *version = next_version;
        }
        {
            let mut chain_pos = barrel.host().chain_pos.write().await;
            *chain_pos = next_chain_pos;
        }
        inner.last_committed = next_version;
        inner.last_chain_pos = next_chain_pos;
        *v = next_version;
        *p = next_chain_pos;

        // TODO: Make log persistence and network-state advance atomic. Hosting currently persists these
        // returned logs after this VM commit has already advanced `last_committed`.
        tracing::trace!(
            lyquid_id = %self.id,
            version = %next_version,
            chain_pos = %next_chain_pos,
            "sequenced batch committed"
        );
        Ok(SequencedCommitResult {
            number: next_version,
            logs,
        })
    }

    /// Revert all changes since the beginning of this batch (and start a new, empty batch).
    pub async fn abort_sequenced_batch(&self) {
        let mut inner = self.inner.write().await;
        let inner = &mut *inner;
        let Some((barrel, v, p)) = inner.sequenced.as_mut() else {
            return;
        };
        if *v == inner.last_committed {
            return;
        }
        // drop changes made to image
        inner.image_digests.as_inner_mut().take();
        // drop changes made to network state
        barrel.memory().revert_network_state().await;
        barrel.host().state.network.write().as_inner_mut().take();
        // drop changes made to log
        self.log.abort();

        *v = inner.last_committed;
        *p = inner.last_chain_pos;
    }

    /// Append (and execute) a sequenced call to the current batch. If the call updates the image,
    /// the existing batch will be committed and a new batch will be created.
    #[instrument(skip(self), level = "trace")]
    pub async fn sequence_call(&self, call: SeqCall, pos: ChainPos) -> Result<Option<Vec<u8>>, ExecutionError> {
        let barrel = {
            let mut inner = self.inner.write().await;
            match inner.sequenced.as_mut() {
                Some((barrel, _, chain_pos)) => {
                    *chain_pos = pos;
                    barrel.clone()
                }
                None => return Err(ExecutionError::NoImage),
            }
        };
        {
            // Keep host APIs in sync with the currently executing sequenced position.
            // Commit-time state still advances through `inner.last_committed` only.
            let mut host_chain_pos = barrel.host().chain_pos.write().await;
            *host_chain_pos = pos;
        }
        // TODO: we should mark the segment as read-only always for network Barrels (need some
        // features from userspace_pagefault).
        let scheduler = self.scheduler.clone();
        let SeqCall { params, mut inter_call } = call;
        let r = scheduler
            .submit_run(RunOptions::new(RunSource::SequencedCall), async move {
                barrel.call_func_encoded(params, None).await
            })
            .await??;
        inter_call.set_result(r.clone());
        Ok(Some(r))
    }

    /// Obtain the lastest committed [LyquidNumber] (which could be upon startup for re-execution).
    pub async fn latest_number(&self) -> LyquidNumber {
        self.inner.read().await.last_committed
    }

    /// Obtain the max [LyquidNumber] available in the store.
    pub async fn max_number(&self) -> Option<LyquidNumber> {
        self.versioned_store.latest_version_id().await
    }

    /// Reset the in-memory committed version and restore the sequencing barrel for it.
    pub async fn reset_last_committed(&self, v: LyquidNumber, pos: ChainPos) -> Result<(), Error> {
        let mut inner = self.inner.write().await;
        inner.last_committed = v;
        inner.last_chain_pos = pos;
        self.init_sequenced(&mut *inner).await
    }

    /// Compile or load a source image into the artifact cache before it is referenced by state.
    pub async fn preload_image_source(&self, image_source: ImageSource) -> Result<(), Error> {
        self.artifact_cache
            .get_or_build(image_source.wasm, image_source.digest, false)
            .await
            .map_err(Error::Artifact)?;
        Ok(())
    }

    /// Return the source image digest recorded for a Lyquid version, if present.
    pub async fn image_digest(&self, version: LyquidNumber) -> Result<Option<B256>, Error> {
        let inner = self.inner.read().await;
        Self::stored_image_digest(&inner, version.image).await
    }

    /// Return Lyquid function metadata for the image backing the requested version.
    pub async fn funcs(&self, version: LyquidNumber) -> Result<Vec<lyquor_wasm::LyquidFunc>, Error> {
        let inner = self.inner.read().await;
        if version > inner.last_committed {
            return Err(Error::VersionNotFound(version));
        }
        let digest = Self::stored_image_digest(&inner, version.image)
            .await?
            .ok_or(Error::ImageNotFound)?;
        drop(inner);
        let artifact = self.artifact_cache.get(digest).await.map_err(Error::Artifact)?;
        Ok(artifact.funcs().to_vec())
    }

    /// Check if the provided LyquidNumber exists
    pub async fn check_version(&self, number: LyquidNumber) -> bool {
        let inner = self.inner.read().await;
        if number > inner.last_committed {
            return false;
        }
        if inner.cached_versions.contains(&number) {
            return true;
        }
        inner
            .image_digests
            .contains(number.image.to_be_bytes().to_vec().into())
            .await
    }

    /// Return the Lyquid ID served by this instance.
    #[inline(always)]
    pub fn id(&self) -> LyquidID {
        self.id
    }

    /// Return the scheduler that coordinates VM runs and instance-state flushes.
    pub fn scheduler(&self) -> &Scheduler {
        &self.scheduler
    }
}
