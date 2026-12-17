use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic;
use std::task::{Context, Poll};

use thiserror::Error;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument as _, instrument};

use super::{Deserialize, InputABI};
use crate::RuntimeEnv;
use crate::artifact::Artifact;
use crate::guest::VmGuest;
use crate::mem::LyteMemory;
use crate::scheduler::{RunOptions, Scheduler};
use lyquid::LyquidError;
use lyquid::mem::{Guest, Slice, Wasm32};
use lyquor_api::call::CallParams;
use lyquor_primitives::StateCategory;
use lyquor_primitives::alloy_primitives;
use parking_lot::Mutex;

const MAX_CACHED_BOTTLES: usize = 32;
type WasmVolatileAlloc<G> = wasmtime::TypedFunc<(<G as Guest>::Usize, <G as Guest>::Usize), <G as Guest>::Usize>;
type WasmVolatileDealloc<G> = wasmtime::TypedFunc<(<G as Guest>::Usize, <G as Guest>::Usize, <G as Guest>::Usize), ()>;

/// Errors raised while constructing or executing a prepared Lyquid module.
#[derive(Debug, Error)]
pub enum Error {
    #[error("Fail to setup/init WASM instance.")]
    InvalidLyquid(#[source] wasmtime::Error),
    #[error("Function does not exist in WASM instance.")]
    FuncNotFound,
    #[error("Lyquid error: {0}.")]
    Lyquid(#[from] lyquid::LyquidError),
    #[error("Execution scheduler: {0}.")]
    Scheduler(#[from] crate::scheduler::Error),
    #[error("Call cancelled.")]
    Cancelled,
}

/// Errors raised while invoking a literal WASM export through the guest-call ABI.
#[derive(Debug, Error)]
pub enum RawExportError {
    #[error(transparent)]
    Vm(#[from] Error),
    #[error("WASM export trapped: {0}")]
    Trap(#[source] wasmtime::Error),
    #[error("WASM export returned an invalid output block")]
    InvalidOutput,
}

/// Opaque handle for an in-flight Lyquid call.
///
/// This currently wraps the underlying execution future and is intended to carry explicit
/// cancellation/drop semantics in a follow-up change.
#[must_use = "CallHandle must be awaited to observe completion"]
pub struct CallHandle<'a, O> {
    inner: Pin<Box<dyn Future<Output = Result<O, Error>> + Send + 'a>>,
    cancellation: CancellationToken,
    completed: bool,
}

impl<'a, O> CallHandle<'a, O> {
    fn new<F>(fut: F) -> Self
    where
        F: Future<Output = Result<O, Error>> + Send + 'a,
    {
        Self {
            inner: Box::pin(fut),
            cancellation: CancellationToken::new(),
            completed: false,
        }
    }

    fn ready(result: Result<O, Error>) -> Self
    where
        O: Send + 'a,
    {
        Self::new(async move { result })
    }

    /// Cancel the call represented by this handle.
    pub fn cancel(&self) {
        self.cancellation.cancel();
    }

    /// Returns a clone of the cancellation token for external tracking/cancellation.
    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancellation.clone()
    }

    /// Returns true if cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
    }
}

impl<O> Drop for CallHandle<'_, O> {
    fn drop(&mut self) {
        if !self.completed {
            self.cancellation.cancel();
        }
    }
}

impl<O> Future for CallHandle<'_, O> {
    type Output = Result<O, Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.as_mut().get_mut();
        if this.cancellation.is_cancelled() {
            this.completed = true;
            // TODO: Make cancellation of suspended guest waits deterministic instead of only
            // short-circuiting the handle: reclaim the bottle, remove abandoned ParkingSpot
            // entries, and arrange cleanup of guest synchronization state (held by
            // Mutex/RwLock/oneshot values).
            return Poll::Ready(Err(Error::Cancelled));
        }
        match this.inner.as_mut().poll(cx) {
            Poll::Ready(output) => {
                this.completed = true;
                Poll::Ready(output)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Bottle is a light-weight wasmtime instance descriptor that is used as a call frame in a series
/// of recursive invocations triggered by nested Lyquor/Lyquid calls. A Barrel caches (pun intended)
/// some Bottles to expedite wasmtime instance creation/setup.
struct Bottle<H: Send + Sync + Clone + 'static, G: VmGuest = Wasm32> {
    instance: wasmtime::Instance,
    store: wasmtime::Store<H>,
    memory: LyteMemory<G>,
    volatile_alloc: WasmVolatileAlloc<G>,
    volatile_dealloc: WasmVolatileDealloc<G>,
    stack_pointer: wasmtime::Global,
    stack_mgr: StackManager<G>,
    stack_base: Option<G::Usize>,
    allow_missing_state_initializer: bool,
}

/// Barrel encapsulates the concept of a running Lyquid instance given a specific execution context
/// ([Barrel::host], which also includes the a version of network state). The given `H` generic
/// type should be clonable in a way that all clones effecitvely represent the same context/state.
///
/// In the implementation, all `Bottle`s (e.g., call frames) in a Barrel share the same `LyteMemory` object.
pub struct Barrel<E: RuntimeEnv + 'static, H: Send + Sync + Clone + 'static, G: VmGuest = Wasm32> {
    env: E,
    host: H,
    cached_bottles: Arc<Mutex<Vec<Bottle<H, G>>>>,
    stack_mgr: StackManager<G>,
    lite_memory: LyteMemory<G>,
    instance_pre: wasmtime::InstancePre<H>,
    allow_missing_state_initializer: bool,
    /// Maps Ethereum function selectors to lyquid method names
    eth_mapper: alloy_primitives::map::SelectorMap<String>,
}

struct StackManager<G: Guest>(Arc<Mutex<StackManagerInner<G>>>);
struct StackManagerInner<G: Guest> {
    avail_bases: Vec<G::Usize>,
    last_allocated: G::Usize,
}

impl<G: Guest> Clone for StackManager<G> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<G: VmGuest> StackManager<G> {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(StackManagerInner {
            avail_bases: vec![],
            last_allocated: G::usize_from_host(lyquid::LYTESTACK_BASE),
        })))
    }

    fn request(&self) -> G::Usize {
        let mut inner = self.0.lock();
        match inner.avail_bases.pop() {
            // try to use recycled stack space
            Some(b) => b,
            None => {
                // NOTE: wasmtime stacks require 64K alignment.
                // NOTE: stack grows downward, so the base pointer is the end of the allocated space.
                let next = G::usize_checked_add(inner.last_allocated, lyquid::WASM_CALLSTACK_LIMIT as usize)
                    .expect("LyteStack base overflow");
                assert!(
                    G::usize_to_host(next) <= lyquid::LYTESTACK_END,
                    "Exhausted LyteStack space: next stack base {next:?} exceeds reserved end {:#x}",
                    lyquid::LYTESTACK_END
                );
                inner.last_allocated = next;
                inner.last_allocated
            }
        }
    }
}

impl<G: Guest> StackManager<G> {
    fn reclaim(&self, base: G::Usize) {
        let avail_bases = &mut self.0.lock().avail_bases;
        avail_bases.push(base);
    }
}

impl<H: Send + Sync + Clone + 'static, G: VmGuest> Drop for Bottle<H, G> {
    fn drop(&mut self) {
        if let Some(base) = self.stack_base.take() {
            self.stack_mgr.reclaim(base);
        }
    }
}

impl<H: Send + Sync + Clone, G: VmGuest> Bottle<H, G> {
    async fn initialize_guest(&mut self) -> Result<(), Error> {
        self.stack_pointer
            .set(
                &mut self.store,
                G::stack_pointer_value(G::usize_from_host(lyquid::WASM_CALLSTACK_LIMIT as usize)),
            )
            .map_err(Error::InvalidLyquid)?;

        let category = self.memory.category().as_runtime() as u32;
        let func = self
            .instance
            .get_typed_func::<u32, u32>(&mut self.store, lyquid::WASM_INIT_FUNC)
            .map_err(Error::InvalidLyquid)?;
        let ret = func
            .call_async(&mut self.store, category)
            .await
            .map_err(Error::InvalidLyquid)?;
        if ret == 0 {
            return Err(Error::InvalidLyquid(wasmtime::Error::msg("Memory init error.")));
        }
        if ret & 0x1 != 0 {
            // Need to also initialize the variable catalog. This only happens once per Lyquid
            // persistent state, and does **not** happen again for other created memory
            // (LyteMemory) objects for the same Lyquid.
            let func = if self.allow_missing_state_initializer {
                let Some(func) = self.instance.get_func(&mut self.store, lyquid::WASM_INIT_VAR_FUNC) else {
                    return Ok(());
                };
                func.typed::<u32, ()>(&self.store).map_err(Error::InvalidLyquid)?
            } else {
                self.instance
                    .get_typed_func::<u32, ()>(&mut self.store, lyquid::WASM_INIT_VAR_FUNC)
                    .map_err(Error::InvalidLyquid)?
            };
            func.call_async(&mut self.store, category)
                .await
                .map_err(Error::InvalidLyquid)?;
        }
        Ok(())
    }

    async fn allocate(&mut self, len: G::Usize, align: G::Usize) -> Result<G::Usize, Error> {
        self.volatile_alloc
            .call_async(&mut self.store, (len, align))
            .await
            .map_err(|e| Error::Lyquid(lyquid::LyquidError::LyquidRuntime(e.to_string())))
    }

    async fn deallocate(&mut self, addr: G::Usize, len: G::Usize, align: G::Usize) -> Result<(), Error> {
        self.volatile_dealloc
            .call_async(&mut self.store, (addr, len, align))
            .await
            .map_err(|e| Error::Lyquid(lyquid::LyquidError::LyquidRuntime(e.to_string())))
    }

    #[inline(always)]
    async fn allocate_usize_aligned(&mut self, len: G::Usize) -> Result<G::Usize, Error> {
        self.allocate(len, G::USIZE_ALIGN_VALUE).await
    }

    async fn allocate_with_data(&mut self, data: &[u8]) -> Result<(G::Usize, G::Usize), Error> {
        let len = G::usize_from_host(data.len());
        let addr = self.allocate_usize_aligned(len).await?;
        unsafe {
            self.memory.slice_by_wasm_addr_mut(addr, len).copy_from_slice(data);
        }
        Ok((addr, len))
    }
}

impl<E, H, G> Barrel<E, H, G>
where
    E: RuntimeEnv + 'static,
    H: Send + Sync + Clone + 'static,
    G: VmGuest,
{
    /// Create a builder for [Barrel].
    pub(crate) fn builder(
        engine: &wasmtime::Engine, artifact: Artifact, lite_memory: LyteMemory<G>, env: E, host: H,
    ) -> Result<BarrelBuilder<E, H, G>, Error> {
        //https://docs.rs/wasmtime/latest/wasmtime/struct.Module.html#method.serialize
        //https://docs.rs/wasmtime/latest/wasmtime/struct.Module.html#method.deserialize
        // unsafe is required as we need to handle image storage in trusted place
        let module = unsafe { wasmtime::Module::deserialize(engine, artifact.module()).map_err(Error::InvalidLyquid)? };

        let mut eth_mapper =
            alloy_primitives::map::SelectorMap::with_hasher(alloy_primitives::map::FbBuildHasher::default());
        for func in artifact.funcs() {
            tracing::trace!(function = ?func, "found Lyquid function");
            if let Some(eth) = &func.eth {
                tracing::trace!(
                    selector = ?eth.selector.to_vec(),
                    method = %func.method,
                    "mapped Ethereum selector"
                );
                eth_mapper.insert(eth.selector.into(), func.method.clone());
            }
        }

        let linker = wasmtime::Linker::new(engine);
        Ok(BarrelBuilder {
            env,
            host,
            linker,
            module,
            lite_memory,
            eth_mapper,
            trap_unknown_imports: false,
            allow_missing_state_initializer: false,
        })
    }
}

impl<E, H, G> Barrel<E, H, G>
where
    E: RuntimeEnv + 'static,
    H: Send + Sync + Clone + 'static,
    G: VmGuest,
{
    async fn request_bottle(&self) -> Result<Bottle<H, G>, Error> {
        crate::scheduler::vote_stage("bottle_requested");
        let cached = self.cached_bottles.lock().pop();
        crate::scheduler::vote_stage(if cached.is_some() { "bottle_hit" } else { "bottle_miss" });
        let mut b = match cached {
            None => {
                tracing::trace!("creating uncached VM bottle");
                // there is no existing bottle for use, let's create a new bottle
                let mut store = wasmtime::Store::new(self.instance_pre.module().engine(), self.host.clone());
                self.configure_epoch_default(&mut store);

                let instance = self
                    .instance_pre
                    .instantiate_async(&mut store)
                    .await
                    .map_err(Error::InvalidLyquid)?;

                let volatile_alloc = instance
                    .get_typed_func::<(G::Usize, G::Usize), G::Usize>(&mut store, lyquid::WASM_VOLATILE_ALLOC_FUNC)
                    .map_err(Error::InvalidLyquid)?;
                let volatile_dealloc = instance
                    .get_typed_func::<(G::Usize, G::Usize, G::Usize), ()>(
                        &mut store,
                        lyquid::WASM_VOLATILE_DEALLOC_FUNC,
                    )
                    .map_err(Error::InvalidLyquid)?;
                let stack_pointer =
                    instance
                        .get_global(&mut store, lyquid::WASM_STACK_POINTER)
                        .ok_or(Error::InvalidLyquid(wasmtime::Error::msg(
                            "Stack pointer not exported.",
                        )))?;

                Bottle {
                    instance,
                    store,
                    memory: self.lite_memory.clone(),
                    volatile_alloc,
                    volatile_dealloc,
                    stack_pointer,
                    stack_mgr: self.stack_mgr.clone(),
                    stack_base: None,
                    allow_missing_state_initializer: self.allow_missing_state_initializer,
                }
            }
            Some(b) => b,
        };

        // Re-apply the default epoch policy for cached stores.
        self.configure_epoch_default(&mut b.store);

        let sp = self.stack_mgr.request();
        b.stack_pointer
            .set(&mut b.store, G::stack_pointer_value(sp))
            .map_err(Error::InvalidLyquid)?;
        b.stack_base = Some(sp);
        crate::scheduler::vote_stage("bottle_ready");
        Ok(b)
    }

    async fn reclaim_bottle(&self, mut b: Bottle<H, G>) -> Result<(), Error> {
        tracing::trace!(stack_base = ?b.stack_base, "reclaiming VM bottle");
        if let Some(base) = b.stack_base.take() {
            self.stack_mgr.reclaim(base);
        }
        let mut cb = self.cached_bottles.lock();
        if cb.len() < MAX_CACHED_BOTTLES {
            tracing::trace!(
                cached_bottles = cb.len() + 1,
                max_cached_bottles = MAX_CACHED_BOTTLES,
                "cached empty VM bottle"
            );
            cb.push(b);
        }
        // otherwise Bottle is thrown away, and wasmtime Store/Instance will be freed.
        Ok(())
    }

    /// Reset and reinitialize the network and instance state.
    pub async fn nuke_state(&self) -> Result<(), Error> {
        let mut b = self.request_bottle().await?;
        let nuke_result = async {
            let func = b
                .instance
                .get_typed_func::<(), ()>(&mut b.store, lyquid::WASM_NUKE_STATE_FUNC)
                .map_err(Error::InvalidLyquid)?;
            func.call_async(&mut b.store, ()).await.map_err(Error::InvalidLyquid)?;
            b.initialize_guest().await?;
            Ok::<(), Error>(())
        }
        .await;
        self.reclaim_bottle(b).await?;
        nuke_result
    }

    /// Access the underlying LyteMemory for this Barrel (all Bottles use the same LyteMemory).
    pub fn memory(&self) -> &LyteMemory<G> {
        &self.lite_memory
    }

    /// Invoke a literal WASM export through the guest-call ABI and return its encoded output.
    pub async fn call_raw_export(
        self: &Arc<Self>, export: &str, input: &[u8], abi: InputABI,
    ) -> Result<Vec<u8>, RawExportError> {
        let abi = match abi {
            InputABI::Eth => lyquid::ABI_ETH,
            InputABI::Lyquor => lyquid::ABI_LYQUOR,
        };
        let mut bottle = self.request_bottle().await?;
        let call_result = async {
            let func = bottle
                .instance
                .get_typed_func::<(G::Usize, G::Usize, u32), G::Usize>(&mut bottle.store, export)
                .map_err(|_| Error::FuncNotFound)?;
            let input = bottle.allocate_with_data(input).await?;
            let output_block_addr = func
                .call_async(&mut bottle.store, (input.0, input.1, abi))
                .await
                .map_err(RawExportError::Trap)?;
            if output_block_addr == G::USIZE_ZERO {
                return Err(RawExportError::InvalidOutput);
            }

            let output_block = G::read_slice(
                bottle
                    .memory
                    .slice_by_wasm_addr(output_block_addr, G::usize_from_host(Slice::<G>::size())),
            );
            let output = bottle
                .memory
                .slice_by_wasm_addr(output_block.base, output_block.len)
                .to_vec();
            bottle
                .deallocate(
                    output_block_addr,
                    G::usize_from_host(Slice::<G>::size() + G::usize_to_host(output_block.len)),
                    G::usize_from_host(Slice::<G>::align()),
                )
                .await?;
            Ok(output)
        }
        .await;

        let reclaim_result = self.reclaim_bottle(bottle).await;
        match call_result {
            Ok(output) => {
                reclaim_result.map_err(RawExportError::Vm)?;
                Ok(output)
            }
            Err(error) => Err(error),
        }
    }

    #[inline]
    fn configure_epoch_default(&self, store: &mut wasmtime::Store<H>) {
        // Keep interruption instrumentation active without introducing behavior changes yet.
        // A follow-up PR can swap this policy to deadline/cancellation-specific handling.
        store.epoch_deadline_callback(move |_ctx| Ok(wasmtime::UpdateDeadline::Continue(1)));
        store.set_epoch_deadline(1);
    }

    /// Call the given Lyquid function with raw input and customized output decoder.
    fn call<O, F>(
        self: Arc<Self>, group: String, method: String, wasm_method: String, input: Vec<u8>, output_decoder: F,
        abi: InputABI,
    ) -> CallHandle<'static, O>
    where
        O: Send + 'static,
        F: FnOnce(&[u8]) -> Result<O, Error> + Send + 'static,
    {
        let abi = match abi {
            InputABI::Eth => lyquid::ABI_ETH,
            InputABI::Lyquor => lyquid::ABI_LYQUOR,
        };

        CallHandle::new(async move {
            let span = tracing::debug_span!("guest_call", group = %group, method = %method).or_current();
            async move {
                let mut b = self.request_bottle().await?;
                tracing::debug!(input_bytes = input.len(), "calling Lyquid function");
                let func_result = b
                    .instance
                    .get_typed_func::<(G::Usize, G::Usize, u32), G::Usize>(&mut b.store, wasm_method.as_str())
                    .map_err(|_| Error::FuncNotFound);

                let call_result = match func_result {
                    Ok(func) => {
                        let input = b.allocate_with_data(input.as_slice()).await?;
                        crate::scheduler::vote_stage("guest_enter");
                        let output_block_addr = func
                            .call_async(&mut b.store, (input.0, input.1, abi))
                            .await
                            .map_err(|e| Error::Lyquid(lyquid::LyquidError::LyquidRuntime(e.to_string())))?;
                        if output_block_addr == G::USIZE_ZERO {
                            return Err(Error::Lyquid(lyquid::LyquidError::LyquidRuntime(
                                "host output block was not allocated".to_string(),
                            )));
                        }
                        let output_block = G::read_slice(
                            b.memory
                                .slice_by_wasm_addr(output_block_addr, G::usize_from_host(Slice::<G>::size())),
                        );
                        let processed =
                            output_decoder(b.memory.slice_by_wasm_addr(output_block.base, output_block.len));
                        // deallocate wasm-allocated output block
                        b.deallocate(
                            output_block_addr,
                            G::usize_from_host(Slice::<G>::size() + G::usize_to_host(output_block.len)),
                            G::usize_from_host(Slice::<G>::align()),
                        )
                        .await?;
                        processed
                    }
                    Err(err) => Err(err),
                };
                self.reclaim_bottle(b).await?;
                call_result
            }
            .instrument(span)
            .await
        })
    }

    #[inline(always)]
    fn call_func_by_params<O, F>(
        self: &Arc<Self>, params: CallParams, decoder: F, sch: Option<(RunOptions, &Scheduler)>,
    ) -> CallHandle<'static, O>
    where
        O: Send + 'static,
        F: FnOnce(&[u8]) -> Result<O, Error> + Send + 'static,
    {
        let CallParams {
            origin, caller, input, ..
        } = params;
        let lyquid_id = self.env.get_lyquid_id();
        let (node_id, prefix) = match self.lite_memory.category() {
            StateCategory::Network => (None, lyquid::WASM_NETWORK_METHOD_PREFIX),
            StateCategory::Instance => (Some(self.env.get_node_id()), lyquid::WASM_INSTANCE_METHOD_PREFIX),
        };
        let call = self.clone().call(
            params.group.clone(),
            params.method.clone(),
            lyquor_primitives::encode_method_name(prefix, &params.group, &params.method),
            lyquor_primitives::encode_object(&lyquid::CallContext {
                origin,
                caller,
                input,
                lyquid_id,
                node_id,
            }),
            decoder,
            params.abi,
        );
        match sch {
            None => call,
            Some((options, scheduler)) => {
                let scheduler = scheduler.clone();
                CallHandle::new(async move { scheduler.submit_run(options, call).await? })
            }
        }
    }

    /// Prepare a call by encoded input and output.
    #[inline(always)]
    pub fn call_func_encoded(
        self: &Arc<Self>, params: CallParams, sch: Option<(RunOptions, &Scheduler)>,
    ) -> CallHandle<'static, Vec<u8>> {
        // FIXME: optimize the serialization
        match params.abi {
            InputABI::Lyquor => self.call_func_by_params(params, |raw: &[u8]| Ok(raw.to_vec()), sch),
            InputABI::Eth => {
                if params.input.len() < 4 {
                    return CallHandle::ready(Err(Error::Lyquid(lyquid::LyquidError::LyquorInput)));
                }
                let Some(method) = self.eth_mapper.get(&params.input[..4]).cloned() else {
                    return CallHandle::ready(Err(Error::FuncNotFound));
                };
                self.call_func_by_params(
                    CallParams {
                        origin: params.origin,
                        caller: params.caller,
                        group: params.group,
                        method,
                        input: params.input.slice(4..), // trim the Eth function selector part from the input
                        abi: params.abi,
                    },
                    |raw| {
                        Ok(lyquor_primitives::decode_object::<Result<Vec<u8>, LyquidError>>(raw)
                            .ok_or(Error::Lyquid(lyquid::LyquidError::LyquidOutput))??)
                    },
                    sch,
                )
            }
        }
    }

    /// Prepare a call with typed input and output.
    #[inline(always)]
    pub fn call_func_decoded<O: for<'de> Deserialize<'de> + Send + 'static>(
        self: &Arc<Self>, params: CallParams, sch: Option<(RunOptions, &Scheduler)>,
    ) -> CallHandle<'static, O> {
        self.call_func_by_params(
            params,
            |raw| {
                Ok(lyquor_primitives::decode_object::<Result<O, LyquidError>>(raw)
                    .ok_or(Error::Lyquid(lyquid::LyquidError::LyquidOutput))??)
            },
            sch,
        )
    }

    /// Return the host context bound to this prepared module instance.
    pub fn host(&self) -> &H {
        &self.host
    }
}

/// The call context accessible by the host API implementation. See [BarrelBuilder::host_api].
pub struct HostCall<'a, H: 'static, G: VmGuest = Wasm32> {
    input_addr: G::Usize,
    input_len: G::Usize,
    caller: wasmtime::Caller<'a, H>,
    memory: LyteMemory<G>,
}

impl<H, G> HostCall<'_, H, G>
where
    G: VmGuest,
{
    /// Access the host context.
    pub fn host(&self) -> &H {
        self.caller.data()
    }

    /// Access the raw input given to the invocation of this host API function.
    pub fn input_bytes(&self) -> &[u8] {
        self.memory.slice_by_wasm_addr(self.input_addr, self.input_len)
    }
}

/// Builds a Barrel object with the given configurations.
pub(crate) struct BarrelBuilder<E: RuntimeEnv + 'static, H: Send + Sync + Clone, G: VmGuest = Wasm32> {
    env: E,
    host: H,
    linker: wasmtime::Linker<H>,
    module: wasmtime::Module,
    lite_memory: LyteMemory<G>,
    eth_mapper: alloy_primitives::map::SelectorMap<String>,
    trap_unknown_imports: bool,
    allow_missing_state_initializer: bool,
}

/// Boxed future returned by registered VM host API callbacks.
///
/// Adapted from <https://docs.rs/futures/latest/futures/future/type.BoxFuture.html>.
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>;

impl<E, H, G> BarrelBuilder<E, H, G>
where
    E: RuntimeEnv + 'static,
    H: Send + Sync + Clone + 'static,
    G: VmGuest,
{
    pub(crate) fn trap_unknown_imports(mut self) -> Self {
        self.trap_unknown_imports = true;
        self
    }

    pub(crate) fn allow_missing_state_initializer(mut self) -> Self {
        self.allow_missing_state_initializer = true;
        self
    }

    /// Finish linker setup, initialize the guest, and create a reusable prepared Lyquid module.
    pub(crate) async fn build(mut self) -> Result<Barrel<E, H, G>, Error> {
        let memory = self.lite_memory.clone();
        let parking = self.lite_memory.instance_parking_spot();
        // TODO: Add segment-aware parking routing when volatile/network sync primitives are supported.
        self.linker
            .func_wrap_async(
                "lyquor_api",
                "__wait",
                move |_caller, (ptr, exp, _timeout, offset): (G::Usize, u32, i64, G::Usize)| {
                    let addr = G::usize_wrapping_add(ptr, offset);
                    let memory = memory.clone();
                    let parking = parking.clone();
                    Box::new(async move {
                        let addr_usize = G::usize_to_host(addr);
                        let exp = exp as i32;
                        assert!(
                            addr_usize % std::mem::align_of::<atomic::AtomicI32>() == 0,
                            "Misaligned address"
                        );
                        let data = unsafe { &*(memory.host_ptr_by_wasm_addr(addr) as *const atomic::AtomicI32) };
                        tracing::trace!(
                            pointer = ?ptr,
                            offset = ?offset,
                            memory_address = addr_usize,
                            expected = exp,
                            observed = data.load(atomic::Ordering::SeqCst),
                            "guest atomic wait"
                        );
                        i32::from(!parking.park(addr_usize, data, exp).await)
                    })
                },
            )
            .map_err(Error::InvalidLyquid)?;
        let parking = self.lite_memory.instance_parking_spot();
        self.linker
            .func_wrap_async(
                "lyquor_api",
                "__notify",
                move |_caller, (ptr, n, offset): (G::Usize, u32, G::Usize)| {
                    let addr = G::usize_wrapping_add(ptr, offset);
                    let addr_usize = G::usize_to_host(addr);
                    let woken = parking.unpark(addr_usize, n as usize);
                    tracing::trace!(
                        pointer = ?ptr,
                        offset = ?offset,
                        memory_address = addr_usize,
                        requested_wakes = n,
                        woken,
                        "guest atomic notify"
                    );
                    Box::new(async move { woken as u32 })
                },
            )
            .map_err(Error::InvalidLyquid)?;

        let memory_pages = lyquid::LYTEMEM_SIZE_IN_PAGES as u32;
        let memory_ty = wasmtime::MemoryType::shared(memory_pages, memory_pages);
        let creator = Arc::new(crate::mem::WasmMemoryCreator(self.lite_memory.clone()));
        let shared_memory = wasmtime::SharedMemory::new_with_host_memory(self.module.engine(), memory_ty, creator)
            .map_err(Error::InvalidLyquid)?;
        let bootstrap_store = wasmtime::Store::new(self.module.engine(), self.host.clone());
        self.linker
            .define(&bootstrap_store, "env", "memory", shared_memory)
            .map_err(Error::InvalidLyquid)?;
        if self.trap_unknown_imports {
            self.linker
                .define_unknown_imports_as_traps(&self.module)
                .map_err(Error::InvalidLyquid)?;
        }
        let instance_pre = self
            .linker
            .instantiate_pre(&self.module)
            .map_err(Error::InvalidLyquid)?;

        let barrel = Barrel {
            env: self.env,
            host: self.host,
            cached_bottles: Arc::new(Mutex::new(Vec::new())),
            stack_mgr: StackManager::new(),
            lite_memory: self.lite_memory,
            instance_pre,
            allow_missing_state_initializer: self.allow_missing_state_initializer,
            eth_mapper: self.eth_mapper,
        };
        let mut bottle = barrel.request_bottle().await?;
        let initialize_result = bottle.initialize_guest().await;
        barrel.reclaim_bottle(bottle).await?;
        initialize_result?;
        Ok(barrel)
    }

    /// Register an async host API function under the `lyquor_api` import namespace.
    #[instrument(skip(self, func), level = "trace")]
    pub(crate) fn host_api(mut self, method: &str, func: HostAPIFunc<H, G>) -> Result<Self, Error> {
        let name: std::sync::Arc<str> = method.into();
        let memory = self.lite_memory.clone();
        self.linker
            .func_wrap_async(
                "lyquor_api",
                method,
                move |mut caller, (input_addr, input_len): (G::Usize, G::Usize)| {
                    // input is allocated/deallocated by wasm, and thus the host does not need to care
                    // for it.
                    let func = func.clone();
                    let name = name.clone();
                    let wasm_env = (|| {
                        let memory = memory.clone();
                        let alloc = caller
                            .get_export(lyquid::WASM_VOLATILE_ALLOC_FUNC)?
                            .into_func()?
                            .typed::<(G::Usize, G::Usize), G::Usize>(&mut caller)
                            .ok()?;
                        Some((memory, alloc))
                    })();

                    Box::new(async move {
                        let zero = G::USIZE_ZERO;
                        match wasm_env {
                            Some((memory, alloc)) => {
                                let _ = crate::scheduler::VOTE_PROFILE.try_with(|(id,start)|tracing::info!(%id, api=%name, us=start.elapsed().as_micros() as u64,"vote host enter"));
                                let (output, mut call) = func(HostCall {
                                    caller,
                                    memory: memory.clone(),
                                    input_addr,
                                    input_len,
                                })
                                .await;
                                let _ = crate::scheduler::VOTE_PROFILE.try_with(|(id,start)|tracing::info!(%id, api=%name, us=start.elapsed().as_micros() as u64,"vote host leave"));
                                let output_len = G::usize_from_host(output.len());
                                let output_block_size = G::usize_from_host(Slice::<G>::size() + output.len());
                                let output_block_align = G::usize_from_host(Slice::<G>::align());
                                match alloc
                                    .call_async(&mut call.caller, (output_block_size, output_block_align))
                                    .await
                                    .ok()
                                {
                                    Some(output_block_addr) if output_block_addr != zero => {
                                        let output_addr = if output.is_empty() {
                                            zero
                                        } else {
                                            G::usize_checked_add(output_block_addr, Slice::<G>::size())
                                                .expect("output block payload address overflow")
                                        };
                                        let output_block = Slice::<G> {
                                            base: output_addr,
                                            len: output_len,
                                        };
                                        G::write_slice(output_block, unsafe {
                                            memory.slice_by_wasm_addr_mut(
                                                output_block_addr,
                                                G::usize_from_host(Slice::<G>::size()),
                                            )
                                        });

                                        if !output.is_empty() {
                                            unsafe {
                                                memory
                                                    .slice_by_wasm_addr_mut(output_addr, output_len)
                                                    .copy_from_slice(&output);
                                            }
                                        }

                                        output_block_addr
                                    }
                                    _ => zero,
                                }
                            }
                            None => zero,
                        }
                    })
                },
            )
            .map_err(Error::InvalidLyquid)?;
        Ok(self)
    }
}

/// Async host API callback used by [BarrelBuilder::host_api].
pub type HostAPIFunc<H, G = Wasm32> =
    Arc<dyn for<'a> Fn(HostCall<'a, H, G>) -> BoxFuture<'a, (Vec<u8>, HostCall<'a, H, G>)> + Send + Sync + 'static>;

#[macro_export]
macro_rules! host_api_body {
    ($host: ident, ($($name:ident: $type:ty),*), $body:block) => {{
        let input = lyquor_primitives::decode_by_fields!($host.input_bytes(), $($name: $type),*);
        Box::pin(async move {
            let output = match input {
                #[allow(unused)]
                Some(input) => {
                    $(let $name = input.$name;)*
                    let $host = $host.host();
                    (async $body).await
                },
                None => Err(lyquid::LyquidError::LyquidInput),
            };
            let output_raw = lyquor_primitives::encode_object(&output);
            (output_raw, $host)
        })
    }};
}
