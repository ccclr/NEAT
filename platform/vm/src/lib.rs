#![doc(html_no_source)] // remove it upon open-source

//!
//! <p align="center">
//!     <img src="../figures/overview.svg" width="80%">
//! </p>
//!
//! # Data-Driven Computation
//!
//! The secret sauce for Lyquor is its categorization of on-chain vs. off-chain logic in a
//! **data-driven** manner. Both the state variables and functions defined in a Lyquid are tagged
//! by categories.
//!
//! For the data that requires **network-wide** synchronization among all nodes hosting the same
//! Lyquid, their operations should be driven ultimately by consensus.
//! The [network state](https://docs.lyquor.dev/docs/ldk/state/#-network-state-global-shared) is
//! only modified through the calls streamed from [FCO](https://docs.lyquor.dev/docs/litepaper/fco/).
//! FCO provides a per-Lyquid sequence of calls, which is consistent across all nodes, and
//! ultimately backed by a chain.
//!
//! For the data that do not require network-wide synchronization, local to the node running the
//! instance of Lyquid, local events can drive the execution directly and concurrently. Like
//! network states, the
//! [instance state](https://docs.lyquor.dev/docs/ldk/state/#-instance-state-local-node-specific)
//! is still persisted across the function calls, but may differ from node to node for the same
//! Lyquid. This state is typically driven by messages from [UPC](https://docs.lyquor.dev/docs/litepaper/upc/),
//! network requests from wallets/users, and other kinds of events that are off-chain.
//!
//! # Direct Memory Access Model
//!
//! WASM is a widely adopted bytecode and execution standard thanks to its capability of being
//! Just-In-Time compiled (JIT) and run at native speed.
//! In Web3, like other "VMs" (EVM/Move VM, etc.), the actual performance is limited by the
//! state access [bottleneck](https://docs.lyquor.dev/docs/litepaper/dma/#%EF%B8%8F-the-real-bottleneck-in-state-access).
//! LVM uses a [Direct Memory Access (DMA)](https://docs.lyquor.dev/docs/litepaper/dma/) model that
//! has never been used in the blockchain or cloud industry. It equips each Lyquid WASM code with
//! its own virtual, **non-volatile**, byte-addressable memory, like what an OS offers to its
//! processes.
//!
//! <p align="center">
//!     <img src="../figures/lyte-memory2.svg" width="80%">
//! </p>
//!
//! Through DMA, Lyquid keeps developer's state variables directly in the DMA memory named
//! LyteMemory, which is mapped into the OS memory of the host. This allows JIT-compiled code to
//! run at its **full speed**, without hitting the state access barrier frequently. In the
//! meanwhile, it enjoys flexibility in resource allocation because we only need to materialize
//! pages of the memory on demand when accessed. It also increases data locality without
//! sacrificing ergonomics of programming because all states are defined and preserved right in an
//! in-memory form.
//!
//! Like smart contracts, there is no such concept like "shutdown" because the states are persisted
//! at page level automatically, and functions are driven by events directly.
//!
//! # Lyquid Instance = Functions + LyteMemory
//!
//! For a Lyquid, if a node chooses to run it, it will form a Lyquid instance based on the given
//! image (WASM code). Given the Lyquid image, the Lyquid instance is attached to
//! LyteMemory which has three parts ("segments") of its state during execution:
//!
//! 1. **Volatile** segment: the memory allocated (variables created) during the invocation of a
//!    Lyquid function (method). The call stack and/or any temporary variables that are not
//!    captured in the *variable catalog* in the first half of the `lyquid::lyquid` macro are
//!    volatile and forgotten when the function finishes execution.
//! 2. **Network** segment: the memory allocated at the deployment of the Lyquid, all variables prefixed
//!    by `network` in the variable catalog of Lyquid are allocated in this memory. Any changes
//!    to this part of the memory can only be made through network functions (Lyquid functions
//!    prefixed with `network`). Network memory is *consistent* across all instances for a Lyquid
//!    at a given *version* ([lyquor_primitives::LyquidNumber]), which means all nodes will see the same set of values for
//!    these network variables when call is made for the same Lyquid number.
//! 3. **Instance** segment: the memory allocated at the deployment of the Lyquid, all variables
//!    prefixed by `instance` in the variable catalog of Lyquid are allocated in this memory. Any
//!    changes to this part of the memory can only be made through instance functions (Lyquid
//!    functions prefixed with `instance`). Instance memory is *private* and local for the instance running
//!    on the node. Unlike network memory, different nodes may have different values for the same
//!    instance variable.
//!
//! In LyteMemory, both network and instance memory segments are persisted (non-volatile) across
//! the calls.
//!
//! <p align="center">
//!     <img src="../figures/lyte-memory.svg" width="80%">
//! </p>
//!
//! A good analogy to think about Lyquid's data model is to think of a Lyquid as a "class" in
//! languages like Java, and a Lyquid instance as a distributed object (or "instance") for the same
//! class. Network variables are like class variables (fields) shared among all objects, and also
//! be read and updated, whereas instance variables are member variables that are local for each
//! object of the same class. Similar to Java's case where class variables are changed by class
//! methods, in Lyquor, Lyquid's network variables can only be changed by network functions, and
//! read by instance functions, whereas instance variables can only be accessed by instance
//! functions. Following this analogy, Lyquid's functions (methods) are event-driven, so only chain
//! event can invoke "class methods", whereas other events may invoke "instance methods". The
//! invocation of a network/instance function is called a *Lyte* call. Currently it can be
//! triggered by:
//!
//! - FCO's event: [lyquor_api::call::SeqCall]
//! - Universal Procedure Call (UPC) event: `callee`, `request`, `response`
//! - Other user defined events
//!
//! Because network segment is consistently updated by network function invocation, to precisely
//! identify (and synchronize) its state evolution, the network segment is versioned. Whereas
//! instance segment, because of its customizable nature and to help migrate/share data from
//! version to version, is not versioned.
//!

mod artifact;
/// WASM execution barrel and host-call bridge.
pub mod barrel;
/// Guest ABI traits for 32-bit and 64-bit WASM memory layouts.
pub mod guest;
/// Lyquid instance lifecycle, state commit, and execution orchestration.
pub mod instance;
mod log;
mod mem;
/// VM run scheduling and instance-state flush coordination.
pub mod scheduler;
mod stores;
mod sync;

use std::sync::Arc;

use thiserror::Error;
use wasmtime::Config;

pub use artifact::{ArtifactCache, Error as ArtifactError};
pub use lyquid;
use lyquor_api::parking_lot::{RwLock, RwLockReadGuard, RwLockWriteGuard};
pub use lyquor_primitives::LyquidNumber;
use lyquor_primitives::{Bytes, Deserialize, InputABI, LyquidID, NodeID, Serialize};
pub use lyquor_wasm::{HttpExportInfo, LyquidFunc};
pub use stores::InstanceStores;

/// Host-provided runtime identity available to VM execution.
pub trait RuntimeEnv: Send + Sync + Clone {
    /// Return the Lyquid ID associated with the running instance.
    fn get_lyquid_id(&self) -> LyquidID;
    /// Return the node ID for the host executing this instance.
    fn get_node_id(&self) -> NodeID;
}

/// Errors raised by VM engine construction and instance setup.
#[derive(Debug, Error)]
pub enum Error {
    #[error("Instance: {0}")]
    Instance(#[from] instance::Error),
    #[error("Init: {0}")]
    Init(#[source] wasmtime::Error),
}

/// Shared handle to a Lyquid VM instance.
pub type Instance<E> = Arc<crate::instance::Instance<E>>;

/// Wasmtime feature flags used to compile and run Lyquid modules.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LVMWasmtimeConfig {
    macos_use_mach_port: bool,
    shared_memory: bool,
    wasm_threads: bool,
    epoch_interruption: bool,
    cranelift_nan_canonicalization: bool,
    wasm_relaxed_simd: bool,
}

impl LVMWasmtimeConfig {
    /// Build a Wasmtime configuration from the serialized VM settings.
    pub fn build(&self) -> Config {
        let mut cfg = wasmtime::Config::new();
        cfg.macos_use_mach_ports(self.macos_use_mach_port);
        cfg.shared_memory(self.shared_memory);
        cfg.wasm_threads(self.wasm_threads);
        cfg.epoch_interruption(self.epoch_interruption);
        cfg.cranelift_nan_canonicalization(self.cranelift_nan_canonicalization);
        cfg.wasm_relaxed_simd(self.wasm_relaxed_simd);

        cfg
    }
}

impl Default for LVMWasmtimeConfig {
    fn default() -> Self {
        Self {
            macos_use_mach_port: false,
            shared_memory: true,
            wasm_threads: true,
            epoch_interruption: true,
            cranelift_nan_canonicalization: true,
            wasm_relaxed_simd: false,
        }
    }
}

/// VM-owned execution factory. Hosted-process lifecycle and platform routing live above this layer.
pub struct VmEngine {
    engine: wasmtime::Engine,
    runtime: tokio::runtime::Handle,
}

impl VmEngine {
    /// Create a Wasmtime engine with Lyquor's default VM configuration.
    pub fn new_wasm_engine() -> Result<wasmtime::Engine, wasmtime::Error> {
        let engine_config = LVMWasmtimeConfig::default();
        wasmtime::Engine::new(&engine_config.build())
    }

    /// Create a VM engine; instances built from it spawn scheduled VM runs on the supplied Tokio runtime.
    pub fn new(runtime: tokio::runtime::Handle) -> Result<Self, Error> {
        let engine = Self::new_wasm_engine().map_err(Error::Init)?;
        Ok(Self { engine, runtime })
    }

    /// Start building a Lyquid instance from persistent stores and host environment.
    pub async fn instance_builder<E: RuntimeEnv + 'static>(
        &self, id: LyquidID, stores: InstanceStores, env: E,
    ) -> Result<crate::instance::InstanceBuilder<E>, Error> {
        Ok(crate::instance::Instance::builder(stores, self.engine.clone(), self.runtime.clone(), env, id).await?)
    }
}
