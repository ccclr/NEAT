//! Side-effect persistence and replay support for sequencing backends.
//!
//! The module separates durable side-effect output storage, provider-facing reads, and a prefill
//! worker that catches up inbound inter-calls for selectively hosted Lyquids. The prefill worker
//! does not prefill outputs; output reads for unhosted callees are lazy fallbacks by exact key.

/// Prefill worker that catches up inbound inter-calls for selective hosting.
pub mod prefill;
/// Provider boundary that serves side-effect reads and advance snapshots to FCO.
pub mod provider;
/// Durable side-effect output store and key types.
pub mod store;

pub use prefill::{PrefillInboundBatch, PrefillWorkerConfig, SideEffectPrefillHandle, SideEffectPrefillSource};
pub use provider::{
    ResolveInterCallOutput, SideEffectExecutionService, SideEffectProviderError, SideEffectProviderHandle,
};
pub use store::{
    ArchiveExecutionService, ArchiveInbound, CallEventOutput, EventOutputs, InterCallOutputKey, SideEffectKey,
    SideEffectKind, SideEffectStore, SideEffectStoreError,
};
