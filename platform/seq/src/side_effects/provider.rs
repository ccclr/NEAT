use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use thiserror::Error;
use tower::{Service, util::BoxCloneSyncService};

use lyquor_primitives::{ChainPos, LyquidID};

use super::prefill::{PrefillAdvanceSubscription, PrefilledAdvanceSnapshot, SideEffectPrefillHandle};
use super::store::{CallEventOutput, InterCallOutputKey};

/// Errors returned by the FCO side-effect provider boundary.
#[derive(Debug, Error)]
pub enum SideEffectProviderError {
    #[error("Provider: {0}")]
    Provider(String),
}

#[derive(Clone)]
enum ProviderMode {
    /// Non-selective-hosting mode.
    ///
    /// FCO executes locally managed lyquids directly and does not ask the side-effect
    /// boundary to prefill inbound calls or resolve unhosted outputs.
    Direct,
    /// Selective-hosting mode backed by the prefill worker.
    ///
    /// The worker supplies durable inbound replay records during advance and resolves
    /// unhosted inter-call outputs lazily by exact side-effect key.
    Prefilled { prefill: SideEffectPrefillHandle },
}

/// Prefilled side-effect snapshot used by FCO advance.
pub(crate) type AdvanceSnapshot = PrefilledAdvanceSnapshot;

/// Exact side-effect output resolution performed as execution back-end I/O.
#[derive(Clone, Copy, Debug)]
pub struct ResolveInterCallOutput {
    pub key: InterCallOutputKey,
}

/// Cloneable side-effect execution endpoint used by FCO's execution boundary.
pub type SideEffectExecutionService = BoxCloneSyncService<ResolveInterCallOutput, Vec<u8>, anyhow::Error>;

#[derive(Clone)]
struct SideEffectExecution {
    provider: SideEffectProviderHandle,
}

/// FCO side-effect boundary.
///
/// - direct mode is inert and lets non-selective-hosting FCO advance directly;
/// - prefilled mode coordinates selective-host inbound replay and lazy output fallback.
#[derive(Clone)]
pub struct SideEffectProviderHandle {
    mode: ProviderMode,
}

impl SideEffectProviderHandle {
    /// Create an inert provider for non-selective-hosting mode.
    pub fn direct() -> Self {
        Self {
            mode: ProviderMode::Direct,
        }
    }

    /// Create a provider backed by a side-effect prefill worker.
    pub fn prefilled(prefill: SideEffectPrefillHandle) -> Self {
        Self {
            mode: ProviderMode::Prefilled { prefill },
        }
    }

    /// Return whether this provider requires selective-hosting prefill.
    pub fn is_selective_hosting(&self) -> bool {
        matches!(self.mode, ProviderMode::Prefilled { .. })
    }

    /// Build the data-plane service used to resolve one unhosted inter-call output.
    pub fn execution_service(&self) -> SideEffectExecutionService {
        SideEffectExecutionService::new(SideEffectExecution { provider: self.clone() })
    }

    /// Subscribe to provider progress notifications, when available.
    pub(crate) fn subscribe_advance(&self) -> Option<PrefillAdvanceSubscription> {
        match &self.mode {
            ProviderMode::Direct => None,
            ProviderMode::Prefilled { prefill } => Some(prefill.subscribe_advance()),
        }
    }

    /// Update the set of hosted Lyquids known to the provider.
    pub async fn update_hosted_set(
        &self, hosted_lyquids: Vec<LyquidID>, until_exclusive: ChainPos,
    ) -> Result<(), SideEffectProviderError> {
        match &self.mode {
            ProviderMode::Direct => Ok(()),
            ProviderMode::Prefilled { prefill } => prefill
                .apply_hosted_set(hosted_lyquids, until_exclusive)
                .await
                .map_err(|e| SideEffectProviderError::Provider(e.to_string())),
        }
    }

    /// Read an inter-call output through the provider fallback path.
    pub async fn read_inter_call_output(
        &self, key: InterCallOutputKey,
    ) -> Result<Option<CallEventOutput>, SideEffectProviderError> {
        match &self.mode {
            ProviderMode::Direct => Err(SideEffectProviderError::Provider(
                "direct mode does not support inter-call output fallback".to_string(),
            )),
            ProviderMode::Prefilled { prefill } => prefill
                .resolve_call_output(key)
                .await
                .map_err(|e| SideEffectProviderError::Provider(e.to_string())),
        }
    }

    /// Prepare side-effect data required for advancing FCO.
    pub(crate) async fn prepare_advance(
        &self, hosted_lyquids: Vec<(LyquidID, ChainPos)>, until_exclusive: ChainPos,
    ) -> Result<AdvanceSnapshot, SideEffectProviderError> {
        match &self.mode {
            ProviderMode::Direct => Ok(AdvanceSnapshot {
                ready_until: until_exclusive,
                inbound_calls: Vec::new(),
            }),
            ProviderMode::Prefilled { prefill } => prefill
                .prepare_advance(hosted_lyquids, until_exclusive)
                .await
                .map_err(|e| SideEffectProviderError::Provider(e.to_string())),
        }
    }
}

impl Service<ResolveInterCallOutput> for SideEffectExecution {
    type Response = Vec<u8>;
    type Error = anyhow::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send + 'static>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: ResolveInterCallOutput) -> Self::Future {
        let provider = self.provider.clone();
        Box::pin(async move {
            match provider.read_inter_call_output(request.key).await {
                Ok(Some(Some(output))) => Ok(output),
                Ok(Some(None)) => Ok(Vec::new()),
                Ok(None) => Err(anyhow::anyhow!(
                    "Inter-call side effect not found for effect_key={:?}.",
                    request.key
                )),
                Err(error) => Err(anyhow::anyhow!("Failed to read side effect: {error}")),
            }
        })
    }
}
