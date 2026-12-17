#![doc(html_no_source)] // remove it upon open-source

//! Sequencing contracts and backend implementations for Lyquor.
//!
//! Sequencing is the boundary between ordered external events and VM state transitions. This crate
//! defines the backend traits consumed by hosting, execution item shapes, atomic-flow handles, and
//! side-effect persistence used when network functions call other Lyquids. Concrete modules include
//! the Ethereum event crawler and backend in `eth`, the Fate-Constrained Ordering coordinator in `fco`, and
//! side-effect stores and prefill workers for replay and selective hosting flows.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;
use tower::service_fn;
use tower::util::BoxCloneSyncService;

use lyquor_api::interface::{FetchOracleInfo, OnInterCall, OracleInfoService, SubmitCall, SubmitService};
use lyquor_api::{anyhow, call::SeqCall, store::KVStore};
use lyquor_primitives::{Address, ChainPos, LyquidID, hex};

/// Ethereum WebSocket sequencing backend.
pub mod eth;
/// Fate-Constrained Ordering (FCO) worker and coordinator.
pub mod fco;
/// Side-effect persistence, prefill, and fallback support for sequencing.
pub mod side_effects;

/// Slot index in the sequence. For each Lyquid, the slots are continuously indexed starting from 0.
pub type SlotNumber = u64;

/// Next backend contract announced by a sequenced slot when a Lyquid switches its
/// sequencing contract.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub enum NextContractID {
    None,
    Eth(Address),
}

/// Sequenced slot is an ordered batch of calls.
#[derive(Clone, PartialEq, Eq)]
pub struct Slot {
    pub sn: SlotNumber,
    pub pos: ChainPos,
    pub calls: Vec<SeqCall>,
    pub load_image: Option<[u8; 32]>,
    pub switch_contract: NextContractID,
}

impl fmt::Debug for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(
            f,
            "Slot(sn={}, pos={}, calls={:?}, load_image={}, switch_contract={:?})",
            self.sn,
            self.pos,
            self.calls,
            match &self.load_image {
                Some(hash) => hex::encode(hash),
                None => "None".into(),
            },
            self.switch_contract
        )
    }
}

/// Injected inter-lyquid call scheduled as a standalone execution unit.
#[derive(Clone, PartialEq, Eq)]
pub struct InterCallSlot {
    pub sn: SlotNumber,
    pub pos: ChainPos,
    pub call: SeqCall,
}

impl fmt::Debug for InterCallSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(
            f,
            "InterCallSlot(sn={}, pos={}, call={:?})",
            self.sn, self.pos, self.call
        )
    }
}

/// One ordered execution item emitted by a sequencing source or injected inter-call.
#[derive(Clone, PartialEq, Eq)]
pub enum SequenceItem {
    /// Carries a slot payload in the stream.
    Slot(Slot),
    /// Carries one injected inter-lyquid call as a standalone execution item.
    InterCall(InterCallSlot),
}

impl SequenceItem {
    /// Return the chain position associated with this item.
    pub fn pos(&self) -> ChainPos {
        match self {
            Self::Slot(slot) => slot.pos,
            Self::InterCall(slot) => slot.pos,
        }
    }
}

/// Service that executes one sequenced item and reports its commit/staging result.
pub type ExecuteItemService = BoxCloneSyncService<ExecuteItem, Option<ExecuteItemResult>, anyhow::Error>;

/// Terminal outcome for an atomic root-to-intercall flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtomicFlowOutcome {
    Committed,
    Aborted,
    Failed,
}

struct AtomicFlowState {
    outcome: Option<AtomicFlowOutcome>,
    touched_lyquids: HashSet<LyquidID>,
    pending_blues: HashSet<LyquidID>,
}

struct AtomicFlowInner {
    id: u64,
    state_tx: tokio::sync::watch::Sender<AtomicFlowState>,
}

/// Shared control handle for one atomic root-to-intercall execution flow.
///
/// The root lyquid resolves it to a flow outcome, while blue inter-calls use
/// the same handle to wait for that outcome and report when their local
/// staged work is fully finalized.
#[derive(Clone)]
pub struct AtomicFlowHandle {
    inner: Arc<AtomicFlowInner>,
}

impl AtomicFlowHandle {
    /// Create a new atomic flow handle with the supplied stable flow ID.
    pub fn new(id: u64) -> Self {
        let (state_tx, _) = tokio::sync::watch::channel(AtomicFlowState {
            outcome: None,
            touched_lyquids: HashSet::new(),
            pending_blues: HashSet::new(),
        });
        Self {
            inner: Arc::new(AtomicFlowInner { id, state_tx }),
        }
    }

    /// Return this atomic flow ID.
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    /// Resolve the flow as committed if it has not already resolved.
    pub fn commit(&self) {
        self.resolve(AtomicFlowOutcome::Committed);
    }

    /// Resolve the flow as aborted if it has not already resolved.
    pub fn abort(&self) {
        self.resolve(AtomicFlowOutcome::Aborted);
    }

    fn resolve(&self, outcome: AtomicFlowOutcome) {
        self.inner.state_tx.send_if_modified(|state| {
            if state.outcome.is_none() {
                state.outcome = Some(outcome);
                true
            } else {
                false
            }
        });
    }

    /// Mark a Lyquid as participating in blue-side atomic flow work.
    pub fn mark_blue(&self, lyquid: LyquidID) {
        self.inner.state_tx.send_if_modified(|state| {
            let touched_changed = state.touched_lyquids.insert(lyquid);
            let pending_changed = state.pending_blues.insert(lyquid);
            touched_changed || pending_changed
        });
    }

    /// Mark a blue-side Lyquid as fully finalized for this flow.
    pub fn blue_done(&self, lyquid: LyquidID) {
        self.inner
            .state_tx
            .send_if_modified(|state| state.pending_blues.remove(&lyquid));
    }

    /// Resolve the flow as failed and clear the Lyquid from pending blue work.
    pub fn fail(&self, lyquid: LyquidID) {
        self.inner.state_tx.send_if_modified(|state| {
            let pending_changed = state.pending_blues.remove(&lyquid);
            let outcome_changed = state.outcome != Some(AtomicFlowOutcome::Failed);
            if outcome_changed {
                state.outcome = Some(AtomicFlowOutcome::Failed);
            }
            pending_changed || outcome_changed
        });
    }

    /// Wait until the root flow commits, aborts, or fails.
    pub async fn wait_outcome(&self) -> AtomicFlowOutcome {
        let mut state_rx = self.inner.state_tx.subscribe();
        loop {
            let outcome = state_rx.borrow().outcome;
            if let Some(outcome) = outcome {
                return outcome;
            }
            if state_rx.changed().await.is_err() {
                return AtomicFlowOutcome::Aborted;
            }
        }
    }

    /// Wait for the outcome and for all pending blue participants to finish.
    pub async fn wait_all_done(&self) -> AtomicFlowOutcome {
        let mut state_rx = self.inner.state_tx.subscribe();
        loop {
            let outcome = {
                let state = state_rx.borrow();
                if let Some(outcome) = state.outcome {
                    if outcome == AtomicFlowOutcome::Failed || state.pending_blues.is_empty() {
                        Some(outcome)
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if let Some(outcome) = outcome {
                return outcome;
            }
            if state_rx.changed().await.is_err() {
                return AtomicFlowOutcome::Aborted;
            }
        }
    }

    /// Return the current resolved outcome, if any.
    pub(crate) fn outcome(&self) -> Option<AtomicFlowOutcome> {
        self.inner.state_tx.borrow().outcome
    }

    /// Return all Lyquids that participated in this flow.
    pub(crate) fn touched_lyquids(&self) -> Vec<LyquidID> {
        let state = self.inner.state_tx.borrow();
        state.touched_lyquids.iter().copied().collect()
    }
}

impl fmt::Debug for AtomicFlowHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtomicFlowHandle")
            .field("id", &self.id())
            .finish_non_exhaustive()
    }
}

/// Execution request for the VM-side sequencing consumer.
#[derive(Clone, Debug)]
pub struct ExecuteItem {
    /// Lyquid whose execution lane owns this item.
    pub lyquid: LyquidID,
    pub item: SequenceItem,
    pub atomic_flow: Option<AtomicFlowHandle>,
    /// Cause span opened by FCO for this dispatch and re-attached by the consumer.
    pub span: tracing::Span,
}

/// Result returned after executing a sequenced item.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExecuteItemResult {
    Staged(ChainPos),
    Committed(ChainPos),
    /// The consumer cannot execute this item and must leave FCO management.
    Detached,
    FlowFailed,
}

/// Stable order key for a inter-call record.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Hash, Serialize, Deserialize)]
#[serde(crate = "lyquor_primitives::serde")]
pub struct CallOrderKey {
    pub pos: ChainPos,
    pub seq: u64,
}

impl CallOrderKey {
    /// Create a stable order key from chain position and per-position sequence number.
    pub fn new(pos: ChainPos, seq: u64) -> Self {
        Self { pos, seq }
    }
}

/// One inbound inter-call record returned by sequencing backend backfill.
#[derive(Clone, Debug)]
pub struct InboundInterCall {
    pub order_key: CallOrderKey,
    pub call: OnInterCall,
}

impl fmt::Debug for SequenceItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        match self {
            Self::Slot(slot) => write!(f, "<SequenceItem Slot({slot:?})>"),
            Self::InterCall(slot) => write!(f, "<SequenceItem InterCall({slot:?})>"),
        }
    }
}

/// The slot retrieving backend for a totally ordered sequence (i.e. a chain).
#[async_trait]
pub trait SequenceBackend: Send {
    /// Backend-level pull endpoint for oracle epoch/config queries.
    fn fetch_oracle_info(&self) -> OracleInfoService;

    /// Start backend tracking for the given lyquid and return a client handle for call submission.
    async fn start_lyquid(
        &mut self, lyquid: &LyquidID, sequence: fco::Sequence, store: std::sync::Arc<dyn KVStore>,
    ) -> Result<LyquidBackendHandle, anyhow::Error>;

    /// Stop backend tracking for a given lyquid.
    ///
    /// This operation must be idempotent.
    fn stop_lyquid(&mut self, lyquid: &LyquidID) -> Result<(), anyhow::Error>;

    /// Let the backend prune all its persisted data prior to the given block number (exclusive).
    async fn prune(&self, until: u64) {
        let _ = until;
    }
}

/// Submission service handle returned by a per-Lyquid sequence backend.
#[derive(Clone)]
pub struct LyquidBackendHandle {
    pub submit: SubmitService,
}

use std::collections::HashMap;

/// A dummy chain for testing purpose.
pub struct DummyChain {
    lyquids: HashMap<LyquidID, Vec<Slot>>,
    handles: HashMap<LyquidID, tokio::task::JoinHandle<()>>,
    max_pos: ChainPos,
}

impl DummyChain {
    /// Create a dummy chain from static per-Lyquid slots.
    pub fn new(slots: Vec<(LyquidID, Slot)>) -> Self {
        let mut lyquids: HashMap<_, Vec<_>> = HashMap::new();
        let mut max_pos = ChainPos::ZERO;
        for slot in slots {
            max_pos = std::cmp::max(max_pos, slot.1.pos);
            lyquids.entry(slot.0).or_default().push(slot.1);
        }
        Self {
            lyquids,
            max_pos,
            handles: HashMap::new(),
        }
    }
}

impl Drop for DummyChain {
    fn drop(&mut self) {
        for h in self.handles.values() {
            h.abort();
        }
    }
}

#[async_trait]
impl SequenceBackend for DummyChain {
    fn fetch_oracle_info(&self) -> OracleInfoService {
        OracleInfoService::new(service_fn(|_msg: FetchOracleInfo| async move { Ok(None) }))
    }

    async fn start_lyquid(
        &mut self, lyquid: &LyquidID, sequence: fco::Sequence, _: std::sync::Arc<dyn KVStore>,
    ) -> Result<LyquidBackendHandle, anyhow::Error> {
        use anyhow::Context;
        let slots = self
            .lyquids
            .get(lyquid)
            .ok_or_else(|| anyhow::anyhow!("Lyquid not found."))?
            .clone();
        let lyquid_id = *lyquid;
        let next_block = self.max_pos.block() + 1;
        self.handles.insert(
            *lyquid,
            tokio::spawn(async move {
                let ret: Result<_, anyhow::Error> = async move {
                    // Let pending startup commands register all lyquids before this
                    // backend begins emitting sequence updates.
                    tokio::task::yield_now().await;
                    sequence.fill_slots(slots).await.context("Failed to fill slots.")?;
                    sequence
                        .set_next_block(next_block)
                        .await
                        .context("Failed to set next chain position.")?;
                    Ok(())
                }
                .await;
                if let Err(e) = ret {
                    tracing::error!(
                        lyquid_id = %lyquid_id,
                        class = %lyquor_api::log::LogClass::CoreRuntime,
                        error = ?e,
                        "dummy chain worker failed"
                    );
                }
            }),
        );
        let submit = SubmitService::new(service_fn(|_msg: SubmitCall| async move {
            Err(anyhow::anyhow!("DummyChain: submit unsupported"))
        }));
        Ok(LyquidBackendHandle { submit })
    }

    fn stop_lyquid(&mut self, lyquid: &LyquidID) -> Result<(), anyhow::Error> {
        if let Some(handle) = self.handles.remove(lyquid) {
            handle.abort();
        }
        Ok(())
    }
}
