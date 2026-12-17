//! Operational execution preparation and dispatch for FCO.
//!
//! The FCO owner retains sequencing policy, the inter-call ledger, provider advance state,
//! completion policy, and safe-cut updates. This module owns only the mechanics between a
//! coordinator-ready item and backend I/O: per-Lyquid slot queues, running-frontier tracking,
//! local VM execution, exact side-effect output resolution, and archival writes.

use std::cmp::Reverse;
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{self, AtomicUsize},
};

use lyquor_api::interface::OnInterCall;
use lyquor_primitives::{ChainPos, LyquidID};
use thiserror::Error;
use tower::ServiceExt;
use tracing::Instrument as _;

use super::coordinator::{Coordinator, ReadySlot, SlotKey};
use crate::side_effects::{
    ArchiveExecutionService, ArchiveInbound, InterCallOutputKey, ResolveInterCallOutput, SideEffectExecutionService,
    SideEffectProviderHandle, SideEffectStoreError,
};
use crate::{AtomicFlowHandle, ExecuteItem, ExecuteItemResult, ExecuteItemService, SequenceItem};

type InterCallFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, super::coordinator::Error>> + Send + 'static>>;

/// Opaque handle used by the sequencing backend for flow control.
pub struct FlowControl {
    nbuffered: AtomicUsize,
    notify: tokio::sync::Notify,
    high_mark: usize,
    low_mark: usize,
}

impl FlowControl {
    pub(super) fn new(high_mark: usize, low_mark: usize) -> Self {
        Self {
            nbuffered: AtomicUsize::new(0),
            notify: tokio::sync::Notify::new(),
            high_mark,
            low_mark: std::cmp::min(low_mark, high_mark),
        }
    }

    /// Return whether the sequencing buffer is above its high watermark.
    pub fn should_stop_filling(&self) -> bool {
        self.nbuffered.load(atomic::Ordering::Relaxed) > self.high_mark
    }

    /// Wait until buffered work reaches the low watermark.
    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }
}

struct BufferedSlot {
    execution_id: u64,
    slot_key: SlotKey,
    item: SequenceItem,
    atomic_flow: Option<AtomicFlowHandle>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum QueueState {
    Idle,
    Running(u64),
    Suspended(u64),
}

/// Per-Lyquid queue, single-flight gate, and VM execution capability.
pub(super) struct SlotQueue {
    state: QueueState,
    current_atomic_flow: Option<AtomicFlowHandle>,
    open_blue: Option<u64>,
    buffer: VecDeque<BufferedSlot>,
    flow_control: Arc<FlowControl>,
    service: ExecuteItemService,
}

impl SlotQueue {
    pub(super) fn new(flow_control: Arc<FlowControl>, service: ExecuteItemService) -> Self {
        Self {
            state: QueueState::Idle,
            current_atomic_flow: None,
            open_blue: None,
            buffer: VecDeque::new(),
            flow_control,
            service,
        }
    }

    pub(super) fn current_atomic_flow(&self) -> Option<AtomicFlowHandle> {
        self.current_atomic_flow.clone()
    }

    /// Record that the VM completion has arrived.
    pub(super) fn on_completion(&mut self) {
        self.current_atomic_flow = None;
    }

    /// Reopen the queue after successful execution.
    pub(super) fn complete(&mut self) {
        self.state = QueueState::Idle;
    }

    /// Keep the current execution pinned after an internal failure.
    pub(super) fn suspend(&mut self, execution_id: u64) {
        self.state = QueueState::Suspended(execution_id);
    }

    /// Release this Lyquid's blue gate after its root atomic flow resolves.
    pub(super) fn close_atomic_flow(&mut self, atomic_flow_id: u64) {
        if self.open_blue == Some(atomic_flow_id) {
            self.open_blue = None;
        }
    }

    fn next_buffer_index(&self) -> Option<usize> {
        match self.open_blue {
            Some(atomic_flow_id) => self
                .buffer
                .iter()
                .position(|slot| slot.atomic_flow.as_ref().map(AtomicFlowHandle::id) == Some(atomic_flow_id)),
            None => (!self.buffer.is_empty()).then_some(0),
        }
    }

    /// Buffer one coordinator-ready item already tracked by [`ExecutionTracker`].
    pub(super) fn buffer(&mut self, execution_id: u64, ready: ReadySlot, atomic_flow: Option<AtomicFlowHandle>) {
        self.flow_control.nbuffered.fetch_add(1, atomic::Ordering::Relaxed);
        self.buffer.push_back(BufferedSlot {
            execution_id,
            slot_key: ready.key,
            item: ready.item,
            atomic_flow,
        });
    }

    /// Take the next slot execution request permitted by this Lyquid's execution gates.
    pub(super) fn next(&mut self, id: LyquidID) -> Option<SlotExecutionRequest> {
        if self.state != QueueState::Idle {
            return None;
        }
        let next_idx = self.next_buffer_index()?;
        let BufferedSlot {
            execution_id,
            slot_key,
            item,
            atomic_flow,
        } = self.buffer.remove(next_idx)?;

        if self.flow_control.nbuffered.fetch_sub(1, atomic::Ordering::Relaxed) == self.flow_control.low_mark {
            self.flow_control.notify.notify_one();
        }

        self.state = QueueState::Running(execution_id);
        let execute_atomic_flow = atomic_flow.or_else(|| match item {
            SequenceItem::Slot(_) => Some(AtomicFlowHandle::new(execution_id)),
            SequenceItem::InterCall(_) => None,
        });
        if matches!(item, SequenceItem::InterCall(_)) &&
            let Some(handle) = execute_atomic_flow.as_ref()
        {
            self.open_blue = Some(handle.id());
        }
        self.current_atomic_flow = execute_atomic_flow.clone();
        let expected_pos = item.pos();
        let was_root_slot = matches!(item, SequenceItem::Slot(_)) && execute_atomic_flow.is_some();

        Some(SlotExecutionRequest {
            service: self.service.clone(),
            id,
            execution_id,
            slot_key,
            expected_pos,
            was_root_slot,
            atomic_flow: execute_atomic_flow,
            item,
        })
    }

    /// All execution IDs whose running-frontier entries belong to this queue.
    pub(super) fn tracked_execution_ids(&self) -> impl Iterator<Item = u64> + '_ {
        let current_execution = match self.state {
            QueueState::Idle => None,
            QueueState::Running(execution_id) | QueueState::Suspended(execution_id) => Some(execution_id),
        };
        current_execution
            .into_iter()
            .chain(self.buffer.iter().map(|slot| slot.execution_id))
    }
}

/// Global execution identifiers and running frontier for managed Lyquids.
pub(super) struct ExecutionTracker {
    running: priority_queue::PriorityQueue<u64, Reverse<ChainPos>>,
    next_execution_id: u64,
}

impl ExecutionTracker {
    pub(super) fn new() -> Self {
        Self {
            running: priority_queue::PriorityQueue::new(),
            next_execution_id: 0,
        }
    }

    pub(super) fn track(&mut self, pos: ChainPos) -> u64 {
        let execution_id = self.next_execution_id;
        self.next_execution_id = self.next_execution_id.saturating_add(1);
        self.running.push(execution_id, Reverse(pos));
        execution_id
    }

    pub(super) fn finish(&mut self, execution_id: u64) {
        self.running.remove(&execution_id);
    }

    pub(super) fn lowest_running_chainpos(&self) -> Option<ChainPos> {
        self.running.peek().map(|(_, pos)| pos.0)
    }
}

/// A live inter-call together with the routing facts needed to prepare it.
pub(super) struct InterCallRequest {
    pub callee_hosted: bool,
    pub msg: OnInterCall,
    pub inter_call_seq: u64,
    pub atomic_flow: Option<AtomicFlowHandle>,
}

/// Inter-calls either enter a hosted execution lane or resolve from durable side effects.
pub(super) enum InterCallPlan {
    Admitted(InterCallAdmission),
    Resolve(SideEffectExecution),
}

/// Hosted inter-call admission returned without performing VM I/O.
pub(super) struct InterCallAdmission {
    pub callee: LyquidID,
    pub ready: Vec<ReadySlot>,
    pub atomic_flow: Option<AtomicFlowHandle>,
    pub response: InterCallFuture,
}

/// Errors detected while routing or admitting execution work.
#[derive(Debug, Error)]
pub(super) enum PrepareError {
    #[error("Lyquid is not managed")]
    SideEffectUnavailable,
    #[error("failed to admit inter-call: {0}")]
    Coordinator(#[from] super::coordinator::Error),
}

/// Slot and inter-call preparation with the singleton side-effect fallback capability.
pub(super) struct Executor {
    side_effects_available: bool,
    side_effects: SideEffectExecutionService,
}

impl Executor {
    pub(super) fn new(provider: SideEffectProviderHandle) -> Self {
        Self {
            side_effects_available: provider.is_selective_hosting(),
            side_effects: provider.execution_service(),
        }
    }

    /// Select the backend for one slot execution.
    ///
    /// The queue-provided service is the only backend today. Keeping selection here lets future
    /// hosting or reconfiguration state route a slot to a remote executor without changing FCO's
    /// dispatch or completion paths.
    pub(super) fn prepare_slot(&self, request: SlotExecutionRequest) -> SlotExecution {
        SlotExecution { request }
    }

    pub(super) fn prepare_inter_call(
        &self, request: InterCallRequest, coordinator: &mut Coordinator,
    ) -> Result<InterCallPlan, PrepareError> {
        if request.callee_hosted {
            let callee = request.msg.callee;
            let (response, ready) = coordinator.call(request.msg, request.inter_call_seq)?;
            return Ok(InterCallPlan::Admitted(InterCallAdmission {
                callee,
                ready,
                atomic_flow: request.atomic_flow,
                response: Box::pin(response),
            }));
        }

        if !self.side_effects_available {
            return Err(PrepareError::SideEffectUnavailable);
        }

        let key = InterCallOutputKey::new(request.msg.callee, request.msg.pos, request.inter_call_seq);
        Ok(InterCallPlan::Resolve(SideEffectExecution {
            service: self.side_effects.clone(),
            request: ResolveInterCallOutput { key },
        }))
    }
}

/// A queued slot and the currently bound execution service supplied for backend selection.
pub(super) struct SlotExecutionRequest {
    service: ExecuteItemService,
    id: LyquidID,
    execution_id: u64,
    slot_key: SlotKey,
    expected_pos: ChainPos,
    was_root_slot: bool,
    atomic_flow: Option<AtomicFlowHandle>,
    item: SequenceItem,
}

/// One prepared slot execution.
pub(super) struct SlotExecution {
    request: SlotExecutionRequest,
}

pub(super) struct SideEffectExecution {
    service: SideEffectExecutionService,
    request: ResolveInterCallOutput,
}

pub(super) struct ArchiveExecution {
    service: ArchiveExecutionService,
    request: ArchiveInbound,
}

/// Raw slot completion consumed by FCO's existing completion policy.
pub(super) struct SlotCompletion {
    pub id: LyquidID,
    pub execution_id: u64,
    pub slot_key: SlotKey,
    pub expected_pos: ChainPos,
    pub was_root_slot: bool,
    pub execute_atomic_flow: Option<AtomicFlowHandle>,
    pub result: Result<Option<ExecuteItemResult>, anyhow::Error>,
}

impl SlotExecution {
    pub(super) async fn run(self) -> SlotCompletion {
        let request = self.request;
        let span = tracing::info_span!(
            "sequenced_item",
            lyquid_id = %request.id,
            chain_pos = %request.expected_pos,
            execution_id = request.execution_id,
        )
        .or_current();
        let result = request
            .service
            .oneshot(ExecuteItem {
                lyquid: request.id,
                item: request.item,
                atomic_flow: request.atomic_flow.clone(),
                span: span.clone(),
            })
            .instrument(span)
            .await;
        SlotCompletion {
            id: request.id,
            execution_id: request.execution_id,
            slot_key: request.slot_key,
            expected_pos: request.expected_pos,
            was_root_slot: request.was_root_slot,
            execute_atomic_flow: request.atomic_flow,
            result,
        }
    }
}

impl SideEffectExecution {
    pub(super) async fn run(self) -> anyhow::Result<Vec<u8>> {
        self.service.oneshot(self.request).await
    }
}

impl ArchiveExecution {
    pub(super) fn new(service: ArchiveExecutionService, inbound_calls: Vec<crate::InboundInterCall>) -> Self {
        Self {
            service,
            request: ArchiveInbound { inbound_calls },
        }
    }

    pub(super) async fn run(self) -> Result<(), SideEffectStoreError> {
        self.service.oneshot(self.request).await
    }
}
