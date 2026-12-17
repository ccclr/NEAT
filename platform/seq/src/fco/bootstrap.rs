//! Bootstrap for lyquids that join behind FCO's progress.
//!
//! When a lyquid starts below FCO's current progress, it first fetches backend history while its
//! slots are buffered. Once the backend reaches the bootstrap target, those slots enter normal
//! ingestion and the lyquid drains every backend and inbound side-effect slot below that target.
//! The safe cut remains pinned until all bootstrapping lyquids have drained their recorded
//! highmarks.

use lyquor_primitives::{ChainPos, LyquidID};

use super::{
    coordinator::{SlotKey, SlotKind},
    ingest::{BackendIngest, FillOutcome},
};
use crate::{Slot, SlotNumber};

/// Catch-up phase of one bootstrapping lyquid.
enum Phase {
    /// Backend history is still being scanned; filled slots must not enter normal ingestion yet.
    FetchingBackend { buffered: Vec<Slot> },
    /// Backend history is complete and every observed pre-target slot must finish executing.
    DrainingSideEffects { highmark: Option<SlotKey> },
}

/// Catch-up state for one lyquid that joined behind FCO's progress.
pub(super) struct Bootstrap {
    target: ChainPos,
    phase: Phase,
}

impl Bootstrap {
    pub(super) fn new(target: ChainPos) -> Self {
        Self {
            target,
            phase: Phase::FetchingBackend { buffered: Vec::new() },
        }
    }

    /// Whether backend history is still being scanned.
    pub(super) fn is_fetching_backend(&self) -> bool {
        matches!(self.phase, Phase::FetchingBackend { .. })
    }

    /// BUffer backend slots while history is being fetched, or ingest them while draining.
    pub(super) fn buffer_slots(
        &mut self, ingest: &mut BackendIngest, id: LyquidID, slots: Vec<Slot>, last_advance: ChainPos,
    ) -> Option<FillOutcome> {
        self.target = std::cmp::max(self.target, last_advance);
        if let Phase::FetchingBackend { buffered } = &mut self.phase {
            buffered.extend(slots);
            return None;
        }

        let outcome = ingest.fill(id, slots, Some(self.target));
        self.update_backend_highmark(outcome.highmark_seen);
        Some(outcome)
    }

    /// Enter side-effect draining and ingest buffered slots once backend catch-up reaches the target.
    pub(super) fn backend_ready(
        &mut self, ingest: &mut BackendIngest, id: LyquidID, next_block: u64, last_advance: ChainPos,
    ) -> Option<FillOutcome> {
        self.target = std::cmp::max(self.target, last_advance);
        if ChainPos::new(next_block, 0) < self.target {
            return None;
        }
        let buffered = match &mut self.phase {
            Phase::FetchingBackend { buffered } => std::mem::take(buffered),
            Phase::DrainingSideEffects { .. } => return None,
        };
        self.phase = Phase::DrainingSideEffects { highmark: None };

        let outcome = ingest.fill(id, buffered, Some(self.target));
        self.update_backend_highmark(outcome.highmark_seen);
        Some(outcome)
    }

    /// Record the highest backend slot observed below the bootstrap target.
    fn update_backend_highmark(&mut self, highmark: Option<(ChainPos, SlotNumber)>) {
        let Some((pos, seq)) = highmark else {
            return;
        };
        self.update_highmark(SlotKey {
            pos,
            kind: SlotKind::Sequenced,
            seq,
        });
    }

    /// Record a replayed inbound inter-call slot as a possible maturity point.
    pub(super) fn update_intercall_highmark(&mut self, pos: ChainPos, seq: SlotNumber) {
        self.update_highmark(SlotKey {
            pos,
            kind: SlotKind::InterCall,
            seq,
        });
    }

    fn update_highmark(&mut self, key: SlotKey) {
        if let Phase::DrainingSideEffects { highmark } = &mut self.phase &&
            highmark.is_none_or(|current| key > current)
        {
            *highmark = Some(key);
        }
    }

    /// Whether the draining lyquid has reached its recorded maturity point.
    pub(super) fn finished(&self, executed: Option<SlotKey>) -> bool {
        let Phase::DrainingSideEffects { highmark } = &self.phase else {
            return false;
        };
        match (highmark, executed) {
            (None, _) => true,
            (Some(highmark), Some(slot)) => slot >= *highmark,
            (Some(_), None) => false,
        }
    }
}
