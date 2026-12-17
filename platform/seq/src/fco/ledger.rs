//! Inter-call ledger for FCO.
//!
//! Everything FCO must remember about inter-lyquid calls lives here: the deterministic sequence
//! numbers allocated per `(callee, position)`, which durable inbound records were already injected
//! (so replay windows can overlap without double-injection), and the archive bookkeeping that
//! stages hosted inbound calls under their atomic flow until the root commits.
//!
//! This is the seam selective hosting iterates on: an archive node records inbound calls locally,
//! a selectively-hosting node replays them from a provider instead.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use lyquor_primitives::{ChainPos, LyquidID};

use crate::side_effects::{ArchiveExecutionService, SideEffectStore, SideEffectStoreError};
use crate::{CallOrderKey, InboundInterCall};

use super::execution::ArchiveExecution;

/// Sequence, replay-dedup, and archive bookkeeping for inter-lyquid calls.
pub(super) struct InterCallLedger {
    /// Deterministic sequence number for inter-call slots at each `(callee, pos)`.
    seq: HashMap<(LyquidID, ChainPos), u64>,
    /// Durable inbound inter-calls already injected since each lyquid's inbound replay lower bound.
    applied: HashSet<(LyquidID, CallOrderKey)>,
    /// Hosted inbound inter-calls staged in an atomic flow and waiting for root commit.
    pending_archive: HashMap<u64, Vec<InboundInterCall>>,
    /// Local archive writer for hosted inbound inter-calls.
    archive: Option<ArchiveExecutionService>,
}

impl InterCallLedger {
    pub(super) fn new(archive_store: Option<Arc<SideEffectStore>>) -> Self {
        Self {
            seq: HashMap::new(),
            applied: HashSet::new(),
            pending_archive: HashMap::new(),
            archive: archive_store.map(|store| store.archive_service()),
        }
    }

    /// Allocate the next deterministic inter-call sequence number for one `(callee, pos)`.
    ///
    /// This counter is intentionally process-local. It is only safe as long as restart recovery
    /// replays from a durable boundary at or before the start of any slot being replayed, instead
    /// of resuming from the middle of a slot. Today FCO recovery is conservatively block-based.
    ///
    /// TODO: Put VM state commit, side-effect persistence, and FCO progress advancement behind a
    /// single durability boundary.
    pub(super) fn next_seq(&mut self, callee: LyquidID, pos: ChainPos) -> u64 {
        let next = self.seq.entry((callee, pos)).or_insert(0);
        let current = *next;
        *next = next.saturating_add(1);
        current
    }

    /// Keep local allocation past a replayed inbound record's sequence number.
    pub(super) fn observe_inbound_seq(&mut self, callee: LyquidID, pos: ChainPos, seq: u64) {
        let next = self.seq.entry((callee, pos)).or_insert(0);
        *next = std::cmp::max(*next, seq.saturating_add(1));
    }

    /// Whether this inbound record was already injected in the current replay window.
    pub(super) fn is_applied(&self, callee: LyquidID, order_key: CallOrderKey) -> bool {
        self.applied.contains(&(callee, order_key))
    }

    /// Record an inbound record as injected.
    pub(super) fn mark_applied(&mut self, callee: LyquidID, order_key: CallOrderKey) {
        self.applied.insert((callee, order_key));
    }

    /// Drop replay-dedup entries below each lyquid's replay cursor (and for unhosted lyquids).
    pub(super) fn prune_applied(&mut self, replay_from_by_lyquid: &HashMap<LyquidID, ChainPos>) {
        self.applied.retain(|(lyquid, order_key)| {
            replay_from_by_lyquid
                .get(lyquid)
                .is_some_and(|replay_from| order_key.pos >= *replay_from)
        });
    }

    /// Admit one locally-observed outbound call for archiving.
    ///
    /// With an atomic flow the record is staged under the flow and persisted only on root commit
    /// (via [`Self::commit_archive`]); without one, the record and the archive store are handed
    /// back so the caller can append it once the call completes. Returns `None` when this node
    /// does not archive.
    pub(super) fn record_outbound(
        &mut self, flow_id: Option<u64>, inbound: InboundInterCall,
    ) -> Option<ArchiveExecution> {
        let archive = self.archive.as_ref()?;
        match flow_id {
            Some(flow_id) => {
                self.pending_archive.entry(flow_id).or_default().push(inbound);
                None
            }
            None => Some(ArchiveExecution::new(archive.clone(), vec![inbound])),
        }
    }

    /// Persist the staged inbound records of a flow whose root committed.
    pub(super) async fn commit_archive(&mut self, flow_id: u64) -> Result<(), SideEffectStoreError> {
        let Some(records) = self.pending_archive.get(&flow_id).cloned() else {
            return Ok(());
        };
        if !records.is_empty() &&
            let Some(archive) = self.archive.clone()
        {
            ArchiveExecution::new(archive, records).run().await?;
        }
        self.pending_archive.remove(&flow_id);
        Ok(())
    }

    /// Discard the staged inbound records of a flow that aborted or failed.
    pub(super) fn drop_archive(&mut self, flow_id: u64) {
        self.pending_archive.remove(&flow_id);
    }
}
