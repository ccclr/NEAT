//! Backend slot ingestion for FCO.
//!
//! Sequencing backends fill slots per lyquid in arbitrary batches with possible gaps. This module
//! turns those fills into a continuous, position-ordered stream: a per-lyquid window resolves slot
//! number gaps, a fetch frontier tracks each backend's scan progress, and a shared heap orders the
//! contiguous slots by chain position until the worker releases them to the coordinator.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

use lyquor_primitives::{ChainPos, LyquidID};

use super::Error;
use crate::{Slot, SlotNumber};

struct ReadyBackendSlot {
    lyquid: LyquidID,
    inner: Slot,
}

impl PartialEq for ReadyBackendSlot {
    fn eq(&self, other: &Self) -> bool {
        self.inner.pos == other.inner.pos
    }
}

impl Eq for ReadyBackendSlot {}

impl PartialOrd for ReadyBackendSlot {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ReadyBackendSlot {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.inner.pos.cmp(&other.inner.pos)
    }
}

/// Per-lyquid slot window that resolves out-of-order fills into a contiguous stream.
struct LyquidIngest {
    /// Keep the slots partially filled from the backend.
    slots: Vec<Option<Slot>>,
    /// Base SlotNumber for the 0th element in `slots` (ith element's SlotNumber is `base` + i).
    base: Option<SlotNumber>,
    /// The index of the next slot to be released to the shared ready heap.
    front: usize,
    /// The next chain position to consider for sequencing.
    next: ChainPos,
}

impl LyquidIngest {
    /// Fill slots from the backend and return the ones that became contiguous, in order.
    ///
    /// The slots are not guaranteed to be continuous; only the gap-free prefix past `front` is
    /// released. The first slot number ever seen fixes the window base. On error, the slots
    /// already released from this batch are still returned and the failing slot stays in the
    /// window untouched.
    fn fill(&mut self, id: LyquidID, slots: Vec<Slot>, observe_before: Option<ChainPos>) -> WindowFill {
        let mut ready = Vec::new();
        let mut highmark_seen = None;
        for slot in slots {
            if observe_before.is_some_and(|target| slot.pos < target) {
                highmark_seen = std::cmp::max(highmark_seen, Some((slot.pos, slot.sn)));
            }
            let mut base = self.base.unwrap_or(slot.sn);
            let idx = (slot.sn - base) as usize;
            if idx >= self.slots.len() {
                self.slots.resize(idx + 1, None);
            }
            self.slots[idx] = Some(slot);
            self.base = Some(base);

            // Push the submitted frontier over the contiguous prefix.
            while self.front < self.slots.len() {
                let Some(slot) = self.slots[self.front].as_ref() else {
                    break;
                };
                // Advance the lower bound fallibly before consuming the slot, so an overflow
                // leaves the window intact instead of silently dropping an already-consumed slot.
                let next = if slot.pos < self.next {
                    None
                } else {
                    let next = match slot.pos.block_index() {
                        u32::MAX => {
                            let Some(block) = slot.pos.block().checked_add(1) else {
                                return WindowFill {
                                    ready,
                                    highmark_seen,
                                    result: Err(Error::ChainPosOverflow {
                                        lyquid: id,
                                        pos: slot.pos,
                                    }),
                                };
                            };
                            ChainPos::new(block, 0)
                        }
                        index => ChainPos::new(slot.pos.block(), index + 1),
                    };
                    Some(next)
                };
                let slot = self.slots[self.front].take().expect("peeked slot must be present");
                self.front += 1;
                tracing::debug!(
                    lyquid_id = %id,
                    chain_pos = %slot.pos,
                    slot_sequence = slot.sn,
                    call_count = slot.calls.len(),
                    "backend slot ready"
                );
                match next {
                    Some(next) => {
                        // A later slot at the same position will be treated as stale on replay.
                        self.next = next;
                        ready.push(slot);
                    }
                    None => tracing::debug!(
                        lyquid_id = %id,
                        chain_pos = %slot.pos,
                        "dropping stale backend slot"
                    ),
                }
            }

            // Trim the lower half of the cache lazily to avoid frequent vector reallocations.
            let threshold = std::cmp::max(self.slots.len() / 2, 10);
            if threshold < self.front {
                let trimmed = self.front;
                self.slots = self.slots[trimmed..].to_vec();
                base += trimmed as u64;
                self.front = 0;
            }
            self.base = Some(base);
        }
        WindowFill {
            ready,
            highmark_seen,
            result: Ok(()),
        }
    }
}

struct WindowFill {
    ready: Vec<Slot>,
    highmark_seen: Option<(ChainPos, SlotNumber)>,
    result: Result<(), Error>,
}

/// Observable effects of one backend fill.
///
/// Fills can make partial progress before reporting an error, so readiness and the optional
/// bootstrap observation are returned alongside the final result.
pub(super) struct FillOutcome {
    pub(super) ready: usize,
    pub(super) highmark_seen: Option<(ChainPos, SlotNumber)>,
    pub(super) result: Result<(), Error>,
}

/// Backend slot ingestion state for all managed lyquids.
pub(super) struct BackendIngest {
    lyquids: HashMap<LyquidID, LyquidIngest>,
    /// Next block each lyquid's backend should fetch.
    fetch: priority_queue::PriorityQueue<LyquidID, Reverse<u64>>,
    /// Contiguous slots ready for the coordinator, ordered by chain position.
    ready: BinaryHeap<Reverse<ReadyBackendSlot>>,
}

impl BackendIngest {
    pub(super) fn new() -> Self {
        Self {
            lyquids: HashMap::new(),
            fetch: priority_queue::PriorityQueue::new(),
            ready: BinaryHeap::new(),
        }
    }

    /// Start ingesting for a lyquid, scanning and sequencing from `start_block`.
    pub(super) fn add(&mut self, id: LyquidID, start_block: u64) {
        self.lyquids.insert(
            id,
            LyquidIngest {
                slots: Vec::new(),
                base: None,
                front: 0,
                next: ChainPos::new(start_block, 0),
            },
        );
        self.fetch.push(id, Reverse(start_block));
    }

    /// Stop ingesting slots for a Lyquid.
    pub(super) fn remove(&mut self, id: &LyquidID) {
        self.lyquids.remove(id);
        self.fetch.remove(id);
        self.ready.retain(|slot| &slot.0.lyquid != id);
    }

    /// Fill backend slots for a lyquid and return how many became ready for the coordinator.
    ///
    /// Slots released before a mid-batch error still reach the ready heap.
    pub(super) fn fill(&mut self, id: LyquidID, slots: Vec<Slot>, observe_before: Option<ChainPos>) -> FillOutcome {
        let Some(lyquid) = self.lyquids.get_mut(&id) else {
            return FillOutcome {
                ready: 0,
                highmark_seen: None,
                result: Err(Error::LyquidNotManaged),
            };
        };
        let WindowFill {
            ready,
            highmark_seen,
            result,
        } = lyquid.fill(id, slots, observe_before);
        let released = ready.len();
        for inner in ready {
            self.ready.push(Reverse(ReadyBackendSlot { lyquid: id, inner }));
        }
        FillOutcome {
            ready: released,
            highmark_seen,
            result,
        }
    }

    /// Pop all ready slots strictly below `until_exclusive`, in ascending position order.
    pub(super) fn pop_ready_until(&mut self, until_exclusive: ChainPos) -> Vec<(LyquidID, Slot)> {
        let mut slots = Vec::new();
        while let Some(slot) = self.ready.peek() {
            if slot.0.inner.pos >= until_exclusive {
                break;
            }
            let slot = self.ready.pop().expect("peeked heap entry must pop").0;
            slots.push((slot.lyquid, slot.inner));
        }
        slots
    }

    /// Next block the backend should scan from for this lyquid.
    pub(super) fn next_block(&self, id: &LyquidID) -> Option<u64> {
        self.fetch.get(id).map(|entry| entry.1.0)
    }

    /// The lowest fetch frontier across all lyquids.
    pub(super) fn next_to_sync(&self) -> Option<ChainPos> {
        self.fetch.peek().map(|entry| ChainPos::new(entry.1.0, 0))
    }

    /// Whether setting this fetch frontier would move it backwards.
    pub(super) fn frontier_would_move_backwards(&self, id: &LyquidID, block: u64) -> bool {
        self.fetch.get(id).is_some_and(|entry| block < entry.1.0)
    }

    /// Record the backend's fetch progress for a lyquid.
    pub(super) fn set_fetch_frontier(&mut self, id: LyquidID, block: u64) {
        self.fetch.push(id, Reverse(block));
    }
}
