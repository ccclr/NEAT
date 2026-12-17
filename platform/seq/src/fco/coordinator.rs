use std::collections::{BTreeMap, HashMap, btree_map};

use thiserror::Error;

use lyquor_api::log::LogClass;
use lyquor_primitives::LyquidID;

use super::OnInterCall;
use crate::{ChainPos, InterCallSlot, SequenceItem, Slot};

/// # Coordination Algorithm
///
/// Coordinator implements the pure coordination algorithm that assumes a complete flow of slots
/// for all participating lyquids.
///
/// **Data Structures**: for each Lyquid $X$
///   - An array of its slots to be sequenced/executed: $slots[X] = [(pos, payload, N)]$. (sorted by pos).
///   - An array of potential caller's order (from X's own perspective): $causal[X] = [(pos, Y, state)]$ (sorted by pos).
///
/// **Main loop**: Scan all slots by their chain positions. For each slot i, it has an initial call of a Lyquid, denoted by $X = Lyquid(i)$:
///
/// - Let $D_X$ contains X's all dependencies (including itself).
/// - Insert $(i, payload, N=|D_X|)$ to $slots[X]$.
/// - For each $Y \in D_X$:
///   - Append $(i, X, 0)$ to $causal[Y]$.
///   - CheckCausal(Y).
/// - Call CheckSlots(X).
///
/// **CheckCausal(X)**:
/// - If the first element of causal[X] is $(pos, Y, 0)$:
///   - Change it to $(pos, Y, 1)$ and decrease $slots[Y]$'s $(pos, payload, N)$ to be $(pos, payload, N - 1)$.
///   - CheckSlots(Y).
///
/// **FinishExec(X, pos)**:
/// - Remove all $(pos, X, 1)$ from all $causal[Y]: \forall Y \in D_X$. CheckCausal(Y) for each Y.
///
/// **Call(X, pos)**:
/// - Create a new "call slot" and insert it to $slots[X]$: $(pos, intercall, 0)$ (by the order of pos).
/// - CheckSlots(X).
///
/// **CheckSlots(X)**:
/// - If the first element of $slots[X]$ is $(pos, payload, 0)$. Remove it. Schedule the payload at $pos$ to lyquid X, so X can run this slot.
///    - During the execution, if X calls any Lyquid Y: Call(Y, pos).
///    - X finishes the execution of a slot, it invokes FinishExec(X, pos).
/// - Repeat 1 until the front element's $N > 0$.

#[derive(Debug, Error)]
pub enum Error {
    #[error("Lyquid is not found.")]
    LyquidNotFound,
    #[error("Inter lyquid call receiver was cancelled.")]
    CallCancelled,
}

/// Kind discriminator for coordinator slot ordering.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub(super) enum SlotKind {
    Sequenced,
    InterCall,
}

/// Stable coordinator key for sequenced and injected slots at one chain position.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub(super) struct SlotKey {
    pub pos: ChainPos,
    pub kind: SlotKind,
    pub seq: u64,
}

impl SlotKey {
    fn sequenced(pos: ChainPos, slot_sn: u64) -> Self {
        Self {
            pos,
            kind: SlotKind::Sequenced,
            seq: slot_sn,
        }
    }

    fn inter_call(pos: ChainPos, inter_call_sn: u64) -> Self {
        Self {
            pos,
            kind: SlotKind::InterCall,
            seq: inter_call_sn,
        }
    }
}

/// Slot that is ready to be submitted to a Lyquid executor.
#[derive(Clone, Debug)]
pub(super) struct ReadySlot {
    pub key: SlotKey,
    pub item: SequenceItem,
}

#[derive(Default)]
struct State {
    slots: BTreeMap<SlotKey, (SequenceItem, usize)>,
    causal: BTreeMap<SlotKey, (LyquidID, u8)>,
}

impl State {
    fn check_slots(&mut self, sequenced: &mut Ready) {
        while let Some(e) = self.slots.first_entry() {
            if e.get().1 > 0 {
                break;
            }
            let (key, (item, _)) = e.remove_entry();
            assert!(key.pos == item.pos());
            // This slot is ready to be sequenced for the lyquid.
            sequenced.push(ReadySlot { key, item });
        }
    }
}

/// Ordered slots ready for one Lyquid executor.
pub type Ready = Vec<ReadySlot>;

/// Coordinate inter-lyquid calls by pacing the generation of injected slots for each lyquid.
pub struct Coordinator {
    lyquids: HashMap<LyquidID, State>,
    deps: DependencyGraph,
}

impl Coordinator {
    /// Create an empty coordinator with no Lyquids or dependencies.
    pub fn new() -> Self {
        Self {
            lyquids: HashMap::new(),
            deps: DependencyGraph::new(),
        }
    }

    fn get_state(&mut self, id: &LyquidID) -> &mut State {
        self.lyquids.entry(*id).or_default()
    }

    /// Ensure coordinator state exists for a hosted Lyquid.
    pub fn ensure_lyquid(&mut self, id: LyquidID) {
        let _ = self.get_state(&id);
    }

    fn check_causal(&mut self, x: &LyquidID, sequenced: &mut HashMap<LyquidID, Ready>) {
        let x = self.get_state(x);
        if let Some(mut e) = x.causal.first_entry() {
            let slot_key = *e.key();
            let (y_id, state) = e.get_mut();
            if *state == 0 {
                *state = 1;
                let y_id = *y_id;
                let sequenced = sequenced.entry(y_id).or_default();
                let y = self.get_state(&y_id);
                if let Some(slot) = y.slots.get_mut(&slot_key) {
                    slot.1 -= 1;
                    y.check_slots(sequenced);
                } else {
                    panic!("Waiting slot should have been found.");
                }
            }
        }
    }

    /// Create an async task that performs an inter-lyquid call from A to B.
    ///
    /// The coordinator ensures B has seen all the state transitions (including direct,
    /// chain-recorded calls and other induced inter-lyquid calls made to B) prior to the chain
    /// position of this call. Returns the call task and slots ready to be sequenced for callee.
    pub fn call(
        &mut self, params: OnInterCall, inter_call_sn: u64,
    ) -> Result<(impl Future<Output = Result<Vec<u8>, Error>> + 'static, Ready), Error> {
        let (inter_call, rx) = lyquor_api::call::InterCall::new();
        let ready = self.inject_inbound_inner(params, inter_call_sn, inter_call)?;
        Ok((async { rx.await.map_err(|_| Error::CallCancelled) }, ready))
    }

    /// Inject an inbound inter-call slot without creating a local return channel.
    ///
    /// This is used by backfill/replay paths where the original caller is remote and there is no
    /// local task waiting on a return value.
    pub fn inject_inbound(&mut self, params: OnInterCall, inter_call_sn: u64) -> Result<Ready, Error> {
        self.inject_inbound_inner(params, inter_call_sn, lyquor_api::call::InterCall::default())
    }

    fn inject_inbound_inner(
        &mut self, params: OnInterCall, inter_call_sn: u64, inter_call: lyquor_api::call::InterCall,
    ) -> Result<Ready, Error> {
        let call = lyquor_api::call::SeqCall {
            params: lyquor_api::call::CallParams::builder()
                .origin(params.origin)
                .caller(params.caller.into())
                .method(params.method)
                .input(params.input.into())
                .build(),
            inter_call,
        };

        let pos = params.pos;
        let slot_key = SlotKey::inter_call(pos, inter_call_sn);
        let lyquid = self.lyquids.get_mut(&params.callee).ok_or(Error::LyquidNotFound)?;
        lyquid.slots.insert(
            slot_key,
            (
                SequenceItem::InterCall(InterCallSlot {
                    // Use deterministic inter-call sequence number for side-effect keying.
                    sn: inter_call_sn,
                    pos,
                    call,
                }),
                0,
            ),
        );
        let mut ready = Vec::new();
        lyquid.check_slots(&mut ready);
        Ok(ready)
    }

    /// Mark a slot as executed and return newly ready dependent slots.
    pub fn finish_execution(&mut self, x_id: &LyquidID, key: SlotKey) -> HashMap<LyquidID, Ready> {
        let mut sequenced = HashMap::new();

        if let Some(dx) = self.deps.dependencies(x_id) {
            for y_id in dx {
                let y = self.get_state(&y_id);
                if let btree_map::Entry::Occupied(e) = y.causal.entry(key) {
                    let (id, state) = e.get();
                    if id == x_id && *state == 1 {
                        e.remove();
                        self.check_causal(&y_id, &mut sequenced);
                    }
                }
            }
        }

        tracing::debug!(lyquid_id = %x_id, slot_key = ?key, "finished coordinated execution");
        sequenced
    }

    /// Drop a detached Lyquid's pending work and release its causal entries.
    pub fn detach_lyquid(&mut self, id: &LyquidID) -> HashMap<LyquidID, Ready> {
        if let Some(state) = self.lyquids.get_mut(id) {
            state.slots.clear();
        }
        for state in self.lyquids.values_mut() {
            state.causal.retain(|_, (caller, _)| caller != id);
        }
        let mut sequenced = HashMap::new();
        for lyquid in self.lyquids.keys().copied().collect::<Vec<_>>() {
            self.check_causal(&lyquid, &mut sequenced);
        }
        sequenced
    }

    /// Submit newly retrieved backend slots and return slots that became ready.
    ///
    /// All slots should already have their [ChainPos] in ascending order. The caller must include
    /// all relevant slots, including calls from external Lyquids that are not currently hosted.
    pub fn advance(&mut self, slots: Vec<(LyquidID, Slot)>) -> HashMap<LyquidID, Ready> {
        let mut sequenced = HashMap::new();
        for (x_id, slot) in slots {
            let deps = self.deps.dependencies(&x_id);
            let pos = slot.pos;
            let slot_key = SlotKey::sequenced(pos, slot.sn);
            self.get_state(&x_id).slots.insert(
                slot_key,
                (SequenceItem::Slot(slot), deps.as_ref().map_or(0, std::vec::Vec::len)),
            );
            if let Some(deps) = deps {
                for y_id in deps {
                    let y = self.get_state(&y_id);
                    y.causal.insert(slot_key, (x_id, 0));
                    self.check_causal(&y_id, &mut sequenced);
                }
            }
            self.get_state(&x_id).check_slots(sequenced.entry(x_id).or_default());
        }
        sequenced
    }

    /// Set dependency closure for a Lyquid.
    pub fn set_dependencies(&mut self, lyquid: LyquidID, deps: impl Iterator<Item = LyquidID>) {
        self.deps.set_dependencies(lyquid, deps);
    }
}

/// Dependency graph used by the FCO coordinator.
pub struct DependencyGraph {
    deps: HashMap<LyquidID, Vec<LyquidID>>,
}

impl DependencyGraph {
    /// Create an empty dependency graph.
    pub fn new() -> Self {
        Self { deps: HashMap::new() }
    }

    /// Return the dependency closure for a Lyquid, if known.
    ///
    /// `None` means no closure was ever set, so the Lyquid's slots are never gated and its
    /// completions release nothing. The bartender self-registers with no declared dependencies,
    /// so node loading normally gives it a self-only closure. That preserves its own slot ordering
    /// without introducing inter-Lyquid dependency edges.
    pub fn dependencies(&self, lyquid: &LyquidID) -> Option<Vec<LyquidID>> {
        self.deps.get(lyquid).cloned()
    }

    /// Set the dependency closure for a Lyquid, including the Lyquid itself.
    pub fn set_dependencies(&mut self, lyquid: LyquidID, deps: impl Iterator<Item = LyquidID>) {
        use std::collections::{BTreeSet, hash_map};
        let deps = deps
            .chain(std::iter::once(lyquid))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        match self.deps.entry(lyquid) {
            hash_map::Entry::Vacant(e) => {
                e.insert(deps);
            }
            hash_map::Entry::Occupied(e) => {
                if e.get() != &deps {
                    tracing::error!(
                        lyquid_id = %lyquid,
                        existing_dependencies = ?e.get(),
                        new_dependencies = ?deps,
                        class = %LogClass::CoreInvariant,
                        "Lyquid dependencies changed after initialization"
                    );
                }
            }
        }
    }
}
