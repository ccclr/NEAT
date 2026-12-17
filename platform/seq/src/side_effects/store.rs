use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use lyquor_api::{
    store::{KVStore, KVStoreError, Key},
    subkey_builder,
};
use lyquor_primitives::{Bytes, ChainPos, LyquidID};
use tower::{Service, util::BoxCloneSyncService};

use crate::{CallOrderKey, InboundInterCall};

mod inbound_store;
mod output_store;
use inbound_store::InboundStore;
use output_store::OutputStore;

/// Inbound records to persist as one archival execution operation.
#[derive(Clone, Debug)]
pub struct ArchiveInbound {
    pub inbound_calls: Vec<InboundInterCall>,
}

/// Cloneable archival execution endpoint used by FCO's execution boundary.
pub type ArchiveExecutionService = BoxCloneSyncService<ArchiveInbound, (), SideEffectStoreError>;

#[derive(Clone)]
struct ArchiveExecution {
    store: Arc<SideEffectStore>,
}

subkey_builder!(EventSubKey(
    ([0x00])-lyquid(&LyquidID) => LyquidSubKey,
    ([0x01])-inbound_lyquid(&LyquidID) => InboundLyquidSubKey,
));

subkey_builder!(LyquidSubKey(
    ([0x00])-pos(&ChainPos) => PosSubKey,
));

subkey_builder!(InboundLyquidSubKey(
    ([0x00])-position_page(&u64) => Key,
    ([0x01])-position_chunk(&InboundChunkKey) => Key,
    ([0x02])-start_position() => Key, //ChainPos
));

#[derive(Copy, Clone, lyquor_primitives::Serialize, lyquor_primitives::Deserialize)]
#[serde(crate = "lyquor_primitives::serde")]
struct InboundChunkKey {
    pos: ChainPos,
    chunk: u64,
}

subkey_builder!(PosSubKey(
    ([0x00])-kind(&SideEffectKind) => Key,
));

fn event_subkey() -> &'static EventSubKey {
    static KEY: std::sync::OnceLock<EventSubKey> = std::sync::OnceLock::new();
    KEY.get_or_init(|| EventSubKey::new(Bytes::new().into()))
}

/// Key for one sequenced slot side-effect payload in [SideEffectStore].
#[derive(Copy, Clone, PartialEq, Eq, Hash, Debug, lyquor_primitives::Serialize, lyquor_primitives::Deserialize)]
#[serde(crate = "lyquor_primitives::serde")]
pub enum SideEffectKind {
    /// Chain/backend sequenced slot for this `(lyquid, pos)`.
    Sequenced,
    /// Inter-call injected slot with deterministic sequence number at this `(lyquid, pos)`.
    InterCall(u64),
}

/// Identity for one slot side-effect payload in [SideEffectStore].
#[derive(Copy, Clone, PartialEq, Eq, Hash, Debug, lyquor_primitives::Serialize, lyquor_primitives::Deserialize)]
#[serde(crate = "lyquor_primitives::serde")]
pub struct SideEffectKey {
    pub lyquid: LyquidID,
    pub pos: ChainPos,
    pub kind: SideEffectKind,
}

impl SideEffectKey {
    /// Build a side-effect key for a backend-sequenced slot.
    pub fn sequenced(lyquid: LyquidID, pos: ChainPos) -> Self {
        Self {
            lyquid,
            pos,
            kind: SideEffectKind::Sequenced,
        }
    }

    /// Build a side-effect key for an injected inter-call slot.
    pub fn inter_call(lyquid: LyquidID, pos: ChainPos, seq: u64) -> Self {
        Self {
            lyquid,
            pos,
            kind: SideEffectKind::InterCall(seq),
        }
    }
}

/// Identity for the single output of an injected inter-call slot.
#[derive(Copy, Clone, PartialEq, Eq, Hash, Debug, lyquor_primitives::Serialize, lyquor_primitives::Deserialize)]
#[serde(crate = "lyquor_primitives::serde")]
pub struct InterCallOutputKey {
    pub lyquid: LyquidID,
    pub pos: ChainPos,
    pub seq: u64,
}

impl InterCallOutputKey {
    /// Build an output key for one injected inter-call slot.
    pub fn new(lyquid: LyquidID, pos: ChainPos, seq: u64) -> Self {
        Self { lyquid, pos, seq }
    }

    fn side_effect_key(&self) -> SideEffectKey {
        SideEffectKey::inter_call(self.lyquid, self.pos, self.seq)
    }
}

/// Side-effects for a sequenced slot, indexed by call order inside the slot.
///
/// `call_outputs[i]` corresponds to the output of the i-th call in that slot.
#[derive(Clone, PartialEq, Eq, Debug, Default, lyquor_primitives::Serialize, lyquor_primitives::Deserialize)]
#[serde(crate = "lyquor_primitives::serde")]
pub struct EventOutputs {
    pub call_outputs: Vec<Option<Vec<u8>>>,
}

impl EventOutputs {
    /// Create slot side-effect outputs in call order.
    pub fn new(call_outputs: Vec<Option<Vec<u8>>>) -> Self {
        Self { call_outputs }
    }
}

/// Output of one call inside a sequenced slot.
///
/// - `Some(bytes)`: the call produced bytes.
/// - `None`: the call completed without an output payload.
pub type CallEventOutput = Option<Vec<u8>>;

/// Error type for side-effect reads/writes from [SideEffectStore].
#[derive(Debug, thiserror::Error)]
pub enum SideEffectStoreError {
    #[error("Store: {0}")]
    Store(#[from] KVStoreError),
    #[error("Corrupted side-effect record at key={key:?}")]
    CorruptedRecord { key: SideEffectKey },
    #[error("Conflicting side-effect replay at key={key:?}")]
    ConflictingReplay { key: SideEffectKey },
    #[error("Conflicting call-output replay at key={key:?} call_idx={call_idx}")]
    ConflictingCallOutputReplay { key: SideEffectKey, call_idx: usize },
    #[error("Corrupted inbound record log for lyquid={lyquid:?}")]
    CorruptedInboundRecordLog { lyquid: LyquidID },
    #[error("Conflicting inbound call replay for lyquid={lyquid:?} order_key={order_key:?}")]
    ConflictingInboundReplay { lyquid: LyquidID, order_key: CallOrderKey },
    #[error(
        "Invalid inbound record with mismatched order key position for lyquid={lyquid:?}: order_key={order_key:?}, call_pos={call_pos:?}"
    )]
    InvalidInboundRecord {
        lyquid: LyquidID,
        order_key: CallOrderKey,
        call_pos: ChainPos,
    },
}

/// Store the mapping from `(LyquidID, ChainPos, SideEffectKind)` to slot execution side-effects.
pub struct SideEffectStore {
    output_store: OutputStore,
    inbound_store: InboundStore,
}

impl SideEffectStore {
    /// Create a side-effect store backed by the given key-value store.
    ///
    /// `cache_size` controls the in-memory LRU cache used for output payload reads.
    pub fn new(store: Arc<dyn KVStore>, cache_size: usize) -> Self {
        Self {
            output_store: OutputStore::new(store.clone(), cache_size),
            inbound_store: InboundStore::new(store),
        }
    }

    /// Build the data-plane service used to archive committed inbound records.
    pub fn archive_service(self: &Arc<Self>) -> ArchiveExecutionService {
        ArchiveExecutionService::new(ArchiveExecution { store: self.clone() })
    }

    /// Persist slot side-effect payloads.
    ///
    /// Semantics:
    /// - Insert-only writes: this API persists slot outputs, and does not support deletion/tombstones.
    /// - Replay idempotency: writing the same key with the same payload is accepted.
    /// - Conflict protection: writing the same key with a different payload returns `ConflictingReplay`.
    ///
    /// Concurrency model:
    /// - Designed for a single writer per backing keyspace, with multiple concurrent readers.
    /// - Cache lock scope is intentionally short:
    ///   1) classify keys by cache hit/miss,
    ///   2) perform store I/O without holding the cache lock,
    ///   3) update cache after successful persistence.
    pub async fn write_outputs(
        &self, changes: HashMap<SideEffectKey, EventOutputs>,
    ) -> Result<(), SideEffectStoreError> {
        self.output_store.write_outputs(changes).await
    }

    /// Persist the single output for one injected inter-call slot.
    ///
    /// The key identifies one `(callee, pos, inter_call_seq)` slot. Replaying the same output is
    /// accepted; attempting to overwrite an existing output with a different value returns
    /// `ConflictingCallOutputReplay`.
    pub async fn upsert_inter_call_output(
        &self, key: InterCallOutputKey, output: CallEventOutput,
    ) -> Result<(), SideEffectStoreError> {
        self.output_store
            .upsert_call_output(key.side_effect_key(), 0, output)
            .await
    }

    /// Read the stored output for one injected inter-call slot.
    ///
    /// Returns:
    /// - `None` if the slot has no persisted side effects yet
    /// - `Some(None)` if the slot completed without an output payload
    /// - `Some(Some(bytes))` if the slot produced output bytes
    pub async fn read_inter_call_output(
        &self, key: InterCallOutputKey,
    ) -> Result<Option<CallEventOutput>, SideEffectStoreError> {
        self.output_store.read_call_output(key.side_effect_key(), 0).await
    }

    /// Append multiple observed inbound inter-call records.
    ///
    /// Records are grouped by callee, validated, merged idempotently, and stored in
    /// `order_key` order for each callee.
    pub async fn append_inbound_inter_calls<I>(&self, inbound_calls: I) -> Result<(), SideEffectStoreError>
    where
        I: IntoIterator<Item = InboundInterCall>,
    {
        self.inbound_store.append_inbound_inter_calls(inbound_calls).await
    }

    /// Read inbound inter-call records for one callee in ascending `order_key` order.
    ///
    /// Only records with `from_exclusive < order_key` and `call.pos < until_exclusive` are
    /// returned, up to `limit` entries.
    pub async fn read_inbound_inter_calls(
        &self, lyquid: LyquidID, from_exclusive: Option<CallOrderKey>, until_exclusive: ChainPos, limit: usize,
    ) -> Result<Vec<InboundInterCall>, SideEffectStoreError> {
        self.inbound_store
            .read_inbound_inter_calls(lyquid, from_exclusive, until_exclusive, limit)
            .await
    }
}

impl Service<ArchiveInbound> for ArchiveExecution {
    type Response = ();
    type Error = SideEffectStoreError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send + 'static>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: ArchiveInbound) -> Self::Future {
        let store = self.store.clone();
        Box::pin(async move { store.append_inbound_inter_calls(request.inbound_calls).await })
    }
}
