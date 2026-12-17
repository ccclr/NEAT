use std::collections::HashMap;
use std::sync::Arc;

use lyquor_api::interface::OnInterCall;
use lyquor_api::store::{KVStore, Key, Value};
use lyquor_primitives::{Address, ChainPos, LyquidID, decode_object, encode_object};

use super::{CallOrderKey, InboundInterCall, SideEffectStoreError, event_subkey};

/// Number of inbound inter-call records stored in one chunk.
pub(super) const INBOUND_CALL_CHUNK_SIZE: usize = 256;
const INBOUND_POSITION_PAGE_SIZE: u64 = 64;

#[derive(Clone, PartialEq, Eq, Debug, Default, lyquor_primitives::Serialize, lyquor_primitives::Deserialize)]
#[serde(crate = "lyquor_primitives::serde")]
struct InboundPositionPage {
    positions: Vec<InboundPositionMeta>,
}

#[derive(Clone, PartialEq, Eq, Debug, lyquor_primitives::Serialize, lyquor_primitives::Deserialize)]
#[serde(crate = "lyquor_primitives::serde")]
struct InboundPositionMeta {
    pos: ChainPos,
    last_chunk: u64,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, lyquor_primitives::Serialize, lyquor_primitives::Deserialize)]
#[serde(crate = "lyquor_primitives::serde")]
struct InboundCallChunk {
    records: Vec<InboundCallRecord>,
}

#[derive(Clone, PartialEq, Eq, Debug, lyquor_primitives::Serialize, lyquor_primitives::Deserialize)]
#[serde(crate = "lyquor_primitives::serde")]
struct InboundCallRecord {
    order_key: CallOrderKey,
    origin: Address,
    caller: LyquidID,
    callee: LyquidID,
    method: String,
    input: Vec<u8>,
    pos: ChainPos,
}

impl From<InboundInterCall> for InboundCallRecord {
    fn from(value: InboundInterCall) -> Self {
        Self {
            order_key: value.order_key,
            origin: value.call.origin,
            caller: value.call.caller,
            callee: value.call.callee,
            method: value.call.method,
            input: value.call.input,
            pos: value.call.pos,
        }
    }
}

impl InboundCallRecord {
    fn into_inbound_inter_call(self) -> InboundInterCall {
        InboundInterCall {
            order_key: self.order_key,
            call: OnInterCall {
                origin: self.origin,
                caller: self.caller,
                callee: self.callee,
                method: self.method,
                input: self.input,
                pos: self.pos,
            },
        }
    }
}

/// Durable append/read store for inbound inter-call records.
pub(super) struct InboundStore {
    store: Arc<dyn KVStore>,
}

impl InboundStore {
    /// Create an inbound store from the shared side-effect KV backend.
    pub(super) fn new(store: Arc<dyn KVStore>) -> Self {
        Self { store }
    }

    /// Append inbound inter-call records idempotently, grouped by callee.
    pub(super) async fn append_inbound_inter_calls<I>(&self, inbound_calls: I) -> Result<(), SideEffectStoreError>
    where
        I: IntoIterator<Item = InboundInterCall>,
    {
        let mut grouped = std::collections::HashMap::<LyquidID, Vec<InboundCallRecord>>::new();
        for inbound in inbound_calls {
            let callee = inbound.call.callee;
            if inbound.order_key.pos != inbound.call.pos {
                return Err(SideEffectStoreError::InvalidInboundRecord {
                    lyquid: callee,
                    order_key: inbound.order_key,
                    call_pos: inbound.call.pos,
                });
            }
            grouped.entry(callee).or_default().push(inbound.into());
        }
        if grouped.is_empty() {
            return Ok(());
        }

        let keyspace = event_subkey();
        let mut writes = Vec::new();
        for (lyquid, mut incoming_records) in grouped {
            incoming_records.sort_by_key(|record| record.order_key);
            let keyspace = keyspace.inbound_lyquid(&lyquid);
            if let Some(group_writes) = self.append_for_lyquid(lyquid, keyspace, incoming_records).await? {
                writes.extend(group_writes);
            }
        }

        if writes.is_empty() {
            return Ok(());
        }
        self.store.atomic_write(Box::new(writes.into_iter()))?;
        Ok(())
    }

    async fn append_for_lyquid(
        &self, lyquid: LyquidID, keyspace: super::InboundLyquidSubKey, incoming_records: Vec<InboundCallRecord>,
    ) -> Result<Option<Vec<(Key, Option<Value>)>>, SideEffectStoreError> {
        let mut position_pages = HashMap::<u64, (InboundPositionPage, bool)>::new();
        let mut chunks = HashMap::<(ChainPos, u64), (InboundCallChunk, bool)>::new();
        let mut start_position = self.read_start_position(lyquid, &keyspace).await?;
        let mut start_position_updated = false;

        for incoming in &incoming_records {
            let pos = incoming.order_key.pos;
            let chunk_index = call_chunk_index(incoming.order_key);
            let chunk_key = (pos, chunk_index);
            if let std::collections::hash_map::Entry::Vacant(entry) = chunks.entry(chunk_key) {
                let chunk = self
                    .read_chunk(lyquid, &keyspace, pos, chunk_index)
                    .await?
                    .unwrap_or_default();
                entry.insert((chunk, false));
            }
            let (chunk, chunk_changed) = chunks.get_mut(&chunk_key).expect("loaded chunk must be present");
            if let Some(existing) = chunk
                .records
                .iter()
                .find(|record| record.order_key == incoming.order_key)
            {
                if existing != incoming {
                    return Err(SideEffectStoreError::ConflictingInboundReplay {
                        lyquid,
                        order_key: incoming.order_key,
                    });
                }
                continue;
            }

            chunk.records.push(incoming.clone());
            chunk.records.sort_by_key(|record| record.order_key);
            *chunk_changed = true;

            if start_position.is_none_or(|pos| incoming.pos < pos) {
                start_position = Some(incoming.pos);
                start_position_updated = true;
            }

            let page_index = position_page_index(pos);
            if let std::collections::hash_map::Entry::Vacant(entry) = position_pages.entry(page_index) {
                let page = self
                    .read_position_page(lyquid, &keyspace, page_index)
                    .await?
                    .unwrap_or_default();
                entry.insert((page, false));
            }
            let (page, page_changed) = position_pages
                .get_mut(&page_index)
                .expect("loaded position page must be present");
            match page.positions.iter_mut().find(|meta| meta.pos == pos) {
                Some(meta) if meta.last_chunk < chunk_index => {
                    meta.last_chunk = chunk_index;
                    *page_changed = true;
                }
                Some(_) => {}
                None => {
                    page.positions.push(InboundPositionMeta {
                        pos,
                        last_chunk: chunk_index,
                    });
                    page.positions.sort_by_key(|meta| meta.pos);
                    *page_changed = true;
                }
            }
        }

        if chunks.values().all(|(_, changed)| !*changed) && position_pages.values().all(|(_, changed)| !*changed) {
            return Ok(None);
        }

        let mut writes = Vec::new();
        for ((pos, chunk_index), (chunk, changed)) in chunks {
            if changed {
                writes.push((
                    keyspace.position_chunk(&super::InboundChunkKey {
                        pos,
                        chunk: chunk_index,
                    }),
                    Some(encode_object(&chunk).into()),
                ));
            }
        }
        for (page_index, (page, changed)) in position_pages {
            if changed {
                writes.push((keyspace.position_page(&page_index), Some(encode_object(&page).into())));
            }
        }
        if start_position_updated && let Some(sp) = start_position {
            writes.push((keyspace.start_position(), Some(encode_object(&sp).into())));
        }

        Ok(Some(writes))
    }

    /// Read inbound inter-call records for one callee in deterministic order.
    pub(super) async fn read_inbound_inter_calls(
        &self, lyquid: LyquidID, from_exclusive: Option<CallOrderKey>, until_exclusive: ChainPos, limit: usize,
    ) -> Result<Vec<InboundInterCall>, SideEffectStoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }

        let keyspace = event_subkey().inbound_lyquid(&lyquid);
        let mut result = Vec::new();

        let start_page = match from_exclusive {
            Some(from) => position_page_index(from.pos),
            None => {
                let Some(start_pos) = self.read_start_position(lyquid, &keyspace).await? else {
                    return Ok(Vec::new());
                };
                position_page_index(start_pos)
            }
        };
        let end_page = position_page_index(until_exclusive);
        for page_index in start_page..=end_page {
            let Some(page) = self.read_position_page(lyquid, &keyspace, page_index).await? else {
                continue;
            };
            for meta in page.positions {
                if meta.pos >= until_exclusive {
                    break;
                }
                if from_exclusive.is_some_and(|from| meta.pos < from.pos) {
                    continue;
                }
                let start_chunk = from_exclusive
                    .filter(|from| from.pos == meta.pos)
                    .map_or(0, call_chunk_index_after);
                if start_chunk > meta.last_chunk {
                    continue;
                }

                let mut found_chunk = false;
                for chunk_index in start_chunk..=meta.last_chunk {
                    let Some(chunk) = self.read_chunk(lyquid, &keyspace, meta.pos, chunk_index).await? else {
                        continue;
                    };
                    found_chunk = true;
                    for record in chunk.records {
                        if record.pos >= until_exclusive {
                            break;
                        }
                        if from_exclusive.is_some_and(|from| record.order_key <= from) {
                            continue;
                        }
                        result.push(record.into_inbound_inter_call());
                        if result.len() == limit {
                            return Ok(result);
                        }
                    }
                }
                if !found_chunk {
                    return Err(SideEffectStoreError::CorruptedInboundRecordLog { lyquid });
                }
            }
        }
        Ok(result)
    }

    async fn read_position_page(
        &self, lyquid: LyquidID, keyspace: &super::InboundLyquidSubKey, page_index: u64,
    ) -> Result<Option<InboundPositionPage>, SideEffectStoreError> {
        let raw = self.store.get(keyspace.position_page(&page_index)).await?;
        match raw {
            Some(raw) => decode_object::<InboundPositionPage>(&raw)
                .ok_or(SideEffectStoreError::CorruptedInboundRecordLog { lyquid })
                .map(Some),
            None => Ok(None),
        }
    }

    async fn read_start_position(
        &self, lyquid: LyquidID, keyspace: &super::InboundLyquidSubKey,
    ) -> Result<Option<ChainPos>, SideEffectStoreError> {
        let raw = self.store.get(keyspace.start_position()).await?;
        // TODO: if corrupted, rebuild?
        match raw {
            Some(raw) => decode_object::<ChainPos>(&raw)
                .ok_or(SideEffectStoreError::CorruptedInboundRecordLog { lyquid })
                .map(Some),
            None => Ok(None),
        }
    }

    async fn read_chunk(
        &self, lyquid: LyquidID, keyspace: &super::InboundLyquidSubKey, pos: ChainPos, chunk_index: u64,
    ) -> Result<Option<InboundCallChunk>, SideEffectStoreError> {
        let raw = self
            .store
            .get(keyspace.position_chunk(&super::InboundChunkKey {
                pos,
                chunk: chunk_index,
            }))
            .await?;
        match raw {
            Some(raw) => decode_object::<InboundCallChunk>(&raw)
                .ok_or(SideEffectStoreError::CorruptedInboundRecordLog { lyquid })
                .map(Some),
            None => Ok(None),
        }
    }
}

fn position_page_index(pos: ChainPos) -> u64 {
    pos.block() / INBOUND_POSITION_PAGE_SIZE
}

fn call_chunk_index(order_key: CallOrderKey) -> u64 {
    order_key.seq / INBOUND_CALL_CHUNK_SIZE as u64
}

fn call_chunk_index_after(order_key: CallOrderKey) -> u64 {
    order_key
        .seq
        .checked_add(1)
        .map_or(u64::MAX, |seq| seq / INBOUND_CALL_CHUNK_SIZE as u64)
}
