use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::Arc;

use lyquor_api::parking_lot::Mutex;
use lyquor_api::store::KVStore;
use lyquor_primitives::{decode_object, encode_object};

use super::{CallEventOutput, EventOutputs, SideEffectKey, SideEffectStoreError, event_subkey};

/// Durable side-effect output store with an in-memory read cache.
pub(super) struct OutputStore {
    cache: Mutex<lru::LruCache<SideEffectKey, Arc<EventOutputs>>>,
    store: Arc<dyn KVStore>,
}

impl OutputStore {
    /// Create an output store backed by KV storage and an LRU cache.
    pub(super) fn new(store: Arc<dyn KVStore>, cache_size: usize) -> Self {
        Self {
            cache: Mutex::new(lru::LruCache::new(NonZeroUsize::new(cache_size).unwrap())),
            store,
        }
    }

    /// Write complete slot outputs with replay conflict checks.
    pub(super) async fn write_outputs(
        &self, changes: HashMap<SideEffectKey, EventOutputs>,
    ) -> Result<(), SideEffectStoreError> {
        if changes.is_empty() {
            return Ok(());
        }

        let keyspace = event_subkey();
        let mut to_persist = Vec::with_capacity(changes.len());
        let mut require_store_check = Vec::new();

        {
            // Resolve first from cache with minimal lock hold time.
            let mut cache = self.cache.lock();
            for (&key, incoming) in &changes {
                match cache.get(&key) {
                    Some(existing) => {
                        if incoming != existing.as_ref() {
                            return Err(SideEffectStoreError::ConflictingReplay { key });
                        }
                    }
                    None => require_store_check.push(key),
                }
            }
        }

        // For cache misses, verify against persisted value before writing.
        for key in require_store_check {
            let incoming = changes
                .get(&key)
                .expect("require_store_check only stores keys from input changes");

            let existing = match self
                .store
                .get(keyspace.lyquid(&key.lyquid).pos(&key.pos).kind(&key.kind))
                .await?
            {
                Some(raw) => decode_object::<EventOutputs>(&raw)
                    .ok_or(SideEffectStoreError::CorruptedRecord { key })
                    .map(Some)?,
                None => None,
            };

            if let Some(existing) = existing {
                if existing != *incoming {
                    return Err(SideEffectStoreError::ConflictingReplay { key });
                }
            } else {
                to_persist.push(key);
            }
        }

        if !to_persist.is_empty() {
            let iter = to_persist.into_iter().map(|key| {
                let value = changes
                    .get(&key)
                    .expect("to_persist only stores keys from input changes");
                (
                    keyspace.lyquid(&key.lyquid).pos(&key.pos).kind(&key.kind),
                    Some(encode_object(value).into()),
                )
            });
            self.store.atomic_write(Box::new(iter))?;
        }

        let mut cache = self.cache.lock();
        for (key, value) in changes {
            cache.push(key, Arc::new(value));
        }
        Ok(())
    }

    /// Insert one call output into an existing or new slot-output record.
    pub(super) async fn upsert_call_output(
        &self, key: SideEffectKey, call_idx: usize, output: CallEventOutput,
    ) -> Result<(), SideEffectStoreError> {
        let maybe_existing = self.read_outputs(key).await?;
        let mut outputs = maybe_existing
            .as_ref()
            .map(|existing| existing.as_ref().clone())
            .unwrap_or_default();

        if call_idx < outputs.call_outputs.len() {
            if outputs.call_outputs[call_idx] == output {
                return Ok(());
            }
            return Err(SideEffectStoreError::ConflictingCallOutputReplay { key, call_idx });
        }

        outputs.call_outputs.resize(call_idx + 1, None);
        outputs.call_outputs[call_idx] = output;

        let mut changes = HashMap::with_capacity(1);
        changes.insert(key, outputs);
        self.write_outputs(changes).await
    }

    async fn read_outputs(&self, key: SideEffectKey) -> Result<Option<Arc<EventOutputs>>, SideEffectStoreError> {
        if let Some(shared) = self.cache.lock().get(&key).cloned() {
            return Ok(Some(shared));
        }

        let raw = self
            .store
            .get(event_subkey().lyquid(&key.lyquid).pos(&key.pos).kind(&key.kind))
            .await?;
        let value = match raw {
            Some(raw) => decode_object::<EventOutputs>(&raw).ok_or(SideEffectStoreError::CorruptedRecord { key })?,
            None => return Ok(None),
        };
        let shared = Arc::new(value);

        self.cache.lock().push(key, shared.clone());
        Ok(Some(shared))
    }

    /// Read one call output from a slot-output record.
    pub(super) async fn read_call_output(
        &self, key: SideEffectKey, call_idx: usize,
    ) -> Result<Option<CallEventOutput>, SideEffectStoreError> {
        let outputs = self.read_outputs(key).await?;
        Ok(outputs.and_then(|slot| slot.call_outputs.get(call_idx).cloned()))
    }
}
