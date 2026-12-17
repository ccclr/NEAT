#![doc(html_no_source)] // remove it upon open-source

//! Concrete key-value backends for Lyquor persistence traits.
//!
//! `lyquor-db` implements the `lyquor_api::store` interfaces for both in-memory storage and
//! RocksDB-backed storage. Higher layers use those interfaces for simple state, versioned state,
//! artifact caches, and sequencing metadata; this crate keeps backend transactions and iteration
//! behavior below that shared storage boundary.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

pub use rocksdb;
use rocksdb::{OptimisticTransactionDB, Options};

use lyquor_api::{
    anyhow::{Context, anyhow},
    log::LogClass,
    parking_lot::RwLock,
    store::{KVStore, KVStoreError, Key, SortedMapping, StoreFuture, Value},
};
use tokio::sync::Mutex;

/// In-memory key-value store used by tests and ephemeral node configurations.
pub struct MemDB(RwLock<HashMap<Bytes, Bytes>>);

impl MemDB {
    /// Create an empty in-memory store.
    pub fn new() -> Self {
        Self(RwLock::new(HashMap::new()))
    }
}

impl Default for MemDB {
    fn default() -> Self {
        Self::new()
    }
}

impl KVStore for MemDB {
    fn atomic_write<'a>(
        &'a self, changes: Box<dyn Iterator<Item = (Key, Option<Value>)> + 'a>,
    ) -> Result<(), KVStoreError> {
        let mut map = self.0.write();
        for (k, v) in changes {
            match v {
                Some(v) => {
                    map.insert(k.consolidated(), v);
                }
                None => {
                    map.remove(&k.consolidated());
                }
            }
        }
        Ok(())
    }

    fn contains(&self, key: Key) -> StoreFuture<bool> {
        Box::pin(std::future::ready(self.0.read().contains_key(&key.consolidated())))
    }

    fn get(&self, key: Key) -> StoreFuture<Result<Option<Value>, KVStoreError>> {
        Box::pin(std::future::ready(Ok(self.0.read().get(&key.consolidated()).cloned())))
    }
}

/// RocksDB-backed key-value store implementing Lyquor's shared storage trait.
#[derive(Clone)]
pub struct RocksDB(Arc<rocksdb::OptimisticTransactionDB>);

impl KVStore for RocksDB {
    fn atomic_write<'a>(
        &'a self, changes: Box<dyn Iterator<Item = (Key, Option<Value>)> + 'a>,
    ) -> Result<(), KVStoreError> {
        let mut wb = rocksdb::WriteBatchWithTransaction::default();
        for (k, v) in changes {
            match v {
                Some(v) => wb.put(k.consolidated(), v),
                None => wb.delete(k.consolidated()),
            }
        }
        if let Err(error) = self.0.write(wb).context("RocksDB write error.") {
            tracing::error!(
                operation = "write",
                class = %LogClass::NodeStorage,
                error = ?error,
                "RocksDB operation failed"
            );
            return Err(error.into());
        }
        Ok(())
    }

    fn contains(&self, key: Key) -> StoreFuture<bool> {
        let db = self.0.clone();
        let key = key.consolidated();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || db.key_may_exist(key))
                .await
                .unwrap_or(false)
        })
    }

    fn get(&self, key: Key) -> StoreFuture<Result<Option<Value>, KVStoreError>> {
        let db = self.0.clone();
        let key = key.consolidated();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<Option<Value>, KVStoreError> {
                match db.get(key).context("RocksDB read error.") {
                    Ok(value) => Ok(value.map(std::convert::Into::into)),
                    Err(error) => {
                        tracing::error!(
                            operation = "read",
                            class = %LogClass::NodeStorage,
                            error = ?error,
                            "RocksDB operation failed"
                        );
                        Err(error.into())
                    }
                }
            })
            .await
            .context("RocksDB read task join error.")?
        })
    }
}

impl RocksDB {
    /// Open or create a RocksDB store at `path`.
    pub fn new(path: &Path) -> Result<Self, KVStoreError> {
        let mut opts = Options::default();
        opts.create_if_missing(true);
        let db = match OptimisticTransactionDB::open(&opts, path).context("RocksDB open error") {
            Ok(db) => db,
            Err(error) => {
                tracing::error!(
                    path = %path.display(),
                    operation = "open",
                    class = %LogClass::NodeStorage,
                    error = ?error,
                    "RocksDB operation failed"
                );
                return Err(error.into());
            }
        };
        tracing::info!(path = %path.display(), "RocksDB store opened");
        Ok(Self(Arc::new(db)))
    }
}

use lyquor_api::subkey_builder;
use lyquor_primitives::{Bytes, decode_object, encode_object};
use serde::{Deserialize, Serialize};
use std::hash::Hash;

/// Persistent sorted mapping backed by a Lyquor key-value store.
pub struct SortedMappingStore<
    S: KVStore,
    K: Hash + Eq + Ord + Serialize + for<'a> Deserialize<'a> + Clone,
    V: Serialize + for<'a> Deserialize<'a> + Clone,
> {
    state: Arc<Mutex<SortedMappingState<K, V>>>,
    store: Arc<S>,
}

struct SortedMappingState<
    K: Hash + Eq + Ord + Serialize + for<'a> Deserialize<'a> + Clone,
    V: Serialize + for<'a> Deserialize<'a> + Clone,
> {
    cache: lru::LruCache<K, V>,
    max: Option<K>,
    first_idx: u64,
    next_idx: u64,
}

subkey_builder!(SortedMappingSubkey(
    ([0x00])-value(&[u8]) => Key,
    ([0x01])-index(&u64) => Key,
    ([0x02])-max() => Key,
    ([0x03])-first_idx() => Key,
    ([0x04])-next_idx() => Key,
));

impl<
    S: KVStore,
    K: Hash + Eq + Ord + Serialize + for<'a> Deserialize<'a> + Clone,
    V: Serialize + for<'a> Deserialize<'a> + Clone,
> SortedMappingStore<S, K, V>
{
    fn subkey() -> &'static SortedMappingSubkey {
        static KEY: std::sync::OnceLock<SortedMappingSubkey> = std::sync::OnceLock::new();
        KEY.get_or_init(|| SortedMappingSubkey::new(Value::new().into()))
    }

    /// Open a sorted mapping view over `store` with an in-memory lookup cache.
    pub async fn new(store: S, cache_size: std::num::NonZeroUsize) -> Result<Self, KVStoreError> {
        let max: Option<K> = match store.get(Self::subkey().max()).await? {
            Some(raw) => Some(decode_object(&raw).ok_or_else(|| anyhow!("failed to decode sorted mapping max key"))?),
            None => None,
        };
        let first_idx: u64 = match store.get(Self::subkey().first_idx()).await? {
            Some(raw) => decode_object(&raw).ok_or_else(|| anyhow!("failed to decode sorted mapping first index"))?,
            None => 0,
        };
        let next_idx: u64 = match store.get(Self::subkey().next_idx()).await? {
            Some(raw) => decode_object(&raw).ok_or_else(|| anyhow!("failed to decode sorted mapping next index"))?,
            None => 0,
        };

        Ok(Self {
            state: Arc::new(Mutex::new(SortedMappingState {
                cache: lru::LruCache::new(cache_size),
                max,
                first_idx,
                next_idx,
            })),
            store: Arc::new(store),
        })
    }
}

impl<
    S: KVStore + 'static,
    K: Hash + Eq + Ord + Serialize + for<'a> Deserialize<'a> + Clone + Send + 'static,
    V: Serialize + for<'a> Deserialize<'a> + Clone + Send + 'static,
> SortedMapping<K, V> for SortedMappingStore<S, K, V>
{
    fn max_key(&self) -> StoreFuture<Option<K>> {
        let state = self.state.clone();
        Box::pin(async move { state.lock().await.max.clone() })
    }

    fn append(&self, key: K, value: V) -> StoreFuture<Result<bool, KVStoreError>> {
        let state = self.state.clone();
        let store = self.store.clone();
        Box::pin(async move {
            let mut state = state.lock().await;
            Self::append_new_max(store.as_ref(), &mut state, key, value)
        })
    }

    fn append_or_update_max(&self, key: K, value: V) -> StoreFuture<Result<bool, KVStoreError>> {
        let state = self.state.clone();
        let store = self.store.clone();
        Box::pin(async move {
            let mut state = state.lock().await;
            match state.max.clone() {
                Some(max) if key > max => Self::append_new_max(store.as_ref(), &mut state, key, value),
                Some(max) if key == max => {
                    let key_raw: Bytes = encode_object(&key).into();
                    store.atomic_write(Box::new(
                        [(Self::subkey().value(&key_raw), Some(encode_object(&value).into()))].into_iter(),
                    ))?;
                    state.cache.push(key.clone(), value.clone());
                    Ok(true)
                }
                Some(_) => Ok(false),
                None => Self::append_new_max(store.as_ref(), &mut state, key, value),
            }
        })
    }

    fn get_le(&self, key: K) -> StoreFuture<Result<Option<V>, KVStoreError>> {
        let state = self.state.clone();
        let store = self.store.clone();
        Box::pin(async move {
            let mut state = state.lock().await;
            let first_idx = state.first_idx;
            let next_idx = state.next_idx;
            let Some(raw) = store.get(Self::subkey().index(&first_idx)).await? else {
                return Ok(None);
            };
            let mut l_key = decode_object(&raw).ok_or_else(|| anyhow!("failed to decode sorted mapping index key"))?;
            if key < l_key {
                return Ok(None);
            }
            let mut l = first_idx;
            let mut r = next_idx;
            while r > l + 1 {
                let mid = (l + r) >> 1;
                let Some(raw) = store.get(Self::subkey().index(&mid)).await? else {
                    return Ok(None);
                };
                let mid_key =
                    decode_object(&raw).ok_or_else(|| anyhow!("failed to decode sorted mapping index key"))?;
                if key < mid_key {
                    r = mid;
                } else {
                    l = mid;
                    l_key = mid_key;
                }
            }
            Self::get_locked(store, &mut state, l_key).await
        })
    }

    fn get(&self, key: K) -> StoreFuture<Result<Option<V>, KVStoreError>> {
        let state = self.state.clone();
        let store = self.store.clone();
        Box::pin(async move {
            let mut state = state.lock().await;
            Self::get_locked(store, &mut state, key).await
        })
    }
}

impl<
    S: KVStore + 'static,
    K: Hash + Eq + Ord + Serialize + for<'a> Deserialize<'a> + Clone + Send + 'static,
    V: Serialize + for<'a> Deserialize<'a> + Clone + Send + 'static,
> SortedMappingStore<S, K, V>
{
    fn append_new_max(store: &S, state: &mut SortedMappingState<K, V>, key: K, value: V) -> Result<bool, KVStoreError> {
        if state.max.clone().is_some_and(|max| key <= max) {
            return Ok(false);
        }

        let idx = state.next_idx;
        let next_idx = idx + 1;
        let key_raw: Bytes = encode_object(&key).into();
        let mapping = [
            (Self::subkey().value(&key_raw), Some(encode_object(&value).into())),
            (Self::subkey().index(&idx), Some(key_raw.clone())),
            (Self::subkey().max(), Some(key_raw)),
            (Self::subkey().next_idx(), Some(encode_object(&next_idx).into())),
        ]
        .into_iter();
        store.atomic_write(Box::new(mapping))?;
        state.next_idx = next_idx;
        state.cache.push(key.clone(), value);
        state.max = Some(key);
        Ok(true)
    }

    async fn get_locked(
        store: Arc<S>, state: &mut SortedMappingState<K, V>, key: K,
    ) -> Result<Option<V>, KVStoreError> {
        if let Some(value) = state.cache.get(&key).cloned() {
            return Ok(Some(value));
        }

        let Some(raw) = store.get(Self::subkey().value(&encode_object(&key))).await? else {
            return Ok(None);
        };
        let value: V = decode_object(&raw).ok_or_else(|| anyhow!("failed to decode sorted mapping value"))?;
        state.cache.push(key.clone(), value.clone());
        Ok(Some(value))
    }
}
