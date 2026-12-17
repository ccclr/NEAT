use std::collections::HashMap;
use std::future::ready;

use thiserror::Error;

use super::{Key, StateFuture, StateR, Value};
use lyquor_api::{
    log::LogClass,
    parking_lot::RwLock,
    store::{KVStore, KVStoreError},
};

/// State storage without versioning.
pub trait SimpleStateStore: StateR {
    /// Atomically apply a list of changes described by the iterator to the store.
    fn atomic_write<'a>(
        &'a self, changes: Box<dyn Iterator<Item = (Key, Option<Value>)> + 'a>,
    ) -> Result<(), SimpleStateStoreError>;
}

/// Errors returned by simple state-store writes.
#[derive(Debug, Error)]
pub enum SimpleStateStoreError {
    #[error("KVStore error: {0}")]
    KVStore(#[from] KVStoreError),
}

/// KVStore backed SimpleStateStore.
pub struct DBSimpleStateStore<T: KVStore>(T);

impl<T: KVStore> DBSimpleStateStore<T> {
    /// Wrap a key-value store as a simple state store.
    pub fn new(store: T) -> Self {
        Self(store)
    }
}

impl<T: KVStore> StateR for DBSimpleStateStore<T> {
    fn debug_iter<'a>(&'a self) -> Box<dyn Iterator<Item = (Key, Value)> + 'a> {
        // TODO: implement
        Box::new(std::iter::empty())
    }

    fn get(&self, key: Key) -> StateFuture<Option<Value>> {
        let get = self.0.get(key);
        Box::pin(async move {
            match get.await {
                Ok(value) => value,
                Err(error) => {
                    tracing::error!(
                        operation = "read",
                        class = %LogClass::NodeStorage,
                        error = ?error,
                        "simple state-store operation failed"
                    );
                    None
                }
            }
        })
    }

    fn contains(&self, key: Key) -> StateFuture<bool> {
        self.0.contains(key)
    }
}

impl<T: KVStore> SimpleStateStore for DBSimpleStateStore<T> {
    fn atomic_write<'a>(
        &'a self, changes: Box<dyn Iterator<Item = (Key, Option<Value>)> + 'a>,
    ) -> Result<(), SimpleStateStoreError> {
        self.0.atomic_write(changes).map_err(SimpleStateStoreError::KVStore)
    }
}

// Ted: don't remove this because it's widely used in lyquor-vm for a quick setup for testing
// (instead of using DBSimpleStateStore<MemDB>.
/// Memory-implemented (volatile) SimpleStateStore for testing/debugging purpose.
pub struct MemSimpleStateStore(RwLock<HashMap<Key, Value>>);

impl MemSimpleStateStore {
    /// Create an empty in-memory simple state store.
    pub fn new() -> Self {
        Self(RwLock::new(HashMap::new()))
    }
}

impl Default for MemSimpleStateStore {
    fn default() -> Self {
        Self::new()
    }
}

impl StateR for MemSimpleStateStore {
    fn debug_iter<'a>(&'a self) -> Box<dyn Iterator<Item = (Key, Value)> + 'a> {
        Box::new(
            self.0
                .read()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<Vec<_>>()
                .into_iter(),
        )
    }

    fn get(&self, key: Key) -> StateFuture<Option<Value>> {
        Box::pin(ready(self.0.read().get(&key).cloned()))
    }

    fn contains(&self, key: Key) -> StateFuture<bool> {
        Box::pin(ready(self.0.read().contains_key(&key)))
    }
}

impl SimpleStateStore for MemSimpleStateStore {
    fn atomic_write<'a>(
        &'a self, changes: Box<dyn Iterator<Item = (Key, Option<Value>)> + 'a>,
    ) -> Result<(), SimpleStateStoreError> {
        for (k, v) in changes {
            match v {
                Some(v) => {
                    self.0.write().insert(k, v);
                }
                None => {
                    self.0.write().remove(&k);
                }
            }
        }
        Ok(())
    }
}
