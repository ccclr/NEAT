#![allow(clippy::mutable_key_type)]

use std::collections::{HashMap, hash_map};
use std::future::ready;

use super::super::{Key, StateFuture, Value};
use super::{
    VersionIdentifier, VersionedStateFuture, VersionedStateStore, VersionedStateStoreError, VersionedStateStoreR,
};
use lyquor_api::parking_lot::RwLock;

struct MemVersionedStateStoreInner<V: VersionIdentifier> {
    all_states: HashMap<V, HashMap<Key, Value>>,
    last_version: Option<V>,
}

/// Memory-implemented (volatile) VersionedStateStore for testing/debugging purpose.
pub struct MemVersionedStateStore<V: VersionIdentifier>(RwLock<MemVersionedStateStoreInner<V>>);

impl<V: VersionIdentifier> MemVersionedStateStore<V> {
    /// Create an empty in-memory versioned state store.
    pub fn new() -> Self {
        Self(RwLock::new(MemVersionedStateStoreInner {
            all_states: HashMap::new(),
            last_version: None,
        }))
    }
}

impl<V: VersionIdentifier> Default for MemVersionedStateStore<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V: VersionIdentifier> VersionedStateStoreR<V> for MemVersionedStateStore<V> {
    fn debug_iter<'a>(&'a self, version_id: &V) -> Box<dyn Iterator<Item = (Key, Value)> + 'a> {
        let inner = self.0.read();
        match inner.all_states.get(version_id) {
            Some(state) => Box::new(
                state
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect::<Vec<_>>()
                    .into_iter(),
            ),
            None => Box::new(std::iter::empty()),
        }
    }

    fn get(&self, version_id: &V, key: Key) -> StateFuture<Option<Value>> {
        let inner = self.0.read();
        Box::pin(ready(
            inner
                .all_states
                .get(version_id)
                .and_then(|state| state.get(&key))
                .cloned(),
        ))
    }

    fn get_all<'a>(&'a self, version_id: &'a V, key_prefix: Key) -> VersionedStateFuture<'a, HashMap<Key, Value>> {
        Box::pin(ready({
            let inner = self.0.read();
            if let Some(data) = inner.all_states.get(version_id) {
                data.iter()
                    .filter(|(k, _)| k.consolidated().starts_with(&key_prefix.consolidated()))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            } else {
                HashMap::new()
            }
        }))
    }

    fn latest_version_id(&self) -> VersionedStateFuture<'_, Option<V>> {
        Box::pin(ready(self.0.read().last_version.clone()))
    }

    fn contains(&self, version_id: &V, key: Key) -> StateFuture<bool> {
        let inner = self.0.read();
        Box::pin(ready(
            inner.all_states.get(version_id).is_some_and(|s| s.contains_key(&key)),
        ))
    }
}

impl<V: VersionIdentifier> VersionedStateStore<V> for MemVersionedStateStore<V> {
    fn atomic_write<'a>(
        &'a self, base: Option<&'a V>, version_id: &'a V,
        changes: Box<dyn Iterator<Item = (Key, Option<Value>)> + Send + 'a>,
    ) -> VersionedStateFuture<'a, Result<(), VersionedStateStoreError>> {
        Box::pin(async move {
            use hash_map::Entry::*;
            let mut inner = self.0.write();
            let mut new_state = match base {
                Some(v) => inner
                    .all_states
                    .get(v)
                    .ok_or(VersionedStateStoreError::VersionNotExist)?
                    .clone(),
                None => HashMap::new(),
            };
            for (k, v) in changes {
                match v {
                    Some(v) => {
                        new_state.insert(k, v);
                    }
                    None => {
                        new_state.remove(&k);
                    }
                }
            }
            match inner.all_states.entry(version_id.clone()) {
                Occupied(_) => Err(VersionedStateStoreError::VersionExist),
                Vacant(e) => {
                    e.insert(new_state);
                    inner.last_version = Some(version_id.clone());
                    Ok(())
                }
            }
        })
    }
}
