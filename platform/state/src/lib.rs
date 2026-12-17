#![doc(html_no_source)] // remove it upon open-source
#![allow(clippy::mutable_key_type)]

//! State abstractions built on Lyquor key-value stores.
//!
//! `lyquor-state` turns the shared `KVStore` traits into read/write state views for VM execution.
//! It provides simple stores for unversioned data and versioned stores for historical network
//! state, including database-backed and memory-backed implementations. VM code uses these stores
//! to stage changes, commit versions, and query state at a Lyquid number.

use std::collections::HashMap;
use std::fmt;
use std::future::{Future, ready};
use std::pin::Pin;
use std::sync::Arc;

pub use lyquor_api::store::{Key, Value};
use lyquor_primitives::{Bytes, hex};

/// Simple category-addressed state stores.
pub mod simple;
/// Versioned state stores with read snapshots and staged writes.
pub mod versioned;

pub use simple::{DBSimpleStateStore, MemSimpleStateStore, SimpleStateStore};
pub use versioned::{DBVersionedStateStore, MemVersionedStateStore, VersionedStateStore, VersionedStateStoreR};

/// Owned state-read future.
///
/// State readers intentionally return `'static` futures so callers can create the future while
/// holding an in-memory overlay lock, drop that lock, and then await the backing store read.
pub type StateFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// Read-only low-level state used by Lyquor Virtual Machine (LVM).
pub trait StateR: Send + Sync {
    /// This method is for debugging. If the implementation does not provide such functionality, it
    /// defaults to an empty iterator.
    fn debug_iter<'a>(&'a self) -> Box<dyn Iterator<Item = (Key, Value)> + 'a> {
        Box::new(std::iter::empty())
    }
    fn contains(&self, key: Key) -> StateFuture<bool>;
    fn get(&self, key: Key) -> StateFuture<Option<Value>>;
}

/// Low-level state used by Lyquor Virtual Machine (LVM). A state is essentially a key-value mapping.
pub trait State: StateR {
    fn set(&mut self, key: Key, val: Option<Value>);
}

/// Read-only state wrapper around a simple state store.
#[derive(Clone)]
pub struct StateRWrapper(pub Arc<dyn SimpleStateStore>);

impl StateR for StateRWrapper {
    fn debug_iter<'a>(&'a self) -> Box<dyn Iterator<Item = (Key, Value)> + 'a> {
        self.0.debug_iter()
    }

    fn contains(&self, key: Key) -> StateFuture<bool> {
        self.0.contains(key)
    }

    fn get(&self, key: Key) -> StateFuture<Option<Value>> {
        self.0.get(key)
    }
}

/// State with all accesses prefixed by the given key.
pub struct PrefixedState<T: State> {
    inner: T,
    prefix: Key,
}

impl<T: State> PrefixedState<T> {
    /// Create a state view that prefixes every key before delegating to `inner`.
    pub fn new(inner: T, prefix: Key) -> Self {
        // Let's first consolidated here because it'll be used every time upon `get()`
        prefix.consolidated();
        Self { inner, prefix }
    }

    /// Borrow the wrapped state mutably.
    pub fn as_inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<T: State> StateR for PrefixedState<T> {
    fn debug_iter<'a>(&'a self) -> Box<dyn Iterator<Item = (Key, Value)> + 'a> {
        self.inner.debug_iter()
    }

    fn contains(&self, key: Key) -> StateFuture<bool> {
        self.inner.contains(self.prefix.append(&key))
    }

    fn get(&self, key: Key) -> StateFuture<Option<Value>> {
        self.inner.get(self.prefix.append(&key))
    }
}

impl<T: State> State for PrefixedState<T> {
    fn set(&mut self, key: Key, val: Option<Value>) {
        self.inner.set(self.prefix.append(&key), val);
    }
}

/// State with visible changes recorded on top of the parent state without actually
/// modifying the parent state.
pub struct ShadowState {
    parent: Arc<dyn StateR>,
    delta: HashMap<Key, Option<Value>>,
}

impl ShadowState {
    /// Create an overlay that records writes over `parent`.
    pub fn new(parent: Arc<dyn StateR>) -> Self {
        Self {
            parent,
            delta: HashMap::new(),
        }
    }

    /// Take out recorded changes so this state becomes identical to its parent.
    pub fn take(&mut self) -> HashMap<Key, Option<Value>> {
        std::mem::take(&mut self.delta)
    }
}

impl StateR for ShadowState {
    fn debug_iter<'a>(&'a self) -> Box<dyn Iterator<Item = (Key, Value)> + 'a> {
        Box::new(
            // first consider the unshadowed part and dump them as-is
            self.parent
                .debug_iter()
                .filter(|(k, _)| !self.delta.contains_key(k))
                .chain(
                    // then append the shadowed part
                    self.delta
                        .iter()
                        // remove items with None value from the result
                        .filter_map(|(k, v)| v.as_ref().map(|v| (k.clone(), v.clone()))),
                ),
        )
    }

    fn contains(&self, key: Key) -> StateFuture<bool> {
        Box::pin(ready(self.delta.contains_key(&key)))
    }

    fn get(&self, key: Key) -> StateFuture<Option<Value>> {
        match self.delta.get(&key) {
            // shadowed, return None if marked as removed (None), otherwise return the overwritten
            // value
            Some(v) => Box::pin(ready(v.clone())),
            // otherwise, fallback to the parent's state
            None => self.parent.get(key),
        }
    }
}

impl State for ShadowState {
    fn set(&mut self, key: Key, val: Option<Value>) {
        self.delta.insert(key, val);
    }
}

fn show_blob(bytes: &[u8]) -> String {
    if bytes.len() > 128 {
        format!("<{}...{} bytes>", hex::encode(&bytes[..4]), bytes.len())
    } else {
        hex::encode(bytes)
    }
}

impl fmt::Debug for dyn StateR {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(f, "State {{")?;
        let mut iter = self.debug_iter();
        if let Some((k, v)) = iter.next() {
            write!(f, "{} => {}", hex::encode(k.consolidated()), show_blob(&v))?;
            for (k, v) in iter {
                write!(f, ",\n       {} => {}", hex::encode(k.consolidated()), show_blob(&v))?;
            }
        }
        write!(f, "}}")
    }
}

/// Empty read-only state that never contains keys.
pub struct EmptyState;

impl StateR for EmptyState {
    fn get(&self, _: Key) -> StateFuture<Option<Value>> {
        Box::pin(ready(None))
    }
    fn contains(&self, _: Key) -> StateFuture<bool> {
        Box::pin(ready(false))
    }
}
