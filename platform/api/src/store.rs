use std::collections::HashMap;
use std::fmt;
use std::future::{Future, ready};
use std::hash;
use std::pin::Pin;
use std::sync::Arc;

use lyquor_primitives::Bytes;
use parking_lot::{Mutex, RwLock, RwLockWriteGuard};
use thiserror::Error;

/// Error wrapper used by storage traits to preserve backend-specific context.
#[derive(Debug, Error)]
#[error(transparent)]
pub struct KVStoreError(#[from] anyhow::Error);

/// A byte array that be quickly prefixed/suffixed/cloned with little cost. The [Self::consolidated]
/// method returns its full content which triggers the final concatenation once. This is useful for
/// zero-copy key prefixing.
#[derive(Clone)]
pub struct LazyBytes(Arc<Mutex<LazyByteChunk>>);

enum LazyByteChunk {
    Parts(Arc<Mutex<Self>>, Arc<Mutex<Self>>),
    Leaf(Bytes),
}

struct LazyByteChunkIter {
    stack: Vec<Arc<Mutex<LazyByteChunk>>>,
}

impl LazyByteChunkIter {
    fn new(root: Arc<Mutex<LazyByteChunk>>) -> Self {
        Self { stack: vec![root] }
    }
}

impl Iterator for LazyByteChunkIter {
    type Item = Bytes;

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(chunk) = self.stack.pop() {
            match &*chunk.lock() {
                LazyByteChunk::Parts(left, right) => {
                    self.stack.push(right.clone());
                    self.stack.push(left.clone());
                }
                LazyByteChunk::Leaf(bytes) => {
                    return Some(bytes.clone());
                }
            }
        }
        None
    }
}

impl LazyBytes {
    /// Return the full byte string, consolidating the internal prefix/suffix tree if needed.
    pub fn consolidated(&self) -> Bytes {
        if let LazyByteChunk::Leaf(bytes) = &*self.0.lock() {
            return bytes.clone();
        }

        // First pass: calculate total size
        let total_size: usize = LazyByteChunkIter::new(self.0.clone()).map(|bytes| bytes.len()).sum();

        // Pre-allocate the final vector
        let mut consolidated = Vec::with_capacity(total_size);

        // Second pass: fill the pre-allocated vector
        for bytes in LazyByteChunkIter::new(self.0.clone()) {
            consolidated.extend_from_slice(&bytes);
        }

        let consolidated: Bytes = consolidated.into();
        *self.0.lock() = LazyByteChunk::Leaf(consolidated.clone());
        consolidated
    }

    /// Return a lazy key made from this key followed by `suffix`.
    pub fn append(&self, suffix: &Self) -> Self {
        Self(Arc::new(Mutex::new(LazyByteChunk::Parts(
            self.0.clone(),
            suffix.0.clone(),
        ))))
    }

    /// Return a lazy key made from `prefix` followed by this key.
    pub fn prepend(&self, prefix: &Self) -> Self {
        Self(Arc::new(Mutex::new(LazyByteChunk::Parts(
            prefix.0.clone(),
            self.0.clone(),
        ))))
    }
}

impl hash::Hash for LazyBytes {
    fn hash<H>(&self, hasher: &mut H)
    where
        H: std::hash::Hasher,
    {
        hasher.write(&self.consolidated());
    }
}

impl PartialEq for LazyBytes {
    fn eq(&self, other: &Self) -> bool {
        self.consolidated().eq(&other.consolidated())
    }
}

impl Eq for LazyBytes {}

impl From<Bytes> for LazyBytes {
    fn from(src: Bytes) -> Self {
        Self(Arc::new(Mutex::new(LazyByteChunk::Leaf(src))))
    }
}

impl From<Vec<u8>> for LazyBytes {
    fn from(src: Vec<u8>) -> Self {
        Bytes::from(src).into()
    }
}

impl<const N: usize> From<[u8; N]> for LazyBytes {
    fn from(src: [u8; N]) -> Self {
        Vec::from(src).into()
    }
}

impl<const N: usize> From<&[u8; N]> for LazyBytes {
    fn from(src: &[u8; N]) -> Self {
        Vec::from(src).into()
    }
}

impl From<&[u8]> for LazyBytes {
    fn from(src: &[u8]) -> Self {
        Vec::from(src).into()
    }
}

impl fmt::Debug for LazyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        self.consolidated().fmt(f)
    }
}

/// Storage key type used by Lyquor state and artifact stores.
pub type Key = LazyBytes;
/// Raw storage value bytes.
pub type Value = Bytes;
/// Boxed async result returned by storage traits.
pub type StoreFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// Abstraction for append-only mappings that can look up the value for the greatest key less than
/// or equal to a requested key.
pub trait SortedMapping<K, V>: Send + Sync {
    /// Return the greatest key currently stored.
    fn max_key(&self) -> StoreFuture<Option<K>>;

    /// Append `value` at `key` if `key` is greater than the current maximum key; return `false`
    /// without writing otherwise.
    fn append(&self, key: K, value: V) -> StoreFuture<Result<bool, KVStoreError>>;

    /// Like [`Self::append`], but also overwrite the value stored at the current maximum key when
    /// `key` equals it.
    fn append_or_update_max(&self, key: K, value: V) -> StoreFuture<Result<bool, KVStoreError>>;

    /// Return the value whose key is the greatest key less than or equal to `key`.
    fn get_le(&self, key: K) -> StoreFuture<Result<Option<V>, KVStoreError>>;

    /// Return the value stored exactly at `key`.
    fn get(&self, key: K) -> StoreFuture<Result<Option<V>, KVStoreError>>;
}

/// Abstraction for a generic key-value store.
pub trait KVStore: Send + Sync {
    /// Retrieve the value mapped from the given key.
    fn get(&self, key: Key) -> StoreFuture<Result<Option<Value>, KVStoreError>>;
    /// Check the existence of the given key.
    fn contains(&self, key: Key) -> StoreFuture<bool>;
    /// Write a batch of updates with atomicity to the store. Any changes written should be
    /// immediately visible in [Self::get].
    fn atomic_write<'a>(
        &'a self, changes: Box<dyn Iterator<Item = (Key, Option<Value>)> + 'a>,
    ) -> Result<(), KVStoreError>;
}

impl<T: KVStore + ?Sized> KVStore for Arc<T> {
    #[inline(always)]
    fn get(&self, key: Key) -> StoreFuture<Result<Option<Value>, KVStoreError>> {
        self.as_ref().get(key)
    }
    #[inline(always)]
    fn contains(&self, key: Key) -> StoreFuture<bool> {
        self.as_ref().contains(key)
    }
    #[inline(always)]
    fn atomic_write<'a>(
        &self, changes: Box<dyn Iterator<Item = (Key, Option<Value>)> + 'a>,
    ) -> Result<(), KVStoreError> {
        self.as_ref().atomic_write(changes)
    }
}

impl<T: KVStore + ?Sized> KVStore for Box<T> {
    #[inline(always)]
    fn get(&self, key: Key) -> StoreFuture<Result<Option<Value>, KVStoreError>> {
        self.as_ref().get(key)
    }
    #[inline(always)]
    fn contains(&self, key: Key) -> StoreFuture<bool> {
        self.as_ref().contains(key)
    }
    #[inline(always)]
    fn atomic_write<'a>(
        &self, changes: Box<dyn Iterator<Item = (Key, Option<Value>)> + 'a>,
    ) -> Result<(), KVStoreError> {
        self.as_ref().atomic_write(changes)
    }
}

/// Wrapper that logically behaves as a key-value store whose keys are always prefixed by `prefix`.
pub struct PrefixedKVStore<S: KVStore> {
    inner: S,
    prefix: Key,
}

impl<S: KVStore> PrefixedKVStore<S> {
    /// Create a store view that prepends `prefix` to every key before delegating to `inner`.
    pub fn new(inner: S, prefix: Key) -> Self {
        // Let's first consolidated here because it'll be used every time upon `get()`
        prefix.consolidated();
        Self { inner, prefix }
    }
}

impl<S: KVStore> KVStore for PrefixedKVStore<S> {
    #[inline]
    fn get(&self, key: Key) -> StoreFuture<Result<Option<Value>, KVStoreError>> {
        self.inner.get(self.prefix.append(&key))
    }

    #[inline(always)]
    fn contains(&self, key: Key) -> StoreFuture<bool> {
        self.inner.contains(self.prefix.append(&key))
    }

    #[inline]
    fn atomic_write<'a>(
        &'a self, changes: Box<dyn Iterator<Item = (Key, Option<Value>)> + 'a>,
    ) -> Result<(), KVStoreError> {
        self.inner
            .atomic_write(Box::new(changes.map(|(k, v)| (self.prefix.append(&k), v))))
    }
}

/// This store will buffer all the atomic writes made by `atomic_write`, until the invocation of
/// `commit`. This creates a tranasprent layer to defer/aggregate the writes into a coarser atomic commit.
pub struct ShadowKVStore<S: KVStore> {
    inner: S,
    writes: RwLock<HashMap<Key, Option<Value>>>,
}

impl<S: KVStore> ShadowKVStore<S> {
    /// Create a write-buffering view over `inner`.
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            writes: RwLock::new(HashMap::new()),
        }
    }
}

impl<S: KVStore> KVStore for ShadowKVStore<S> {
    #[inline]
    fn get(&self, key: Key) -> StoreFuture<Result<Option<Value>, KVStoreError>> {
        let staged = self.writes.read().get(&key).cloned();
        match staged {
            Some(value) => Box::pin(ready(Ok(value))),
            None => self.inner.get(key),
        }
    }

    #[inline]
    fn contains(&self, key: Key) -> StoreFuture<bool> {
        let staged = self.writes.read().get(&key).map(Option::is_some);
        match staged {
            Some(contains) => Box::pin(ready(contains)),
            None => self.inner.contains(key),
        }
    }

    #[inline]
    fn atomic_write<'a>(
        &'a self, changes: Box<dyn Iterator<Item = (Key, Option<Value>)> + 'a>,
    ) -> Result<(), KVStoreError> {
        let mut writes = self.writes.write();
        for (k, v) in changes {
            writes.insert(k, v);
        }
        Ok(())
    }
}

impl<S: KVStore> ShadowKVStore<S> {
    /// Borrow the staged write map.
    pub fn changes(&self) -> RwLockWriteGuard<'_, HashMap<Key, Option<Value>>> {
        self.writes.write()
    }

    /// Atomically write all staged changes to the inner store and clear the staging buffer.
    pub fn flush(&self) -> Result<(), KVStoreError> {
        let mut changes = self.changes(); // DO NOT remove this line, see below
        self.inner
            .atomic_write(Box::new(std::mem::take(&mut *changes).into_iter()))
        // changes unlocked after the atomic_write is done, so the original changes are visible again
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! subkey_builder_ {
    ($subkey:ident, {}, {$($methods:tt)*}, {$($defs:tt)*}, {$($inits:tt)*}) => {
        struct $subkey {
            key: $crate::store::Key,
            $($defs)*
        }

        impl $subkey {
            /// Create a subkey builder rooted at `key`.
            pub fn new(key: $crate::store::Key) -> Self {
                Self {
                    key,
                    $($inits)*
                }
            }

            /// Return the root prefix for this subkey builder.
            pub fn prefix(&self) -> &$crate::store::Key {
                &self.key
            }

            $($methods)*
        }

        impl From<$crate::store::Key> for $subkey {
            fn from(key: $crate::store::Key) -> Self {
                Self::new(key)
            }
        }

        impl Clone for $subkey {
            fn clone(&self) -> Self {
                Self::new(self.key.clone())
            }
        }
    };
    ($subkey:ident, {($suffix:expr)-$name:ident() => $key:ty $(, $($rest:tt)*)?}, {$($methods:tt)*}, {$($defs:tt)*}, {$($inits:tt)*}) => {
        $crate::subkey_builder_!(
            $subkey,
            {$($($rest)*)?},
            {
                /// Return this static child key.
                pub fn $name(&self) -> $key {
                    self.$name
                        .get_or_init(|| self.key.append(&$suffix.into()).into()).clone()
                }
                $($methods)*
            },
            {
                $name: std::sync::OnceLock<$key>,
                $($defs)*
            },
            {
                $name: std::sync::OnceLock::new(),
                $($inits)*
            });
    };
    ($subkey:ident, {($suffix:expr)-$name:ident($suffix2:ty) => $key:ty $(, $($rest:tt)*)?}, {$($methods:tt)*}, {$($defs:tt)*}, {$($inits:tt)*}) => {
        $crate::subkey_builder_!(
            $subkey,
            {$($($rest)*)?},
            {
                /// Return this dynamic child key with an encoded suffix appended.
                pub fn $name(&self, suffix: $suffix2) -> $key {
                    self.$name
                        .get_or_init(|| {
                            let subkey = self.key.append(&$suffix.into());
                            subkey.consolidated();
                            subkey
                        })
                        .append(&lyquor_primitives::encode_object(suffix).into()).into()
                }
                $($methods)*
            },
            {
                $name: std::sync::OnceLock<$crate::store::Key>,
                $($defs)*
            },
            {
                $name: std::sync::OnceLock::new(),
                $($inits)*
            }
        );
    };
}

#[macro_export]
macro_rules! subkey_builder {
    ($subkey: ident($($rest:tt)*)) => {
        $crate::subkey_builder_!($subkey, {$($rest)*}, {}, {}, {});
    };
}
