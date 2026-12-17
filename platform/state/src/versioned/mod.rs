#![allow(clippy::mutable_key_type)]

//! Versioned state-store implementations.
//!
//! The module owns the shared versioned-state trait plus memory and database-backed stores used
//! when callers need snapshots, staged writes, and explicit version advancement.

/// Database-backed versioned state store.
pub mod dbstore;
/// In-memory versioned state store.
pub mod memstore;

pub use dbstore::{DBVersionedStateStore, MerkleNode, ReadableStateAtVersion};
pub use memstore::MemVersionedStateStore;

use std::collections::HashMap;
use std::fmt::Display;
use std::future::Future;
use std::hash::Hash;
use std::pin::Pin;
use thiserror::Error;

use super::{Key, StateFuture, Value};
use lyquor_api::store::KVStoreError;
use lyquor_primitives::{Deserialize, Serialize};

/// Boxed future returned by versioned state-store methods.
pub type VersionedStateFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Uniquely identify a version in [VersionedStateStoreR] and [VersionedStateStore];
pub trait VersionIdentifier:
    Clone + PartialEq + Eq + Ord + Display + Serialize + for<'a> Deserialize<'a> + Hash + Send + Sync
{
}

impl<T: Clone + PartialEq + Eq + Ord + Display + Serialize + for<'a> Deserialize<'a> + Hash + Send + Sync>
    VersionIdentifier for T
{
}

/// Errors returned by versioned state-store operations.
#[derive(Debug, Error)]
pub enum VersionedStateStoreError {
    #[error("KVStore error: {0}")]
    KVStore(#[from] KVStoreError),

    #[error("Failed to decode data")]
    Decode,

    #[error("Version already exist")]
    VersionExist,

    #[error("Version not exist")]
    VersionNotExist,

    #[error("Key not exist")]
    KeyNotExist,

    #[error("Invalid merkle tree")]
    InvalidMerkleTree,
}

/// Read-only storage with versioning.
pub trait VersionedStateStoreR<V>: Send + Sync
where
    V: VersionIdentifier,
{
    fn debug_iter<'a>(&'a self, version_id: &V) -> Box<dyn Iterator<Item = (Key, Value)> + 'a> {
        let _ = version_id;
        Box::new(std::iter::empty())
    }
    // TODO: switch signature to use result
    /// Retrieve the value for a particular version given a key. Returns `None` if not exists.
    fn get(&self, version_id: &V, key: Key) -> StateFuture<Option<Value>>;
    /// Retrieve all the values for a given key prefix in a given version.
    /// HashMap is empty if no such version or key prefix not exists.
    fn get_all<'a>(&'a self, version_id: &'a V, key_prefix: Key) -> VersionedStateFuture<'a, HashMap<Key, Value>>;
    /// Obtain the latest version identifier that has been successfully written.
    fn latest_version_id(&self) -> VersionedStateFuture<'_, Option<V>>;
    fn contains(&self, version_id: &V, key: Key) -> StateFuture<bool>;
}

/// Storage with versioning.
pub trait VersionedStateStore<V>: VersionedStateStoreR<V>
where
    V: VersionIdentifier,
{
    /// Atomically apply a list of changes described by the iterator to the state of the `base`
    /// version, saved in the new `version`. Also set the latest version to `version`. For each
    /// iterated item, a None value will remove the value if it exists.
    fn atomic_write<'a>(
        &'a self, base: Option<&'a V>, version_id: &'a V,
        changes: Box<dyn Iterator<Item = (Key, Option<Value>)> + Send + 'a>,
    ) -> VersionedStateFuture<'a, Result<(), VersionedStateStoreError>>;
}
