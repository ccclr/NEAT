use std::sync::Arc;

use lyquor_api::{
    anyhow,
    store::{KVStore, KVStoreError, Key, PrefixedKVStore},
    subkey_builder,
};
use lyquor_state::{DBSimpleStateStore, DBVersionedStateStore, SimpleStateStore, VersionedStateStore};

use crate::LyquidNumber;

const SIMPLE_KEY: [u8; 1] = [0x01];
const VERSIONED_KEY: [u8; 1] = [0x02];
const ARTIFACT_KEY: [u8; 1] = [0x03];

subkey_builder!(RootSubkey(
    (SIMPLE_KEY)-simple() => Key,
    (VERSIONED_KEY)-versioned() => Key,
    (ARTIFACT_KEY)-artifact() => Key,
));

/// Opaque storage bundle for VM-managed Lyquid state.
#[derive(Clone)]
pub struct InstanceStores {
    pub(crate) versioned: Arc<dyn VersionedStateStore<LyquidNumber>>,
    pub(crate) simple: Arc<dyn SimpleStateStore>,
    pub(crate) artifact: Arc<dyn KVStore>,
}

impl InstanceStores {
    /// Split one backing key-value store into the simple, versioned, and artifact VM stores.
    pub async fn kv(store: Arc<dyn KVStore>) -> Result<Self, KVStoreError> {
        let subkey = RootSubkey::new([].into());
        let simple: Arc<dyn SimpleStateStore> = Arc::new(DBSimpleStateStore::new(PrefixedKVStore::new(
            store.clone(),
            subkey.simple(),
        )));
        let versioned: Arc<dyn VersionedStateStore<LyquidNumber>> = Arc::new(
            DBVersionedStateStore::new(PrefixedKVStore::new(store.clone(), subkey.versioned()), 256)
                .await
                .map_err(|e| KVStoreError::from(anyhow::Error::from(e)))?,
        );
        let artifact: Arc<dyn KVStore> = Arc::new(PrefixedKVStore::new(store, subkey.artifact()));
        Ok(Self {
            versioned,
            simple,
            artifact,
        })
    }
}
