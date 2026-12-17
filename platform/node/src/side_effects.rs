use std::sync::Arc;

use lyquor_api::{
    anyhow,
    store::{KVStore, Key, PrefixedKVStore},
};
use lyquor_config::config::{NodeConfig, NodeMode};
use lyquor_seq::side_effects::{SideEffectProviderHandle, SideEffectStore};

/// Side-effect persistence and provider handles wired for node execution.
pub struct SideEffectRuntime {
    pub store: Arc<SideEffectStore>,
    pub provider: SideEffectProviderHandle,
}

/// Build side-effect storage and provider wiring from node mode configuration.
pub fn build_side_effect_runtime<S>(
    config: &NodeConfig, store: Arc<S>, side_effect_store_key: Key,
) -> anyhow::Result<SideEffectRuntime>
where
    S: KVStore + 'static,
{
    let side_effect_store = Arc::new(SideEffectStore::new(
        Arc::new(PrefixedKVStore::new(store, side_effect_store_key)),
        1000,
    ));
    let provider = match &config.node_mode {
        NodeMode::SelectiveHosting { archive_url } => {
            anyhow::bail!("node_mode=selective_hosting is not wired yet (archive_url={archive_url})");
        }
        NodeMode::ArchiveNode => {
            tracing::info!(node_mode = "archive-node", "configured side-effect provider");
            SideEffectProviderHandle::direct()
        }
    };

    Ok(SideEffectRuntime {
        store: side_effect_store,
        provider,
    })
}
