use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use lyquor_api::{
    anyhow,
    log::LogClass,
    store::{KVStore, ShadowKVStore},
};
use lyquor_seq::fco::FCOHandle;

/// Background worker that periodically commits FCO state and flushes the shadow key-value store.
pub(crate) struct DBFlusher {
    pub(crate) store: Arc<ShadowKVStore<Box<dyn KVStore>>>,
    pub(crate) fco: FCOHandle,
    pub(crate) flush_interval: Duration,
}

lyquor_primitives::debug_struct_name!(DBFlusher);

impl DBFlusher {
    async fn flush(&self) {
        let result = self.fco.commit().await.map_err(anyhow::Error::from);

        if let Err(error) = result.and_then(|_| self.store.flush().map_err(std::convert::Into::into)) {
            tracing::error!(
                class = %LogClass::NodeStorage,
                error = ?error,
                "failed to flush storage backend"
            );
        } else {
            tracing::debug!("storage backend flushed");
        }
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub(crate) async fn run(self, shutdown: CancellationToken) {
        if self.flush_interval.is_zero() {
            shutdown.cancelled().await;
        } else {
            let mut interval = tokio::time::interval(self.flush_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break,
                    _ = interval.tick() => self.flush().await,
                }
            }
        }

        self.flush().await;
    }
}
