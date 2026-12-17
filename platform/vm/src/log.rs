use std::sync::Arc;

use super::RwLock;
use lyquor_primitives::LyteLog;
const MAX_RECORDS_PER_LN: usize = 1024;

/// In-memory buffer for logs emitted during the current sequenced batch.
#[derive(Clone)]
pub struct LyquidLog {
    records: Arc<RwLock<Vec<LyteLog>>>,
}

impl LyquidLog {
    /// Create an empty log buffer.
    pub fn new() -> Self {
        Self {
            records: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Append a log record unless the per-LyquidNumber cap has already been reached.
    pub fn add(&self, record: LyteLog) {
        let mut records = self.records.write();
        if records.len() >= MAX_RECORDS_PER_LN {
            return;
        }
        records.push(record);
    }

    /// Drain buffered records after a successful sequenced commit.
    pub fn commit(&self) -> Vec<LyteLog> {
        std::mem::take(&mut *self.records.write())
    }

    /// Drop all buffered records after an aborted execution.
    pub fn abort(&self) {
        self.records.write().clear();
    }
}
