#![doc(html_no_source)]
//! Solana oracle destination transport; independent of Lyquor sequencing.
mod rpc;
mod signer;
mod submitter;

pub use lyquor_solana_interface as interface;
pub use rpc::{HttpRpc, SolanaRpc};
pub use signer::TransactionSigner;
pub use submitter::{SolanaSubmitter, certified_call, is_svm_call};
pub type Signature = [u8; 64];

use anyhow::{Context, Result, ensure};
use lyquor_primitives::{
    CallParams,
    oracle::{OracleEpochInfo, OracleTarget},
};
use std::sync::Arc;
use submitter::{bytes32, svm};

/// RPC destinations are selected by the certificate's raw cluster genesis hash.
#[derive(Default)]
pub struct SolanaAdapters(std::collections::HashMap<[u8; 32], Arc<SolanaSubmitter>>);
impl SolanaAdapters {
    pub fn insert(&mut self, genesis: &str, submitter: Arc<SolanaSubmitter>) -> Result<()> {
        let genesis = bytes32(genesis)?;
        ensure!(!self.0.contains_key(&genesis), "duplicate Solana cluster genesis hash");
        self.0.insert(genesis, submitter);
        Ok(())
    }
    fn get(&self, target: &OracleTarget) -> Result<&Arc<SolanaSubmitter>> {
        self.0
            .get(&svm(target)?.0)
            .context("Solana destination cluster is not configured")
    }
    pub async fn submit_certified_call(&self, call: CallParams) -> Result<Signature> {
        let (cert, _) = certified_call(call.clone())?;
        self.get(&cert.header.target)?.submit_certified_call(call).await
    }
    pub async fn fetch_oracle_info(
        &self, topic: &str, target: &OracleTarget, full: bool,
    ) -> Result<Option<OracleEpochInfo>> {
        self.get(target)?.fetch_oracle_info(topic, target, full).await
    }
}
