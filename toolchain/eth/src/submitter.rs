mod journal;
use alloy_consensus::{SignableTransaction, TxEip1559, TxLegacy, transaction::RlpEcdsaEncodableTx};
use alloy_sol_types::{SolCall, SolValue};
use anyhow::Context as _Context;
use lyquor_primitives::alloy_primitives::{self as alloy_primitives, B256, Bytes as AlloyBytes, Signature, TxKind};
use lyquor_primitives::oracle::{OracleCert, OracleServiceTarget};
use lyquor_primitives::{Address, CallParams, InputABI, U256};
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use thiserror::Error;
use tokio::sync::{Mutex, OnceCell, Semaphore};
use tokio::time::{Duration, Instant};

use super::Signer;
use lyquor_jsonrpc::client::{ClientHandle, Error as JsonRpcError};
use lyquor_jsonrpc::types::{
    BlockNumber, EthBlockGasInfo, EthEstimateEip1559Gas, EthEstimateGas, EthEstimateGasResp, EthGasPrice,
    EthGasPriceResp, EthGetBlockByNumber, EthGetChainId, EthGetChainIdResp, EthGetTransactionByHash,
    EthGetTransactionCount, EthGetTransactionCountResp, EthGetTransactionReceipt, EthGetTransactionReceiptResp,
    EthMaxPriorityFeePerGas, EthNewHeadUpdate, EthSendRawTransaction, EthSendTransactionResp, EthSubscribe,
    EthTransactionIdentity, Hash,
};

#[derive(Clone, Copy)]
enum GasPricing {
    Legacy(u128),
    Eip1559 {
        base_fee_per_gas: u128,
        max_fee_per_gas: u128,
        max_priority_fee_per_gas: u128,
    },
}

/// Errors returned by Ethereum transaction submission and deployment helpers.
#[derive(Debug, Error)]
pub enum EthSubmitterError {
    #[error("Ethereum client error: {0}")]
    Client(#[from] JsonRpcError),
    #[error("Deployment error for {tx_hash}: {reason}")]
    Deploy { tx_hash: Hash, reason: String },
    #[error("Other: {0}")]
    Other(#[from] anyhow::Error),
}

impl From<CallParams> for crate::eth::CallParams {
    fn from(call: CallParams) -> Self {
        Self {
            origin: call.origin,
            caller: call.caller,
            group: call.group,
            method: call.method,
            input: call.input.into(),
            abi_: match call.abi {
                InputABI::Eth => crate::eth::ABI::Eth,
                InputABI::Lyquor => crate::eth::ABI::Lyquor,
            },
        }
    }
}

/// Ethereum transaction submitter backed by a JSON-RPC client.
///
/// Handles raw signed transactions, Lyquor calls routed through the sequence backend contract,
/// and contract deployments.
pub struct EthSubmitter {
    client: ClientHandle,
    signer: Arc<dyn Signer + Send + Sync>,
    chain_id: OnceCell<u64>,
    journal_ready: OnceCell<()>,
    submission: Mutex<SubmissionState>,
    pipeline: Option<Pipeline>,
}

#[derive(Default)]
struct SubmissionState {
    last_accepted_nonce: Option<u64>,
    unresolved: Option<(u64, Hash)>,
}

struct Pipeline {
    permits: Semaphore,
    state: Mutex<PipelineState>,
    blocked: AtomicBool,
}

#[derive(Default)]
struct PipelineState {
    next: Option<u64>,
    pending: BTreeMap<u64, Hash>,
}

struct BroadcastGuard<'a> {
    blocked: &'a AtomicBool,
    confirmed: bool,
}

impl Drop for BroadcastGuard<'_> {
    fn drop(&mut self) {
        if !self.confirmed {
            self.blocked.store(true, Ordering::Release);
        }
    }
}

tokio::task_local! { static EPOCH_SUBMISSION: u64; }
static NEXT_EPOCH_TRACE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn epoch_mark(event: &'static str) {
    let _ = EPOCH_SUBMISSION.try_with(|id| {
        let unix_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        tracing::info!(trace_id = *id, event, unix_ns, "epoch submission");
    });
}

async fn timed_rpc<T>(
    method: &'static str, request: impl Future<Output = Result<T, JsonRpcError>>,
) -> Result<T, JsonRpcError> {
    let started = Instant::now();
    if method == "eth_sendRawTransaction" {
        epoch_mark("broadcast_started");
    }
    let result = request.await;
    if method == "eth_sendRawTransaction" {
        epoch_mark("broadcast_returned");
    }
    tracing::debug!(
        method,
        elapsed_ms = started.elapsed().as_millis() as u64,
        ok = result.is_ok(),
        "EVM submit RPC"
    );
    result
}

impl EthSubmitter {
    /// Build a submitter for locally signed transactions.
    pub fn new(client: ClientHandle, signer: Arc<dyn Signer + Send + Sync>) -> Self {
        Self {
            client,
            signer,
            chain_id: OnceCell::new(),
            journal_ready: OnceCell::new(),
            submission: Mutex::default(),
            pipeline: None,
        }
    }

    /// Reuse the chain ID already verified on this client's endpoint during startup.
    pub fn with_chain_id(mut self, chain_id: u64) -> Self {
        self.chain_id = OnceCell::new_with(Some(chain_id));
        self
    }

    /// Enable bounded, overlapping broadcasts for an exclusively owned signing account.
    pub fn with_pipelined_broadcasts(mut self, limit: std::num::NonZeroUsize) -> Self {
        self.pipeline = Some(Pipeline {
            permits: Semaphore::new(limit.get()),
            state: Mutex::default(),
            blocked: AtomicBool::new(false),
        });
        self
    }

    /// Whether this submitter supports overlapping broadcasts.
    pub fn pipelined_broadcasts_enabled(&self) -> bool {
        self.pipeline.is_some() ||
            (self.chain_id.get() == Some(&1) && std::env::var_os("NEAT_ETH_OUTBOX_DIR").is_some())
    }

    async fn chain_id(&self) -> Result<u64, JsonRpcError> {
        self.chain_id
            .get_or_try_init(|| async {
                let id: EthGetChainIdResp = timed_rpc("eth_chainId", self.client.request(EthGetChainId)).await?;
                Ok(id.0.to())
            })
            .await
            .copied()
    }

    fn reserved_gas_price(quoted: u128) -> Result<u128, EthSubmitterError> {
        // Optional operator override for networks whose gas quote is below the
        // inclusion price. Without it, preserve the existing doubled quote.
        let minimum = match std::env::var("LYQUOR_ETH_MIN_GAS_PRICE_WEI") {
            Ok(value) => value
                .parse::<u128>()
                .context("Invalid LYQUOR_ETH_MIN_GAS_PRICE_WEI: expected an unsigned integer gas price in wei.")?,
            Err(std::env::VarError::NotPresent) => 0,
            Err(error) => {
                return Err(anyhow::Error::new(error)
                    .context("Invalid LYQUOR_ETH_MIN_GAS_PRICE_WEI: expected a Unicode integer value.")
                    .into());
            }
        };
        Ok(quoted.saturating_mul(2).max(minimum))
    }

    async fn latest_gas_block(&self) -> Result<EthBlockGasInfo, EthSubmitterError> {
        let block: Option<EthBlockGasInfo> = timed_rpc(
            "eth_getBlockByNumber",
            self.client.request(EthGetBlockByNumber {
                block: BlockNumber::Latest,
                full_tx: false,
            }),
        )
        .await?;
        Ok(block.context("Latest block is unavailable for gas estimation.")?)
    }

    async fn gas_pricing(
        &self, block: &EthBlockGasInfo, require_eip1559: bool,
    ) -> Result<GasPricing, EthSubmitterError> {
        let Some(base_fee) = block.base_fee_per_gas else {
            if require_eip1559 {
                return Err(anyhow::anyhow!("Latest EVM block is missing baseFeePerGas.").into());
            }
            let price: EthGasPriceResp = timed_rpc("eth_gasPrice", self.client.request(EthGasPrice)).await?;
            let price = u128::try_from(price.0).context("EVM gas price exceeds u128.")?;
            return Ok(GasPricing::Legacy(Self::reserved_gas_price(price)?));
        };
        let priority: U256 =
            timed_rpc("eth_maxPriorityFeePerGas", self.client.request(EthMaxPriorityFeePerGas)).await?;
        let base_fee_per_gas = u128::try_from(base_fee).context("EVM base fee exceeds u128.")?;
        let max_priority_fee_per_gas = u128::try_from(priority).context("EVM priority fee exceeds u128.")?;
        // Leave room for the base fee to rise before inclusion without doubling the tip.
        let max_fee_per_gas = base_fee_per_gas
            .checked_mul(2)
            .and_then(|fee| fee.checked_add(max_priority_fee_per_gas))
            .context("EVM fee cap exceeds u128.")?;
        Ok(GasPricing::Eip1559 {
            base_fee_per_gas,
            max_fee_per_gas,
            max_priority_fee_per_gas,
        })
    }

    async fn estimate_gas(
        &self, from: Address, to: Option<Address>, input: AlloyBytes, block_gas_limit: U256, pricing: GasPricing,
    ) -> Result<u64, EthSubmitterError> {
        let call = EthEstimateGas {
            from: Some(from),
            to,
            // Bound the provider's search by the latest block gas limit.
            gas: Some(block_gas_limit),
            gas_price: match pricing {
                GasPricing::Legacy(price) => Some(U256::from(price)),
                GasPricing::Eip1559 { .. } => None,
            },
            value: Some(U256::ZERO),
            data: Some(input),
        };
        let estimate: EthEstimateGasResp = match pricing {
            GasPricing::Legacy(_) => timed_rpc("eth_estimateGas", self.client.request(call)).await?,
            GasPricing::Eip1559 {
                max_fee_per_gas,
                max_priority_fee_per_gas,
                ..
            } => {
                let request = EthEstimateEip1559Gas {
                    call,
                    max_fee_per_gas: U256::from(max_fee_per_gas),
                    max_priority_fee_per_gas: U256::from(max_priority_fee_per_gas),
                };
                timed_rpc("eth_estimateGas", self.client.request(request)).await?
            }
        };
        if estimate.0 > block_gas_limit {
            return Err(anyhow::anyhow!("Gas estimate exceeds the latest block gas limit.").into());
        }
        Ok(estimate.0.to())
    }

    fn encode_submit_certified_calls(call: CallParams) -> AlloyBytes {
        crate::eth::ISequenceBackend::__lyquor_submit_certified_callsCall {
            calls: vec![call.into()],
        }
        .abi_encode()
        .into()
    }

    fn deploy_error(tx_hash: Hash, reason: impl Into<String>) -> EthSubmitterError {
        EthSubmitterError::Deploy {
            tx_hash,
            reason: reason.into(),
        }
    }

    fn is_retryable_nonce_send_error(err: &JsonRpcError) -> bool {
        let matches_retryable_nonce_error = |message: &str| {
            let message = message.to_ascii_lowercase();
            ["nonce too low", "replacement transaction underpriced"]
                .iter()
                .any(|needle| message.contains(needle))
        };

        match err {
            JsonRpcError::Call(err) => {
                matches_retryable_nonce_error(err.message()) ||
                    err.data().is_some_and(|data| matches_retryable_nonce_error(data.get()))
            }
            JsonRpcError::RestartNeeded(err) => Self::is_retryable_nonce_send_error(err),
            _ => false,
        }
    }

    fn is_ambiguous_send_error(err: &JsonRpcError) -> bool {
        match err {
            JsonRpcError::Call(error) => {
                let message = error.message().to_ascii_lowercase();
                error.code() == -32099 ||
                    message.contains("already known") ||
                    message.contains("timeout") ||
                    message.contains("timed out")
            }
            _ => true,
        }
    }

    async fn transaction_known(&self, hash: Hash) -> Result<bool, JsonRpcError> {
        let tx: Option<EthTransactionIdentity> = timed_rpc(
            "eth_getTransactionByHash",
            self.client.request(EthGetTransactionByHash(hash)),
        )
        .await?;
        Ok(tx.is_some_and(|tx| tx.hash == hash))
    }

    async fn pending_nonce(&self, address: Address, last_accepted: Option<u64>) -> Result<u64, EthSubmitterError> {
        for delay in [0, 100, 250, 500, 1000] {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            let pending: EthGetTransactionCountResp = timed_rpc(
                "eth_getTransactionCount",
                self.client.request(EthGetTransactionCount {
                    address,
                    block_number: BlockNumber::Pending,
                }),
            )
            .await?;
            let nonce = pending.0.to();
            if last_accepted.is_none_or(|last| nonce > last) {
                return Ok(nonce);
            }
        }
        Err(anyhow::anyhow!("Pending nonce has not caught up to the last accepted broadcast.").into())
    }

    async fn send_pipelined<F, Fut>(
        &self, pipeline: &Pipeline, address: Address, sign: F,
    ) -> Result<Hash, EthSubmitterError>
    where
        F: FnOnce(u64) -> Fut,
        Fut: Future<Output = Result<AlloyBytes, EthSubmitterError>>,
    {
        let queued = Instant::now();
        let _permit = pipeline.permits.acquire().await.context("EVM broadcast queue closed")?;
        let (nonce, hash, raw_tx) = {
            let mut state = pipeline.state.lock().await;
            if pipeline.blocked.load(Ordering::Acquire) {
                return Err(anyhow::anyhow!(
                    "EVM broadcast pipeline blocked by an unresolved nonce: {:?}",
                    state.pending
                )
                .into());
            }
            let nonce = match state.next {
                Some(nonce) => nonce,
                None => self.pending_nonce(address, None).await?,
            };
            let next = nonce.checked_add(1).context("EVM account nonce exhausted")?;
            let raw_tx = sign(nonce).await?;
            let hash = alloy_primitives::keccak256(&raw_tx);
            state.pending.insert(nonce, hash);
            state.next = Some(next);
            (nonce, hash, raw_tx)
        };
        // An interrupted submission must prevent new nonce allocations until an operator reconciles its hash.
        let mut guard = BroadcastGuard {
            blocked: &pipeline.blocked,
            confirmed: false,
        };
        let mut last_error = None;
        for delay in [0, 250, 1000] {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            let started = Instant::now();
            let sent = timed_rpc(
                "eth_sendRawTransaction",
                self.client
                    .request::<_, EthSendTransactionResp>(EthSendRawTransaction(raw_tx.clone())),
            )
            .await;
            tracing::debug!(
                chain_id = ?self.chain_id.get(),
                nonce,
                %hash,
                elapsed_us = started.elapsed().as_micros() as u64,
                ok = sent.as_ref().is_ok_and(|response| response.0 == hash),
                "EVM pipelined broadcast RPC finished"
            );
            match sent {
                Ok(sent) if sent.0 == hash => {
                    pipeline.state.lock().await.pending.remove(&nonce);
                    guard.confirmed = true;
                    tracing::debug!(nonce, %hash, elapsed_ms = queued.elapsed().as_millis() as u64, "EVM pipelined broadcast accepted");
                    return Ok(hash);
                }
                Ok(_) => last_error = Some("RPC returned a different transaction hash".to_owned()),
                Err(error) => last_error = Some(error.to_string()),
            }
            if matches!(self.transaction_known(hash).await, Ok(true)) {
                pipeline.state.lock().await.pending.remove(&nonce);
                guard.confirmed = true;
                return Ok(hash);
            }
        }
        Err(anyhow::anyhow!("EVM nonce {nonce}, transaction {hash} has an unresolved broadcast: {last_error:?}").into())
    }

    async fn sign_and_send_pending_nonce_transaction<F, Fut>(
        &self, address: Address, mut sign: F,
    ) -> Result<Hash, EthSubmitterError>
    where
        F: FnMut(u64) -> Fut,
        Fut: Future<Output = Result<AlloyBytes, EthSubmitterError>>,
    {
        if let Some(pipeline) = &self.pipeline {
            return self.send_pipelined(pipeline, address, sign).await;
        }
        let queued_at = Instant::now();
        let mut state = self.submission.lock().await;
        tracing::debug!(
            elapsed_ms = queued_at.elapsed().as_millis() as u64,
            "EVM submit nonce queue"
        );
        if let Some((nonce, hash)) = state.unresolved {
            if !self.transaction_known(hash).await? {
                return Err(anyhow::anyhow!("Previous transaction {hash} has an unresolved broadcast.").into());
            }
            state.unresolved = None;
            state.last_accepted_nonce = Some(nonce);
        }
        let mut retried_nonce_send_error = false;
        loop {
            let nonce = self.pending_nonce(address, state.last_accepted_nonce).await?;
            let raw_tx = sign(nonce).await?;
            let hash = alloy_primitives::keccak256(&raw_tx);
            // Record before the await so cancellation also requires reconciliation.
            state.unresolved = Some((nonce, hash));

            match timed_rpc(
                "eth_sendRawTransaction",
                self.client
                    .request::<_, EthSendTransactionResp>(EthSendRawTransaction(raw_tx)),
            )
            .await
            {
                Ok(sent) => {
                    state.unresolved = None;
                    state.last_accepted_nonce = Some(nonce);
                    return Ok(sent.0);
                }
                Err(err) if !retried_nonce_send_error && Self::is_retryable_nonce_send_error(&err) => {
                    state.unresolved = None;
                    retried_nonce_send_error = true;
                    tracing::debug!(
                        %address,
                        nonce,
                        "Ethereum raw transaction nonce send error; refreshing pending nonce and retrying"
                    );
                }
                Err(err) if Self::is_ambiguous_send_error(&err) => {
                    for delay in [0, 250, 750] {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                        if matches!(self.transaction_known(hash).await, Ok(true)) {
                            state.unresolved = None;
                            state.last_accepted_nonce = Some(nonce);
                            return Ok(hash);
                        }
                    }
                    return Err(anyhow::anyhow!("Broadcast outcome for transaction {hash} is unresolved: {err}").into());
                }
                Err(err) => {
                    state.unresolved = None;
                    return Err(err.into());
                }
            }
        }
    }

    async fn get_deploy_address(&self, tx_hash: Hash) -> Result<Option<Address>, EthSubmitterError> {
        let receipt: EthGetTransactionReceiptResp = self.client.request(EthGetTransactionReceipt(tx_hash)).await?;
        let Some(receipt) = receipt else {
            return Ok(None);
        };

        if receipt.status != U256::from(1_u8) {
            return Err(Self::deploy_error(
                tx_hash,
                format!("receipt has failure status {}", receipt.status),
            ));
        }

        receipt
            .contract_address
            .map(Some)
            .ok_or_else(|| Self::deploy_error(tx_hash, "receipt is missing contract_address"))
    }

    async fn wait_for_deploy_address(&self, tx_hash: Hash) -> Result<Address, EthSubmitterError> {
        // Public Sepolia can take more than a couple of blocks to include a deployment.
        let deploy_receipt_timeout = Duration::from_secs(120);
        let mut subscription = self
            .client
            .subscribe::<EthSubscribe, EthNewHeadUpdate>(EthSubscribe("newHeads".to_owned()))
            .await?;

        let receipt_wait = async {
            // Subscribe before the first receipt query so a mined-in-between block is
            // observed either by the immediate query below or by the next head notification.
            if let Some(address) = self.get_deploy_address(tx_hash).await? {
                return Ok(address);
            }

            loop {
                match subscription.next().await {
                    Some(_) => {
                        if let Some(address) = self.get_deploy_address(tx_hash).await? {
                            return Ok(address);
                        }
                    }
                    None => {
                        return Err(Self::deploy_error(
                            tx_hash,
                            "newHeads subscription closed while waiting for receipt",
                        ));
                    }
                }
            }
        };

        tokio::time::timeout(deploy_receipt_timeout, receipt_wait)
            .await
            .map_err(|_| Self::deploy_error(tx_hash, "timed out waiting for receipt"))?
    }

    /// Submit a locally signed transaction that calls an EVM contract.
    pub async fn submit_contract_call(&self, to: Address, input: AlloyBytes) -> Result<Hash, EthSubmitterError> {
        self.submit_transaction(Some(to), input, false, None).await
    }

    async fn submit_transaction(
        &self, to: Option<Address>, input: AlloyBytes, require_eip1559: bool, intent: Option<B256>,
    ) -> Result<Hash, EthSubmitterError> {
        let entered_ns = journal::unix_ns();
        let signer = self.signer.as_ref();
        let submitter_from = signer.address();
        let chain_id = self.chain_id().await?;
        let journal = std::env::var_os("NEAT_ETH_OUTBOX_DIR")
            .filter(|_| chain_id == 1)
            .map(|root| std::path::PathBuf::from(root).join(format!("{chain_id}-{submitter_from}")));
        if let (Some(dir), Some(id)) = (&journal, intent) &&
            let Some(hash) = self.existing_intent(dir, id).await?
        {
            return Ok(hash);
        }
        let quote = async {
            let block = self.latest_gas_block().await?;
            let pricing = self.gas_pricing(&block, require_eip1559).await?;
            let gas = self
                .estimate_gas(submitter_from, to, input.clone(), block.gas_limit, pricing)
                .await?;
            Ok::<_, EthSubmitterError>((pricing, gas))
        };
        let nonces = async {
            if journal.is_some() {
                let snapshot = tokio::try_join!(
                    self.latest_nonce(submitter_from),
                    self.pending_nonce(submitter_from, None)
                )?;
                Ok::<_, EthSubmitterError>(Some(snapshot))
            } else {
                Ok(None)
            }
        };
        let ((pricing, gas_estimate), nonce_hint) = tokio::try_join!(quote, nonces)?;
        // This estimate is also the gas limit we sign. Rollups can charge separate fees.
        let (expected_price, maximum_price) = match pricing {
            GasPricing::Legacy(price) => (price, price),
            GasPricing::Eip1559 {
                base_fee_per_gas,
                max_fee_per_gas,
                max_priority_fee_per_gas,
            } => (base_fee_per_gas + max_priority_fee_per_gas, max_fee_per_gas),
        };
        tracing::debug!(
            chain_id,
            ?to,
            gas_estimate,
            estimated_gas_fee_wei = % (U256::from(gas_estimate) * U256::from(expected_price)),
            max_gas_fee_wei = % (U256::from(gas_estimate) * U256::from(maximum_price)),
            "EVM gas quote"
        );
        let to = to.map_or(TxKind::Create, TxKind::Call);
        let sign = |nonce| {
            let input = input.clone();
            async move {
                match pricing {
                    GasPricing::Legacy(gas_price) => {
                        sign_transaction(
                            signer,
                            TxLegacy {
                                nonce,
                                gas_price,
                                gas_limit: gas_estimate,
                                to,
                                value: U256::ZERO,
                                input,
                                chain_id: Some(chain_id),
                            },
                        )
                        .await
                    }
                    GasPricing::Eip1559 {
                        max_fee_per_gas,
                        max_priority_fee_per_gas,
                        ..
                    } => {
                        sign_transaction(
                            signer,
                            TxEip1559 {
                                chain_id,
                                nonce,
                                gas_limit: gas_estimate,
                                max_fee_per_gas,
                                max_priority_fee_per_gas,
                                to,
                                value: U256::ZERO,
                                input,
                                access_list: Default::default(),
                            },
                        )
                        .await
                    }
                }
                .context("Failed to sign the transaction.")
                .map_err(EthSubmitterError::Other)
            }
        };
        if let Some(dir) = journal {
            let allocation_start_ns = journal::unix_ns();
            let hash = self
                .journal_send(&dir, submitter_from, intent, nonce_hint, sign)
                .await?;
            journal::write_timing(
                &dir,
                hash,
                format!(
                    r#""event":"submit","submit_enter_unix_ns":{entered_ns},"allocation_start_unix_ns":{allocation_start_ns}"#
                ),
            );
            return Ok(hash);
        }
        self.sign_and_send_pending_nonce_transaction(submitter_from, sign).await
    }

    /// Submit an already-signed raw Ethereum transaction.
    pub async fn submit_sender_call(&self, raw_tx: AlloyBytes) -> Result<Hash, EthSubmitterError> {
        let sent: EthSendTransactionResp = self.client.request(EthSendRawTransaction(raw_tx)).await?;
        Ok(sent.0)
    }

    /// Submit a Lyquor call through the sequence backend contract, translating certified EVM calls.
    pub async fn submit_certified_call(&self, to: Address, call: CallParams) -> Result<Hash, EthSubmitterError> {
        if matches!(
            call.method.as_str(),
            "__lyquor_oracle_on_epoch_advance" | "__lyquor_oracle_on_epoch_finalize"
        ) {
            let id = NEXT_EPOCH_TRACE.fetch_add(1, Ordering::Relaxed);
            return EPOCH_SUBMISSION
                .scope(id, async move {
                    let result = self.submit_certified_inner(to, call).await;
                    match &result {
                        Ok(hash) => tracing::info!(trace_id = id, %hash, "epoch submission completed"),
                        Err(_) => tracing::info!(trace_id = id, "epoch submission failed"),
                    }
                    result
                })
                .await;
        }
        self.submit_certified_inner(to, call).await
    }

    async fn submit_certified_inner(&self, to: Address, call: CallParams) -> Result<Hash, EthSubmitterError> {
        let mut call = call;
        let Some(envelope) = lyquor_primitives::decode_by_fields!(
            call.input.as_ref(),
            cert: OracleCert,
            input_raw: lyquor_primitives::Bytes
        ) else {
            return self
                .submit_contract_call(to, Self::encode_submit_certified_calls(call))
                .await;
        };
        let _ = EPOCH_SUBMISSION.try_with(|id| {
            let nonce = lyquor_primitives::hex::encode(envelope.cert.header.nonce.as_bytes());
            tracing::info!(trace_id = *id, %nonce, method = %call.method, "epoch certificate correlation");
            epoch_mark("certificate_observed_at_submitter");
        });
        let (target, eth_contract) = match envelope.cert.header.target.target {
            OracleServiceTarget::EVM { target, eth_contract } => (target, eth_contract),
            OracleServiceTarget::RemoteEvm {
                target,
                eth_contract,
                chain_id,
            } => {
                if to != eth_contract || self.chain_id().await? != chain_id {
                    return Err(anyhow::anyhow!("Wrong remote EVM receiver or chain ID.").into());
                }
                (target, eth_contract)
            }
            OracleServiceTarget::LVM(_) => {
                return self
                    .submit_contract_call(to, Self::encode_submit_certified_calls(call))
                    .await;
            }
            OracleServiceTarget::SVM { .. } => {
                return Err(anyhow::anyhow!("Solana oracle destinations cannot be submitted through Ethereum.").into());
            }
        };

        let group = call.group.clone();
        let is_epoch_advance = call.origin == Address::ZERO &&
            call.abi == InputABI::Lyquor &&
            group == "oracle::internal" &&
            call.method == "__lyquor_oracle_on_epoch_advance";

        let (input_raw, topic_str, has_config_delta) = if is_epoch_advance {
            let payload = lyquor_primitives::decode_by_fields!(
                envelope.input_raw.as_ref(),
                topic: String,
                config_delta: lyquor_primitives::oracle::OracleConfigDelta,
                change_count: u32
            )
            .ok_or_else(|| anyhow::anyhow!("Missing or invalid epoch advance payload."))?;
            let config_delta = lyquor_primitives::oracle::eth::OracleConfigDelta::try_from(payload.config_delta)
                .map_err(|_| {
                    anyhow::anyhow!("Invalid oracle signer key length in config delta (expected 32 bytes).")
                })?;
            let has_config_delta =
                config_delta.thresholdChanged || !config_delta.upsert.is_empty() || !config_delta.remove.is_empty();
            let config_delta = crate::eth::OracleConfigDelta {
                upsert: config_delta
                    .upsert
                    .into_iter()
                    .map(|signer| crate::eth::OracleSigner {
                        id: signer.id,
                        nodeID: signer.nodeID,
                    })
                    .collect(),
                remove: config_delta.remove,
                thresholdChanged: config_delta.thresholdChanged,
                threshold: config_delta.threshold,
            };
            (
                (config_delta, payload.change_count).abi_encode_params().into(),
                payload.topic,
                has_config_delta,
            )
        } else {
            (
                AlloyBytes::from(envelope.input_raw.to_vec()),
                group
                    .split_once("::")
                    .map_or(group.as_str(), |(topic, _)| topic)
                    .to_string(),
                false,
            )
        };

        let cfg_hash: B256 = B256::from_slice(envelope.cert.header.config_hash.as_bytes());
        let seq_id: B256 = <[u8; 32]>::from(envelope.cert.header.target.evm_signing_domain()).into();
        let topic = alloy_primitives::keccak256(topic_str.as_bytes());
        let group_hash = alloy_primitives::keccak256(group.as_bytes());
        let nonce: B256 = <lyquor_primitives::HashBytes as Into<[u8; 32]>>::into(envelope.cert.header.nonce).into();
        let signatures: Vec<AlloyBytes> = envelope.cert.signatures.iter().map(|sig| sig.clone().into()).collect();

        let oc = crate::eth::OracleCert {
            header: crate::eth::OracleHeader {
                proposer: <[u8; 32]>::from(envelope.cert.header.proposer).into(),
                topic,
                group: group_hash,
                target,
                seqId: seq_id,
                ethContract: eth_contract,
                configHash: cfg_hash,
                epoch: envelope.cert.header.epoch,
                nonce,
            },
            hasConfigDelta: has_config_delta,
            signers: envelope.cert.signers,
            signatures,
        };

        // Different signing quorums may certify the same delivery.
        let mut identity = oc.clone();
        identity.signers = Default::default();
        identity.signatures.clear();
        let mut logical_call = call.clone();
        logical_call.input = (input_raw.clone(), identity).abi_encode_params().into();
        let intent = alloy_primitives::keccak256((to, Self::encode_submit_certified_calls(logical_call)).abi_encode());
        call.input = (input_raw, oc).abi_encode_params().into();
        self.submit_transaction(Some(to), Self::encode_submit_certified_calls(call), true, Some(intent))
            .await
    }

    /// Deploy a contract creation transaction and return the created contract address.
    pub async fn deploy_contract(&self, data: AlloyBytes) -> Result<Address, EthSubmitterError> {
        let tx_hash = self.submit_transaction(None, data, false, None).await?;
        self.wait_for_deploy_address(tx_hash).await
    }
}

async fn sign_transaction<S: Signer + ?Sized, T: SignableTransaction<Signature> + RlpEcdsaEncodableTx>(
    signer: &S, tx: T,
) -> anyhow::Result<AlloyBytes> {
    let signature = signer.sign_hash(&tx.signature_hash()).await?;
    let signed = tx.into_signed(signature);
    let mut buf = Vec::new();
    signed.eip2718_encode(&mut buf);
    Ok(buf.into())
}
