use alloy_sol_types::{SolCall, SolValue};
use futures::{FutureExt as _, future::BoxFuture};
use lyquor_api::anyhow;
use lyquor_api::interface::FetchOracleInfo;
use lyquor_eth::eth;
use lyquor_jsonrpc::client::ClientHandle;
use lyquor_jsonrpc::types::{
    Block, BlockNumber, EthCall, EthCallResp, EthCallTx, EthGetBlockByNumber, EthGetBlockByNumberResp,
};
use lyquor_primitives::{Address, U256, alloy_primitives, oracle::OracleServiceTarget};
use std::task::{Context as TaskContext, Poll};
use std::{collections::HashSet, sync::Arc};
use tower::Service;

/// Ethereum-backed oracle info service for sequence backend contracts.
#[derive(Clone)]
pub struct OracleService {
    client: ClientHandle,
    finality_tag: BlockNumber,
    included_receivers: Arc<HashSet<Address>>,
}

impl OracleService {
    /// Create an oracle service that reads through the given client and finality tag.
    pub fn new(client: ClientHandle, finality_tag: BlockNumber) -> Self {
        Self {
            client,
            finality_tag,
            included_receivers: Arc::default(),
        }
    }

    /// Opt specific receiver contracts into reads at the latest included block.
    /// The default policy remains unchanged for every other receiver.
    pub fn with_included_receivers(mut self, receivers: impl IntoIterator<Item = Address>) -> Self {
        self.included_receivers = Arc::new(receivers.into_iter().collect());
        self
    }
}

impl Service<FetchOracleInfo> for OracleService {
    type Response = Option<lyquor_primitives::oracle::OracleEpochInfo>;
    type Error = anyhow::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, msg: FetchOracleInfo) -> Self::Future {
        let client = self.client.clone();
        let (eth_contract, remote) = match msg.target.target {
            OracleServiceTarget::EVM { eth_contract, .. } => (eth_contract, false),
            OracleServiceTarget::RemoteEvm { eth_contract, .. } => (eth_contract, true),
            _ => return async { Ok(None) }.boxed(),
        };
        let block_tag = oracle_block_tag(self.finality_tag, &self.included_receivers, eth_contract);
        let topic = alloy_primitives::keccak256(msg.topic.as_bytes());
        let scoped_topic = remote.then(|| {
            let domain = msg.target.evm_signing_domain();
            alloy_primitives::keccak256([domain.as_bytes(), topic.as_slice()].concat())
        });
        async move {
            let Some(block) = observed_block_number(&client, block_tag).await else {
                return Ok(None);
            };
            let block = BlockNumber::Quantity(U256::from(block));
            if let Some(key) = scoped_topic {
                let Some(scoped) = fetch_oracle_info(&client, block, eth_contract, key, msg.full_config).await else {
                    return Ok(None);
                };
                if scoped.epoch != 0 {
                    return Ok(Some(scoped));
                }
                // Legacy single-source receivers store their state under the plain topic.
                // Shared receivers reserve that key and keep all state under the scoped keys.
                return Ok(fetch_oracle_info(&client, block, eth_contract, topic, msg.full_config)
                    .await
                    .or(Some(scoped)));
            }
            Ok(fetch_oracle_info(&client, block, eth_contract, topic, msg.full_config).await)
        }
        .boxed()
    }
}

fn oracle_block_tag(default: BlockNumber, included: &HashSet<Address>, receiver: Address) -> BlockNumber {
    if included.contains(&receiver) {
        BlockNumber::Latest
    } else {
        default
    }
}

async fn observed_block_number(client: &ClientHandle, block_tag: BlockNumber) -> Option<u64> {
    let observed: Block = client
        .request::<EthGetBlockByNumber, EthGetBlockByNumberResp>(EthGetBlockByNumber {
            block: block_tag,
            full_tx: false,
        })
        .await
        .ok()?
        .0?;
    match observed.number {
        BlockNumber::Quantity(bn) => Some(bn.to()),
        _ => None,
    }
}

async fn fetch_oracle_info(
    client: &ClientHandle, block_number: BlockNumber, eth_contract: Address, topic: alloy_primitives::B256,
    full_config: bool,
) -> Option<lyquor_primitives::oracle::OracleEpochInfo> {
    let get_epoch_input = eth::ISequenceBackend::getEpochCall { topic }.abi_encode();
    let epoch_ret: EthCallResp = client
        .request(EthCall {
            tx: EthCallTx {
                from: None,
                to: Some(eth_contract),
                gas: None,
                gas_price: None,
                value: None,
                data: Some(get_epoch_input.into()),
            },
            block_number,
        })
        .await
        .ok()?;
    let get_hash_input = eth::ISequenceBackend::getConfigHashCall { topic }.abi_encode();
    let hash_ret: EthCallResp = client
        .request(EthCall {
            tx: EthCallTx {
                from: None,
                to: Some(eth_contract),
                gas: None,
                gas_price: None,
                value: None,
                data: Some(get_hash_input.into()),
            },
            block_number,
        })
        .await
        .ok()?;
    let get_count_input = eth::ISequenceBackend::getChangeCountCall { topic }.abi_encode();
    let count_ret: EthCallResp = client
        .request(EthCall {
            tx: EthCallTx {
                from: None,
                to: Some(eth_contract),
                gas: None,
                gas_price: None,
                value: None,
                data: Some(get_count_input.into()),
            },
            block_number,
        })
        .await
        .ok()?;
    let epoch = eth::ISequenceBackend::getEpochCall::abi_decode_returns(epoch_ret.0.as_ref()).ok()?;
    let config_hash = eth::ISequenceBackend::getConfigHashCall::abi_decode_returns(hash_ret.0.as_ref()).ok()?;
    let change_count = eth::ISequenceBackend::getChangeCountCall::abi_decode_returns(count_ret.0.as_ref()).ok()?;
    let config_hash: lyquor_primitives::HashBytes = config_hash.0.into();
    let config = if full_config && config_hash != [0; 32].into() {
        let get_config_input = eth::ISequenceBackend::getConfigCall { topic }.abi_encode();
        let config_ret: EthCallResp = client
            .request(EthCall {
                tx: EthCallTx {
                    from: None,
                    to: Some(eth_contract),
                    gas: None,
                    gas_price: None,
                    value: None,
                    data: Some(get_config_input.into()),
                },
                block_number,
            })
            .await
            .ok()?;
        let config = eth::ISequenceBackend::getConfigCall::abi_decode_returns(config_ret.0.as_ref()).ok()?;
        let actual_hash: lyquor_primitives::Hash = alloy_primitives::keccak256(config.abi_encode()).0.into();
        if actual_hash != config_hash.into_inner() {
            return None;
        }
        Some(lyquor_primitives::oracle::OracleConfig {
            committee: config
                .committee
                .into_iter()
                .map(|signer| lyquor_primitives::oracle::OracleSigner {
                    id: signer.id,
                    key: signer.nodeID.as_slice().to_vec().into(),
                })
                .collect(),
            threshold: config.threshold,
        })
    } else {
        None
    };
    Some(lyquor_primitives::oracle::OracleEpochInfo {
        epoch,
        config_hash,
        change_count,
        config,
    })
}
