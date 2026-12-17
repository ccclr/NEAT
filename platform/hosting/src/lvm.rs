use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::egress::{Egress, EgressConfig};
use async_trait::async_trait;
use lyquor_api::{
    anyhow,
    call::CallParams,
    interface::{
        FetchOracleInfo, GetAddressByEd25519, GetAddressByEd25519Service, GetEd25519ByAddress,
        GetEd25519ByAddressService, GetEthContractAddr, GetEthContractAddrService, InterCallService, OnInterCall,
        OracleInfoService, SubmitCall, SubmitService,
    },
    store::{KVStore, KVStoreError, StoreFuture},
};
use lyquor_crypto as crypto;
use lyquor_primitives::oracle::OracleTarget;
use lyquor_primitives::{
    Address, Bytes, ConsoleSink, LyquidID, LyquidNumber, NodeID, SequenceBackendID, encode_object,
};
use lyquor_upc::{CallHeader, MulticastContext, RemoteObj};
use lyquor_vm::{RuntimeEnv, lyquid};
use thiserror::Error;
use tokio::sync::mpsc;
use tower::{ServiceExt, util::BoxCloneSyncService};

/// Per-Lyquid stores required to construct a VM instance.
pub struct ProcessStores {
    pub vm: lyquor_vm::InstanceStores,
    pub progress: Arc<dyn KVStore>,
}

/// Factory that returns namespaced stores for a Lyquid process.
pub type ProcessStoreFactory = Arc<dyn Fn(LyquidID) -> StoreFuture<Result<ProcessStores, KVStoreError>> + Send + Sync>;

/// Sequencing services exposed to hosted Lyquid VM host APIs.
#[derive(Clone)]
pub struct Sequencer {
    pub inter: InterCallService,
    pub submit: SubmitService,
    pub fetch_oracle_info: OracleInfoService,
}

/// Bartender lookup services exposed to hosted Lyquid VM host APIs.
#[derive(Clone, Debug)]
pub struct Bartender {
    pub get_address_by_ed25519: GetAddressByEd25519Service,
    pub get_ed25519_by_address: GetEd25519ByAddressService,
    pub get_eth_contract_address: GetEthContractAddrService,
}

/// Console output emitted by a hosted Lyquid.
#[derive(Debug, Clone)]
pub struct ConsoleOutput {
    pub sink: ConsoleSink,
    pub data: String,
}

/// Trigger registration or removal requested by a hosted Lyquid (see [`lyquor_primitives::TriggerMode`]).
#[derive(Debug, Clone)]
pub struct Trigger {
    pub group: String,
    pub method: String,
    pub input: Vec<u8>,
    pub version: LyquidNumber,
    pub mode: lyquor_primitives::TriggerMode,
}

/// Service used by VM host APIs to register or stop triggers.
pub type TriggerService = BoxCloneSyncService<Trigger, (), anyhow::Error>;
/// Shared VM instance type for hosting runtime environments.
pub type Instance = lyquor_vm::Instance<Env>;

#[derive(Clone)]
struct NodeEnv {
    upc: lyquor_upc::Requester<lyquor_vm::instance::Error>,
    node_id: NodeID,
    sequencer: Option<Sequencer>,
    sig_provider: Arc<crypto::SigProvider>,
    bartender: Option<Bartender>,
    // Chain-level constant available to every instance (including bartender,
    // which runs without the registry-backed `Bartender` service bundle).
    sequence_backend_id: SequenceBackendID,
}

#[derive(Clone)]
struct LyquidEnv {
    lyquid_id: LyquidID,
    console: Option<mpsc::Sender<ConsoleOutput>>,
    egress: Egress,
    trigger: Option<TriggerService>,
}

/// Runtime environment captured by hosted Lyquid VM instances.
#[derive(Clone)]
pub struct Env {
    node: NodeEnv,
    lyquid: LyquidEnv,
}

impl Env {
    fn sequencer(&self) -> Option<&Sequencer> {
        self.node.sequencer.as_ref()
    }
}

impl lyquor_vm::RuntimeEnv for Env {
    fn get_lyquid_id(&self) -> LyquidID {
        self.lyquid.lyquid_id
    }

    fn get_node_id(&self) -> NodeID {
        self.node.node_id
    }
}

/// Errors returned while constructing or wiring hosted VM runtime state.
#[derive(Debug, Error)]
pub enum VmRuntimeError {
    #[error("VM: {0}")]
    VM(#[from] lyquor_vm::Error),
    #[error("UPC: {0}")]
    UPC(#[from] lyquor_upc::Error<lyquor_vm::instance::Error>),
}

type HostAPIFunc = lyquor_vm::barrel::HostAPIFunc<lyquor_vm::instance::Host<Env>>;

lazy_static::lazy_static! {
    static ref LVM_CONSOLE: HostAPIFunc = lyquor_vm::host_api!((host: Host<Env>; sink: ConsoleSink, data: String) {
        // Silently drop the message if the output is not available.
        if let Some(console) = &host.env.lyquid.console {
            console.send(ConsoleOutput {
                sink,
                data,
            }).await.ok();
        }
        Ok(())
    });

    static ref LVM_UPC: HostAPIFunc = lyquor_vm::host_api!((host: Host<Env>;
            target: LyquidID, group: Option<String>, method: String, input: Vec<u8>, client_params: Option<Bytes>, timeout_ms: Option<u64>) -> Vec<u8> {
        if host.category != lyquor_primitives::StateCategory::Instance {
            return Err(lyquid::LyquidError::LyquorRuntime(
                "`universal_procedural_call` only allowed in instance functions".to_string(),
            ));
        }
        let timeout = timeout_ms.map_or_else(
            || tokio::time::Duration::from_secs(lyquor_upc::message::UPC_PROCEDURE_TIMEOUT_DEFAULT),
            Duration::from_millis,
        );

        tracing::trace!(
            lyquid_id = %host.env.lyquid.lyquid_id,
            target_lyquid_id = %target,
            group = ?group,
            method = %method,
            input_bytes = input.len(),
            client_params_bytes = client_params.as_ref().map_or(0, Bytes::len),
            timeout_ms = timeout.as_millis() as u64,
            "host handling UPC call"
        );

        let number = if target == host.env.lyquid.lyquid_id {
            Some(*host.version.read().await)
        } else {
            None
        };
        let lease = lyquor_vm::scheduler::CERTIFICATION_LEASE.try_with(|lease| *lease).ok();
        let context = lease.map(|(deadline, id)| {
            let mut headers = lyquor_upc::message::ContextHeaders::new();
            headers.insert("cert-deadline-ms", deadline.into());
            headers.insert("cert-message", id.to_string().parse().expect("hex ID is a header value"));
            headers
        });
        host.env.node.upc.call(CallHeader {
            lyquid: target,
            method,
            number,
            group,
            timeout,
            context,
        }, RemoteObj::from_encoded(input.into()), client_params, None).await
            .map_err(|e| lyquid::LyquidError::LyquorRuntime(format!("UPC failed: {e}")))
            .map(|r| Vec::from(r.to_encoded()))
    });

    static ref LVM_INTER_LYQUID_CALL: HostAPIFunc = lyquor_vm::host_api!((host: Host<Env>;
            callee: LyquidID, method: String, input: Vec<u8>) -> Vec<u8> {
        if host.category != lyquor_primitives::StateCategory::Network {
            return Err(lyquid::LyquidError::LyquorRuntime(
                "`inter_lyquid_call` only allowed in network functions".to_string(),
            ));
        }

        let pos = *host.chain_pos.read().await;
        if let Some(sys) = host.env.sequencer() {
            let caller = host.env.lyquid.lyquid_id;
            sys.inter
                .clone()
                .oneshot(OnInterCall {
                    origin: caller.into(), // TODO: pass on the real origin
                    caller,
                    callee,
                    method,
                    input,
                    pos,
                })
                .await
                .map_err(|e| lyquid::LyquidError::LyquorRuntime(format!("error during service call: {e:?}")))
        } else {
            Err(lyquid::LyquidError::LyquorRuntime("InterCallSys not available".into()))
        }
    });

    static ref LVM_SUBMIT_CALL: HostAPIFunc = lyquor_vm::host_api!((host: Host<Env>; call: CallParams, signed: bool) -> Vec<u8> {
        if host.category != lyquor_primitives::StateCategory::Instance {
            return Err(lyquid::LyquidError::LyquorRuntime(
                "`submit_call` only allowed in instance functions".to_string(),
            ));
        }

        let lyquid = host.env.lyquid.lyquid_id;
        if let Some(sys) = host.env.sequencer() {
            sys.submit.clone().oneshot(SubmitCall {
                lyquid,
                params: call,
                signed,
            }).await.map_err(|e|
                lyquid::LyquidError::LyquorRuntime(format!("submit call error: {e:?}"))
            )
        } else {
            Err(lyquid::LyquidError::LyquorRuntime("submit call recipient unavailable".into()))
        }
    });

    static ref LVM_SIGN: HostAPIFunc = lyquor_vm::host_api!((host: Host<Env>;
            msg: Bytes,
            cipher: lyquor_primitives::Cipher) -> lyquor_primitives::Signature {
        if host.category != lyquor_primitives::StateCategory::Instance {
            return Err(lyquid::LyquidError::LyquorRuntime(
                "`sign` only allowed in instance functions".to_string(),
            ));
        }

        let sig = host.env.node.sig_provider.sign(cipher, msg).await.unwrap_or_else(Bytes::new);
        Ok(sig)
    });

    static ref LVM_VERIFY: HostAPIFunc = lyquor_vm::host_api!((host: Host<Env>;
            msg: Bytes,
            cipher: lyquor_primitives::Cipher,
            sig: Bytes,
            pubkey: Bytes) -> bool {
        Ok(host.env.node.sig_provider.verify(cipher, msg, sig, pubkey).await)
    });

    static ref LVM_RNG: HostAPIFunc = lyquor_vm::host_api!((host: Host<Env>; length: usize) -> Vec<u8> {
        if host.category != lyquor_primitives::StateCategory::Instance {
            return Err(lyquid::LyquidError::LyquorRuntime(
                "random_bytes only allowed in instance functions (for now)".to_string(),
            ));
        }

        let len = if length > 256 {
            256
        } else {
            length
        };
        use rand::Rng;
        let mut bytes = vec![0u8; len];
        rand::rng().fill_bytes(&mut bytes);
        Ok(bytes)
    });

    static ref LVM_GET_TIME: HostAPIFunc = lyquor_vm::host_api!((host: Host<Env>;) -> u64 {
        if host.category != lyquor_primitives::StateCategory::Instance {
            return Err(lyquid::LyquidError::LyquorRuntime(
                "`systime` only allowed in instance functions".to_string(),
            ));
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| lyquid::LyquidError::LyquorRuntime(format!("System time before unix epoch: {e}.")))?;
        u64::try_from(now.as_millis())
            .map_err(|_| lyquid::LyquidError::LyquorRuntime("Timestamp overflow.".to_string()))
    });

    static ref LVM_HTTP_REQUEST: HostAPIFunc = lyquor_vm::host_api!((host: Host<Env>;
            request: lyquid::http::Request,
            options: Option<lyquid::http::RequestOptions>) -> lyquid::http::Response {
        if host.category != lyquor_primitives::StateCategory::Instance {
            return Err(lyquid::LyquidError::LyquorRuntime(
                "`http_request` only allowed in instance functions".to_string(),
            ));
        }

        host.env.lyquid.egress.clone().send(request, options).await
    });

    static ref LVM_GET_ED25519_QXY: HostAPIFunc = lyquor_vm::host_api!((host: Host<Env>; pubkey: [u8; 32]) -> (lyquor_primitives::U256, lyquor_primitives::U256) {
        let ret = crypto::ed25519::SCLPubkey::new(pubkey);
        Ok((ret.qx, ret.qy))
    });

    static ref LVM_GET_ADDRESS_BY_ED25519: HostAPIFunc = lyquor_vm::host_api!((host: Host<Env>; pubkey: [u8; 32]) -> Option<Address> {
        // NOTE: The result of this function is deterministic for network function, because we use the
        // same chain position here for the address retrieval.
        let pos = *host.chain_pos.read().await;
        host.env.node.bartender
            .as_ref()
            .ok_or_else(|| lyquid::LyquidError::LyquorRuntime("GetAddressByEd25519 function not supported.".into()))?
            .get_address_by_ed25519.clone()
            .oneshot(GetAddressByEd25519 {
                pos,
                id: pubkey.into(),
            })
            .await
            .map_err(|e| lyquid::LyquidError::LyquorRuntime(format!("GetAddressByEd25519 failed: {e}")))
    });

    static ref LVM_GET_ED25519_BY_ADDRESS: HostAPIFunc = lyquor_vm::host_api!((host: Host<Env>; address: Address) -> Option<NodeID> {
        let pos = *host.chain_pos.read().await;
        host.env.node.bartender
            .as_ref()
            .ok_or_else(|| lyquid::LyquidError::LyquorRuntime("GetEd25519ByAddress function not supported.".into()))?
            .get_ed25519_by_address.clone()
            .oneshot(GetEd25519ByAddress {
                pos,
                address,
            })
            .await
            .map_err(|e| lyquid::LyquidError::LyquorRuntime(format!("GetEd25519ByAddress failed: {e}")))
    });

    static ref LVM_ETH_CONTRACT: HostAPIFunc = lyquor_vm::host_api!((host: Host<Env>;) -> Option<Address> {
        // NOTE: The result of this function is deterministic for network function, because we use the
        // same chain position here for the address retrieval.
        let pos = *host.chain_pos.read().await;
        let id = host.env.get_lyquid_id();
        host.env.node.bartender
            .as_ref()
            .ok_or_else(|| lyquid::LyquidError::LyquorRuntime("eth_contract function not supported.".into()))?
            .get_eth_contract_address
            .clone()
            .oneshot(GetEthContractAddr { pos, id })
            .await
            .map_err(|e| lyquid::LyquidError::LyquorRuntime(format!("GetEthContractAddr failed: {e}")))
    });

    static ref LVM_SEQUENCE_BACKEND_ID: HostAPIFunc = lyquor_vm::host_api!((host: Host<Env>;) -> SequenceBackendID {
        Ok(host.env.node.sequence_backend_id)
    });

    static ref LVM_FETCH_ORACLE_INFO: HostAPIFunc = lyquor_vm::host_api!((host: Host<Env>;
            topic: String,
            target: OracleTarget,
            full_config: bool) -> Option<lyquor_primitives::oracle::OracleEpochInfo> {
        if host.category != lyquor_primitives::StateCategory::Instance {
            return Err(lyquid::LyquidError::LyquorRuntime(
                "`fetch_oracle_info` only allowed in instance functions".to_string(),
            ));
        }
        if target.seq_id != host.env.node.sequence_backend_id {
            return Ok(None);
        }

        let query = FetchOracleInfo {
            pos: *host.chain_pos.read().await,
            topic,
            target,
            full_config,
        };
        // NOTE: Query routing is currently local-only and does not dispatch by
        // `query.target.seq_id`. Cross-backend settlement should route by seq_id.
        host.env
            .sequencer()
            .ok_or_else(|| lyquid::LyquidError::LyquorRuntime(
                "fetch_oracle_info service unavailable.".into(),
            ))?
            .fetch_oracle_info
            .clone()
            .oneshot(query)
            .await
            .map_err(|e| lyquid::LyquidError::LyquorRuntime(format!("FetchOracleInfo failed: {e}")))
    });

    static ref LVM_TRIGGER: HostAPIFunc = lyquor_vm::host_api!((host: Host<Env>; group: String, method: String, input: Vec<u8>, mode: lyquor_primitives::TriggerMode) -> () {
        // NOTE: Network and instance functions can both trigger instance functions directly, but
        // commit-mode triggers are only valid from network functions. This function should not
        // return anything.
        if matches!(mode, lyquor_primitives::TriggerMode::Commit)
            && host.category != lyquor_primitives::StateCategory::Network
        {
            return Err(lyquid::LyquidError::LyquorRuntime(
                "`TriggerMode::Commit` only allowed in network functions".to_string(),
            ));
        }

        let version = *host.version.read().await;
        host.env.lyquid.trigger
            .as_ref()
            .ok_or_else(|| lyquid::LyquidError::LyquorRuntime("`trigger` not supported.".into()))?
            .clone()
            .oneshot(Trigger {
                    group,
                    method,
                    input,
                    version,
                    mode,
                })
            .await
            .map_err(|_| lyquid::LyquidError::LyquorRuntime("Trigger failed: trigger queue is closed".into()))?;
        Ok(())
    });
}

struct Endpoint {
    instance: Instance,
    sig_provider: Arc<crypto::SigProvider>,
    native_oracle_image: Option<u32>,
}

// These decode the existing generated prepare payload, including its field order.
#[derive(serde::Serialize, serde::Deserialize)]
struct NativeOracleMember {
    id: u32,
    key_lvm: [u8; 32],
    key_evm: Address,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct NativeOracleConfig {
    committee: std::collections::BTreeMap<NodeID, NativeOracleMember>,
    threshold: u16,
    epoch: u32,
}

fn native_oracle_prepare(
    header: &CallHeader, client_params: &Bytes,
) -> Option<(Vec<NodeID>, lyquid::oracle_aggregation::ValidationAggregation)> {
    use lyquid::oracle_aggregation::ValidationAggregation;
    use lyquor_primitives::oracle::OracleHeader;
    if header.method != "validate" || header.group.as_deref()? != "oracle::single_phase::facts" {
        return None;
    }
    let args = lyquor_primitives::decode_by_fields!(
        client_params.as_ref(),
        callee: Vec<NodeID>, header: OracleHeader, yea_msg: Bytes, nay_msg: Bytes, config: NativeOracleConfig
    )?;
    let cipher = args.header.target.cipher();
    let members = args.config.committee.into_iter().map(|(node, signer)| {
        let key = match cipher {
            lyquor_primitives::Cipher::Ed25519 => Bytes::copy_from_slice(&signer.key_lvm),
            lyquor_primitives::Cipher::Secp256k1 => Bytes::copy_from_slice(signer.key_evm.as_slice()),
        };
        (node, signer.id, key)
    });
    Some((
        args.callee,
        ValidationAggregation::new(args.header, args.yea_msg, args.nay_msg, members, args.config.threshold),
    ))
}

fn native_oracle_response(
    aggregation: &mut lyquid::oracle_aggregation::ValidationAggregation, provider: &crypto::SigProvider, from: NodeID,
    returned: &RemoteObj,
) -> Result<Option<RemoteObj>, lyquor_upc::Error<lyquor_vm::instance::Error>> {
    let vote =
        lyquor_primitives::decode_object::<lyquid::LyquidResult<lyquid::oracle_aggregation::ValidationResponse>>(
            &returned.to_encoded(),
        )
        .ok_or_else(|| {
            lyquor_upc::Error::Call(lyquor_vm::instance::Error::Setup(anyhow::anyhow!(
                "Invalid Oracle validation response"
            )))
        })?;
    Ok(vote
        .ok()
        .and_then(|vote| {
            aggregation.add_response(from, vote, |msg, cipher, sig, key| {
                provider.verify_immediate(cipher, msg, sig, key)
            })
        })
        .map(|certificate| RemoteObj::from_encoded(encode_object(&certificate).into())))
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let id = self.instance.id();
        f.debug_struct("Endpoint").field("instance", &id).finish()
    }
}

#[derive(Clone)]
struct UpcCacheEntry {
    barrel: Arc<lyquor_vm::instance::Barrel<Env>>,
    cache_ptr: Option<lyquid::upc::CachePtr>,
}

#[async_trait]
impl lyquor_upc::Caller for Endpoint {
    type Error = lyquor_vm::instance::Error;

    #[tracing::instrument(level = "trace", skip(context))]
    async fn on_prepare(
        &self, header: &mut CallHeader, client_params: Bytes, context: &MulticastContext<Self::Error>,
    ) -> Result<Vec<NodeID>, Self::Error> {
        // Opt in only for a pinned Lyquid using the standard generated Oracle handlers.
        if let Some(image) = self.native_oracle_image {
            let number = match header.number {
                Some(number) => number,
                None => self.instance.latest_number().await,
            };
            if number.image == image &&
                let Some((peers, aggregation)) = native_oracle_prepare(header, &client_params)
            {
                header.number = Some(number);
                *context.cache.lock().await = Some(Box::new(aggregation));
                tracing::info!(lyquid = %header.lyquid, image, "NEAT native Oracle aggregation");
                return Ok(peers);
            }
        }
        let input = lyquid::upc::PrepareInput {
            client_params: client_params.clone(),
        };
        let barrel = {
            let number = match header.number {
                Some(n) => n,
                // NOTE: Only execute latest_number() if not given.
                None => self.instance.latest_number().await,
            };
            // Write back exact lyquor number to header
            header.number = Some(number);
            self.instance
                .get_instance_barrel(number)
                .await
                .map_err(|e| lyquor_vm::instance::Error::Setup(e.into()))?
        };

        let call_params = CallParams::builder()
            .caller(Address::ZERO)
            .method(header.method.clone())
            .input(encode_object(&input).into())
            .group({
                let mut group = lyquor_primitives::GROUP_UPC_PREPARE.to_string();
                if let Some(ref suffix) = header.group {
                    group.push_str("::");
                    group.push_str(suffix);
                }
                group
            })
            .build();
        let call = barrel.call_func_decoded(
            call_params,
            Some((
                lyquor_vm::scheduler::RunOptions::new(lyquor_vm::scheduler::RunSource::UpcPrepare),
                self.instance.scheduler(),
            )),
        );
        let result: Result<lyquid::upc::PrepareOutput, Self::Error> = call.await.map_err(std::convert::Into::into);
        let result = result?;

        {
            let mut cache = context.cache.lock().await;
            *cache = Some(Box::new(UpcCacheEntry {
                barrel,
                cache_ptr: result.cache,
            }));
        }

        Ok(result.result)
    }

    #[tracing::instrument(level = "trace", skip(context, returned))]
    async fn on_return(
        &self, header: CallHeader, from: NodeID, context: &MulticastContext<Self::Error>,
        returned: Result<RemoteObj, lyquor_upc::Error<Self::Error>>,
    ) -> Result<Option<RemoteObj>, lyquor_upc::Error<Self::Error>> {
        let id = context.id;
        let returned = returned?;
        if header.method == "validate" &&
            header
                .group
                .as_deref()
                .is_some_and(|group| group.ends_with("::__epoch"))
        {
            let vote = lyquor_primitives::decode_object::<
                lyquid::LyquidResult<lyquid::oracle_aggregation::ValidationResponse>,
            >(&returned.to_encoded());
            match vote {
                Some(Err(error)) => tracing::warn!(peer = %from, error = ?error, "NEAT epoch vote rejected"),
                Some(Ok(vote)) => tracing::info!(peer = %from, approval = vote.approval, "NEAT epoch vote decoded"),
                None => tracing::warn!(peer = %from, "NEAT epoch vote decoding failed"),
            }
        }

        let message = header
            .context
            .as_ref()
            .and_then(|h| h.get("cert-message"))
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<lyquor_primitives::B256>().ok());
        let cache_wait = std::time::Instant::now();
        let mut cache = context.cache.lock().await;
        let cache_wait_us = cache_wait.elapsed().as_micros() as u64;
        if let Some(aggregation) = cache
            .as_mut()
            .and_then(|v| v.downcast_mut::<lyquid::oracle_aggregation::ValidationAggregation>())
        {
            let started = std::time::Instant::now();
            let result = native_oracle_response(aggregation, &self.sig_provider, from, &returned);
            if let Some(message) = message {
                tracing::info!(%message, id, peer=%from, cache_wait_us, native_us=started.elapsed().as_micros() as u64, "NEAT native vote callback");
            }
            return result;
        }
        if cache.is_none() {
            let number = match header.number {
                Some(n) => n,
                // NOTE: Only execute latest_number() if not given.
                None => self.instance.latest_number().await,
            };
            *cache = Some(Box::new(UpcCacheEntry {
                barrel: self
                    .instance
                    .get_instance_barrel(number)
                    .await
                    .map_err(lyquor_upc::Error::Call)?,
                cache_ptr: None,
            }));
        }
        let cache_entry = cache
            .as_mut()
            .unwrap()
            .as_mut()
            .downcast_mut::<UpcCacheEntry>()
            .unwrap();

        let input = lyquid::upc::ResponseInput {
            from,
            id,
            returned: returned.to_encoded().into(),
            cache: cache_entry.cache_ptr,
        };
        let call_params = CallParams::builder()
            .caller(Address::ZERO)
            .method(header.method)
            .input(encode_object(&input).into())
            .group({
                let mut group = lyquor_primitives::GROUP_UPC_RESP.to_string();
                if let Some(ref suffix) = header.group {
                    group.push_str("::");
                    group.push_str(suffix);
                }
                group
            })
            .build();
        let mut options = lyquor_vm::scheduler::RunOptions::new(lyquor_vm::scheduler::RunSource::UpcResponse);
        options.trace_id = message;
        let vm_start = std::time::Instant::now();
        let call = cache_entry
            .barrel
            .call_func_decoded(call_params, Some((options, self.instance.scheduler())));
        let result: Result<lyquid::upc::ResponseOutput, lyquor_vm::instance::Error> =
            call.await.map_err(lyquor_vm::instance::Error::Barrel);
        if let Some(message) = message {
            tracing::info!(%message, id, peer=%from, cache_wait_us, vm_us=vm_start.elapsed().as_micros() as u64, "NEAT guest vote callback");
        }
        let result = match result {
            Err(lyquor_vm::instance::Error::Barrel(lyquor_vm::barrel::Error::FuncNotFound)) => {
                // by default if upc_response event handler is not implemented, it will just
                // return the first seen result
                return Ok(Some(returned));
            }
            r => r,
        };
        let result = result.map_err(lyquor_upc::Error::Call)?;

        Ok(match result {
            lyquid::upc::ResponseOutput::Continue(cache) => {
                cache_entry.cache_ptr = cache;
                None
            }
            lyquid::upc::ResponseOutput::Return(result) => {
                *cache = None;
                Some(RemoteObj::from_encoded(result.into()))
            }
        })
    }
}

#[async_trait]
impl lyquor_upc::Callee for Endpoint {
    type Error = lyquor_vm::instance::Error;

    #[tracing::instrument(level = "trace", skip(input))]
    async fn on_call(&self, header: CallHeader, from: NodeID, input: RemoteObj) -> Result<RemoteObj, Self::Error> {
        let profile = std::env::var_os("NEAT_PROFILE_VALIDATION").is_some() &&
            header.method == "validate" &&
            header.group.as_deref() == Some("oracle::single_phase::facts");
        let id = header
            .context
            .as_ref()
            .and_then(|ctx| ctx.get("cert-message"))
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let run = async move {
            lyquor_vm::scheduler::vote_stage("entered");
            let input = encode_object(&lyquid::upc::RequestInput {
                from,
                id: 0,
                input: input.as_encoded().unwrap().into(),
            })
            .into();
            let call = {
                // TODO: Now, header should always have LYQNUM present. However this leads to a problem
                // which the LYQNUM may not be a valid one on callee(which is me here). For now let's
                // check the existance of this number and if not let's go with the latest.
                let version = match header.number {
                    Some(n) => n,
                    // NOTE: Only execute latest_number() if not given.
                    None => self.instance.latest_number().await,
                };
                let number = if self.instance.check_version(version).await {
                    version
                } else {
                    self.instance.latest_number().await
                };

                lyquor_vm::scheduler::vote_stage("version_checked");
                self.instance
                    .call_instance_func(
                        number,
                        CallParams::builder()
                            .caller(Address::ZERO)
                            .method(header.method)
                            .input(input)
                            .group({
                                let mut group = lyquor_primitives::GROUP_UPC_REQ.to_string();
                                if let Some(ref suffix) = header.group {
                                    group.push_str("::");
                                    group.push_str(suffix);
                                }
                                group
                            })
                            .build(),
                        lyquor_vm::scheduler::RunOptions::new(lyquor_vm::scheduler::RunSource::UpcRequest),
                    )
                    .await
            };
            let result: lyquid::upc::RequestOutput = call.await?;
            lyquor_vm::scheduler::vote_stage("returned");
            Ok(RemoteObj::from_encoded(result.into()))
        };
        if profile && !id.is_empty() {
            lyquor_vm::scheduler::VOTE_PROFILE
                .scope((id, std::time::Instant::now()), run)
                .await
        } else {
            run.await
        }
    }
}

/// Hosting-owned VM runtime plus UPC registration state.
pub struct VmRuntime {
    vm_engine: lyquor_vm::VmEngine,
    upc: lyquor_upc::UPC<lyquor_vm::instance::Error>,
    sequencer: Option<Sequencer>,
    egress_config: EgressConfig,
    sequence_backend_id: SequenceBackendID,
}

impl VmRuntime {
    /// Create a VM runtime bound to a network hub and optional sequencer services.
    pub fn new(
        runtime: tokio::runtime::Handle, network: Arc<lyquor_net::hub::Hub>, sequencer: Option<Sequencer>,
        egress_config: EgressConfig, sequence_backend_id: SequenceBackendID,
    ) -> Result<Self, VmRuntimeError> {
        Ok(Self {
            vm_engine: lyquor_vm::VmEngine::new(runtime)?,
            upc: lyquor_upc::UPC::new(network),
            sequencer,
            egress_config,
            sequence_backend_id,
        })
    }

    /// Replace sequencer services exposed to subsequently created instances.
    pub fn set_sequencer(&mut self, sequencer: Option<Sequencer>) {
        self.sequencer = sequencer;
    }

    /// Return a UPC requester for hosted Lyquid calls.
    pub fn requester(&self) -> lyquor_upc::Requester<lyquor_vm::instance::Error> {
        self.upc.requester()
    }

    /// Create and register a hosted VM instance with all Lyquor host APIs.
    pub async fn add_instance(
        &mut self, id: LyquidID, stores: lyquor_vm::InstanceStores, console: Option<mpsc::Sender<ConsoleOutput>>,
        bartender: Option<Bartender>, trigger: Option<TriggerService>,
        image_source: Option<lyquor_vm::instance::ImageSource>,
    ) -> Result<Instance, VmRuntimeError> {
        let upc = self.upc.requester();
        let node_id = *self.upc.node_id();
        let sig_provider = Arc::new(crypto::SigProvider::new(self.upc.signing_key().as_ref().clone()));
        let egress = Egress::new(self.egress_config.clone());
        let builder = self
            .vm_engine
            .instance_builder(
                id,
                stores,
                Env {
                    node: NodeEnv {
                        upc,
                        node_id,
                        sequencer: self.sequencer.clone(),
                        sig_provider: sig_provider.clone(),
                        bartender,
                        sequence_backend_id: self.sequence_backend_id,
                    },
                    lyquid: LyquidEnv {
                        lyquid_id: id,
                        console,
                        egress,
                        trigger,
                    },
                },
            )
            .await?;
        let instance = builder
            .with_image_source(image_source)
            .host_api("console_output", LVM_CONSOLE.clone())
            .host_api("universal_procedural_call", LVM_UPC.clone())
            .host_api("inter_lyquid_call", LVM_INTER_LYQUID_CALL.clone())
            .host_api("submit_call", LVM_SUBMIT_CALL.clone())
            .host_api("sign", LVM_SIGN.clone())
            .host_api("verify", LVM_VERIFY.clone())
            .host_api("random_bytes", LVM_RNG.clone())
            .host_api("systime", LVM_GET_TIME.clone())
            .host_api("http_request", LVM_HTTP_REQUEST.clone())
            .host_api("get_ed25519_qxy", LVM_GET_ED25519_QXY.clone())
            .host_api("get_address_by_ed25519", LVM_GET_ADDRESS_BY_ED25519.clone())
            .host_api("get_ed25519_by_address", LVM_GET_ED25519_BY_ADDRESS.clone())
            .host_api("eth_contract", LVM_ETH_CONTRACT.clone())
            .host_api("sequence_backend_id", LVM_SEQUENCE_BACKEND_ID.clone())
            .host_api("fetch_oracle_info", LVM_FETCH_ORACLE_INFO.clone())
            .host_api("trigger", LVM_TRIGGER.clone())
            .build()
            .await
            .map_err(lyquor_vm::Error::from)?;

        let instance = Arc::new(instance);
        self.upc
            .register_caller(
                &id,
                Endpoint {
                    instance: instance.clone(),
                    sig_provider: sig_provider.clone(),
                    native_oracle_image: std::env::var("NEAT_NATIVE_ORACLE_LYQUID").ok().and_then(|value| {
                        let (lyquid, image) = value.split_once('@')?;
                        (lyquid == id.to_string()).then(|| image.parse().ok()).flatten()
                    }),
                },
            )
            .await?;
        if let Err(err) = self
            .upc
            .register_callee(
                &id,
                Endpoint {
                    instance: instance.clone(),
                    sig_provider,
                    native_oracle_image: None,
                },
            )
            .await
        {
            self.upc.deregister_caller(&id);
            return Err(err.into());
        }
        Ok(instance)
    }

    /// Deregister a hosted instance from UPC caller and callee tables.
    pub fn remove_instance(&mut self, id: &LyquidID) {
        self.upc.deregister_caller(id);
        self.upc.deregister_callee(id);
    }
}
