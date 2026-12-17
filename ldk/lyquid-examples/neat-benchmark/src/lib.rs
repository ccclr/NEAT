//! Serial NEAT benchmark: independent source reads, certificate-only destination writes.
use lyquid::prelude::*;
use lyquor_primitives::{B256, InputABI};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const METHOD: &str = "accept(bytes32,bytes32,address,address,bytes)";
const MEMO: &str = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
const SYSTEM_PROGRAM: &str = "11111111111111111111111111111111";
const W1_CERTIFICATE_TTL_MS: u64 = 15 * 60 * 1000;
const W1_CERTIFICATE_CAPACITY: usize = 1024;

fn error(message: &str) -> LyquidError {
    LyquidError::LyquorRuntime(message.into())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Source {
    svm: bool,
    identity: String,
    contract: Address,
    authority: String,
    confirmations: U256,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Fact {
    id: B256,
    source: String,
    reference: String,
    index: U256,
    payload: Bytes,
}

struct W1Certificate {
    call: CallParams,
    certified_ms: u64,
}

impl Fact {
    fn encode(&self) -> Bytes {
        encode_eth_call_params!(
            self.id,
            self.source.clone(),
            self.reference.clone(),
            self.index,
            self.payload.clone()
        )
    }

    fn decode(input: &[u8]) -> Option<Self> {
        let (id, source, reference, index, payload) = decode_eth_call_params!(
            input, id: B256, source: String, reference: String, index: U256, payload: Bytes
        )?;
        Some(Self {
            id,
            source,
            reference,
            index,
            payload,
        })
    }
}

state! {
    network initializer: Address = Address::ZERO;
    network oracle facts;
    network source: Option<Source> = None;
    network destination: Option<OracleTarget> = None;
    network native_transfer_source: bool = false;
    network remote_destinations: HashMap<u64, OracleTarget> = new_hashmap();
    instance w1_certificates: HashMap<B256, W1Certificate> = new_hashmap();
}

fn rpc(source: &Source, method: &str, params: Value) -> LyquidResult<Value> {
    rpc_with_trace(source, method, params, None)
}

fn rpc_with_trace(source: &Source, method: &str, params: Value, trace_id: Option<B256>) -> LyquidResult<Value> {
    let mut request = http::Request {
        method: http::Method::Post,
        url: lyquor_api::well_known::SOURCE_RPC_API.into(),
        headers: vec![
            http::Header {
                name: "content-type".into(),
                value: b"application/json".to_vec(),
            },
            http::Header {
                name: "x-neat-source-chain".into(),
                value: source.identity.as_bytes().to_vec(),
            },
        ],
        body: Some(
            serde_json::to_vec(&json!({"jsonrpc":"2.0", "id":1, "method":method, "params":params}))
                .map_err(|_| error("RPC serialization failed"))?,
        ),
    };
    if let Some(id) = trace_id {
        request.headers.push(http::Header {
            name: "x-neat-rpc-trace".into(),
            value: format!("{id}:{method}").into_bytes(),
        });
    }
    let response = lyquor_api::http_request(request, Some(http::RequestOptions { timeout_ms: Some(8000) }))?;
    if response.status != 200 {
        return Err(error("source RPC HTTP failure"));
    }
    let value: Value = serde_json::from_slice(&response.body).map_err(|_| error("invalid source JSON"))?;
    if value.get("error").is_some() {
        return Err(error("source RPC error"));
    }
    value
        .get("result")
        .cloned()
        .ok_or_else(|| error("source RPC result missing"))
}

fn quantity(value: &Value) -> LyquidResult<U256> {
    value
        .as_str()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| error("invalid EVM quantity"))
}

fn observe(
    source: &Source, native: bool, id: B256, reference: String, index: U256, trace_id: Option<B256>,
) -> LyquidResult<Fact> {
    if native {
        return observe_native_transfer(source, id, reference, index, trace_id);
    }
    let payload = if source.svm {
        if rpc(source, "getGenesisHash", json!([]))?.as_str() != Some(source.identity.as_str()) {
            return Err(error("Solana genesis mismatch"));
        }
        let tx = rpc(
            source,
            "getTransaction",
            json!([reference, {
                "encoding":"jsonParsed", "commitment":"finalized", "maxSupportedTransactionVersion":1
            }]),
        )?;
        if tx.pointer("/transaction/signatures/0").and_then(Value::as_str) != Some(reference.as_str()) ||
            tx.pointer("/meta/err") != Some(&Value::Null)
        {
            return Err(error("missing or failed Solana transaction"));
        }
        let keys = tx
            .pointer("/transaction/message/accountKeys")
            .and_then(Value::as_array)
            .ok_or_else(|| error("missing source account keys"))?;
        if !keys
            .iter()
            .any(|key| key["pubkey"].as_str() == Some(source.authority.as_str()) && key["signer"] == true)
        {
            return Err(error("source authority did not sign"));
        }
        let i: usize = index.try_into().map_err(|_| error("instruction index overflow"))?;
        let instruction = tx
            .pointer("/transaction/message/instructions")
            .and_then(Value::as_array)
            .and_then(|instructions| instructions.get(i))
            .ok_or_else(|| error("missing memo instruction"))?;
        if instruction["programId"].as_str() != Some(MEMO) {
            return Err(error("not the memo program"));
        }
        let memo = instruction["parsed"].as_str().ok_or_else(|| error("unparsed memo"))?;
        let bytes = lyquor_primitives::hex::decode(memo).map_err(|_| error("invalid memo hex"))?;
        if bytes.len() != 288 || bytes[..32] != id.as_slice()[..] {
            return Err(error("memo identity or size mismatch"));
        }
        Bytes::copy_from_slice(&bytes[32..])
    } else {
        if quantity(&rpc(source, "eth_chainId", json!([]))?)?.to_string() != source.identity {
            return Err(error("EVM source chain mismatch"));
        }
        let receipt = rpc(source, "eth_getTransactionReceipt", json!([reference]))?;
        if receipt["transactionHash"].as_str() != Some(reference.as_str()) ||
            quantity(&receipt["status"])? != U256::from(1)
        {
            return Err(error("missing or failed source receipt"));
        }
        let number = quantity(&receipt["blockNumber"])?;
        let head = quantity(&rpc(source, "eth_blockNumber", json!([]))?)?;
        if head < number.saturating_add(source.confirmations - U256::from(1)) {
            return Err(error("source confirmations not reached"));
        }
        let block = rpc(source, "eth_getBlockByNumber", json!([receipt["blockNumber"], false]))?;
        let hash = receipt["blockHash"]
            .as_str()
            .ok_or_else(|| error("missing source block hash"))?;
        if hash == format!("{:#x}", B256::ZERO) || block["hash"] != receipt["blockHash"] {
            return Err(error("source block is not canonical"));
        }
        let log = receipt["logs"]
            .as_array()
            .and_then(|logs| logs.iter().find(|log| quantity(&log["logIndex"]).ok() == Some(index)))
            .ok_or_else(|| error("source log missing"))?;
        let topic = lyquor_primitives::alloy_primitives::keccak256("Message(bytes32,bytes)");
        if log["address"].as_str().and_then(|s| s.parse::<Address>().ok()) != Some(source.contract) ||
            log["topics"][0].as_str() != Some(format!("{topic:#x}").as_str()) ||
            log["topics"][1].as_str() != Some(format!("{id:#x}").as_str()) ||
            log["removed"] == true
        {
            return Err(error("source event mismatch"));
        }
        let data = lyquor_primitives::hex::decode(log["data"].as_str().ok_or_else(|| error("missing event data"))?)
            .map_err(|_| error("invalid event data"))?;
        let (payload,) = decode_eth_call_params!(&data, payload: Bytes).ok_or_else(|| error("invalid message ABI"))?;
        payload
    };
    if payload.len() != 256 {
        return Err(error("payload must be 256 bytes"));
    }
    Ok(Fact {
        id,
        source: source.identity.clone(),
        reference,
        index,
        payload,
    })
}

fn evm_transfer(
    source: &Source, reference: &str, index: U256, trace_id: Option<B256>,
) -> LyquidResult<(String, String, U256, U256)> {
    let rpc = |method, params| rpc_with_trace(source, method, params, trace_id);
    if quantity(&rpc("eth_chainId", json!([]))?)?.to_string() != source.identity {
        return Err(error("EVM source chain mismatch"));
    }
    let tx = rpc("eth_getTransactionByHash", json!([reference]))?;
    let receipt = rpc("eth_getTransactionReceipt", json!([reference]))?;
    let position = quantity(&receipt["blockNumber"])?;
    let block_hash = receipt["blockHash"]
        .as_str()
        .ok_or_else(|| error("missing source block hash"))?;
    if tx["hash"].as_str() != Some(reference) ||
        receipt["transactionHash"].as_str() != Some(reference) ||
        quantity(&receipt["status"])? != U256::from(1) ||
        quantity(&receipt["transactionIndex"])? != index ||
        tx["blockHash"].as_str() != Some(block_hash) ||
        tx["input"].as_str() != Some("0x")
    {
        return Err(error("source transaction is not a successful direct value transfer"));
    }
    let finalized = rpc("eth_getBlockByNumber", json!(["finalized", false]))?;
    let canonical = rpc("eth_getBlockByNumber", json!([receipt["blockNumber"], false]))?;
    if quantity(&finalized["number"])? < position || canonical["hash"].as_str() != Some(block_hash) {
        return Err(error("source transfer is not finalized and canonical"));
    }
    let account = |field: &str| {
        tx[field]
            .as_str()
            .and_then(|address| address.parse::<Address>().ok())
            .map(|address| format!("{address:#x}"))
            .ok_or_else(|| error("invalid EVM transfer account"))
    };
    Ok((account("from")?, account("to")?, quantity(&tx["value"])?, position))
}

fn svm_transfer(source: &Source, reference: &str, index: U256) -> LyquidResult<(String, String, U256, U256)> {
    if rpc(source, "getGenesisHash", json!([]))?.as_str() != Some(source.identity.as_str()) {
        return Err(error("Solana genesis mismatch"));
    }
    let tx = rpc(
        source,
        "getTransaction",
        json!([reference, {
            "encoding": "jsonParsed", "commitment": "finalized", "maxSupportedTransactionVersion": 1
        }]),
    )?;
    if tx.pointer("/transaction/signatures/0").and_then(Value::as_str) != Some(reference) ||
        tx.pointer("/meta/err") != Some(&Value::Null)
    {
        return Err(error("missing or failed finalized Solana transaction"));
    }
    let instruction_index: usize = index.try_into().map_err(|_| error("instruction index overflow"))?;
    let instruction = tx
        .pointer("/transaction/message/instructions")
        .and_then(Value::as_array)
        .and_then(|instructions| instructions.get(instruction_index))
        .ok_or_else(|| error("missing transfer instruction"))?;
    if instruction["programId"].as_str() != Some(SYSTEM_PROGRAM) || instruction["parsed"]["type"] != "transfer" {
        return Err(error("not a top-level System Program transfer"));
    }
    let keys = tx
        .pointer("/transaction/message/accountKeys")
        .and_then(Value::as_array)
        .ok_or_else(|| error("missing Solana account keys"))?;
    let info = &instruction["parsed"]["info"];
    let account = |field: &str, must_sign: bool| {
        info[field]
            .as_str()
            .filter(|address| {
                keys.iter().any(|key| {
                    key["pubkey"].as_str() == Some(*address) &&
                        key["writable"] == true &&
                        (!must_sign || key["signer"] == true)
                })
            })
            .map(str::to_owned)
            .ok_or_else(|| error("invalid Solana transfer account"))
    };
    let amount = info["lamports"]
        .as_u64()
        .ok_or_else(|| error("invalid transfer lamports"))?;
    let slot = tx["slot"].as_u64().ok_or_else(|| error("missing transfer slot"))?;
    Ok((
        account("source", true)?,
        account("destination", false)?,
        U256::from(amount),
        U256::from(slot),
    ))
}

fn observe_native_transfer(
    source: &Source, id: B256, reference: String, index: U256, trace_id: Option<B256>,
) -> LyquidResult<Fact> {
    use lyquor_primitives::alloy_primitives::keccak256;

    let expected_id = keccak256(encode_eth_call_params!(
        source.identity.clone(),
        reference.clone(),
        index
    ));
    if id != expected_id {
        return Err(error("native transfer ID mismatch"));
    }
    let (sender, recipient, amount, position) = if source.svm {
        svm_transfer(source, &reference, index)?
    } else {
        evm_transfer(source, &reference, index, trace_id)?
    };
    if amount.is_zero() {
        return Err(error("native transfer amount is zero"));
    }
    let payload = encode_eth_call_params!(
        keccak256("neat/native-transfer/v1"),
        keccak256(&source.identity),
        keccak256(&reference),
        index,
        keccak256(sender),
        keccak256(recipient),
        amount,
        position
    );
    Ok(Fact {
        id,
        source: source.identity.clone(),
        reference,
        index,
        payload,
    })
}

#[method::network(export = eth)]
fn constructor(ctx: &mut _) {
    *ctx.network.initializer = ctx.caller;
}

#[method::network(export = eth)]
fn get_initializer(ctx: &_) -> LyquidResult<Address> {
    Ok(*ctx.network.initializer)
}

#[method::network(export = eth)]
fn configure_source(
    ctx: &mut _, svm: bool, identity: String, contract: Address, authority: String, confirmations: U256,
) -> LyquidResult<bool> {
    if ctx.caller != *ctx.network.initializer ||
        ctx.network.source.is_some() ||
        identity.is_empty() ||
        confirmations.is_zero() ||
        (svm && authority.is_empty()) ||
        (!svm && contract == Address::ZERO)
    {
        return Err(error("invalid source configuration or caller"));
    }
    *ctx.network.source = Some(Source {
        svm,
        identity,
        contract,
        authority,
        confirmations,
    });
    Ok(true)
}

#[method::network(export = eth)]
fn configure_native_transfer_source(ctx: &mut _, svm: bool, identity: String) -> LyquidResult<bool> {
    if ctx.caller != *ctx.network.initializer || ctx.network.source.is_some() || identity.is_empty() {
        return Err(error("invalid native transfer source configuration or caller"));
    }
    *ctx.network.source = Some(Source {
        svm,
        identity,
        contract: Address::ZERO,
        authority: String::new(),
        confirmations: U256::from(1),
    });
    *ctx.network.native_transfer_source = true;
    Ok(true)
}

fn evm_committee_threshold(size: usize) -> LyquidResult<u16> {
    if !(4..=u16::MAX as usize).contains(&size) {
        return Err(error("invalid EVM committee size"));
    }
    Ok((size * 2 / 3 + 1) as u16)
}

#[method::network(export = eth)]
fn configure_evm(ctx: &mut _, nodes: Vec<NodeID>, sink: Address) -> LyquidResult<bool> {
    if ctx.caller != *ctx.network.initializer ||
        ctx.network.destination.is_some() ||
        !ctx.network.remote_destinations.is_empty() ||
        sink == Address::ZERO
    {
        return Err(error("invalid destination configuration or caller"));
    }
    let threshold = evm_committee_threshold(nodes.len())?;
    let target = OracleTarget {
        seq_id: lyquor_api::sequence_backend_id()?,
        target: OracleServiceTarget::EVM {
            target: sink,
            eth_contract: lyquor_api::eth_contract()?.ok_or_else(|| error("missing companion contract"))?,
        },
    };
    if !ctx.network.facts.clone().initialize(&mut ctx, target, nodes, threshold) {
        return Err(error("committee initialization failed"));
    }
    *ctx.network.destination = Some(target);
    Ok(true)
}

#[method::network(export = eth)]
fn configure_remote_evm(ctx: &mut _, nodes: Vec<NodeID>, chain_id: u64, receiver: Address) -> LyquidResult<bool> {
    if ctx.caller != *ctx.network.initializer ||
        ctx.network
            .destination
            .is_some_and(|target| !matches!(target.target, OracleServiceTarget::SVM { .. })) ||
        ctx.network.remote_destinations.contains_key(&chain_id) ||
        chain_id == 0 ||
        receiver == Address::ZERO
    {
        return Err(error("invalid remote destination configuration or caller"));
    }
    let threshold = evm_committee_threshold(nodes.len())?;
    let target = OracleTarget {
        seq_id: lyquor_api::sequence_backend_id()?,
        target: OracleServiceTarget::RemoteEvm {
            chain_id,
            target: receiver,
            eth_contract: receiver,
        },
    };
    if !ctx.network.facts.clone().initialize(&mut ctx, target, nodes, threshold) {
        return Err(error("committee initialization failed"));
    }
    ctx.network.remote_destinations.insert(chain_id, target);
    Ok(true)
}

#[method::instance(export = eth)]
fn advance_facts_epoch(ctx: &mut _) -> LyquidResult<Bytes> {
    let target = (*ctx.network.destination).ok_or_else(|| error("destination not configured"))?;
    advance_epoch(&mut ctx, target)
}

#[method::instance(export = eth)]
fn advance_facts_epoch_for(ctx: &mut _, chain_id: u64) -> LyquidResult<Bytes> {
    let target = remote_target(&ctx.network.remote_destinations, chain_id)?;
    advance_epoch(&mut ctx, target)
}

fn advance_epoch(ctx: &mut __lyquid::InstanceContext, target: OracleTarget) -> LyquidResult<Bytes> {
    let oracle = ctx.network.facts.clone();
    match oracle.advance_epoch(ctx, target)? {
        Some(call) => Ok(lyquor_api::submit_call(call, false)?.into()),
        None => Ok(Bytes::new()),
    }
}

#[method::instance(export = eth)]
fn finalize_facts_epoch(ctx: &mut _) -> LyquidResult<Bytes> {
    let target = (*ctx.network.destination).ok_or_else(|| error("destination not configured"))?;
    finalize_epoch(&mut ctx, target)
}

#[method::instance(export = eth)]
fn finalize_facts_epoch_for(ctx: &mut _, chain_id: u64) -> LyquidResult<Bytes> {
    let target = remote_target(&ctx.network.remote_destinations, chain_id)?;
    finalize_epoch(&mut ctx, target)
}

fn finalize_epoch(ctx: &mut __lyquid::InstanceContext, target: OracleTarget) -> LyquidResult<Bytes> {
    let oracle = ctx.network.facts.clone();
    match oracle.finalize_epoch(ctx, target)? {
        Some(call) => Ok(lyquor_api::submit_call(call, false)?.into()),
        None => Ok(Bytes::new()),
    }
}

#[method::network(export = eth)]
fn configure_svm(ctx: &mut _, genesis: B256, program: B256, account: B256) -> LyquidResult<bool> {
    // A source-governed Lyquid may serve both its SVM target and remote EVM routes.
    // Each OracleTarget keeps its own committee, epoch and replay domain.
    if ctx.caller != *ctx.network.initializer || ctx.network.destination.is_some() {
        return Err(error("destination already configured or wrong caller"));
    }
    *ctx.network.destination = Some(lyquid::runtime::oracle::svm_target(genesis, program, account)?);
    Ok(true)
}

// Stage a real committee change for an explicit epoch-boundary benchmark.
// The initializer controls this operation; the threshold stays unchanged.
#[method::network(export = eth)]
fn stage_committee_change(ctx: &mut _, node: NodeID, add: bool) -> LyquidResult<bool> {
    let target = (*ctx.network.destination).ok_or_else(|| error("destination not configured"))?;
    change_committee(&mut ctx, target, node, add)
}

#[method::network(export = eth)]
fn stage_committee_change_for(ctx: &mut _, chain_id: u64, node: NodeID, add: bool) -> LyquidResult<bool> {
    let target = remote_target(&ctx.network.remote_destinations, chain_id)?;
    change_committee(&mut ctx, target, node, add)
}

fn change_committee(
    ctx: &mut __lyquid::NetworkContext, target: OracleTarget, node: NodeID, add: bool,
) -> LyquidResult<bool> {
    if ctx.caller != *ctx.network.initializer {
        return Err(error("committee change requires initializer"));
    }
    let oracle = ctx.network.facts.clone();
    Ok(if add {
        oracle.add_node(ctx, target, node)
    } else {
        oracle.remove_node(ctx, target, node)
    })
}

fn remote_target(destinations: &HashMap<u64, OracleTarget>, chain_id: u64) -> LyquidResult<OracleTarget> {
    destinations
        .get(&chain_id)
        .copied()
        .ok_or_else(|| error("destination not configured"))
}

#[method::instance(group = oracle::single_phase::facts)]
fn validate(ctx: &mut _, params: CallParams, extra: Bytes, target: OracleTarget) -> LyquidResult<bool> {
    let expected = match target.target {
        OracleServiceTarget::RemoteEvm { chain_id, .. } => ctx.network.remote_destinations.get(&chain_id).copied(),
        _ => *ctx.network.destination,
    };
    let Some(expected) = expected else {
        return Ok(false);
    };
    let abi = if matches!(expected.target, OracleServiceTarget::SVM { .. }) {
        InputABI::Lyquor
    } else {
        InputABI::Eth
    };
    let method = if abi == InputABI::Eth { METHOD } else { "receive" };
    if target != expected ||
        params.group != "facts" ||
        params.method != method ||
        params.abi != abi ||
        params.origin != Address::ZERO ||
        params.caller != Address::from(ctx.lyquid_id)
    {
        return Ok(false);
    }
    let Some(proposed) = Fact::decode(&params.input) else {
        return Ok(false);
    };
    let Some(source) = ctx.network.source.as_ref() else {
        return Ok(false);
    };
    Ok(observe(
        source,
        *ctx.network.native_transfer_source,
        proposed.id,
        proposed.reference.clone(),
        proposed.index,
        B256::try_from(extra.as_ref()).ok(),
    )
    .is_ok_and(|fact| fact == proposed))
}

// Broadcast once. The external observer checks acceptance and owns the T2 stop time.
#[method::instance(export = eth)]
fn attest(ctx: &mut _, id: B256, reference: String, index: U256) -> LyquidResult<Bytes> {
    let target = (*ctx.network.destination).ok_or_else(|| error("destination not configured"))?;
    attest_target(&mut ctx, target, id, reference, index)
}

#[method::instance(export = eth)]
fn attest_for(ctx: &mut _, chain_id: u64, id: B256, reference: String, index: U256) -> LyquidResult<Bytes> {
    let target = remote_target(&ctx.network.remote_destinations, chain_id)?;
    attest_target(&mut ctx, target, id, reference, index)
}

fn attest_target(
    ctx: &mut __lyquid::InstanceContext, target: OracleTarget, id: B256, reference: String, index: U256,
) -> LyquidResult<Bytes> {
    let fact = observe_fact(ctx, id, reference, index)?;
    let call = certify_fact(ctx, target, fact, Bytes::new())?;
    Ok(Bytes::from(submit_certified_call!(call)?))
}

fn observe_fact(ctx: &__lyquid::InstanceContext, id: B256, reference: String, index: U256) -> LyquidResult<Fact> {
    let source = ctx
        .network
        .source
        .as_ref()
        .ok_or_else(|| error("source not configured"))?;
    observe(source, *ctx.network.native_transfer_source, id, reference, index, None)
}

fn certify_fact(
    ctx: &mut __lyquid::InstanceContext, target: OracleTarget, fact: Fact, extra: Bytes,
) -> LyquidResult<CallParams> {
    let method = if matches!(target.target, OracleServiceTarget::SVM { .. }) {
        "receive"
    } else {
        METHOD
    };
    let params = CertifiedCallParams {
        origin: Address::ZERO,
        method: method.into(),
        input: fact.encode(),
        target,
    };
    ctx.network
        .facts
        .clone()
        .certify(ctx, params, extra, None, None)?
        .ok_or_else(|| error("quorum not reached"))
}

// Optional benchmark instrumentation. All timestamps come from one node clock in milliseconds.
// Source RPC reads are included; source confirmation waiting and destination inclusion are excluded
// from entry-to-certificate time. A clock reversal invalidates timing, not the submitted transaction.
#[method::instance(export = eth)]
fn attest_profiled(ctx: &mut _, id: B256, reference: String, index: U256) -> LyquidResult<Bytes> {
    let target = (*ctx.network.destination).ok_or_else(|| error("destination not configured"))?;
    attest_target_profiled(&mut ctx, target, id, reference, index)
}

#[method::instance(export = eth)]
fn attest_profiled_for(ctx: &mut _, chain_id: u64, id: B256, reference: String, index: U256) -> LyquidResult<Bytes> {
    let target = remote_target(&ctx.network.remote_destinations, chain_id)?;
    attest_target_profiled(&mut ctx, target, id, reference, index)
}

#[method::instance(export = eth)]
fn supports_w1_payload(ctx: &_) -> LyquidResult<bool> {
    Ok(*ctx.network.native_transfer_source)
}

#[method::instance(export = eth)]
fn certify_w1(ctx: &mut _, input: Bytes) -> LyquidResult<Bytes> {
    let target = (*ctx.network.destination).ok_or_else(|| error("destination not configured"))?;
    certify_w1_target(&mut ctx, target, input, Bytes::new(), false)
}

#[method::instance(export = eth)]
fn certify_w1_for(ctx: &mut _, chain_id: u64, input: Bytes) -> LyquidResult<Bytes> {
    let target = remote_target(&ctx.network.remote_destinations, chain_id)?;
    certify_w1_target(&mut ctx, target, input, Bytes::new(), false)
}

#[method::instance(export = eth)]
fn certify_w1_traced(ctx: &mut _, input: Bytes, trace_id: B256) -> LyquidResult<Bytes> {
    let target = (*ctx.network.destination).ok_or_else(|| error("destination not configured"))?;
    certify_w1_target(
        &mut ctx,
        target,
        input,
        Bytes::copy_from_slice(trace_id.as_slice()),
        false,
    )
}

#[method::instance(export = eth)]
fn certify_w1_traced_for(ctx: &mut _, chain_id: u64, input: Bytes, trace_id: B256) -> LyquidResult<Bytes> {
    let target = remote_target(&ctx.network.remote_destinations, chain_id)?;
    certify_w1_target(
        &mut ctx,
        target,
        input,
        Bytes::copy_from_slice(trace_id.as_slice()),
        false,
    )
}

// Timing-only API: failure replies retain the entry timestamp of each attempt.
#[method::instance(export = eth)]
fn w1_timing_clock(ctx: &mut _) -> LyquidResult<Bytes> {
    let reply = serde_json::to_vec(&json!({
        "timing_schema": 5, "unix_ms": lyquor_api::systime()?, "node_id": ctx.node_id.to_string(),
    }))
    .map_err(|_| error("W1 clock serialization failed"))?;
    Ok(Bytes::from(reply))
}

#[method::instance(export = eth)]
fn certify_w1_timed(ctx: &mut _, input: Bytes) -> LyquidResult<Bytes> {
    let target = (*ctx.network.destination).ok_or_else(|| error("destination not configured"))?;
    certify_w1_target(&mut ctx, target, input, Bytes::new(), true)
}

#[method::instance(export = eth)]
fn certify_w1_timed_for(ctx: &mut _, chain_id: u64, input: Bytes) -> LyquidResult<Bytes> {
    let target = remote_target(&ctx.network.remote_destinations, chain_id)?;
    certify_w1_target(&mut ctx, target, input, Bytes::new(), true)
}

fn certify_w1_target(
    ctx: &mut __lyquid::InstanceContext, target: OracleTarget, input: Bytes, extra: Bytes, timed: bool,
) -> LyquidResult<Bytes> {
    if !*ctx.network.native_transfer_source ||
        !matches!(
            target.target,
            OracleServiceTarget::EVM { .. } | OracleServiceTarget::RemoteEvm { .. } | OracleServiceTarget::SVM { .. }
        )
    {
        return Err(error(
            "split W1 certification requires native transfers and an EVM or Solana destination",
        ));
    }
    let entered_ms = lyquor_api::systime()?;
    let source = ctx
        .network
        .source
        .as_ref()
        .ok_or_else(|| error("source not configured"))?;
    let fact = Fact::decode(&input).ok_or_else(|| error("invalid W1 transfer input"))?;
    if fact.source != source.identity || fact.payload.len() != 256 {
        return Err(error("invalid W1 transfer input"));
    }
    // The controller supplies the proposal. The committee still reads the source in validate.
    let observed_ms = lyquor_api::systime()?;
    let call = match certify_fact(ctx, target, fact, extra) {
        Ok(call) => call,
        Err(failure) if timed => {
            let reply = serde_json::to_vec(&json!({
                "timing_schema": 5, "entered_ms": entered_ms, "observed_ms": observed_ms,
                "node_id": ctx.node_id.to_string(), "clock": "node_system_time_ms",
                "certification_error": failure.to_string(),
            }))
            .map_err(|_| error("W1 timing serialization failed"))?;
            return Ok(Bytes::from(reply));
        }
        Err(failure) => return Err(failure),
    };
    let certified_ms = lyquor_api::systime()?;
    let ticket = lyquor_primitives::alloy_primitives::keccak256(encode_object(&call));
    let reply = serde_json::to_vec(&json!({
        "timing_schema": if timed { 5 } else { 4 },
        "ticket": format!("0x{}", lyquor_primitives::hex::encode(ticket.as_slice())),
        "node_id": ctx.node_id.to_string(),
        "clock": "node_system_time_ms",
        "entered_ms": entered_ms,
        "observed_ms": observed_ms,
        "certified_ms": certified_ms,
    }))
    .map_err(|_| error("W1 certification profile serialization failed"))?;
    let mut certificates = ctx.instance.w1_certificates.write();
    certificates.retain(|_, entry| certified_ms.saturating_sub(entry.certified_ms) < W1_CERTIFICATE_TTL_MS);
    if certificates.len() >= W1_CERTIFICATE_CAPACITY {
        return Err(error("W1 certificate queue is full"));
    }
    certificates.insert(ticket, W1Certificate { call, certified_ms });
    Ok(reply.into())
}

#[method::instance(export = eth)]
fn submit_w1_certificate(ctx: &mut _, ticket: B256) -> LyquidResult<Bytes> {
    let submission_started_ms = lyquor_api::systime()?;
    // Take the exact certificate once. Release the lock before any RPC or broadcast.
    let entry = ctx
        .instance
        .w1_certificates
        .write()
        .remove(&ticket)
        .ok_or_else(|| error("unknown or consumed W1 certificate ticket"))?;
    if submission_started_ms.saturating_sub(entry.certified_ms) >= W1_CERTIFICATE_TTL_MS {
        return Err(error("W1 certificate ticket expired"));
    }
    let submission = submit_certified_call!(entry.call)?;
    let submitted_ms = lyquor_api::systime()?;
    serde_json::to_vec(&json!({
        "submission": format!("0x{}", lyquor_primitives::hex::encode(submission)),
        "submission_started_ms": submission_started_ms,
        "submitted_ms": submitted_ms,
    }))
    .map(Bytes::from)
    .map_err(|_| error("W1 submission profile serialization failed"))
}

fn attest_target_profiled(
    ctx: &mut __lyquid::InstanceContext, target: OracleTarget, id: B256, reference: String, index: U256,
) -> LyquidResult<Bytes> {
    let entered_ms = lyquor_api::systime()?;
    let fact = observe_fact(ctx, id, reference, index)?;
    let observed_ms = lyquor_api::systime()?;
    let call = certify_fact(ctx, target, fact, Bytes::new())?;
    let certified_ms = lyquor_api::systime()?;
    let submission = submit_certified_call!(call)?;
    let submitted_ms = lyquor_api::systime()?;
    let timing_valid = entered_ms <= observed_ms && observed_ms <= certified_ms && certified_ms <= submitted_ms;
    serde_json::to_vec(&json!({
        "submission": format!("0x{}", lyquor_primitives::hex::encode(submission)),
        "node_id": ctx.node_id.to_string(),
        "clock": "node_system_time_ms",
        "entered_ms": entered_ms,
        "observed_ms": observed_ms,
        "certified_ms": certified_ms,
        "submitted_ms": submitted_ms,
        "timing_valid": timing_valid,
    }))
    .map(Bytes::from)
    .map_err(|_| error("profile serialization failed"))
}

#[method::instance(export = eth)]
fn get_configured(ctx: &_) -> LyquidResult<bool> {
    Ok(ctx.network.source.is_some() &&
        (ctx.network.destination.is_some() || !ctx.network.remote_destinations.is_empty()))
}

// Per-node source-oracle view. An observation at this node's executed chain position,
// not a historical snapshot at the source message's block.
#[method::instance(export = eth)]
fn get_audit_state(ctx: &_) -> LyquidResult<Bytes> {
    let target = (*ctx.network.destination).ok_or_else(|| error("destination not configured"))?;
    audit_target(&ctx, target)
}

#[method::instance(export = eth)]
fn get_audit_state_for(ctx: &_, chain_id: u64) -> LyquidResult<Bytes> {
    let target = remote_target(&ctx.network.remote_destinations, chain_id)?;
    audit_target(&ctx, target)
}

fn audit_target(ctx: &__lyquid::ImmutableInstanceContext, target: OracleTarget) -> LyquidResult<Bytes> {
    let oracle = ctx.network.facts.clone();
    let current = oracle.config_current(ctx, target);
    let staging = oracle.config_staging(ctx, target);
    let describe = |config: &lyquid::runtime::oracle::OracleConfig| {
        let mut members = config.committee.iter().map(|(node, signer)| json!({
            "node_id": node.to_string(),
            "signer_id": signer.id,
            "verifying_key": format!("0x{}", lyquor_primitives::hex::encode(signer.get_verifying_key(target.cipher()))),
        })).collect::<Vec<_>>();
        members.sort_by_key(|member| member["signer_id"].as_u64().unwrap_or_default());
        json!({
            "epoch": config.epoch,
            "threshold": config.threshold,
            "config_hash": format!("0x{}", lyquor_primitives::hex::encode(config.to_hash(target.cipher()).as_bytes())),
            "members": members,
        })
    };
    let value = json!({
        "topic": "facts",
        "target": target,
        "source_policy": ctx.network.source.as_ref(),
        "native_transfer_source": *ctx.network.native_transfer_source,
        "executed_chain_position": lyquor_api::chain_pos()?,
        "current": describe(current),
        "staging": describe(staging),
    });
    serde_json::to_vec(&value)
        .map(Bytes::from)
        .map_err(|_| error("audit state serialization failed"))
}
