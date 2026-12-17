use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::Request;
use axum::http::{Method, header::CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use hyper::StatusCode;
use jsonrpsee::RpcModule;
use jsonrpsee::core::server::{BatchResponseBuilder, Methods, PendingSubscriptionSink};
use jsonrpsee::server::middleware::rpc::{
    Batch, BatchEntry, MethodResponse, Notification, Request as RpcRequest, RpcServiceBuilder, RpcServiceT,
};
use jsonrpsee::server::{IdProvider, PingConfig, ServerBuilder, ServerConfig, StopHandle, stop_channel, ws};
use jsonrpsee::types::{ErrorObjectOwned, Params, SubscriptionId};
use lyquor_api::{log::LogClass, subsys::TaskGroup};
use lyquor_jsonrpc::ToRpcParams;
use lyquor_jsonrpc::client::ClientHandle;
use lyquor_jsonrpc::types::{BlockNumber, JsonRPCMsgT, JsonRPCSubscriptionMsgT};
use lyquor_primitives::alloy_primitives::Bytes;
use lyquor_primitives::{Address, B256, ChainPos};
use serde_json::value::RawValue;
use tokio_util::sync::CancellationToken;
use tower::{
    Service,
    layer::util::{Identity, Stack},
    service_fn,
};
use tower_http::cors::{Any, CorsLayer};
use tracing::Instrument as _;

/// Minimal transaction argument shape parsed by the node-native `eth_call` handler.
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TxArgs {
    /// Optional sender address.
    pub from: Option<Address>,
    /// Optional destination address.
    pub to: Option<Address>,
    /// Optional calldata payload.
    pub data: Option<Bytes>,
    /// Correlate a benchmark call with controller and VM timing.
    pub neat_trace_id: Option<B256>,
}

fn rpc_error(message: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-1, message.into(), None::<()>)
}

fn forward_error(err: jsonrpsee::core::client::Error) -> ErrorObjectOwned {
    tracing::warn!(
        class = %LogClass::NodeExternal,
        error = ?err,
        "forwarded JSON-RPC request failed"
    );
    ErrorObjectOwned::owned(-1, format!("{err:?}"), None::<()>)
}

fn forward_subscription_error(err: jsonrpsee::core::client::Error) -> ErrorObjectOwned {
    tracing::warn!(
        class = %LogClass::NodeExternal,
        error = ?err,
        "forwarded JSON-RPC subscription failed"
    );
    match err {
        jsonrpsee::core::client::Error::Call(err) => err,
        other => ErrorObjectOwned::owned(-1, format!("{other:?}"), None::<()>),
    }
}

/// Shared context captured by node JSON-RPC handlers.
#[derive(Clone)]
pub(super) struct JsonRpcContext {
    client: ClientHandle,
    latest: Arc<AtomicU64>,
    registry: lyquor_hosting::LyquidRegistry,
    fco: lyquor_seq::fco::FCOHandle,
}

impl JsonRpcContext {
    /// Create JSON-RPC handler context from forwarding, registry, and progress handles.
    pub(super) fn new(
        client: ClientHandle, registry: lyquor_hosting::LyquidRegistry, fco: lyquor_seq::fco::FCOHandle,
    ) -> Self {
        Self {
            client,
            latest: Arc::new(AtomicU64::new(0)),
            registry,
            fco,
        }
    }

    /// Publish latest block progress for Ethereum compatibility and node logs.
    pub(super) fn set_latest_from_progress(&self, bn: u64) {
        self.latest.store(bn, Ordering::Relaxed);
        match bn.checked_sub(1) {
            Some(block_number) => tracing::debug!(block_number, "block progress updated"),
            None => tracing::debug!("block progress unavailable"),
        }
    }
}

async fn progress_update_loop(ctx: JsonRpcContext, shutdown: CancellationToken) {
    let mut progress_rx = ctx.fco.subscribe_progress();

    ctx.set_latest_from_progress(progress_rx.borrow_and_update().bn);
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => return,
            Ok(()) = progress_rx.changed() => {},
            else => return,
        }
        ctx.set_latest_from_progress(progress_rx.borrow_and_update().bn);
    }
}

/// Hex-encoded monotonic subscription ID provider for JSON-RPC websocket subscriptions.
#[derive(Clone, Default, Debug)]
pub(super) struct LyquorSubscriptionIdProvider {
    next_id: Arc<AtomicU64>,
}

impl IdProvider for LyquorSubscriptionIdProvider {
    fn next_id(&self) -> SubscriptionId<'static> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let encoded = format!("0x{id:016x}");
        SubscriptionId::from(encoded)
    }
}

/// Layer that opens the taxonomy `rpc` cause span around every JSON-RPC call.
///
/// Applied as jsonrpsee RPC middleware so every method — node-native, forwarded, subscription,
/// or unknown — is covered uniformly.
#[derive(Copy, Clone, Debug)]
struct RpcSpanLayer {
    max_response_body_size: u32,
}

impl<S> tower::Layer<S> for RpcSpanLayer {
    type Service = RpcSpan<S>;

    fn layer(&self, service: S) -> Self::Service {
        RpcSpan {
            service,
            max_response_body_size: self.max_response_body_size,
        }
    }
}

#[derive(Clone, Debug)]
struct RpcSpan<S> {
    service: S,
    max_response_body_size: u32,
}

impl<S> RpcServiceT for RpcSpan<S>
where
    S: RpcServiceT<
            MethodResponse = MethodResponse,
            NotificationResponse = MethodResponse,
            BatchResponse = MethodResponse,
        > + Send
        + Sync
        + Clone
        + 'static,
{
    type MethodResponse = MethodResponse;
    type NotificationResponse = MethodResponse;
    type BatchResponse = MethodResponse;

    fn call<'a>(&self, request: RpcRequest<'a>) -> impl Future<Output = Self::MethodResponse> + Send + 'a {
        let span = tracing::info_span!("rpc", rpc_method = %request.method_name());
        // Method callbacks run eagerly inside the inner `call`, and a subscription callback
        // detaches its future onto a fresh task there; entering the span for that construction
        // lets the subscription handler capture it as `Span::current()` (see `rpc_module`).
        let fut = span.in_scope(|| self.service.call(request));
        fut.instrument(span)
    }

    fn batch<'a>(&self, batch: Batch<'a>) -> impl Future<Output = Self::BatchResponse> + Send + 'a {
        // The stock batch dispatch sends entries straight to the innermost service, bypassing
        // middleware. Mirror it here through `self.call`/`self.notification` instead, so every
        // entry gets its own `rpc` span with its own method name.
        let service = self.clone();
        let max_response_body_size = self.max_response_body_size as usize;
        async move {
            let mut batch_rp = BatchResponseBuilder::new_with_limit(max_response_body_size);
            let mut got_notification = false;

            for entry in batch {
                match entry {
                    Ok(BatchEntry::Call(req)) => {
                        let rp = service.call(req).await;
                        if let Err(err) = batch_rp.append(rp) {
                            return err;
                        }
                    }
                    Ok(BatchEntry::Notification(n)) => {
                        got_notification = true;
                        service.notification(n).await;
                    }
                    Err(err) => {
                        let (err, id) = err.into_parts();
                        let rp = MethodResponse::error(id, err);
                        if let Err(err) = batch_rp.append(rp) {
                            return err;
                        }
                    }
                }
            }

            if batch_rp.is_empty() && got_notification {
                MethodResponse::notification()
            } else {
                MethodResponse::from_batch(batch_rp.finish())
            }
        }
    }

    fn notification<'a>(&self, n: Notification<'a>) -> impl Future<Output = Self::NotificationResponse> + Send + 'a {
        let span = tracing::info_span!("rpc", rpc_method = %n.method_name());
        let fut = span.in_scope(|| self.service.notification(n));
        fut.instrument(span)
    }
}

/// Axum route state for JSON-RPC HTTP and websocket endpoints.
#[derive(Clone)]
pub(super) struct JsonRpcRouteState {
    svc_builder: jsonrpsee::server::TowerServiceBuilder<Stack<RpcSpanLayer, Identity>, Identity>,
    methods: Methods,
    stop_handle: StopHandle,
}

impl JsonRpcRouteState {
    /// Build JSON-RPC route state and attach shutdown-driven server stop handling.
    pub(super) fn new(ctx: JsonRpcContext, task_group: &TaskGroup) -> Self {
        let (stop_handle, server_handle) = stop_channel();
        task_group.spawn_cancellable(|shutdown| progress_update_loop(ctx.clone(), shutdown));

        task_group.spawn_cancellable(|shutdown| async move {
            shutdown.cancelled().await;
            let _ = server_handle.stop();
            server_handle.stopped().await;
        });

        let methods: Methods = rpc_module(ctx).into();
        let ping_cfg = PingConfig::new().inactive_limit(Duration::from_secs(10 * 60));
        // Set explicitly (at jsonrpsee's default) because the batch path in `RpcSpan` must
        // enforce the same aggregate limit as the server's own batch dispatch.
        const MAX_RESPONSE_BODY_SIZE: u32 = 10 * 1024 * 1024;
        let server_cfg = ServerConfig::builder()
            .max_request_body_size(16 * 1024 * 1024)
            .max_response_body_size(MAX_RESPONSE_BODY_SIZE)
            .enable_ws_ping(ping_cfg)
            .set_id_provider(LyquorSubscriptionIdProvider::default())
            .build();
        let svc_builder = ServerBuilder::new()
            .set_config(server_cfg)
            .set_rpc_middleware(RpcServiceBuilder::new().layer(RpcSpanLayer {
                max_response_body_size: MAX_RESPONSE_BODY_SIZE,
            }))
            .to_service_builder();

        Self {
            svc_builder,
            methods,
            stop_handle,
        }
    }
}

/// Build the `/api` and `/ws` JSON-RPC router with CORS handling.
pub(super) fn build_jsonrpc_router(state: JsonRpcRouteState) -> Router {
    let api_state = state.clone();
    let ws_state = state;
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::POST])
        .allow_headers([CONTENT_TYPE]);

    Router::new()
        .route_service(
            "/api",
            service_fn(move |req: Request| {
                let state = api_state.clone();
                async move { Ok::<_, Infallible>(api_route(req, state).await) }
            }),
        )
        .route_service(
            "/ws",
            service_fn(move |req: Request| {
                let state = ws_state.clone();
                async move { Ok::<_, Infallible>(ws_route(req, state).await) }
            }),
        )
        .fallback_service(service_fn(|req: Request| async move {
            Ok::<_, Infallible>(not_found_route(req).await)
        }))
        .layer(cors)
}

async fn dispatch_to_jsonrpc(req: Request, state: JsonRpcRouteState) -> Response {
    let mut service = state.svc_builder.build(state.methods, state.stop_handle);
    match service.call(req).await {
        Ok(resp) => resp.into_response(),
        Err(e) => {
            tracing::debug!(error = ?e, "Ethereum API request failed");
            text_response(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
        }
    }
}

/// Handle the HTTP JSON-RPC endpoint.
pub(super) async fn api_route(req: Request, state: JsonRpcRouteState) -> Response {
    if ws::is_upgrade_request(&req) {
        return text_response(StatusCode::METHOD_NOT_ALLOWED, "WebSocket not supported");
    }
    dispatch_to_jsonrpc(req, state).await
}

/// Handle the websocket JSON-RPC endpoint.
pub(super) async fn ws_route(req: Request, state: JsonRpcRouteState) -> Response {
    if ws::is_upgrade_request(&req) {
        return dispatch_to_jsonrpc(req, state).await;
    }
    text_response(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed")
}

async fn not_found_route(_req: Request) -> Response {
    text_response(StatusCode::NOT_FOUND, "Not found")
}

fn text_response(status: StatusCode, body: &'static str) -> Response {
    axum::http::Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(axum::body::Body::from(body))
        .expect("response should be valid")
}

#[derive(Clone)]
struct ForwardedEthSubscribe {
    params: Box<RawValue>,
}

impl JsonRPCSubscriptionMsgT for ForwardedEthSubscribe {
    fn method() -> &'static str {
        "eth_subscribe"
    }

    fn unsubscribe_method() -> &'static str {
        "eth_unsubscribe"
    }

    fn into_params(self) -> impl ToRpcParams + Send + 'static {
        self
    }
}

impl ToRpcParams for ForwardedEthSubscribe {
    fn to_rpc_params(self) -> Result<Option<Box<RawValue>>, serde_json::Error> {
        Ok(Some(self.params))
    }
}

macro_rules! define_forwarded_request {
    ($method:expr, $name:ident) => {
        paste::paste! {
            struct [<ForwardedRequest $name:camel>] {
                params: Box<RawValue>,
            }

            impl JsonRPCMsgT for [<ForwardedRequest $name:camel>] {
                fn method() -> &'static str {
                    $method
                }

                fn into_params(self) -> impl ToRpcParams + Send + 'static {
                    self
                }
            }

            impl ToRpcParams for [<ForwardedRequest $name:camel>] {
                fn to_rpc_params(self) -> Result<Option<Box<RawValue>>, serde_json::Error> {
                    Ok(Some(self.params))
                }
            }

            async fn $name(params: Params<'static>, ctx: Arc<JsonRpcContext>) -> Result<Box<RawValue>, ErrorObjectOwned> {
                let params: Box<RawValue> = params.parse()?;
                let forwarded = [<ForwardedRequest $name:camel>] { params };
                let resp: Box<RawValue> = ctx.client.request(forwarded).await.map_err(forward_error)?;
                Ok(resp)
            }
        }
    };
}

define_forwarded_request!("eth_sendRawTransaction", send_raw_tx);
define_forwarded_request!("eth_sendTransaction", send_tx);
define_forwarded_request!("eth_getBalance", get_balance);
define_forwarded_request!("eth_accounts", accounts);
define_forwarded_request!("eth_blockNumber", block_number);
define_forwarded_request!("eth_getTransactionCount", get_tx_count);
define_forwarded_request!("eth_getTransactionReceipt", get_tx_receipt);
define_forwarded_request!("eth_getTransactionByHash", get_tx_by_hash);
define_forwarded_request!("eth_getBlockByNumber", get_block_by_number);
define_forwarded_request!("eth_getBlockByHash", get_block_by_hash);
define_forwarded_request!("eth_getStorageAt", get_storage_at);
define_forwarded_request!("eth_getCode", get_code);
define_forwarded_request!("eth_chainId", chain_id);
define_forwarded_request!("eth_gasPrice", gas_price);
define_forwarded_request!("eth_maxPriorityFeePerGas", max_priority_fee_per_gas);
define_forwarded_request!("eth_estimateGas", estimate_gas);
define_forwarded_request!("eth_feeHistory", fee_history);
define_forwarded_request!("eth_getLogs", get_logs);
define_forwarded_request!("net_version", net_version);
define_forwarded_request!("net_listening", net_listening);

macro_rules! register_method {
    ($module:ident, $method:expr, $name:ident) => {
        $module
            .register_async_method($method, |params, ctx, _| $name(params, ctx))
            .unwrap();
    };
}

fn register_forwarded_methods(module: &mut RpcModule<JsonRpcContext>) {
    register_method!(module, "eth_sendRawTransaction", send_raw_tx);
    register_method!(module, "eth_sendTransaction", send_tx);
    register_method!(module, "eth_getBalance", get_balance);
    register_method!(module, "eth_accounts", accounts);
    register_method!(module, "eth_blockNumber", block_number);
    register_method!(module, "eth_getTransactionCount", get_tx_count);
    register_method!(module, "eth_getTransactionReceipt", get_tx_receipt);
    register_method!(module, "eth_getTransactionByHash", get_tx_by_hash);
    register_method!(module, "eth_getBlockByNumber", get_block_by_number);
    register_method!(module, "eth_getBlockByHash", get_block_by_hash);
    register_method!(module, "eth_getStorageAt", get_storage_at);
    register_method!(module, "eth_getCode", get_code);
    register_method!(module, "eth_chainId", chain_id);
    register_method!(module, "eth_gasPrice", gas_price);
    register_method!(module, "eth_maxPriorityFeePerGas", max_priority_fee_per_gas);
    register_method!(module, "eth_estimateGas", estimate_gas);
    register_method!(module, "eth_feeHistory", fee_history);
    register_method!(module, "eth_getLogs", get_logs);
    register_method!(module, "net_version", net_version);
    register_method!(module, "net_listening", net_listening);
}

/// Register node-native and forwarded Ethereum JSON-RPC methods.
pub(super) fn rpc_module(ctx: JsonRpcContext) -> RpcModule<JsonRpcContext> {
    let mut module = RpcModule::new(ctx);

    register_forwarded_methods(&mut module);

    register_method!(module, "eth_call", eth_call);
    register_method!(module, "neat_certifyUntil", certify_until);

    module
        .register_subscription(
            "eth_subscribe",
            "eth_subscription",
            "eth_unsubscribe",
            |params, pending, ctx, _| {
                // jsonrpsee detaches the subscription future onto its own task, which would
                // drop the `rpc` cause span; re-attach the span entered by `RpcSpan::call`
                // during this eager construction so relay events keep their attribution.
                forward_eth_subscribe(params, pending, ctx.client.clone()).instrument(tracing::Span::current())
            },
        )
        .unwrap();

    module
}

async fn forward_eth_subscribe(params: Params<'static>, pending: PendingSubscriptionSink, client: ClientHandle) {
    let params: Box<RawValue> = match params.parse() {
        Ok(params) => params,
        Err(e) => {
            pending.reject(e).await;
            return;
        }
    };

    let mut upstream = match client
        .subscribe::<ForwardedEthSubscribe, Box<RawValue>>(ForwardedEthSubscribe { params })
        .await
    {
        Ok(subscription) => subscription,
        Err(e) => {
            pending.reject(forward_subscription_error(e)).await;
            return;
        }
    };

    let Ok(sink) = pending.accept().await else { return };

    loop {
        tokio::select! {
            _ = sink.closed() => break,
            payload = upstream.next() => match payload {
                Some(payload) => {
                    if let Err(e) = sink.send(payload).await {
                        tracing::debug!(error = ?e, "failed to relay Ethereum subscription update");
                        break;
                    }
                }
                None => break,
            }
        }
    }
}

async fn certify_until(params: Params<'static>, ctx: Arc<JsonRpcContext>) -> Result<Bytes, ErrorObjectOwned> {
    let (args, _, deadline): (TxArgs, String, u64) = params.parse()?;
    let input = args.data.ok_or_else(|| rpc_error("missing certificate calldata"))?;
    if !input.starts_with(&[0x27, 0x51, 0xca, 0xb2]) {
        return Err(rpc_error("expected certify_w1_timed_for"));
    }
    let id = args.neat_trace_id.ok_or_else(|| rpc_error("missing message ID"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| rpc_error("invalid clock"))?
        .as_millis() as u64;
    if deadline <= now || deadline - now > 30_000 {
        return Err(rpc_error("expired or invalid certification deadline"));
    }
    tracing::info!(%id, deadline, phase="cert_rpc_admitted");
    lyquor_vm::scheduler::CERTIFICATION_LEASE
        .scope((deadline, id), eth_call(params, ctx))
        .await
}

async fn eth_call(params: Params<'static>, ctx: Arc<JsonRpcContext>) -> Result<Bytes, ErrorObjectOwned> {
    let received = tracing::enabled!(target: "neat_w1", tracing::Level::DEBUG).then(Instant::now);
    let params: Vec<Box<RawValue>> = params.parse()?;
    if params.len() < 2 {
        return Err(rpc_error("Invalid number of parameters (should be >=2)."));
    }

    let args: TxArgs =
        serde_json::from_str(params[0].get()).map_err(|e| rpc_error(format!("Invalid call arguments: {e:?}")))?;
    let trace = received.zip(args.neat_trace_id);
    if let Some((received, trace_id)) = trace {
        tracing::debug!(target: "neat_w1", %trace_id, phase = "rpc_received",
            parse_us = received.elapsed().as_micros() as u64);
    }

    let bn: BlockNumber =
        serde_json::from_str(params[1].get()).map_err(|e| rpc_error(format!("Invalid block number: {e:?}")))?;

    let latest = match ctx.latest.load(Ordering::Relaxed) {
        0 => None,
        bn => Some(bn - 1),
    };

    let bn = match bn {
        BlockNumber::Quantity(q) => Some(q.to::<u64>()),
        BlockNumber::Latest | BlockNumber::Safe | BlockNumber::Finalized => latest,
        BlockNumber::Earliest | BlockNumber::Pending => None,
    }
    .ok_or_else(|| rpc_error("Block number is null."))?;

    let resolving = trace.map(|_| Instant::now());
    let resolved = ctx
        .registry
        .get_lyquid_by_eth_addr(
            args.to
                .ok_or_else(|| rpc_error("Missing destination contract address."))?,
            ChainPos::new(bn, u32::MAX),
        )
        .await;
    if let Some(((_, trace_id), resolving)) = trace.zip(resolving) {
        tracing::debug!(target: "neat_w1", %trace_id, phase = "registry_resolved",
            elapsed_us = resolving.elapsed().as_micros() as u64, found = matches!(resolved, Ok(Some(_))));
    }
    let (handle, ln) = resolved
        .map_err(|e| rpc_error(format!("Failed to resolve lyquid by contract: {e}")))?
        .ok_or_else(|| rpc_error("Invalid contract address."))?;
    tracing::debug!(
        lyquid_id = %handle.id(),
        block_number = bn,
        version = %ln,
        "dispatching Ethereum call"
    );

    let Some(input) = args.data else {
        return Err(rpc_error("Data should not be null."));
    };
    let caller = args.from.unwrap_or(Address::ZERO);
    let mut options = lyquor_vm::scheduler::RunOptions::new(lyquor_vm::scheduler::RunSource::InstanceCall);
    options.trace_id = trace.map(|(_, id)| id);
    let preparing = trace.map(|_| Instant::now());
    let call = handle
        .call_instance_func(
            ln,
            lyquor_api::call::CallParams::builder()
                .origin(caller)
                .caller(caller)
                .method(String::new())
                .input(input.into())
                .abi(lyquor_primitives::InputABI::Eth)
                .build(),
            options,
        )
        .await;
    if let Some(((_, trace_id), preparing)) = trace.zip(preparing) {
        tracing::debug!(target: "neat_w1", %trace_id, phase = "vm_prepared",
            elapsed_us = preparing.elapsed().as_micros() as u64);
    }
    let result = call.await;
    if let Some((received, trace_id)) = trace {
        tracing::debug!(target: "neat_w1", %trace_id, phase = "handler_returned",
            elapsed_us = received.elapsed().as_micros() as u64, ok = result.is_ok());
    }
    match result {
        Ok(r) => Ok(r.into()),
        Err(e) => Err(rpc_error(format!("Execution error: {e:?}."))),
    }
}
