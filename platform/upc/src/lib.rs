#![doc(html_no_source)] // remove it upon open-source

//! Universal Procedure Call runtime for inter-Lyquid communication.
//!
//! UPC connects Lyquid code to the node transport layer. Callers prepare a request, select target
//! nodes, and aggregate responses; callees execute endpoint-specific request handlers; the runtime
//! tracks multicast progress, type-tagged payloads, and peer routing through `lyquor-net`. Hosting
//! registers caller and callee implementations for each Lyquid endpoint.

use async_trait::async_trait;
use http_body_util::Full;
use std::collections::HashMap;
use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{Mutex, oneshot};
use tower::ServiceExt;
use tracing::Instrument as _;

pub use typetag;

use lyquor_net::hub::{self, Hub};
use lyquor_net::inbound::{Response as InboundResponse, response_from_full};
use lyquor_net::outbound::{Outbound, RequestError};
use lyquor_primitives::{Bytes, LyquidID, NodeID};
use parking_lot::{RwLock, RwLockReadGuard, RwLockWriteGuard};

pub use lyquor_upc_proc::type_tagged;

/// UPC request, response, and status wire messages.
pub mod message;
pub use message::{CallHeader, RemoteObj, TypeTagged};

/// Timeout category reported by UPC request handling.
#[derive(Debug, Error)]
pub enum TimeoutType {
    #[error("Network timeout")]
    Network,
    #[error("Callee timeout")]
    Callee,
    #[error("UPC timeout")]
    UPC,
}

/// Error type produced by UPC routing, transport, and caller/callee callbacks.
#[derive(Debug, Error)]
pub enum Error<E: Debug> {
    #[error("Endpoint not found.")]
    EndpointNotFound,
    #[error("Endpoint is busy.")]
    EndpointBusy,
    #[error("Caller already exists.")]
    CallerAlreadyExists,
    #[error("Callee already exists.")]
    CalleeAlreadyExists,
    #[error("Caller not found.")]
    CallerNotFound,
    #[error("Callee not found.")]
    CalleeNotFound,
    #[error("Call already exists.")]
    CallAlreadyExists,
    #[error("Call not found.")]
    CallNotFound,
    #[error("Failed to initialized.")]
    Init,
    #[error("Request timeout.")]
    Timeout(TimeoutType),
    #[error("Request aborted.")]
    Aborted,
    #[error("Call: {0}")]
    Call(E),
    #[error("Network: {0}")]
    Network(#[from] hub::HubError),
    #[error("UPC handle is no longer valid.")]
    Invalid,
    #[error("Unknown error")]
    Unknown,
    #[error("Oracle validation exhausted {peers} peers without a decision ({unavailable} unavailable)")]
    ValidationExhausted { peers: usize, unavailable: usize },
}

/// Internal UPC status classification used by request/response handling.
#[derive(Clone)]
pub enum Status {
    /// Request completed successfully.
    Ok = 0x0,
    /// No endpoint registry entry exists for the requested Lyquid.
    EndpointNotFound = 0x1,
    /// Endpoint is present but cannot accept the request.
    EndpointBusy = 0x2,
    /// Endpoint exists without a callee implementation.
    CalleeNotFound = 0x3,
    /// Unclassified failure.
    Error = 0xffff,
}

impl Status {
    #[allow(dead_code)]
    fn from_u32(n: u32) -> Self {
        match n {
            0x0 => Self::Ok,
            0x1 => Self::EndpointNotFound,
            0x2 => Self::EndpointBusy,
            0x3 => Self::CalleeNotFound,
            _ => Self::Error,
        }
    }

    #[allow(dead_code)]
    fn and_into_result<T, E: Debug, F: FnOnce() -> T>(self, f: F) -> Result<T, Error<E>> {
        match self {
            Self::Ok => Ok(f()),
            Self::EndpointNotFound => Err(Error::EndpointNotFound),
            Self::EndpointBusy => Err(Error::EndpointBusy),
            Self::CalleeNotFound => Err(Error::CalleeNotFound),
            Self::Error => Err(Error::Unknown),
        }
    }

    #[allow(dead_code)]
    fn from_result<T, E: Debug>(result: Result<T, Error<E>>) -> (Option<T>, Self) {
        match result {
            Ok(v) => (Some(v), Self::Ok),
            Err(e) => (
                None,
                match e {
                    Error::EndpointNotFound => Self::EndpointNotFound,
                    Error::EndpointBusy => Self::EndpointBusy,
                    Error::CalleeNotFound => Self::CalleeNotFound,
                    _ => Self::Error,
                },
            ),
        }
    }
}

/// Caller-side UPC handler that selects target nodes and aggregates their responses.
#[async_trait]
pub trait Caller: Send + Sync {
    /// Error type returned by caller-specific preparation and aggregation logic.
    type Error: Debug;

    /// Callback triggered upon receiving the result from one of the required nodes for a given
    /// call. Returns `Ok(None)` if the caller still needs further results from the remaining nodes
    /// in order to work out the final result. This is helpful in the case where a multicast of UPC
    /// is required (and [Self::on_prepare] needs to return a chosen quorum of the hosts).
    async fn on_return(
        &self, header: CallHeader, from: NodeID, context: &MulticastContext<Self::Error>,
        returned: Result<RemoteObj, Error<Self::Error>>,
    ) -> Result<Option<RemoteObj>, Error<Self::Error>>;
    /// Returns the set of required nodes to finish this UPC.
    async fn on_prepare(
        &self, header: &mut CallHeader, client_params: Bytes, context: &MulticastContext<Self::Error>,
    ) -> Result<Vec<NodeID>, Self::Error>;
}

/// Callee-side UPC handler that executes an inbound request for one Lyquid endpoint.
#[async_trait]
pub trait Callee: Send + Sync {
    /// Error type returned by callee-specific execution logic.
    type Error: Debug;

    /// Callback triggered upon receiving a call request from a node.
    async fn on_call(&self, header: CallHeader, from: NodeID, input: RemoteObj) -> Result<RemoteObj, Self::Error>;
}

struct MulticastProgress<E: Debug> {
    trace_nonce: Option<String>,
    validation_peers: Option<usize>,
    unavailable: usize,
    received: std::collections::HashSet<NodeID>,
    on_return: Option<oneshot::Sender<Result<RemoteObj, Error<E>>>>,
}

impl<E: Debug> MulticastProgress<E> {
    fn finish_if_exhausted(&mut self) {
        if self.validation_peers == Some(self.received.len()) &&
            let Some(tx) = self.on_return.take()
        {
            let _ = tx.send(Err(Error::ValidationExhausted {
                peers: self.received.len(),
                unavailable: self.unavailable,
            }));
        }
    }
}
// TODO: this is a workaround to generate unique ids for multicast instances
lazy_static::lazy_static! {
    static ref MULTICAST_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
}

/// Shared state for one multicast UPC request.
pub struct MulticastContext<E: Debug> {
    /// Process-local multicast ID.
    pub id: u64,
    /// Caller-defined scratch state shared across response callbacks for this multicast.
    pub cache: Arc<Mutex<Option<Box<dyn std::any::Any + Send + Sync + 'static>>>>,
    progress: Arc<Mutex<MulticastProgress<E>>>,
}

impl<E: Debug> Clone for MulticastContext<E> {
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            cache: self.cache.clone(),
            progress: self.progress.clone(),
        }
    }
}

impl<E: Debug> MulticastContext<E> {
    fn new(inner: Mutex<MulticastProgress<E>>) -> Self {
        Self {
            id: MULTICAST_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            cache: Arc::new(Mutex::new(None)),
            progress: Arc::new(inner),
        }
    }
}

struct RegistryEntry<E: Debug> {
    /// Callee implementation if non-None.
    callee: Option<Arc<dyn Callee<Error = E>>>,
    /// Caller implementation if non-None.
    caller: Option<Arc<dyn Caller<Error = E>>>,
    // /// Maps from a method and id to the progress of its on-going multicast instances.
    // progress: MulticastProgress<E>,
}

struct RegistryInner<E: Debug>(HashMap<LyquidID, RegistryEntry<E>>);

/// Maps endpoint identifer to the endpoint bookkeeping data.
struct Registry<E: Debug>(RwLock<RegistryInner<E>>);

impl<E: Debug> Registry<E> {
    fn new() -> Self {
        Self(RwLock::new(RegistryInner(HashMap::new())))
    }

    fn read(&self) -> RwLockReadGuard<'_, RegistryInner<E>> {
        self.0.read()
    }

    fn write(&self) -> RwLockWriteGuard<'_, RegistryInner<E>> {
        self.0.write()
    }
}

impl<E: Debug> RegistryInner<E> {
    fn get(&self, lyquid: &LyquidID) -> Option<&RegistryEntry<E>> {
        self.0.get(lyquid)
    }

    fn get_or_insert(&mut self, lyquid: LyquidID) -> &mut RegistryEntry<E> {
        self.0.entry(lyquid).or_insert_with(|| RegistryEntry {
            callee: None,
            caller: None,
        })
    }
}

#[derive(Debug, Error)]
enum UPCOutboundError {
    #[error("request: {0}")]
    Request(#[from] RequestError),
    #[error("message: {0}")]
    Message(#[from] message::MessageError),
}

fn wall_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

fn validation_trace_nonce(header: &CallHeader, input: &RemoteObj) -> Option<String> {
    if header.method != "validate" || !header.group.as_deref()?.starts_with("oracle::single_phase::") {
        return None;
    }
    let encoded = input.as_encoded()?;
    let (proposal, _, _) = lyquor_primitives::decode_object::<(
        lyquor_primitives::oracle::OracleHeader,
        lyquor_primitives::CallParams,
        Bytes,
    )>(&encoded)?;
    Some(lyquor_primitives::hex::encode(proposal.nonce.as_bytes()))
}

fn cert_remaining(header: &CallHeader) -> Option<Duration> {
    let value = header.context.as_ref()?.get("cert-deadline-ms")?;
    let deadline = value.to_str().ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    Some(Duration::from_millis(deadline.saturating_sub(wall_ns() / 1_000_000)))
}

fn trace_vote(nonce: Option<&str>, started: u64, returned: u64, ok: bool) {
    if let Some(nonce) = nonce {
        tracing::info!(nonce, started, returned, ok, "NEAT validator timing");
    }
}

fn endpoint_name(header: &CallHeader) -> String {
    match &header.group {
        Some(group) => format!("{group}::{}", header.method),
        None => header.method.clone(),
    }
}

/// Tower service used by UPC to send one outbound call request.
#[derive(Clone)]
struct UPCOutbound {
    sender: Outbound,
}

impl tower::Service<message::Request> for UPCOutbound {
    type Response = message::Response;
    type Error = UPCOutboundError;
    type Future = Pin<Box<dyn Future<Output = std::result::Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: message::Request) -> Self::Future {
        let sender = self.sender.clone();
        Box::pin(async move {
            let header = request.header.clone();
            let request: http::Request<Full<Bytes>> = request.try_into()?;
            let response = sender.oneshot(request).await?;
            Ok(message::Response::parse(response, header).await?)
        })
    }
}

/// Carries the context to process the received request (and generates a response).
struct OnRecvRequest<E> {
    request: message::Request,
    caller: NodeID,
    callee_handle: Arc<dyn Callee<Error = E>>,
}

impl<E: Send + Debug + 'static> OnRecvRequest<E> {
    async fn run(self) -> message::Response {
        tracing::debug!(
            version = ?self.request.header.number,
            group = ?self.request.header.group,
            method = %self.request.header.method,
            timeout_ms = self.request.header.timeout.as_millis() as u64,
            context_headers = self.request.header.context.as_ref().map_or(0, http::HeaderMap::len),
            "received UPC request"
        );
        let nonce = validation_trace_nonce(&self.request.header, &self.request.input);
        let started = wall_ns();
        let timeout = cert_remaining(&self.request.header).map_or(self.request.header.timeout, |left| {
            left.min(self.request.header.timeout)
        });
        if timeout.is_zero() {
            return message::Response {
                header: self.request.header,
                status: message::Status::Timeout,
                output: None,
            };
        }
        let result = match tokio::time::timeout(
            timeout,
            self.callee_handle
                .on_call(self.request.header.clone(), self.caller, self.request.input),
        )
        .await
        {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(e)) => Err(Error::Call(e)),
            Err(_) => Err(Error::Timeout(TimeoutType::Callee)),
        };

        trace_vote(nonce.as_deref(), started, wall_ns(), result.is_ok());
        let response = match result {
            Ok(output) => message::Response {
                header: self.request.header,
                status: message::Status::Ok,
                output: Some(output),
            },
            Err(e) => {
                tracing::warn!(error = ?e, method = %self.request.header.method, "UPC callee failed");
                let status = match e {
                    Error::Timeout(_) => message::Status::Timeout,
                    _ => message::Status::Unknown,
                };
                message::Response {
                    header: self.request.header,
                    status,
                    output: None,
                }
            }
        };

        tracing::debug!(
            method = %response.header.method,
            status = ?response.status,
            output_present = response.output.is_some(),
            "sending UPC response"
        );
        response
    }
}

/// Carries the context to process the received response and if possible, to finalize the result.
struct OnRecvResponse<E: Debug> {
    response: message::Response,
    from: NodeID,
    caller_handle: Arc<dyn Caller<Error = E>>,
    context: MulticastContext<E>,
}

impl<E: Send + Debug + 'static> OnRecvResponse<E> {
    async fn run(self) {
        let arrived = wall_ns();
        tracing::debug!(
            method = %self.response.header.method,
            status = ?self.response.status,
            output_present = self.response.output.is_some(),
            "received UPC response"
        );
        let mut progress = self.context.progress.lock().await;
        let locked = wall_ns();
        if cert_remaining(&self.response.header).is_some_and(|left| left.is_zero()) {
            return;
        }
        if progress.on_return.is_none() && progress.validation_peers.is_some() {
            return;
        }
        if !progress.received.insert(self.from) {
            tracing::debug!("discarding duplicate UPC response");
            // already received from this remote, drop the duplicate
            return;
        }

        if let Some(nonce) = &progress.trace_nonce {
            tracing::info!(nonce, peer = %self.from, arrived, aggregation_start = wall_ns(),
                status = ?self.response.status, "NEAT proposer response timing");
        }

        // Status that comes from callee.
        let resp_rt = match self.response.status {
            message::Status::Ok => match self.response.output {
                Some(r) => Ok(r),
                None => {
                    tracing::debug!("UPC callee returned success without output");
                    Err(Error::Unknown)
                }
            },
            message::Status::Timeout => Err(Error::Timeout(TimeoutType::Callee)),
            message::Status::Cancelled => Err(Error::EndpointBusy),
            message::Status::Unknown => Err(Error::Unknown),
        };
        if progress.validation_peers.is_some() &&
            let Err(ref error) = resp_rt
        {
            tracing::warn!(peer = %self.from, error = ?error, "Oracle validation peer unavailable");
            progress.unavailable += 1;
            progress.finish_if_exhausted();
            return;
        }
        let callback_start = wall_ns();
        let callback = self
            .caller_handle
            .on_return(self.response.header, self.from, &self.context, resp_rt)
            .await;
        if let Some(nonce) = &progress.trace_nonce {
            let ended = wall_ns();
            tracing::info!(nonce, peer = %self.from, arrived, locked, callback_start, ended,
                lock_wait_us = locked.saturating_sub(arrived)/1000,
                callback_us = ended.saturating_sub(callback_start)/1000,
                decided = matches!(&callback, Ok(Some(_))), "NEAT aggregation stages");
        }
        let result = match callback {
            Ok(Some(r)) => {
                if let Some(nonce) = &progress.trace_nonce {
                    tracing::info!(nonce, peer = %self.from, arrived, decision = wall_ns(), "NEAT aggregation decision");
                }
                Ok(r)
            }
            Err(e) => Err(e),
            Ok(None) => {
                progress.finish_if_exhausted();
                return;
            }
        };
        let on_return = progress.on_return.take();
        match on_return {
            Some(sender) => {
                if sender.send(result).is_err() {
                    tracing::debug!("UPC result receiver dropped");
                }
            }
            None => {
                tracing::debug!("discarding late UPC response");
            }
        }
        // TODO: abort other requests
    }
}

async fn record_network_error<E: Debug>(from: NodeID, context: MulticastContext<E>) {
    tracing::trace!("UPC network transmission timed out");
    let mut progress = context.progress.lock().await;
    if !progress.received.insert(from) {
        tracing::debug!("discarding duplicate UPC network failure");
        return;
    }

    if progress.validation_peers.is_some() {
        progress.unavailable += 1;
        progress.finish_if_exhausted();
        return;
    }
    let result = Error::Timeout(TimeoutType::Network);
    if let Some(sender) = progress.on_return.take() &&
        sender.send(Err(result)).is_err()
    {
        tracing::debug!("UPC result receiver dropped during network failure");
    }
}

struct UPCInner<E: Debug> {
    /// Network layer this UPC uses.
    network: Arc<Hub>,
    registry: Weak<Registry<E>>,
    spawner: tokio::runtime::Handle,
    me: NodeID,
}

impl<E: Debug> Debug for UPCInner<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UPCInner").field("me", &self.me).finish_non_exhaustive()
    }
}

impl<E: Debug> Clone for UPCInner<E> {
    fn clone(&self) -> Self {
        Self {
            network: self.network.clone(),
            registry: self.registry.clone(),
            spawner: self.spawner.clone(),
            me: self.me,
        }
    }
}

impl<E: Send + Debug + 'static> UPCInner<E> {
    async fn call(
        &self, mut header: CallHeader, input: RemoteObj, client_params: Option<Bytes>, timeout: Option<Duration>,
    ) -> Result<RemoteObj, Error<E>> {
        let (caller_handle, callee_handle) = {
            let registry = self.registry.upgrade().ok_or(Error::Invalid)?;
            let registry = registry.0.read();
            let entry = registry.get(&header.lyquid).ok_or(Error::EndpointNotFound)?;
            (
                entry.caller.as_ref().ok_or(Error::CallerNotFound)?.clone(),
                entry.callee.clone(),
            )
        };
        let mut has_local_call = false;
        let caller = &self.me;

        let (res_tx, res_rx) = oneshot::channel();

        let context = MulticastContext::new(Mutex::new(MulticastProgress::<E> {
            trace_nonce: validation_trace_nonce(&header, &input),
            validation_peers: None,
            unavailable: 0,
            received: std::collections::HashSet::new(),
            on_return: Some(res_tx),
        }));

        let mut remote_services = Vec::new();
        let upc_callee = caller_handle
            .on_prepare(&mut header, client_params.unwrap_or_default(), &context)
            .await
            .map_err(Error::Call)?;
        // Oracle validate responses are individually verified by the response handler.
        // A failed RPC contributes no vote and must not preempt the remaining signatures.
        let validation = header.method == "validate" &&
            header
                .group
                .as_deref()
                .is_some_and(|g| g.starts_with("oracle::single_phase::"));
        let mut unique = std::collections::HashSet::new();
        let targets: Vec<_> = upc_callee
            .into_iter()
            .filter(|id| !validation || unique.insert(*id))
            .collect();
        if validation {
            let mut progress = context.progress.lock().await;
            progress.validation_peers = Some(targets.len());
            progress.finish_if_exhausted();
        }
        {
            let network = &self.network;
            for remote in targets {
                tracing::trace!(callee = %remote, "selected remote UPC callee");
                if &remote != caller {
                    match network.outbound(&remote) {
                        Ok(sender) => remote_services.push((UPCOutbound { sender }, remote)),
                        Err(e) if validation => {
                            tracing::warn!(peer = %remote, error = ?e, "Oracle validation peer unreachable");
                            record_network_error(remote, context.clone()).await;
                        }
                        Err(e) => return Err(Error::Network(e)),
                    }
                } else {
                    has_local_call = true;
                }
            }
        }

        tracing::trace!(remote_calls = remote_services.len(), "prepared remote UPC calls");

        let _remote_tasks: Vec<_> = remote_services
            .into_iter()
            .map(|(outbound, callee)| {
                let request = message::Request {
                    header: header.clone(),
                    input: input.clone(),
                };
                let caller_handle = caller_handle.clone();
                let context = context.clone();
                let caller = *caller;
                let span = tracing::info_span!(
                    "upc_call",
                    endpoint = %endpoint_name(&request.header),
                    caller = %caller,
                    callee = %callee,
                    lyquid_id = %request.header.lyquid,
                )
                .or_current();
                TaskHandle(
                    self.spawner.spawn(
                        async move {
                            tracing::debug!(
                                version = ?request.header.number,
                                group = ?request.header.group,
                                method = %request.header.method,
                                timeout_ms = request.header.timeout.as_millis() as u64,
                                "sending UPC request"
                            );
                            let response = outbound.oneshot(request).await;

                            match response {
                                Ok(response) => {
                                    OnRecvResponse {
                                        response,
                                        from: callee,
                                        caller_handle,
                                        context,
                                    }
                                    .run()
                                    .await;
                                }
                                Err(e) => {
                                    tracing::debug!(error = ?e, "failed to send UPC request");
                                    record_network_error(callee, context).await;
                                }
                            }
                        }
                        .instrument(span),
                    ),
                )
            })
            .collect();

        let _local_task = has_local_call.then(|| {
            tracing::trace!(caller = %caller, "selected local UPC callee");
            let header = header.clone();
            let from = *caller;
            let input = input.clone();
            let caller_handle = caller_handle.clone();
            let callee_handle = callee_handle.clone();
            let context = context.clone();
            let span = tracing::info_span!(
                "upc_call",
                endpoint = %endpoint_name(&header),
                caller = %from,
                callee = %from,
                lyquid_id = %header.lyquid,
            )
            .or_current();
            TaskHandle(
                self.spawner.spawn(
                    async move {
                        let request_span = tracing::info_span!(
                            "upc_request",
                            endpoint = %endpoint_name(&header),
                            caller = %from,
                            callee = %from,
                            lyquid_id = %header.lyquid,
                        )
                        .or_current();
                        let nonce = validation_trace_nonce(&header, &input);
                        let started = wall_ns();
                        let output = async {
                            match callee_handle.ok_or(Error::CalleeNotFound) {
                                Ok(c) => c.on_call(header.clone(), from, input).await.map_err(Error::Call),
                                Err(e) => Err(e),
                            }
                        }
                        .instrument(request_span)
                        .await;
                        trace_vote(nonce.as_deref(), started, wall_ns(), output.is_ok());
                        let (status, output) = match output {
                            Ok(value) => (message::Status::Ok, Some(value)),
                            Err(e) => {
                                tracing::warn!(error = ?e, method = %header.method, "Local UPC callee failed");
                                (message::Status::Unknown, None)
                            }
                        };
                        let response = message::Response { header, status, output };
                        OnRecvResponse {
                            response,
                            from,
                            caller_handle,
                            context,
                        }
                        .run()
                        .await;
                    }
                    .instrument(span),
                ),
            )
        });

        tracing::trace!("waiting for response");
        match timeout {
            Some(t) => tokio::time::timeout(t, res_rx)
                .await
                .map_err(|_| Error::Timeout(TimeoutType::UPC))?,
            None => res_rx.await,
        }
        .map_err(|_| Error::Aborted)?
        // the task handles for _remote_tasks and _local_task are dropped at the end
    }
}

/// Opaque handle one can use to initiate a UPC call.
pub struct Requester<E: Debug>(UPCInner<E>);

impl<E: Debug> Clone for Requester<E> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<E: Send + Debug + 'static> Requester<E> {
    /// Initiate a UPC request and wait for the caller aggregation result.
    #[inline]
    pub async fn call(
        &self, header: CallHeader, input: RemoteObj, client_params: Option<Bytes>, timeout: Option<Duration>,
    ) -> Result<RemoteObj, Error<E>> {
        if let Some(left) = cert_remaining(&header) {
            let metadata = header.context.as_ref().expect("deadline requires metadata");
            let message = metadata
                .get("cert-message")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let nonce = validation_trace_nonce(&header, &input);
            tracing::info!(
                message,
                ?nonce,
                budget_ms = left.as_millis() as u64,
                "NEAT certification multicast"
            );
            if left.is_zero() {
                return Err(Error::Timeout(TimeoutType::UPC));
            }
            let run = self.0.call(header, input, client_params, timeout);
            // Prefer expiry even if a frozen runtime wakes with both branches ready.
            tokio::select! {
                biased;
                _ = tokio::time::sleep(left) => {
                    tracing::info!(message, ?nonce, "NEAT certification lease expired");
                    Err(Error::Timeout(TimeoutType::UPC))
                }
                result = run => result,
            }
        } else {
            self.0.call(header, input, client_params, timeout).await
        }
    }
}

struct TaskHandle(tokio::task::JoinHandle<()>);
impl Drop for TaskHandle {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct UPCInbound<E: Debug> {
    me: NodeID,
    registry: Arc<Registry<E>>,
}

impl<E: Debug> Clone for UPCInbound<E> {
    fn clone(&self) -> Self {
        Self {
            me: self.me,
            registry: self.registry.clone(),
        }
    }
}

impl<E: Send + Debug + 'static> tower::Service<lyquor_net::inbound::Request> for UPCInbound<E> {
    type Response = InboundResponse;
    type Error = lyquor_net::inbound::BoxError;
    type Future = Pin<Box<dyn Future<Output = std::result::Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: lyquor_net::inbound::Request) -> Self::Future {
        let me = self.me;
        let registry = self.registry.clone();
        Box::pin(async move {
            let Some(from) = lyquor_net::inbound::peer_id(&req) else {
                tracing::debug!("missing authenticated peer identity on inbound UPC request");
                return Ok(UPC::<E>::unavailable_response());
            };
            Ok(UPC::<E>::process_request(req, from, me, registry).await)
        })
    }
}

/// Universal Procedure Call (UPC) is a modernized and generalized form of RPC.
///
/// It hosts regular RPCs in a more peer-to-peer manner (each node may have either/both "caller"
/// and "callee" roles, instead distinct "server/clients") and truly achieves what a "remote
/// prodecure" should have been like: direct passing of (typed) local objects as the input/output
/// of a call and eliminating the difference between an actual remote call and a local call. It
/// also allows a multicast-style RPC (<https://docs.unrealengine.com/4.27/en-US/InteractiveExperiences/Networking/Actors/RPCs/>)
/// which is at the core of map-reduce/consensus/MPC implementations where the same request is sent
/// to a selected group of different nodes and a threshold of the results are expected to calculate
/// the final result.
///
/// In UPC, each callable site is called an *endpoint* whereas one endpoint has potentially
/// multiple callee/callers. The endpoint is identified by a customizable identifier `I` which
/// implements basic methods to convert from/to 32-byte arrays (a typical identifier can be a
/// 256-bit hash or crypto address). One needs to (optionally) register a [Caller]/[Callee]
/// implementation which defines the computation triggered by a UPC call. For each endpoint, it can
/// define a set of *method*s for UPC. At any endpoint, each UPC call is uniquely identified by
/// *method* and *id*. The id is used to separate simultaneous calls and may be reused.
/// Additionally, each call requires a *number* that gets passed into [Caller] to capture the
/// common abstract concept that the caller implementation may have its internal state. With
/// [Requester], one can initiate a UPC request.
pub struct UPC<E: Debug> {
    inner: UPCInner<E>,
    registry: Arc<Registry<E>>,
}

impl<E: Debug> Debug for UPC<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UPC")
            .field("inner", &self.inner.me)
            .finish_non_exhaustive()
    }
}

impl<E: Send + Debug + 'static> UPC<E> {
    /// Create a UPC registry and transport facade bound to a node network hub.
    pub fn new(network: Arc<Hub>) -> Self {
        let spawner = tokio::runtime::Handle::current();
        let registry = Arc::new(Registry::new());
        let me = network.get_id();
        network.serve_inbound(UPCInbound {
            me,
            registry: registry.clone(),
        });
        Self {
            inner: UPCInner {
                network,
                registry: Arc::downgrade(&registry),
                spawner,
                me,
            },
            registry,
        }
    }

    /// Register a callee implementation for a Lyquid endpoint.
    pub async fn register_callee<C: Callee<Error = E> + 'static>(
        &self, lyquid: &LyquidID, callee: C,
    ) -> Result<(), Error<E>> {
        tracing::trace!(lyquid_id = %lyquid, node_id = %self.inner.me, "registering UPC callee");
        let mut registry = self.registry.write();
        let entry = registry.get_or_insert(*lyquid);
        match entry.callee {
            Some(_) => return Err(Error::CalleeAlreadyExists),
            None => entry.callee = Some(Arc::new(callee)),
        }
        Ok(())
    }

    /// Return the node signing key used by the underlying network hub.
    pub fn signing_key(&self) -> Arc<lyquor_tls::NodeSigningKey> {
        self.inner.network.signing_key()
    }

    /// Register a caller implementation for a Lyquid endpoint.
    pub async fn register_caller<C: Caller<Error = E> + 'static>(
        &self, lyquid: &LyquidID, caller: C,
    ) -> Result<(), Error<E>> {
        tracing::trace!(lyquid_id = %lyquid, node_id = %self.inner.me, "registering UPC caller");
        let mut registry = self.registry.write();
        let entry = registry.get_or_insert(*lyquid);
        match entry.caller {
            Some(_) => return Err(Error::CallerAlreadyExists),
            None => entry.caller = Some(Arc::new(caller)),
        }
        Ok(())
    }

    /// Remove the caller implementation for a Lyquid endpoint.
    pub fn deregister_caller(&self, id: &LyquidID) {
        use std::collections::hash_map::Entry::*;
        if let Occupied(mut e) = self.registry.write().0.entry(*id) {
            e.get_mut().caller.take();
            if e.get().callee.is_none() {
                e.remove();
            }
        }
    }

    /// Remove the callee implementation for a Lyquid endpoint.
    pub fn deregister_callee(&self, id: &LyquidID) {
        use std::collections::hash_map::Entry::*;
        if let Occupied(mut e) = self.registry.write().0.entry(*id) {
            e.get_mut().callee.take();
            if e.get().caller.is_none() {
                e.remove();
            }
        }
    }

    async fn handle_request(
        request: message::Request, from: NodeID, registry: Arc<Registry<E>>,
    ) -> Result<message::Response, Error<E>> {
        let callee_handle = registry
            .read()
            .get(&request.header.lyquid)
            .ok_or(Error::EndpointNotFound)?
            .callee
            .as_ref()
            .ok_or(Error::CalleeNotFound)?
            .clone();
        Ok(OnRecvRequest {
            request,
            caller: from,
            callee_handle,
        }
        .run()
        .await)
    }

    #[inline]
    async fn process_request(
        request: lyquor_net::inbound::Request, from: NodeID, me: NodeID, registry: Arc<Registry<E>>,
    ) -> InboundResponse {
        tracing::trace!(
            caller = %from,
            callee = %me,
            header_count = request.headers().len(),
            "processing inbound UPC request"
        );

        let request = match message::Request::parse(request).await {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!(caller = %from, callee = %me, error = ?e, "malformed UPC request");
                return Self::unavailable_response();
            }
        };

        let span = tracing::info_span!(
            "upc_request",
            endpoint = %endpoint_name(&request.header),
            caller = %from,
            callee = %me,
            lyquid_id = %request.header.lyquid,
        )
        .or_current();
        async move {
            match Self::handle_request(request, from, registry).await {
                Ok(response) => response_from_full(response.try_into().unwrap()),
                Err(err) => {
                    tracing::debug!(error = ?err, "failed to handle UPC request");
                    Self::unavailable_response()
                }
            }
        }
        .instrument(span)
        .await
    }

    fn unavailable_response() -> InboundResponse {
        response_from_full(
            http::Response::builder()
                .status(http::StatusCode::SERVICE_UNAVAILABLE)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
    }

    // TODO: write abort

    /// Return a cloneable handle for initiating UPC calls.
    pub fn requester(&self) -> Requester<E> {
        Requester(self.inner.clone())
    }

    /// Return this node's UPC network identity.
    pub fn node_id(&self) -> &NodeID {
        &self.inner.me
    }
}
