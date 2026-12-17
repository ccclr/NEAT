use std::collections::HashSet;
use std::str::FromStr;

use axum::{
    body::Body,
    extract::{Request, State},
    http::{
        HeaderValue, Method as AxumMethod, StatusCode, Uri,
        header::{CONTENT_LENGTH, CONTENT_TYPE, HOST},
        uri::PathAndQuery,
    },
    middleware::Next,
    response::Response,
};
use lyquor_api::call::CallParams;
use lyquor_api::log::LogClass;
use lyquor_hosting::{HttpExportResponse, LyquidStatus, ProcessManagerHandle};
use lyquor_primitives::{Address, Bytes, LyquidID, LyquidNumber, encode_by_fields};
use lyquor_vm::scheduler::{RunOptions, RunSource};
use serde::Serialize;
use tokio::sync::watch;

use super::jsonrpc;

const INFO_PATH: &str = "/lyquid/info";
const STATUSZ_PATH: &str = "/lyquid/statusz";
const SPECIAL_API_PATH: &str = "/lyquid/api";
const SPECIAL_WS_PATH: &str = "/lyquid/ws";

// LNS (Lyquid Name Service, issue #1453) is a normal, user-deployed Lyquid: any node
// hosting it can resolve names by calling its `resolve_name` instance function directly,
// with no separate log-subscription cache. The one thing a node cannot derive on its own
// is *which* hosted Lyquid is the network's LNS registry; that fact is recorded in
// bartender's `lns_id` network state (set once via `set_lns_id` when LNS is deployed) and
// read from there per request via `lookup_lns_id`, since every node always hosts bartender.

/// Middleware state for Lyquid-hosted static sites and per-Lyquid API paths.
#[derive(Clone)]
pub(super) struct LyquidSiteRouteState {
    node_dns_label: String,
    node_base_url: String,
    jsonrpc_state: jsonrpc::JsonRpcRouteState,
    process_manager: ProcessManagerHandle,
    /// Node names (NNS, issue #1553) currently live for this node, accepted as additional
    /// second-label matches alongside `node_dns_label` itself. See `node_name_adoption`.
    accepted_node_names: watch::Receiver<HashSet<String>>,
}

impl LyquidSiteRouteState {
    /// Create host-routing state for `<lyquid>.<node>` requests.
    pub(super) fn new(
        node_dns_label: String, node_base_url: String, jsonrpc_state: jsonrpc::JsonRpcRouteState,
        process_manager: ProcessManagerHandle, accepted_node_names: watch::Receiver<HashSet<String>>,
    ) -> Self {
        Self {
            node_dns_label: node_dns_label.to_ascii_lowercase(),
            node_base_url,
            jsonrpc_state,
            process_manager,
            accepted_node_names,
        }
    }
}

#[derive(Serialize)]
struct StatuszResponse {
    lyquid_id: String,
    image_digest: Option<String>,
    sequence_backend: String,
    backend_contract: Option<String>,
    lyquid_number: LyquidNumber,
}

#[derive(Serialize)]
struct LyquidInfoResponse {
    lyquid_id: String,
    node_base_url: String,
    backend_contract: Option<String>,
    sequence_backend: String,
}

/// Route per-Lyquid virtual-host requests before falling back to the shared node router.
pub(super) async fn route(State(state): State<LyquidSiteRouteState>, mut req: Request, next: Next) -> Response {
    // Snapshot-and-clone up front: `watch::Ref` isn't `Send`, and this function awaits later
    // (`resolve_lns_name`), so the borrow must not outlive this synchronous prelude.
    let accepted_node_names = state.accepted_node_names.borrow().clone();
    let lyquid_id = match host_label_from_request(&req, &state.node_dns_label, &accepted_node_names) {
        // Host doesn't look like a per-Lyquid virtual host on this node at all: keep
        // today's behavior of falling through to the shared node router unchanged.
        None | Some(HostLabel::NoMatch) => return next.run(req).await,
        Some(HostLabel::Id(id)) => id,
        // Host is site-shaped (`<label>.<node_dns_label>`) but `<label>` isn't a valid
        // LyquidID label: try resolving it as an LNS name. The `req` borrow above ends
        // here (see `host_label_from_request`), so this await can't make the future !Send.
        Some(HostLabel::Name(name)) => match resolve_lns_name(&state, &name).await {
            // A deliberate change from silent fallthrough (see LNS-DESIGN.md §5.1) to a
            // diagnostic 404 when `<label>` is neither a valid LyquidID nor a known name.
            ResolvedTarget::NotFound => return text_response(StatusCode::NOT_FOUND, "Unknown lyquid name"),
            ResolvedTarget::Id(id) => id,
        },
    };

    match req.uri().path() {
        INFO_PATH => serve_info(req, state, lyquid_id).await,
        STATUSZ_PATH => serve_statusz(req, state, lyquid_id).await,
        SPECIAL_API_PATH => {
            rewrite_request_path(&mut req, "/api");
            jsonrpc::api_route(req, state.jsonrpc_state).await
        }
        SPECIAL_WS_PATH => {
            rewrite_request_path(&mut req, "/ws");
            jsonrpc::ws_route(req, state.jsonrpc_state).await
        }
        path if path.starts_with("/lyquid/") => text_response(StatusCode::NOT_FOUND, "Not found"),
        _ => serve_http_export_or_asset(req, state, lyquid_id).await,
    }
}

async fn serve_info(req: Request, state: LyquidSiteRouteState, lyquid_id: LyquidID) -> Response {
    let method = req.method();
    let head = method == AxumMethod::HEAD;
    if method != AxumMethod::GET && !head {
        return text_response(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed");
    }

    let status = match hosted_lyquid_status(&state, lyquid_id).await {
        Ok(status) => status,
        Err(response) => return response,
    };

    let info = LyquidInfoResponse {
        lyquid_id: lyquid_id.to_string(),
        node_base_url: state.node_base_url,
        backend_contract: status.backend_contract.map(|contract| contract.to_string()),
        sequence_backend: super::sequence_backend_id_to_hex(status.sequence_backend),
    };
    json_response(&info, head)
}

async fn serve_statusz(req: Request, state: LyquidSiteRouteState, lyquid_id: LyquidID) -> Response {
    let method = req.method();
    let head = method == AxumMethod::HEAD;
    if method != AxumMethod::GET && !head {
        return text_response(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed");
    }

    let status = match hosted_lyquid_status(&state, lyquid_id).await {
        Ok(status) => status,
        Err(response) => return response,
    };

    let status = StatuszResponse {
        lyquid_id: lyquid_id.to_string(),
        image_digest: status.image_digest.map(|digest| format!("{digest:#x}")),
        sequence_backend: super::sequence_backend_id_to_hex(status.sequence_backend),
        backend_contract: status.backend_contract.map(|contract| contract.to_string()),
        lyquid_number: status.lyquid_number,
    };
    json_response(&status, head)
}

#[allow(clippy::result_large_err)]
async fn hosted_lyquid_status(state: &LyquidSiteRouteState, lyquid_id: LyquidID) -> Result<LyquidStatus, Response> {
    let lyquid = match state.process_manager.get_lyquid(lyquid_id).await {
        Ok(Some(lyquid)) => lyquid,
        Ok(None) => return Err(text_response(StatusCode::NOT_FOUND, "Not found")),
        Err(err) => {
            tracing::warn!(
                lyquid_id = %lyquid_id,
                class = %LogClass::CoreRuntime,
                error = ?err,
                "failed to resolve hosted Lyquid for metadata request"
            );
            return Err(text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal server error",
            ));
        }
    };

    // One read of the hosting-owned status snapshot replaces the per-request
    // VM and registry queries.
    lyquid
        .status()
        .ok_or_else(|| text_response(StatusCode::NOT_FOUND, "Not found"))
}

async fn serve_http_export_or_asset(req: Request, state: LyquidSiteRouteState, lyquid_id: LyquidID) -> Response {
    let lyquid = match state.process_manager.get_lyquid(lyquid_id).await {
        Ok(Some(lyquid)) => lyquid,
        Ok(None) => return text_response(StatusCode::NOT_FOUND, "Not found"),
        Err(err) => {
            tracing::warn!(
                lyquid_id = %lyquid_id,
                class = %LogClass::CoreRuntime,
                error = ?err,
                "failed to resolve hosted Lyquid site"
            );
            return text_response(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error");
        }
    };
    match lyquid.serve_http_export(req).await {
        HttpExportResponse::Response(response) => response,
        HttpExportResponse::NotMatched(req) => serve_asset(req, &lyquid).await,
    }
}

async fn serve_asset(req: Request, lyquid: &lyquor_hosting::Lyquid) -> Response {
    let method = req.method();
    let head = method == AxumMethod::HEAD;
    if method != AxumMethod::GET && !head {
        return text_response(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed");
    }

    let Some(asset_name) = normalize_asset_path(req.uri().path()) else {
        return text_response(StatusCode::NOT_FOUND, "Not found");
    };

    match lyquid.load_asset(&asset_name) {
        Some(asset) => asset_response(&asset_name, asset, head),
        None => text_response(StatusCode::NOT_FOUND, "Not found"),
    }
}

/// Outcome of resolving a request `Host` header against this node's virtual-host scheme.
enum ResolvedTarget {
    /// `<label>` resolved to a hostable Lyquid, whether directly (a LyquidID label) or
    /// through an LNS name lookup.
    Id(LyquidID),
    /// Host is site-shaped for this node, but `<label>` is neither a valid LyquidID nor a
    /// name LNS knows about.
    NotFound,
}

/// Label-only classification of the first host component. Pure and synchronous: it never
/// needs to look anything up, which keeps it trivially unit-testable (see `tests` below).
#[derive(PartialEq, Eq, Debug)]
enum HostLabel {
    /// Second label doesn't match this node, or the host is otherwise malformed.
    NoMatch,
    /// First label parsed as a 37-char LyquidID DNS label — today's only path, unchanged.
    Id(LyquidID),
    /// First label isn't a LyquidID label; a candidate name for LNS resolution.
    Name(String),
}

// Synchronous on purpose: `Request`'s body type isn't `Sync`, so an async fn taking `&Request`
// that awaited anything else would make `route`'s future non-`Send`, which axum's
// `middleware::from_fn` requires. Extracting the label first keeps that borrow off any await.
fn host_label_from_request(
    req: &Request, node_dns_label: &str, accepted_node_names: &HashSet<String>,
) -> Option<HostLabel> {
    let host = req
        .headers()
        .get(HOST)
        .and_then(|host| host.to_str().ok())
        .or_else(|| req.uri().authority().map(axum::http::uri::Authority::as_str))?;
    Some(lyquid_id_from_host(host, node_dns_label, accepted_node_names))
}

fn lyquid_id_from_host(host: &str, node_dns_label: &str, accepted_node_names: &HashSet<String>) -> HostLabel {
    let host = host
        .split_once(':')
        .map_or(host, |(host, _)| host)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let mut labels = host.split('.');
    let Some(lyquid_label) = labels.next() else {
        return HostLabel::NoMatch;
    };
    let Some(node_label) = labels.next() else {
        return HostLabel::NoMatch;
    };
    // Accept either this node's own DNS label or any node name (NNS, issue #1553) that is
    // currently adopted locally and live on-chain for this node (`node_name_adoption`).
    if node_label != node_dns_label && !accepted_node_names.contains(node_label) {
        return HostLabel::NoMatch;
    }

    // Match only `<lyquid_id>.<node_id>` and intentionally leave the DNS suffix
    // unconstrained. ACME/DNS publication for a configured suffix is optional,
    // and operators may serve the same node under a different canonical FQDN.
    // Network-wide suffix enforcement belongs to the sequence/UPC layer, not
    // this HTTP host routing path.
    match lyquid_id_from_dns_label(lyquid_label) {
        Some(id) => HostLabel::Id(id),
        // A LyquidID label is always exactly 37 base32 chars, structurally disjoint
        // from the 3..=32-char names LNS accepts (LNS-DESIGN.md §0), so treating any
        // other label as an LNS name candidate can never shadow a valid ID.
        None => HostLabel::Name(lyquid_label.to_owned()),
    }
}

/// Resolve `name` through the node-hosted LNS Lyquid, if one is configured and reachable.
/// No local cache: LNS is a normal hosted Lyquid, and `resolve_name` is a cheap, node-local
/// instance-function read, so querying it per-request is simplest and needs no log
/// subscription or extra state (see the module-level comment on `LNS_ID_ENV_VAR`).
async fn resolve_lns_name(state: &LyquidSiteRouteState, name: &str) -> ResolvedTarget {
    let Some(lns_id) = lookup_lns_id(&state.process_manager).await else {
        return ResolvedTarget::NotFound;
    };
    match lookup_lns_name(&state.process_manager, lns_id, name).await {
        Some(id) => ResolvedTarget::Id(id),
        None => ResolvedTarget::NotFound,
    }
}

/// Read bartender's `lns_id` network state to discover which hosted Lyquid is the network's
/// LNS registry. Every node always hosts bartender, so this is a plain per-request instance-
/// function call with no extra caching or config plumbing.
async fn lookup_lns_id(process_manager: &ProcessManagerHandle) -> Option<LyquidID> {
    let bartender = match process_manager.get_bartender().await {
        Ok(bartender) => bartender,
        Err(error) => {
            tracing::warn!(?error, "failed to resolve hosted bartender Lyquid for LNS lookup");
            return None;
        }
    };
    let ln = bartender.latest_number().await;
    let call = bartender
        .call_instance_func_decoded::<Option<LyquidID>>(
            ln,
            CallParams::builder()
                .caller(Address::ZERO)
                .method("get_lns_id".into())
                .input(Bytes::new())
                .build(),
            RunOptions::new(RunSource::InstanceCall),
        )
        .await;
    match call.await {
        Ok(lns_id) => lns_id,
        Err(error) => {
            tracing::warn!(?error, "bartender get_lns_id call failed");
            None
        }
    }
}

async fn lookup_lns_name(process_manager: &ProcessManagerHandle, lns_id: LyquidID, name: &str) -> Option<LyquidID> {
    let lns = match process_manager.get_lyquid(lns_id).await {
        Ok(Some(lns)) => lns,
        Ok(None) => return None,
        Err(error) => {
            tracing::warn!(%lns_id, ?error, "LNS Lyquid is not hosted on this node");
            return None;
        }
    };
    let ln = lns.latest_number().await;
    let call = lns
        .call_instance_func_decoded::<Option<LyquidID>>(
            ln,
            CallParams::builder()
                .caller(Address::ZERO)
                .method("resolve_name".into())
                .input(encode_by_fields!(name: String = name.to_owned()).into())
                .build(),
            RunOptions::new(RunSource::InstanceCall),
        )
        .await;
    match call.await {
        Ok(target) => target,
        Err(error) => {
            tracing::warn!(%lns_id, %name, ?error, "LNS resolve_name call failed");
            None
        }
    }
}

fn lyquid_id_from_dns_label(label: &str) -> Option<LyquidID> {
    LyquidID::from_str(&format!("Lyquid-{label}")).ok()
}

fn normalize_asset_path(path: &str) -> Option<String> {
    let path = path.strip_prefix('/')?;
    let asset_name = if path.is_empty() {
        "index.html".to_owned()
    } else if path.ends_with('/') {
        format!("{path}index.html")
    } else {
        path.to_owned()
    };

    if asset_name.contains('\\') ||
        asset_name
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return None;
    }

    Some(asset_name)
}

fn rewrite_request_path(req: &mut Request, path: &'static str) {
    let mut parts = req.uri().clone().into_parts();
    let path_and_query = match req.uri().query() {
        Some(query) => format!("{path}?{query}"),
        None => path.to_owned(),
    };
    parts.path_and_query =
        Some(PathAndQuery::from_str(&path_and_query).expect("rewritten Lyquid special path should be valid"));
    *req.uri_mut() = Uri::from_parts(parts).expect("rewritten Lyquid special URI should be valid");
}

fn json_response<T: Serialize>(value: &T, head: bool) -> Response {
    let bytes = serde_json::to_vec(value).expect("JSON response should serialize");
    let length = bytes.len().to_string();
    let body = if head { Body::empty() } else { Body::from(bytes) };

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_LENGTH, length)
        .body(body)
        .expect("JSON response should be valid")
}

fn asset_response(asset_name: &str, asset: Bytes, head: bool) -> Response {
    let content_type = content_type_for_asset(asset_name);
    let length = asset.len().to_string();
    let body = if head { Body::empty() } else { Body::from(asset) };

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, content_type)
        .header(CONTENT_LENGTH, length)
        .body(body)
        .expect("asset response should be valid")
}

fn content_type_for_asset(asset_name: &str) -> HeaderValue {
    let content_type = match asset_name.rsplit('.').next().unwrap_or_default() {
        "css" => "text/css; charset=utf-8",
        "gif" => "image/gif",
        "html" | "htm" => "text/html; charset=utf-8",
        "ico" => "image/x-icon",
        "jpeg" | "jpg" => "image/jpeg",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" | "map" => "application/json; charset=utf-8",
        "png" => "image/png",
        "svg" => "image/svg+xml",
        "txt" => "text/plain; charset=utf-8",
        "wasm" => "application/wasm",
        "webp" => "image/webp",
        _ => "application/octet-stream",
    };
    HeaderValue::from_static(content_type)
}

fn text_response(status: StatusCode, body: &'static str) -> Response {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(body))
        .expect("text response should be valid")
}
