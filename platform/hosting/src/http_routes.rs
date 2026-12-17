use std::{collections::HashMap, error::Error};

use axum::{
    body::{Body, to_bytes},
    extract::Request,
    http::{
        HeaderName, HeaderValue, StatusCode, Uri,
        header::{CONTENT_LENGTH, CONTENT_TYPE, HOST},
    },
    response::Response,
};
use lyquor_api::{call::CallParams, log::LogClass};
use lyquor_primitives::{Address, InputABI, Serialize, StateCategory};
use lyquor_vm::{ArtifactError, LyquidFunc, LyquidNumber, barrel, instance, lyquid::LyquidError};
use serde::{Serializer, ser::SerializeStruct};
use tracing::Instrument as _;

use crate::lvm::Instance;

const MAX_HTTP_EXPORT_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Result of asking hosting to serve one inbound HTTP export request.
pub enum HttpExportResponse {
    /// No HTTP export route matched; the original request is returned for fallback handling.
    NotMatched(Request),
    /// A route matched and hosting completed HTTP export handling.
    Response(Response),
}

/// Instance call target selected for one inbound Lyquid HTTP export request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HttpRouteMatch {
    pub version: LyquidNumber,
    pub group: String,
    pub method: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HttpRouteEntry {
    path_prefix: String,
    group: String,
    method: String,
}

/// Cached HTTP export route table for one committed Lyquid image.
#[derive(Clone, Debug)]
pub(crate) struct HttpRouteTable {
    exact: HashMap<String, Vec<HttpRouteEntry>>,
    wildcard: Vec<HttpRouteEntry>,
}

impl HttpRouteTable {
    pub(crate) fn from_funcs(funcs: &[LyquidFunc]) -> Self {
        let mut table = Self {
            exact: HashMap::new(),
            wildcard: Vec::new(),
        };

        for func in funcs {
            if func.category != StateCategory::Instance {
                continue;
            }
            let Some(export) = func.http.as_ref() else {
                continue;
            };
            let Some(group) = method_group_from_hash(&func.group_hash) else {
                tracing::info!(
                    group_hash = %func.group_hash,
                    method = %func.method,
                    class = %LogClass::Guest,
                    "skipping HTTP export with invalid method group hash"
                );
                continue;
            };
            let entry = HttpRouteEntry {
                path_prefix: export.path_prefix.clone(),
                group,
                method: func.method.clone(),
            };
            if export.method == "*" {
                table.wildcard.push(entry);
            } else {
                table.exact.entry(export.method.clone()).or_default().push(entry);
            }
        }

        for routes in table.exact.values_mut() {
            sort_routes(routes);
        }
        sort_routes(&mut table.wildcard);
        table
    }

    fn select_entry(&self, method: &str, path: &str) -> Option<&HttpRouteEntry> {
        let exact = self
            .exact
            .get(method)
            .and_then(|routes| select_from_routes(routes, path));
        let wildcard = select_from_routes(&self.wildcard, path);
        match (exact, wildcard) {
            (Some(exact), Some(wildcard)) if wildcard.path_prefix.len() > exact.path_prefix.len() => Some(wildcard),
            (Some(exact), _) => Some(exact),
            (None, Some(wildcard)) => Some(wildcard),
            (None, None) => None,
        }
    }

    pub(crate) async fn serve(&self, instance: &Instance, req: Request) -> HttpExportResponse {
        let Some(route) = self.select_entry(req.method().as_str(), req.uri().path()) else {
            return HttpExportResponse::NotMatched(req);
        };
        let version = instance.latest_number().await;
        HttpExportResponse::Response(dispatch_http_export(instance, req, route.to_match(version)).await)
    }
}

impl HttpRouteEntry {
    fn to_match(&self, version: LyquidNumber) -> HttpRouteMatch {
        HttpRouteMatch {
            version,
            group: self.group.clone(),
            method: self.method.clone(),
        }
    }
}

fn sort_routes(routes: &mut [HttpRouteEntry]) {
    routes.sort_by(|a, b| {
        b.path_prefix
            .len()
            .cmp(&a.path_prefix.len())
            .then_with(|| a.path_prefix.cmp(&b.path_prefix))
            .then_with(|| a.method.cmp(&b.method))
    });
}

fn select_from_routes<'a>(routes: &'a [HttpRouteEntry], path: &str) -> Option<&'a HttpRouteEntry> {
    routes
        .iter()
        .find(|route| path_prefix_matches(&route.path_prefix, path))
}

fn path_prefix_matches(prefix: &str, path: &str) -> bool {
    prefix == "/" || path == prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))
}

fn method_group_from_hash(group_hash: &str) -> Option<String> {
    let bytes = lyquor_primitives::cb58::bs58::decode(group_hash).into_vec().ok()?;
    String::from_utf8(bytes).ok()
}

async fn dispatch_http_export(instance: &Instance, req: Request, route: HttpRouteMatch) -> Response {
    let (parts, body) = req.into_parts();
    let span = tracing::info_span!(
        "http_export",
        lyquid_id = %instance.id(),
        request_method = %parts.method,
        request_path = %parts.uri.path(),
        route_group = %route.group,
        route_method = %route.method,
        version = %route.version,
    );
    serve_matched_route(instance, parts, body, route).instrument(span).await
}

async fn serve_matched_route(
    instance: &Instance, parts: axum::http::request::Parts, body: Body, route: HttpRouteMatch,
) -> Response {
    let head = parts.method == axum::http::Method::HEAD;
    let body = match to_bytes(body, MAX_HTTP_EXPORT_BODY_BYTES).await {
        Ok(body) => body,
        Err(err)
            if err
                .source()
                .is_some_and(<dyn std::error::Error + 'static>::is::<http_body_util::LengthLimitError>) =>
        {
            return text_response(StatusCode::PAYLOAD_TOO_LARGE, "Payload too large");
        }
        Err(err) => {
            // The request and route fields ride on the enclosing `http_export` span.
            tracing::info!(
                class = %LogClass::Client,
                error = ?err,
                "failed to buffer HTTP export request body"
            );
            return text_response(StatusCode::BAD_REQUEST, "Bad request");
        }
    };
    let request = lyquor_vm::lyquid::http::Request {
        method: lyquid_http_method(&parts.method),
        url: request_url(&parts.uri, &parts.headers),
        headers: parts
            .headers
            .iter()
            .map(|(name, value)| lyquor_vm::lyquid::http::Header {
                name: name.as_str().to_owned(),
                value: value.as_bytes().to_vec(),
            })
            .collect(),
        body: if body.is_empty() { None } else { Some(body.to_vec()) },
    };
    let input = lyquor_primitives::encode_object(&HttpRequestInput { request: &request });
    let call = instance
        .call_instance_func_decoded::<lyquor_vm::lyquid::http::Response>(
            route.version,
            CallParams::builder()
                .caller(Address::ZERO)
                .group(route.group.clone())
                .method(route.method.clone())
                .input(input.into())
                .abi(InputABI::Lyquor)
                .build(),
            lyquor_vm::scheduler::RunOptions::new(lyquor_vm::scheduler::RunSource::InstanceCall),
        )
        .await;
    match call.await {
        Ok(response) => outbound_http_response(response, head),
        Err(err) => {
            let class = http_export_class(&err);
            // The request and route fields ride on the enclosing `http_export` span.
            tracing::info!(class = %class, error = ?err, "HTTP export instance call failed");
            text_response(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
        }
    }
}

/// Classify only the distinctions that change who acts at the HTTP-export boundary. The route
/// table selected the function and version, so all remaining lookup, setup, and cancellation
/// failures are platform runtime failures.
fn http_export_class(error: &instance::Error) -> LogClass {
    match error {
        instance::Error::Barrel(barrel::Error::Lyquid(error)) |
        instance::Error::ConstructorExecution(instance::ExecutionError::Execution(barrel::Error::Lyquid(error))) => {
            match error {
                LyquidError::Init |
                LyquidError::LyquidInput |
                LyquidError::LyquidOutput |
                LyquidError::LyquidRuntime(_) |
                LyquidError::OracleError(_) => LogClass::Guest,
                LyquidError::InputCert => LogClass::Client,
                LyquidError::LyquorInput | LyquidError::LyquorOutput | LyquidError::LyquorRuntime(_) => {
                    LogClass::CoreRuntime
                }
            }
        }
        instance::Error::Barrel(barrel::Error::Scheduler(error)) |
        instance::Error::ConstructorExecution(
            instance::ExecutionError::Execution(barrel::Error::Scheduler(error)) |
            instance::ExecutionError::Scheduler(error),
        ) |
        instance::Error::Scheduler(error) => match error {
            lyquor_vm::scheduler::Error::RunTimeout { .. } => LogClass::Guest,
            lyquor_vm::scheduler::Error::RunDropped { .. } => LogClass::CoreRuntime,
        },
        instance::Error::Artifact(error) | instance::Error::ArtifactCache(error) => match error {
            ArtifactError::IncompatibleLdk { .. } => LogClass::NodeConfig,
            ArtifactError::Store(_) => LogClass::NodeStorage,
            ArtifactError::SerializationFailure(_) => LogClass::CoreInvariant,
            ArtifactError::DecodeFailure => LogClass::CoreCorruption,
            ArtifactError::InvalidWASM(_) | ArtifactError::BadWasmtimeEngine(_) | ArtifactError::CacheMiss(_) => {
                LogClass::CoreRuntime
            }
        },
        instance::Error::InvalidImageDigest => LogClass::CoreCorruption,
        instance::Error::InstanceStore(_) | instance::Error::NetworkStore(_) => LogClass::NodeStorage,
        instance::Error::BatchNotCommitted | instance::Error::BatchNotStarted => LogClass::CoreInvariant,
        instance::Error::Barrel(_) |
        instance::Error::ConstructorExecution(_) |
        instance::Error::VersionNotFound(_) |
        instance::Error::ImageNotFound |
        instance::Error::Setup(_) => LogClass::CoreRuntime,
    }
}

struct HttpRequestInput<'a> {
    request: &'a lyquor_vm::lyquid::http::Request,
}

impl Serialize for HttpRequestInput<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("parameters", 1)?;
        state.serialize_field("request", self.request)?;
        state.end()
    }
}

fn outbound_http_response(response: lyquor_vm::lyquid::http::Response, head: bool) -> Response {
    let Ok(status) = StatusCode::from_u16(response.status) else {
        return text_response(StatusCode::BAD_GATEWAY, "Bad gateway");
    };
    let length = response.body.len().to_string();
    let body = if head { Body::empty() } else { Body::from(response.body) };
    let mut builder = Response::builder().status(status);
    for header in response.headers {
        let Ok(name) = HeaderName::from_bytes(header.name.as_bytes()) else {
            return text_response(StatusCode::BAD_GATEWAY, "Bad gateway");
        };
        if name.as_str() == CONTENT_LENGTH.as_str() {
            continue;
        }
        if is_hop_by_hop_response_header(&name) {
            return text_response(StatusCode::BAD_GATEWAY, "Bad gateway");
        }
        let Ok(value) = HeaderValue::from_bytes(&header.value) else {
            return text_response(StatusCode::BAD_GATEWAY, "Bad gateway");
        };
        builder = builder.header(name, value);
    }
    builder
        .header(CONTENT_LENGTH, length)
        .body(body)
        .expect("HTTP export response should be valid")
}

fn request_url(uri: &Uri, headers: &axum::http::HeaderMap) -> String {
    if uri.scheme().is_some() || uri.authority().is_some() {
        return uri.to_string();
    }
    let path_and_query = uri.path_and_query().map_or("/", axum::http::uri::PathAndQuery::as_str);
    match headers.get(HOST).and_then(|host| host.to_str().ok()) {
        Some(host) => format!("http://{host}{path_and_query}"),
        None => path_and_query.to_owned(),
    }
}

fn lyquid_http_method(method: &axum::http::Method) -> lyquor_vm::lyquid::http::Method {
    match method.as_str() {
        "GET" => lyquor_vm::lyquid::http::Method::Get,
        "HEAD" => lyquor_vm::lyquid::http::Method::Head,
        "POST" => lyquor_vm::lyquid::http::Method::Post,
        "PUT" => lyquor_vm::lyquid::http::Method::Put,
        "DELETE" => lyquor_vm::lyquid::http::Method::Delete,
        "CONNECT" => lyquor_vm::lyquid::http::Method::Connect,
        "OPTIONS" => lyquor_vm::lyquid::http::Method::Options,
        "TRACE" => lyquor_vm::lyquid::http::Method::Trace,
        "PATCH" => lyquor_vm::lyquid::http::Method::Patch,
        other => lyquor_vm::lyquid::http::Method::Other(other.to_owned()),
    }
}

fn is_hop_by_hop_response_header(name: &HeaderName) -> bool {
    matches!(name.as_str(), "connection" | "transfer-encoding" | "upgrade")
}

fn text_response(status: StatusCode, body: &'static str) -> Response {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(body))
        .expect("text response should be valid")
}
