use std::error::Error as StdError;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use lyquor_api::log::LogClass;
use lyquor_primitives::B256;
use lyquor_vm::lyquid;
use thiserror::Error;

// TODO: make those configurable (from Lyquid? and/or with some guard at Node level)
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const HTTP_POOL_MAX_IDLE_PER_HOST: usize = 8;
const HTTP_TCP_KEEPALIVE: Duration = Duration::from_secs(60);
const HTTP_MAX_REDIRECTS: usize = 5;
const HTTP_RESPONSE_BODY_MAX_BYTES: usize = 10 * 1024 * 1024;
const SOURCE_RPC_TRACE_HEADER: &str = "x-neat-rpc-trace";

#[derive(serde::Deserialize)]
struct SourceRpcReply {
    error: Option<SourceRpcError>,
}

#[derive(serde::Deserialize)]
struct SourceRpcError {
    code: i64,
}

const BLOCKED_PUBLIC_EGRESS_CIDRS: &[&str] = &[
    // IPv4 special-use and internal ranges.
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
    // IPv6 loopback, local, mapped, translated, documentation, and multicast ranges.
    "::/128",
    "::/96",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/32",
    "2001:2::/48",
    "2001:db8::/32",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

lazy_static::lazy_static! {
    static ref BLOCKED_PUBLIC_EGRESS_IP_RANGES: Vec<ipnet::IpNet> = BLOCKED_PUBLIC_EGRESS_CIDRS
        .iter()
        .map(|cidr| cidr.parse().expect("blocked public egress CIDR should be valid"))
        .collect();
}

/// Errors returned while configuring Lyquid HTTP egress.
#[derive(Debug, Error)]
pub enum EgressConfigError {
    #[error("invalid egress URL `{url}`: {reason}")]
    InvalidUrl { url: String, reason: String },
    #[error("invalid internal egress target `{target}`: {reason}")]
    InvalidTarget { target: String, reason: String },
}

/// Hosting-owned HTTP egress policy shared by subsequently created Lyquid instances.
#[derive(Clone, Debug, Default)]
pub struct EgressConfig {
    sequencer_rpc: Option<reqwest::Url>,
    source_rpc: Option<reqwest::Url>,
    node_api: Option<reqwest::Url>,
}

impl EgressConfig {
    pub fn with_sequencer_rpc_from_sequencer_url(
        self, sequencer_url: impl AsRef<str>,
    ) -> Result<Self, EgressConfigError> {
        let sequencer_url = sequencer_url.as_ref();
        let mut url = reqwest::Url::parse(sequencer_url).map_err(|err| EgressConfigError::InvalidUrl {
            url: sequencer_url.to_string(),
            reason: err.to_string(),
        })?;
        let replacement_scheme = match url.scheme() {
            "ws" => Some("http"),
            "wss" => Some("https"),
            "http" | "https" => None,
            scheme => {
                return Err(EgressConfigError::InvalidUrl {
                    url: sequencer_url.to_string(),
                    reason: format!("unsupported scheme `{scheme}`"),
                });
            }
        };
        if let Some(scheme) = replacement_scheme {
            url.set_scheme(scheme).map_err(|()| EgressConfigError::InvalidUrl {
                url: sequencer_url.to_string(),
                reason: format!("failed to rewrite scheme to `{scheme}`"),
            })?;
        }
        if url.path().ends_with("/ws") {
            let mut path = url.path().to_string();
            path.truncate(path.len() - "/ws".len());
            path.push_str(lyquid::well_known::SEQUENCER_RPC_PATH);
            url.set_path(&path);
        }
        url.set_fragment(None);
        self.with_sequencer_rpc_target(url.as_str())
    }

    pub fn with_sequencer_rpc_target(mut self, target: impl AsRef<str>) -> Result<Self, EgressConfigError> {
        let target = target.as_ref();
        let mut url = reqwest::Url::parse(target).map_err(|err| EgressConfigError::InvalidTarget {
            target: target.to_string(),
            reason: err.to_string(),
        })?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(EgressConfigError::InvalidTarget {
                target: target.to_string(),
                reason: format!("expected http(s) target, got `{}`", url.scheme()),
            });
        }
        if url.host().is_none() {
            return Err(EgressConfigError::InvalidTarget {
                target: target.to_string(),
                reason: "missing host".to_string(),
            });
        }
        url.set_fragment(None);
        self.sequencer_rpc = Some(url);
        Ok(self)
    }

    /// Route `source.lyquor.internal` to an observed chain's HTTP JSON-RPC endpoint.
    ///
    /// The node forwards the request body unchanged. It does not interpret the JSON-RPC method.
    pub fn with_source_rpc_target(mut self, target: impl AsRef<str>) -> Result<Self, EgressConfigError> {
        let target = target.as_ref();
        let mut url = reqwest::Url::parse(target).map_err(|err| EgressConfigError::InvalidTarget {
            target: target.to_string(),
            reason: err.to_string(),
        })?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(EgressConfigError::InvalidTarget {
                target: target.to_string(),
                reason: format!("expected http(s) target, got `{}`", url.scheme()),
            });
        }
        if url.host().is_none() {
            return Err(EgressConfigError::InvalidTarget {
                target: target.to_string(),
                reason: "missing host".to_string(),
            });
        }
        url.set_fragment(None);
        self.source_rpc = Some(url);
        Ok(self)
    }

    /// Route the well-known node API hostname to the node-owned API listener.
    pub fn with_node_api_target(mut self, target: impl AsRef<str>) -> Result<Self, EgressConfigError> {
        let target = target.as_ref();
        let mut url = reqwest::Url::parse(target).map_err(|err| EgressConfigError::InvalidTarget {
            target: target.to_string(),
            reason: err.to_string(),
        })?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(EgressConfigError::InvalidTarget {
                target: target.to_string(),
                reason: format!("expected http(s) API target, got `{}`", url.scheme()),
            });
        }
        if url.host().is_none() {
            return Err(EgressConfigError::InvalidTarget {
                target: target.to_string(),
                reason: "missing host".to_string(),
            });
        }
        url.set_path("");
        url.set_query(None);
        url.set_fragment(None);
        self.node_api = Some(url);
        Ok(self)
    }
}

enum EgressDispatch<'a> {
    Public {
        client: &'a reqwest::Client,
        url: reqwest::Url,
    },
    Internal {
        client: &'a reqwest::Client,
        url: reqwest::Url,
        host_header: reqwest::header::HeaderValue,
    },
}

#[derive(Clone)]
pub(crate) struct Egress {
    public_client: Result<reqwest::Client, String>,
    internal_client: Result<reqwest::Client, String>,
    node_api_client: Result<reqwest::Client, String>,
    config: EgressConfig,
}

impl Egress {
    pub(crate) fn new(config: EgressConfig) -> Self {
        let log_client = |client, result: &Result<reqwest::Client, String>| match result {
            Ok(_) => tracing::trace!(client, "instance HTTP client initialized"),
            Err(error) => tracing::error!(
                client,
                class = %LogClass::NodeConfig,
                error = ?error,
                "failed to initialize instance HTTP client"
            ),
        };

        let public_client = Self::client_builder()
            .dns_resolver(PublicDnsResolver)
            .redirect(public_redirect_policy())
            .build()
            .map_err(|err| err.to_string());
        log_client("public", &public_client);

        let internal_client = Self::client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| err.to_string());
        log_client("internal", &internal_client);

        let node_api_client = Self::client_builder()
            // The node API target is the node's own listener, but an HTTPS certificate names its
            // public host rather than the local connection address.
            .danger_accept_invalid_certs(true)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| err.to_string());
        log_client("node-api", &node_api_client);

        Self {
            public_client,
            internal_client,
            node_api_client,
            config,
        }
    }

    fn client_builder() -> reqwest::ClientBuilder {
        reqwest::Client::builder()
            // Keep DNS and connect enforcement inside hosting, not an ambient proxy.
            .no_proxy()
            .connect_timeout(HTTP_CONNECT_TIMEOUT)
            .timeout(HTTP_REQUEST_TIMEOUT)
            .pool_max_idle_per_host(HTTP_POOL_MAX_IDLE_PER_HOST)
            .pool_idle_timeout(Some(HTTP_POOL_IDLE_TIMEOUT))
            .tcp_keepalive(Some(HTTP_TCP_KEEPALIVE))
    }

    fn public_client(&self) -> Result<&reqwest::Client, lyquid::LyquidError> {
        self.public_client
            .as_ref()
            .map_err(|err| lyquid::LyquidError::LyquorRuntime(format!("public http client init failed: {err}")))
    }

    fn internal_client(&self) -> Result<&reqwest::Client, lyquid::LyquidError> {
        self.internal_client
            .as_ref()
            .map_err(|err| lyquid::LyquidError::LyquorRuntime(format!("internal http client init failed: {err}")))
    }

    fn node_api_client(&self) -> Result<&reqwest::Client, lyquid::LyquidError> {
        self.node_api_client
            .as_ref()
            .map_err(|err| lyquid::LyquidError::LyquorRuntime(format!("node API http client init failed: {err}")))
    }

    pub(crate) async fn send(
        &self, request: lyquid::http::Request, options: Option<lyquid::http::RequestOptions>,
    ) -> Result<lyquid::http::Response, lyquid::LyquidError> {
        let lyquid::http::Request {
            method,
            url,
            headers,
            body,
        } = request;

        let method = match method {
            lyquid::http::Method::Get => reqwest::Method::GET,
            lyquid::http::Method::Head => reqwest::Method::HEAD,
            lyquid::http::Method::Post => reqwest::Method::POST,
            lyquid::http::Method::Put => reqwest::Method::PUT,
            lyquid::http::Method::Delete => reqwest::Method::DELETE,
            lyquid::http::Method::Connect => reqwest::Method::CONNECT,
            lyquid::http::Method::Options => reqwest::Method::OPTIONS,
            lyquid::http::Method::Trace => reqwest::Method::TRACE,
            lyquid::http::Method::Patch => reqwest::Method::PATCH,
            lyquid::http::Method::Other(method) => reqwest::Method::from_bytes(method.as_bytes())
                .map_err(|_| lyquid::LyquidError::LyquorRuntime(format!("invalid http method: {method}")))?,
        };

        tracing::debug!(request_method = %method, url = %url, "dispatching HTTP request");
        let parsed_url = reqwest::Url::parse(&url)
            .map_err(|err| lyquid::LyquidError::LyquorRuntime(format!("invalid http url `{url}`: {err}")))?;
        let is_source_rpc = parsed_url.host_str() == Some(lyquid::well_known::SOURCE_RPC_HOST);
        let dispatch = self.dispatch(parsed_url)?;
        let (client, url, host_header) = match dispatch {
            EgressDispatch::Public { client, url } => (client, url, None),
            EgressDispatch::Internal {
                client,
                url,
                host_header,
            } => (client, url, Some(host_header)),
        };

        let profile_chain_id = is_source_rpc &&
            lyquor_vm::scheduler::VOTE_PROFILE.try_with(|_| ()).is_ok() &&
            body.as_ref()
                .is_some_and(|b| b.windows(13).any(|w| w == b"\"eth_chainId\""));
        let mut req = client.request(method.clone(), url);
        if let Some(options) = options &&
            let Some(timeout_ms) = options.timeout_ms
        {
            req = req.timeout(Duration::from_millis(timeout_ms));
        }
        let mut trace = None;
        for header in &headers {
            if is_source_rpc && header.name.eq_ignore_ascii_case(SOURCE_RPC_TRACE_HEADER) {
                if tracing::enabled!(target: "neat_w1", tracing::Level::DEBUG) {
                    trace = std::str::from_utf8(&header.value)
                        .ok()
                        .and_then(|value| value.split_once(':'))
                        .filter(|(_, method)| {
                            !method.is_empty() &&
                                method.len() <= 64 &&
                                method.bytes().all(|ch| ch.is_ascii_alphanumeric() || ch == b'_')
                        })
                        .and_then(|(id, method)| Some((id.parse::<B256>().ok()?, method)));
                }
                continue;
            }
            let name = reqwest::header::HeaderName::from_bytes(header.name.as_bytes())
                .map_err(|e| lyquid::LyquidError::LyquorRuntime(format!("invalid http header name: {e}")))?;
            if host_header.is_some() && name == reqwest::header::HOST {
                continue;
            }
            let value = reqwest::header::HeaderValue::from_bytes(&header.value)
                .map_err(|e| lyquid::LyquidError::LyquorRuntime(format!("invalid http header value: {e}")))?;
            req = req.header(name, value);
        }
        if let Some(host_header) = host_header {
            req = req.header(reqwest::header::HOST, host_header);
        }
        if let Some(body) = body {
            req = req.body(body);
        }

        let trace = trace.map(|(id, method)| (id, method, Instant::now()));
        let record = |outcome, http_status: u16, timed_out: bool, body: Option<&[u8]>| {
            if let Some((trace_id, rpc_method, started)) = trace {
                let elapsed_us = started.elapsed().as_micros() as u64;
                let rpc_error_code = body
                    .and_then(|bytes| serde_json::from_slice::<SourceRpcReply>(bytes).ok())
                    .and_then(|reply| reply.error.map(|error| error.code));
                tracing::debug!(target: "neat_w1", %trace_id, phase = "source_rpc", %rpc_method,
                    elapsed_us, http_status, timed_out, rpc_error_code, outcome);
            }
        };
        let response = {
            if profile_chain_id {
                if let Ok(id) = lyquor_vm::scheduler::VOTE_PROFILE.try_with(|(id, _)| id.clone()) {
                    req = req.header("x-neat-validator-profile", id);
                }
                lyquor_vm::scheduler::vote_stage("chain_id_send");
            }
            req.send().await
        }
        .map_err(|e| {
            record("transport_error", 0, e.is_timeout(), None);
            lyquid::LyquidError::LyquorRuntime(format!("http request failed: {e}"))
        })?;
        let status_code = response.status();
        let status = status_code.as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| lyquid::http::Header {
                name: name.as_str().to_string(),
                value: value.as_bytes().to_vec(),
            })
            .collect();
        let body = read_limited_response_body(
            response,
            declared_length_counts_toward_body_limit(&method, status_code),
            |error| record("body_error", status, error.is_timeout(), None),
        )
        .await?;
        if profile_chain_id {
            lyquor_vm::scheduler::vote_stage("chain_id_return");
        }
        record("http_response", status, false, Some(&body));

        Ok(lyquid::http::Response { status, headers, body })
    }

    fn dispatch(&self, url: reqwest::Url) -> Result<EgressDispatch<'_>, lyquid::LyquidError> {
        validate_http_egress_url(&url).map_err(egress_policy_runtime_error)?;
        if url.host_str() == Some(lyquid::well_known::SEQUENCER_RPC_HOST) {
            // TODO: per-route read-only method allowlist - see #1241.
            return self.dispatch_fixed_rpc(
                &url,
                lyquid::well_known::SEQUENCER_RPC_HOST,
                lyquid::well_known::SEQUENCER_RPC_PATH,
                self.config.sequencer_rpc.as_ref(),
            );
        }

        if url.host_str() == Some(lyquid::well_known::SOURCE_RPC_HOST) {
            return self.dispatch_fixed_rpc(
                &url,
                lyquid::well_known::SOURCE_RPC_HOST,
                lyquid::well_known::SOURCE_RPC_PATH,
                self.config.source_rpc.as_ref(),
            );
        }

        if url.host_str() == Some(lyquid::well_known::NODE_API_HOST) {
            let route = self.config.node_api.as_ref().ok_or_else(|| {
                lyquid::LyquidError::LyquorRuntime(format!(
                    "internal egress route `{}` is not configured",
                    lyquid::well_known::NODE_API_HOST
                ))
            })?;
            let mut target = route.clone();
            target.set_path(url.path());
            target.set_query(url.query());
            let host_header = target_authority_header(&target)?;
            return Ok(EgressDispatch::Internal {
                client: self.node_api_client()?,
                url: target,
                host_header,
            });
        }

        validate_public_egress_url(&url).map_err(egress_policy_runtime_error)?;
        Ok(EgressDispatch::Public {
            client: self.public_client()?,
            url,
        })
    }

    /// Forward `/` or `/api` on a well-known host to a configured HTTP target.
    ///
    /// The guest path and query are not appended. The configured target keeps its own path and query,
    /// and the request body is sent unchanged.
    fn dispatch_fixed_rpc<'a>(
        &'a self, url: &reqwest::Url, host: &'static str, path: &'static str, route: Option<&reqwest::Url>,
    ) -> Result<EgressDispatch<'a>, lyquid::LyquidError> {
        let supported_path = url.path() == "/" || url.path() == path;
        if !supported_path || url.query().is_some() {
            return Err(lyquid::LyquidError::LyquorRuntime(format!(
                "internal egress route `{host}` only supports `/` or `{path}`"
            )));
        }
        let route = route.ok_or_else(|| {
            lyquid::LyquidError::LyquorRuntime(format!("internal egress route `{host}` is not configured"))
        })?;
        let mut target = route.clone();
        target.set_fragment(None);
        let host_header = target_authority_header(&target)?;
        Ok(EgressDispatch::Internal {
            client: self.internal_client()?,
            url: target,
            host_header,
        })
    }
}

#[derive(Clone, Debug)]
struct PublicDnsResolver;

impl reqwest::dns::Resolve for PublicDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|err| Box::new(err) as Box<dyn StdError + Send + Sync>)?;
            let allowed = filter_public_egress_addrs(host.as_str(), addrs)?;
            Ok(Box::new(allowed.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[derive(Debug)]
struct EgressPolicyError {
    message: String,
}

impl fmt::Display for EgressPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl StdError for EgressPolicyError {}

fn public_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if let Err(message) = validate_public_egress_url(attempt.url()) {
            return attempt.error(EgressPolicyError {
                message: format!("http_request redirect rejected by egress policy: {message}"),
            });
        }
        reqwest::redirect::Policy::limited(HTTP_MAX_REDIRECTS).redirect(attempt)
    })
}

fn filter_public_egress_addrs(
    host: &str, addrs: impl IntoIterator<Item = SocketAddr>,
) -> Result<Vec<SocketAddr>, Box<dyn StdError + Send + Sync>> {
    let allowed = addrs
        .into_iter()
        .filter(|addr| !is_blocked_public_egress_ip(addr.ip()))
        .collect::<Vec<_>>();
    if allowed.is_empty() {
        return Err(Box::new(EgressPolicyError {
            message: format!("DNS resolution for `{host}` returned no public addresses"),
        }));
    }
    Ok(allowed)
}

fn validate_http_egress_url(url: &reqwest::Url) -> Result<(), String> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("unsupported scheme `{}`", url.scheme()));
    }
    if url.host_str().is_none() {
        return Err("missing host".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("userinfo is not allowed".to_string());
    }
    Ok(())
}

fn validate_public_egress_url(url: &reqwest::Url) -> Result<(), String> {
    validate_http_egress_url(url)?;
    if let Some(ip) = url_ip_literal(url) &&
        is_blocked_public_egress_ip(ip)
    {
        return Err(format!("blocked private/internal address `{ip}`"));
    }
    Ok(())
}

fn url_ip_literal(url: &reqwest::Url) -> Option<IpAddr> {
    parse_ip_literal_host(url.host_str()?)
}

fn parse_ip_literal_host(host: &str) -> Option<IpAddr> {
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    host.parse::<IpAddr>().ok()
}

fn is_blocked_public_egress_ip(ip: IpAddr) -> bool {
    BLOCKED_PUBLIC_EGRESS_IP_RANGES.iter().any(|range| range.contains(&ip))
}

fn egress_policy_runtime_error(reason: String) -> lyquid::LyquidError {
    lyquid::LyquidError::LyquorRuntime(format!("http_request rejected by egress policy: {reason}"))
}

fn declared_length_counts_toward_body_limit(method: &reqwest::Method, status: reqwest::StatusCode) -> bool {
    method != reqwest::Method::HEAD &&
        !status.is_informational() &&
        status != reqwest::StatusCode::NO_CONTENT &&
        status != reqwest::StatusCode::NOT_MODIFIED
}

async fn read_limited_response_body(
    mut response: reqwest::Response, check_declared_length: bool, on_read_error: impl Fn(&reqwest::Error),
) -> Result<Vec<u8>, lyquid::LyquidError> {
    if check_declared_length &&
        let Some(len) = response.content_length() &&
        len > HTTP_RESPONSE_BODY_MAX_BYTES as u64
    {
        return Err(lyquid::LyquidError::LyquorRuntime(format!(
            "http response body exceeded {HTTP_RESPONSE_BODY_MAX_BYTES} byte limit"
        )));
    }

    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| {
        on_read_error(&err);
        lyquid::LyquidError::LyquorRuntime(format!("http body read failed: {err}"))
    })? {
        let next_len = body
            .len()
            .checked_add(chunk.len())
            .ok_or_else(|| lyquid::LyquidError::LyquorRuntime("http response body length overflowed".to_string()))?;
        if next_len > HTTP_RESPONSE_BODY_MAX_BYTES {
            return Err(lyquid::LyquidError::LyquorRuntime(format!(
                "http response body exceeded {HTTP_RESPONSE_BODY_MAX_BYTES} byte limit"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn target_authority_header(url: &reqwest::Url) -> Result<reqwest::header::HeaderValue, lyquid::LyquidError> {
    let host = url
        .host()
        .ok_or_else(|| lyquid::LyquidError::LyquorRuntime("internal egress target is missing host".to_string()))?;
    let mut authority = host.to_string();
    if let Some(port) = url.port() {
        authority.push(':');
        authority.push_str(&port.to_string());
    }
    reqwest::header::HeaderValue::from_str(&authority)
        .map_err(|err| lyquid::LyquidError::LyquorRuntime(format!("invalid internal Host header: {err}")))
}
