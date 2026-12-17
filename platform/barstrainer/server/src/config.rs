use std::net::SocketAddr;
use std::time::Duration;

use lyquor_config::validate_domain_name as validate_dns_suffix;

/// Errors returned while loading Barstrainer server config from the environment.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("missing required env var: {0}")]
    MissingEnv(&'static str),
    #[error("invalid listen addr: {0}")]
    InvalidListenAddr(String),
    #[error("invalid dns suffix: {0}")]
    InvalidSuffix(String),
    #[error("invalid trust domain: {0}")]
    InvalidTrustDomain(String),
    #[error("invalid dns backend: {0}")]
    InvalidBackend(String),
    #[error("gcp backend not enabled; compile with --features gcp")]
    GcpFeatureDisabled,
    #[error("invalid LNS cache TTL: {0}")]
    InvalidLnsCacheTtl(String),
}

/// Configured DNS backend implementation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsBackendKind {
    InMemory,
    Gcp(GcpConfig),
}

/// Google Cloud DNS backend configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GcpConfig {
    pub project: String,
    pub managed_zone: String,
}

/// Runtime configuration for the Barstrainer server.
#[derive(Clone, Debug)]
pub struct Config {
    pub listen_addr: SocketAddr,
    /// DNS zone under which node records are served.
    pub dns_suffix: String,
    /// SPIFFE trust domain expected in node certificate chains. Defaults to `dns_suffix`.
    pub trust_domain: String,
    pub dns_backend: DnsBackendKind,
    pub default_ttl: u32,
    /// Base URL of the LNS lyquid's HTTP export, used to resolve name-shaped node labels
    /// (issue #1553). `None` means the NNS read side is inert and behavior is byte-identical to
    /// the NodeID-only path.
    pub lns_url: Option<String>,
    /// How long a positive (name found) LNS resolution is cached.
    pub lns_positive_cache: Duration,
    /// How long a negative (name not found) LNS resolution is cached.
    pub lns_negative_cache: Duration,
}

impl Config {
    /// Default gRPC listen address.
    pub const DEFAULT_LISTEN_ADDR: &'static str = "0.0.0.0:50051";
    /// Default DNS record TTL in seconds.
    pub const DEFAULT_TTL: u32 = 300;
    /// Default positive LNS resolution cache TTL in seconds.
    pub const DEFAULT_LNS_POSITIVE_CACHE_SECS: u64 = 20;
    /// Default negative LNS resolution cache TTL in seconds.
    pub const DEFAULT_LNS_NEGATIVE_CACHE_SECS: u64 = 5;

    /// Load configuration from `BARSTRAINER_*` environment variables, falling back to `PORT` for
    /// the listen address when `BARSTRAINER_LISTEN_ADDR` is unset.
    pub fn from_env() -> Result<Self, ConfigError> {
        let listen_addr = match std::env::var("BARSTRAINER_LISTEN_ADDR") {
            Ok(value) if !value.trim().is_empty() => value,
            _ => {
                if let Ok(port) = std::env::var("PORT") {
                    if !port.trim().is_empty() {
                        format!("0.0.0.0:{}", port.trim())
                    } else {
                        Self::DEFAULT_LISTEN_ADDR.to_string()
                    }
                } else {
                    Self::DEFAULT_LISTEN_ADDR.to_string()
                }
            }
        };
        let listen_addr = listen_addr
            .parse::<SocketAddr>()
            .map_err(|err| ConfigError::InvalidListenAddr(err.to_string()))?;

        let dns_suffix_raw =
            std::env::var("BARSTRAINER_DNS_SUFFIX").map_err(|_| ConfigError::MissingEnv("BARSTRAINER_DNS_SUFFIX"))?;
        let dns_suffix =
            validate_dns_suffix(&dns_suffix_raw).map_err(|err| ConfigError::InvalidSuffix(err.to_string()))?;

        let trust_domain = match std::env::var("BARSTRAINER_TRUST_DOMAIN") {
            Ok(value) if !value.trim().is_empty() => {
                validate_dns_suffix(&value).map_err(|err| ConfigError::InvalidTrustDomain(err.to_string()))?
            }
            _ => dns_suffix.clone(),
        };

        let backend_raw = std::env::var("BARSTRAINER_DNS_BACKEND").unwrap_or_else(|_| "inmemory".into());
        let dns_backend = match backend_raw.to_ascii_lowercase().as_str() {
            "inmemory" => DnsBackendKind::InMemory,
            "gcp" => {
                let project = std::env::var("BARSTRAINER_GCP_PROJECT")
                    .map_err(|_| ConfigError::MissingEnv("BARSTRAINER_GCP_PROJECT"))?;
                let zone = std::env::var("BARSTRAINER_GCP_MANAGED_ZONE")
                    .map_err(|_| ConfigError::MissingEnv("BARSTRAINER_GCP_MANAGED_ZONE"))?;
                DnsBackendKind::Gcp(GcpConfig {
                    project,
                    managed_zone: zone,
                })
            }
            other => return Err(ConfigError::InvalidBackend(other.to_string())),
        };

        let lns_url = match std::env::var("BARSTRAINER_LNS_URL") {
            Ok(value) if !value.trim().is_empty() => Some(value.trim().trim_end_matches('/').to_string()),
            _ => None,
        };

        let lns_positive_cache = Duration::from_secs(env_secs(
            "BARSTRAINER_LNS_POSITIVE_CACHE_SECS",
            Self::DEFAULT_LNS_POSITIVE_CACHE_SECS,
        )?);
        let lns_negative_cache = Duration::from_secs(env_secs(
            "BARSTRAINER_LNS_NEGATIVE_CACHE_SECS",
            Self::DEFAULT_LNS_NEGATIVE_CACHE_SECS,
        )?);

        Ok(Self {
            listen_addr,
            dns_suffix,
            trust_domain,
            dns_backend,
            default_ttl: Self::DEFAULT_TTL,
            lns_url,
            lns_positive_cache,
            lns_negative_cache,
        })
    }
}

fn env_secs(key: &'static str, default: u64) -> Result<u64, ConfigError> {
    match std::env::var(key) {
        Ok(value) if !value.trim().is_empty() => value
            .trim()
            .parse::<u64>()
            .map_err(|err| ConfigError::InvalidLnsCacheTtl(format!("{key}: {err}"))),
        _ => Ok(default),
    }
}
