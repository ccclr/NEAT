use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Context;
use config::{Config as ConfigLoader, File, FileFormat, FileSourceFile, ValueKind};
use const_hex;
use lyquor_primitives::NodeID;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::profile::{NetworkType, ProfileConfig, optional_domain_from_str, validate_domain_name};

/// Environment variable that overrides the default node data directory.
pub const LYQUOR_DATA_DIR_ENV: &str = "LYQUOR_DATA_DIR";
const DEFAULT_DATA_DIR_NAME: &str = "lyquor_data";
const DEFAULT_DB_DIR_NAME: &str = "db";
const DEFAULT_IMAGE_DB_DIR_NAME: &str = "image";
const DEFAULT_CERTS_DIR_NAME: &str = "certs";
const DEFAULT_API_ADDR: &str = "0.0.0.0:10087";
const DEFAULT_UPC_ADDR: &str = "0.0.0.0:10080";

fn default_data_dir() -> PathBuf {
    env::var(LYQUOR_DATA_DIR_ENV).map_or_else(|_| PathBuf::from(DEFAULT_DATA_DIR_NAME), PathBuf::from)
}

fn rebase_data_dir(data_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        data_dir.join(path)
    }
}

fn default_db_dir() -> PathBuf {
    PathBuf::from(DEFAULT_DB_DIR_NAME)
}

fn default_image_repo_dir() -> PathBuf {
    PathBuf::from(DEFAULT_IMAGE_DB_DIR_NAME)
}

fn default_fallback_repos() -> Vec<String> {
    vec!["ghcr.io/lyquor-labs/lyquids".to_string()]
}

fn default_api_addr() -> String {
    DEFAULT_API_ADDR.to_string()
}

fn default_upc_addr() -> String {
    DEFAULT_UPC_ADDR.to_string()
}

fn default_flush_interval_secs() -> u64 {
    10
}

fn default_node_mode() -> NodeMode {
    NodeMode::default()
}

fn hardware_threads() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
}

fn default_runtime_node_threads() -> usize {
    match hardware_threads() {
        0..=2 => 1,
        3..=16 => 2,
        _ => 4,
    }
}

fn default_runtime_execution_threads() -> usize {
    hardware_threads().saturating_sub(1).max(1)
}

/// Default relative path for persisted ACME certificates, keys, and account state.
pub fn default_acme_storage_path() -> PathBuf {
    PathBuf::from(DEFAULT_CERTS_DIR_NAME)
}

fn default_node_seed() -> [u8; 32] {
    [0u8; 32]
}

fn parse_node_seed_hex(hex: &str) -> anyhow::Result<[u8; 32]> {
    let hex = hex.strip_prefix("0x").unwrap_or(hex);
    if hex.len() > 64 {
        anyhow::bail!("node seed hex must be at most 64 characters (32 bytes)");
    }
    let padded = format!("{hex:0>64}");
    let bytes = const_hex::decode(padded.as_bytes()).map_err(|err| anyhow::anyhow!("invalid hex: {err}"))?;
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    Ok(seed)
}

fn node_seed_from_hex<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
where
    D: Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    parse_node_seed_hex(&value).map_err(serde::de::Error::custom)
}

fn node_seed_to_hex<S>(seed: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(format!("0x{}", const_hex::encode(seed)).as_str())
}

/// Node identity key configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum NodeKey {
    /// Deterministic seed-based key generation (dev-only).
    Seed {
        #[serde(deserialize_with = "node_seed_from_hex", serialize_with = "node_seed_to_hex")]
        value: [u8; 32],
    },
    /// Pre-generated key/cert files (not yet supported in runtime).
    Files { key_path: PathBuf, cert_path: PathBuf },
}

impl Default for NodeKey {
    fn default() -> Self {
        Self::Seed {
            value: default_node_seed(),
        }
    }
}

impl NodeKey {
    fn validate(&self) -> anyhow::Result<()> {
        Ok(())
    }

    /// Return the deterministic seed used to derive the node identity.
    ///
    /// File-backed keys are declared in config but are not supported by runtime loading yet.
    pub fn seed_bytes(&self) -> anyhow::Result<[u8; 32]> {
        match self {
            Self::Seed { value } => Ok(*value),
            Self::Files { .. } => anyhow::bail!("file-based node keys are not supported yet"),
        }
    }
}

/// Node-side Ethereum transaction submitter signer configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum SubmitterConfig {
    /// Read a hex secp256k1 private key from a private file at node startup.
    KeyFile { key_file: PathBuf },
    /// Use an inline hex secp256k1 private key resolved at node startup.
    Inline { inline: String },
}

impl SubmitterConfig {
    fn validate(&self) -> anyhow::Result<()> {
        match self {
            Self::KeyFile { key_file } => {
                if key_file.as_os_str().is_empty() {
                    anyhow::bail!("submitter key_file path must not be empty");
                }
            }
            Self::Inline { inline } => {
                if inline.trim().is_empty() {
                    anyhow::bail!("submitter inline key must not be empty");
                }
            }
        }
        Ok(())
    }

    fn resolve(&self) -> anyhow::Result<ResolvedSubmitterConfig> {
        let key_hex = match self {
            Self::KeyFile { key_file } => {
                validate_submitter_key_file_permissions(key_file)?;
                fs::read_to_string(key_file)
                    .with_context(|| format!("failed to read submitter key file {}", key_file.display()))?
                    .trim()
                    .to_string()
            }
            Self::Inline { inline } => inline.trim().to_string(),
        };
        if key_hex.is_empty() {
            anyhow::bail!("submitter private key must not be empty");
        }
        Ok(ResolvedSubmitterConfig { key_hex })
    }
}

#[cfg(unix)]
fn validate_submitter_key_file_permissions(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let mode = fs::metadata(path)
        .with_context(|| format!("failed to stat submitter key file {}", path.display()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        anyhow::bail!(
            "submitter key file {} must not be readable, writable, or executable by group/other",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_submitter_key_file_permissions(path: &Path) -> anyhow::Result<()> {
    fs::metadata(path).with_context(|| format!("failed to stat submitter key file {}", path.display()))?;
    Ok(())
}

/// Fully resolved submitter signer material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSubmitterConfig {
    pub key_hex: String,
}

// TODO(lizan): print out this in CLI help
/// Storage configuration for the node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    /// Root directory for node disk storage (default ${LYQUOR_DATA_DIR} or ./lyquor_data).
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// Database backend choice (mem-db or RocksDB with directory).
    #[serde(default, flatten)]
    pub db: DB,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            data_dir: default_data_dir(),
            db: DB::RocksDb {
                db_dir: default_db_dir(),
            },
        }
    }
}

impl StorageConfig {
    fn validate(&self) -> anyhow::Result<()> {
        self.db.validate()
    }
}

/// Image repository configuration for the node.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageConfig {
    /// Directory for Lyquid image storage.
    /// Relative paths are resolved from storage.data_dir.
    #[serde(default = "default_image_repo_dir")]
    pub image_repo_dir: PathBuf,
    /// OCI repositories to try when a deployment-specific repo hint is missing or unavailable.
    #[serde(default = "default_fallback_repos")]
    pub fallback_repos: Vec<String>,
}

impl Default for ImageConfig {
    fn default() -> Self {
        Self {
            image_repo_dir: default_image_repo_dir(),
            fallback_repos: default_fallback_repos(),
        }
    }
}

impl ImageConfig {
    fn validate(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Storage backend choice for the node.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum DB {
    /// In-memory DB simulation (for debugging/benchmarks); data is lost on exit.
    MemDb,
    /// RocksDB backed storage at the given directory.
    /// Relative paths are resolved from storage.data_dir.
    RocksDb { db_dir: PathBuf },
}

impl DB {
    fn validate(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

impl Default for DB {
    fn default() -> Self {
        Self::RocksDb {
            db_dir: default_db_dir(),
        }
    }
}

/// Network settings for the node (API and UPC listeners).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    /// Serving address for Ethereum API.
    #[serde(default = "default_api_addr")]
    pub api_addr: String,
    /// Serving address for UPC.
    #[serde(default = "default_upc_addr")]
    pub upc_addr: String,
    /// Publicly reachable host for this node. Can be an IP address or DNS name.
    #[serde(default)]
    pub external_host: Option<String>,
    /// Barstrainer gRPC address used to publish the node DNS record.
    #[serde(default)]
    pub barstrainer_addr: Option<String>,
    /// DNS suffix under which the node publishes its external hostname and orders ACME
    /// certificates for browser-facing HTTPS. Defaults to the profile network domain.
    #[serde(default, deserialize_with = "optional_domain_from_str")]
    pub serving_dns_suffix: Option<String>,
    /// Acme configuration
    pub acme: Option<AcmeConfig>,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            api_addr: default_api_addr(),
            upc_addr: default_upc_addr(),
            external_host: None,
            barstrainer_addr: None,
            serving_dns_suffix: None,
            acme: None,
        }
    }
}

impl NetworkConfig {
    fn validate(&self) -> anyhow::Result<()> {
        if let Some(serving_dns_suffix) = &self.serving_dns_suffix {
            validate_domain_name(serving_dns_suffix)?;
        }
        if let Some(acme) = &self.acme {
            acme.validate()?;
        }
        Ok(())
    }
}

/// Configuration for ACME certificate provisioning.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    /// Path to persist TLS cert/key and ACME account credentials (create account if missing).
    /// Relative paths are resolved from storage.data_dir.
    #[serde(default = "default_acme_storage_path")]
    pub storage_path: PathBuf,
    /// Directory service Uri (e.g. Letsencrypt)
    pub directory_url: String,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            storage_path: default_acme_storage_path(),
            directory_url: String::new(),
        }
    }
}

impl AcmeConfig {
    fn validate(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Peer node configuration for bootstrapping connections.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    /// Node ID in canonical `Node-<base32>` format.
    pub node_id: NodeID,
    /// Peer UPC address (e.g., "127.0.0.1:9000").
    pub upc_addr: String,
}

impl PeerConfig {
    fn validate(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Deployment mode for execution topology.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum NodeMode {
    /// Selective hosting node: recover side effects from a remote archive service.
    SelectiveHosting { archive_url: String },
    /// Archival node: record locally and serve archive data to selective-hosting nodes.
    #[default]
    ArchiveNode,
}

impl NodeMode {
    fn validate(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Tokio runtime worker sizing for the node process.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    /// Worker threads for node control-plane work: API, FCO, sequence crawling, discovery, and flush.
    #[serde(default = "default_runtime_node_threads")]
    pub node_threads: usize,
    /// Worker threads dedicated to VM/Wasm execution.
    #[serde(default = "default_runtime_execution_threads")]
    pub execution_threads: usize,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            node_threads: default_runtime_node_threads(),
            execution_threads: default_runtime_execution_threads(),
        }
    }
}

impl RuntimeConfig {
    fn validate(&self) -> anyhow::Result<()> {
        if self.node_threads == 0 {
            anyhow::bail!("runtime.node_threads must be greater than 0");
        }
        if self.execution_threads == 0 {
            anyhow::bail!("runtime.execution_threads must be greater than 0");
        }
        Ok(())
    }
}

/// Fixed capabilities accepted by operator configuration and bearer tokens.
pub const ADMIN_SCOPES: &[&str] = &["admin:hosting", "*"];

/// Node-local operator credentials; empty by default.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdminConfig {
    pub max_token_ttl_secs: u64,
    pub operators: Vec<OperatorConfig>,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            max_token_ttl_secs: 300,
            operators: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorConfig {
    pub name: String,
    pub public_key: String,
    #[serde(default = "default_operator_scopes")]
    pub scopes: Vec<String>,
}

fn default_operator_scopes() -> Vec<String> {
    vec!["*".into()]
}

impl OperatorConfig {
    pub fn key_bytes(&self) -> anyhow::Result<[u8; 32]> {
        use base64::Engine as _;
        let encoded = self
            .public_key
            .strip_prefix("ed25519:")
            .ok_or_else(|| anyhow::anyhow!("operator public key must start with ed25519:"))?;
        let bytes: [u8; 32] = base64::engine::general_purpose::STANDARD
            .decode(encoded)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("operator public key must contain 32 bytes"))?;
        ed25519_dalek::VerifyingKey::from_bytes(&bytes)?;
        Ok(bytes)
    }
}

impl AdminConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            (1..=300).contains(&self.max_token_ttl_secs),
            "admin token TTL must be between 1 and 300 seconds"
        );
        let mut keys = std::collections::HashSet::new();
        for operator in &self.operators {
            anyhow::ensure!(keys.insert(operator.key_bytes()?), "duplicate operator key");
            anyhow::ensure!(
                operator
                    .scopes
                    .iter()
                    .all(|scope| ADMIN_SCOPES.contains(&scope.as_str())),
                "unknown operator scope"
            );
        }
        Ok(())
    }
}

/// A Solana destination cluster and its HTTP(S) RPC endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SolanaDestinationConfig {
    pub genesis_hash: String,
    pub rpc_url: String,
}

/// EVM receiver chain and its WebSocket RPC, separate from the sequencing backend.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteEvmDestinationConfig {
    pub chain_id: u64,
    pub rpc_url: String,
    /// Receivers whose oracle epochs may be read after inclusion, before finality.
    /// All other receivers keep the finalized policy. This opts into reorg exposure.
    #[serde(default)]
    pub included_oracle_receivers: Vec<lyquor_primitives::Address>,
}

/// Configuration schema for running the Lyquor node. Can be loaded from config files
/// and overridden via CLI to produce a validated runtime config.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    #[serde(default)]
    pub remote_evm_destinations: Vec<RemoteEvmDestinationConfig>,
    /// Solana oracle destination RPCs keyed by genesis hash. The node identity pays fees.
    #[serde(default)]
    pub solana_destinations: Vec<SolanaDestinationConfig>,
    /// Total v1 priority fee in lamports.
    #[serde(default)]
    pub solana_priority_fee_lamports: u64,
    /// Storage backend choice (mem-db or RocksDB with directory).
    #[serde(default)]
    pub storage: StorageConfig,
    /// Image repository configuration.
    #[serde(default)]
    pub image: ImageConfig,
    /// Network configuration (API and UPC listeners).
    #[serde(default)]
    pub network: NetworkConfig,
    /// Static peer list (optional).
    #[serde(default)]
    pub peers: Vec<PeerConfig>,
    /// Network profile selection and overrides.
    #[serde(default)]
    pub profile: ProfileConfig,
    /// High-level node deployment mode.
    #[serde(default = "default_node_mode")]
    pub node_mode: NodeMode,
    /// Node identity configuration.
    #[serde(default)]
    pub node_key: NodeKey,
    /// Node-side Ethereum transaction submitter signer.
    #[serde(default)]
    pub submitter: Option<SubmitterConfig>,
    /// Operator credentials for authenticated admin services.
    #[serde(default)]
    pub admin: AdminConfig,
    /// Tokio runtime sizing.
    #[serde(default)]
    pub runtime: RuntimeConfig,
    /// Interval in seconds for database flushing (0 to disable).
    #[serde(default = "default_flush_interval_secs")]
    pub flush_interval_secs: u64,
}

// Keep manual Default so non-deserialization construction (e.g., Serialized::defaults)
// still uses our directory/endpoint helpers instead of the standard type defaults.
impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            storage: StorageConfig::default(),
            image: ImageConfig::default(),
            network: NetworkConfig::default(),
            peers: Vec::new(),
            profile: ProfileConfig::default(),
            node_mode: NodeMode::default(),
            node_key: NodeKey::default(),
            submitter: None,
            remote_evm_destinations: Vec::new(),
            solana_destinations: Vec::new(),
            solana_priority_fee_lamports: 0,
            admin: AdminConfig::default(),
            runtime: RuntimeConfig::default(),
            flush_interval_secs: default_flush_interval_secs(),
        }
    }
}

impl NodeConfig {
    /// Load a node config from an optional file plus JSON-style override map, then validate it.
    pub fn load(config_path: Option<PathBuf>, overrides: JsonMap<String, JsonValue>) -> anyhow::Result<Self> {
        let config = build_config(config_path.as_deref(), overrides)?;
        let config: Self = config.try_deserialize()?;
        validate_config(&config)?;
        Ok(config)
    }

    /// Validate all nested config sections and annotate failures with section context.
    pub fn validate(&self) -> anyhow::Result<()> {
        self.storage.validate().context("invalid storage config")?;
        self.image.validate().context("invalid image config")?;
        self.network.validate().context("invalid network config")?;
        for (index, peer) in self.peers.iter().enumerate() {
            peer.validate()
                .with_context(|| format!("invalid peer config at index {index}"))?;
        }
        self.profile.validate().context("invalid profile config")?;
        self.node_mode.validate().context("invalid node_mode config")?;
        self.node_key.validate().context("invalid node_key config")?;
        if let Some(submitter) = &self.submitter {
            submitter.validate().context("invalid submitter config")?;
        }
        self.admin.validate().context("invalid admin config")?;
        self.runtime.validate().context("invalid runtime config")?;
        Ok(())
    }

    /// Resolve the on-disk database directory, falling back to the default path for in-memory mode
    /// when we still need a place for ancillary files (e.g., anvil state files).
    pub fn resolved_db_dir(&self) -> PathBuf {
        match &self.storage.db {
            DB::RocksDb { db_dir } => rebase_data_dir(&self.storage.data_dir, db_dir),
            DB::MemDb => rebase_data_dir(&self.storage.data_dir, Path::new(DEFAULT_DB_DIR_NAME)),
        }
    }

    /// Resolve the on-disk image repository directory.
    pub fn resolved_image_repo_dir(&self) -> PathBuf {
        rebase_data_dir(&self.storage.data_dir, &self.image.image_repo_dir)
    }

    /// Resolve ACME storage path if ACME is configured.
    pub fn resolved_acme_storage_path(&self) -> Option<PathBuf> {
        self.network
            .acme
            .as_ref()
            .map(|acme| rebase_data_dir(&self.storage.data_dir, &acme.storage_path))
    }

    /// Resolve the HTTPS/DNS serving domain, defaulting to the profile network domain.
    pub fn resolved_serving_dns_suffix(&self) -> anyhow::Result<String> {
        match self.network.serving_dns_suffix.as_deref() {
            Some(serving_dns_suffix) => validate_domain_name(serving_dns_suffix),
            None => self.profile.resolved_network_domain(),
        }
    }

    /// Resolve the node-side Ethereum submitter signer according to the network profile policy.
    pub fn resolved_submitter(&self, network_type: NetworkType) -> anyhow::Result<ResolvedSubmitterConfig> {
        match &self.submitter {
            Some(submitter) => submitter.resolve(),
            None => match network_type {
                NetworkType::Devnet => Ok(ResolvedSubmitterConfig {
                    key_hex: NetworkType::Devnet
                        .default_submitter_key()
                        .expect("devnet has a built-in submitter key")
                        .to_string(),
                }),
                NetworkType::Testnet | NetworkType::Mainnet => {
                    anyhow::bail!(
                        "submitter config is required for {} profile; configure [submitter] with `inline` or `key_file`",
                        network_type.as_str()
                    )
                }
            },
        }
    }
}

fn build_config(config_path: Option<&Path>, overrides: JsonMap<String, JsonValue>) -> anyhow::Result<ConfigLoader> {
    let mut builder = ConfigLoader::builder();

    if let Some(path) = config_path {
        builder = builder.add_source(config_file(path)?);
    }

    for (key, value) in overrides {
        let kind = to_value_kind(value)?;
        builder = builder.set_override(key, kind)?;
    }

    builder.build().map_err(Into::into)
}

fn config_file(path: &Path) -> anyhow::Result<File<FileSourceFile, FileFormat>> {
    if !path.exists() {
        anyhow::bail!("Config file {} does not exist.", path.display());
    }

    let ext = path.extension().and_then(|ext| ext.to_str()).unwrap_or_default();
    let format = match ext {
        "toml" => FileFormat::Toml,
        "yaml" | "yml" => FileFormat::Yaml,
        "json" => FileFormat::Json,
        _ => anyhow::bail!("Unsupported config format for {}.", path.display()),
    };

    Ok(File::from(path).format(format))
}

fn to_value_kind<T: Serialize>(value: T) -> anyhow::Result<ValueKind> {
    let value = serde_json::to_value(value)?;
    json_to_value_kind(&value)
}

fn json_to_value_kind(value: &JsonValue) -> anyhow::Result<ValueKind> {
    match value {
        JsonValue::Null => Ok(ValueKind::Nil),
        JsonValue::Bool(b) => Ok(ValueKind::from(*b)),
        JsonValue::Number(n) => {
            if let Some(v) = n.as_u64() {
                Ok(ValueKind::from(v))
            } else if let Some(v) = n.as_i64() {
                Ok(ValueKind::from(v))
            } else if let Some(v) = n.as_f64() {
                Ok(ValueKind::from(v))
            } else {
                anyhow::bail!("Unsupported number value {n}");
            }
        }
        JsonValue::String(s) => Ok(ValueKind::from(s.clone())),
        JsonValue::Array(items) => {
            let mut converted = Vec::with_capacity(items.len());
            for item in items {
                converted.push(json_to_value_kind(item)?);
            }
            Ok(ValueKind::from(converted))
        }
        JsonValue::Object(map) => {
            let mut converted = std::collections::HashMap::new();
            for (k, v) in map {
                converted.insert(k.clone(), json_to_value_kind(v)?);
            }
            Ok(ValueKind::from(converted))
        }
    }
}

fn validate_config(config: &NodeConfig) -> anyhow::Result<()> {
    // TODO: validate the external DNS updater config once the shape and rollout requirements settle.
    config.validate()
}
