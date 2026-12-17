use std::str::FromStr;
use std::sync::OnceLock;

use anyhow::{Result, bail};
use lyquor_primitives::{ChainPos, LyquidID};
use serde::{Deserialize, Deserializer, Serialize};

/// High-level network profile for Lyquor deployments.
///
/// This enum is shared across TLS, oracle key derivation and other places that
/// need to distinguish devnet/testnet/mainnet behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum NetworkType {
    #[default]
    Devnet,
    Testnet,
    Mainnet,
}

impl NetworkType {
    /// Return the lowercase config identifier for this network type.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Devnet => "devnet",
            Self::Testnet => "testnet",
            Self::Mainnet => "mainnet",
        }
    }

    /// Return the built-in network domain used when config does not override it.
    pub fn default_network_domain(&self) -> &'static str {
        match self {
            Self::Devnet => "dev.lyquor.net",
            Self::Testnet => "test.lyquor.net",
            Self::Mainnet => "lyquor.network",
        }
    }

    fn defaults(&self) -> BuiltinProfile {
        match self {
            Self::Devnet => BuiltinProfile {
                display_name: "Local Network",
                id: "devnet",
                bartender_id: "Lyquid-f7vljmg2ymknxo6ox4lwdblt6ldygrc2kf6aa",
                bartender_addr: "0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0",
                submitter_key: Some("0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"),
                init_chain_position: ChainPos::ZERO,
                finality: "\"latest\"",
            },
            Self::Testnet => BuiltinProfile {
                display_name: "Test Network",
                id: "testnet",
                bartender_id: "",
                bartender_addr: "",
                submitter_key: None,
                init_chain_position: ChainPos::ZERO,
                finality: "\"latest\"",
            },
            Self::Mainnet => BuiltinProfile {
                display_name: "Main Network",
                id: "mainnet",
                bartender_id: "",
                bartender_addr: "",
                submitter_key: None,
                init_chain_position: ChainPos::ZERO,
                finality: "\"latest\"",
            },
        }
    }

    /// Return the built-in submitter key for local development profiles.
    ///
    /// Production profiles intentionally have no built-in signer.
    pub fn default_submitter_key(&self) -> Option<&'static str> {
        self.defaults().submitter_key
    }
}

impl FromStr for NetworkType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "devnet" => Ok(Self::Devnet),
            "testnet" => Ok(Self::Testnet),
            "mainnet" => Ok(Self::Mainnet),
            _ => Err(format!("Invalid network: {s}")),
        }
    }
}

fn default_profile_base() -> NetworkType {
    NetworkType::Devnet
}

/// Structured config for selecting a built-in profile and overriding selected fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileConfig {
    /// Base built-in profile to inherit values from.
    #[serde(default = "default_profile_base")]
    pub base: NetworkType,
    /// Optional network domain override. The config value is validated as-is:
    /// ASCII-only, lowercase only, no leading/trailing whitespace, and no
    /// leading/trailing dots.
    #[serde(default, deserialize_with = "optional_domain_from_str")]
    pub network_domain: Option<String>,
    /// Optional WebSocket endpoint override for the sequencer.
    #[serde(default)]
    pub sequencer: Option<String>,
    /// Optional HTTP JSON-RPC endpoint override for Lyquid instance sequencer reads.
    #[serde(default)]
    pub sequencer_rpc: Option<String>,
    /// Optional HTTP JSON-RPC endpoint for Lyquid reads of an observed source chain.
    ///
    /// This is not a second sequence backend. The node forwards the request body unchanged.
    #[serde(default)]
    pub source_rpc: Option<String>,
    /// Optional bartender contract address. Unset keeps the built-in devnet address.
    #[serde(default)]
    pub bartender_addr: Option<String>,
    /// Optional bartender Lyquid ID. Unset keeps the built-in devnet ID.
    #[serde(default)]
    pub bartender_id: Option<String>,
    /// Optional sequencer block at which this node starts crawling. Unset starts at block 0.
    #[serde(default)]
    pub init_block: Option<u64>,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            base: default_profile_base(),
            network_domain: None,
            sequencer: None,
            sequencer_rpc: None,
            source_rpc: None,
            bartender_addr: None,
            bartender_id: None,
            init_block: None,
        }
    }
}

impl ProfileConfig {
    /// Validate configured profile overrides without resolving the sequencer endpoint.
    pub fn validate(&self) -> Result<()> {
        self.resolved_network_domain()?;
        if self.sequencer_rpc.is_some() && self.sequencer.is_none() {
            bail!("sequencer_rpc requires sequencer");
        }
        if let Some(bartender_addr) = &self.bartender_addr {
            validate_address(bartender_addr)?;
        }
        if let Some(bartender_id) = &self.bartender_id {
            validate_lyquid_id(bartender_id)?;
        }
        Ok(())
    }

    /// Return the configured network domain, or the built-in domain for the base profile.
    pub fn resolved_network_domain(&self) -> Result<String> {
        match self.network_domain.as_deref() {
            Some(network_domain) => validate_domain_name(network_domain),
            None => Ok(self.base.default_network_domain().to_string()),
        }
    }

    /// Resolve this profile config into a concrete profile for a sequencer endpoint.
    pub fn resolve(&self, sequencer: String) -> Result<LyquorProfile> {
        match self.base {
            NetworkType::Devnet => {
                let mut profile = LyquorProfile::devnet(sequencer, self.resolved_network_domain()?);
                if let Some(bartender_addr) = &self.bartender_addr {
                    validate_address(bartender_addr)?;
                    profile.bartender_addr = bartender_addr.clone();
                }
                if let Some(bartender_id) = &self.bartender_id {
                    validate_lyquid_id(bartender_id)?;
                    profile.bartender_id_raw = bartender_id.clone();
                }
                if let Some(init_block) = self.init_block {
                    profile.init_chain_position = ChainPos::new(init_block, 0);
                }
                Ok(profile)
            }
            NetworkType::Testnet | NetworkType::Mainnet => bail!("Network is not supported."),
        }
    }
}

fn validate_lyquid_id(input: &str) -> Result<()> {
    LyquidID::from_str(input).map_err(|err| anyhow::anyhow!("bartender_id is invalid: {err:?}"))?;
    Ok(())
}

fn validate_address(input: &str) -> Result<()> {
    let hex = input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
        .ok_or_else(|| anyhow::anyhow!("bartender_addr must start with 0x"))?;
    if hex.len() != 40 || !hex.chars().all(|char| char.is_ascii_hexdigit()) {
        bail!("bartender_addr must be a 20-byte hex address");
    }
    Ok(())
}

/// Validate a DNS-shaped domain name exactly as provided without normalizing it.
pub fn validate_domain_name(input: &str) -> Result<String> {
    if input.is_empty() {
        bail!("domain name is empty");
    }
    if input != input.trim() {
        bail!("domain name must not contain leading or trailing whitespace");
    }
    if !input.is_ascii() {
        bail!("domain name must be ASCII");
    }
    if input != input.to_ascii_lowercase() {
        bail!("domain name must be lowercase");
    }
    if input == "." {
        bail!("domain name cannot be root");
    }
    if input.starts_with('.') || input.ends_with('.') {
        bail!("domain name must not start or end with '.'");
    }

    Ok(input.to_string())
}

pub(crate) fn optional_domain_from_str<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    raw.map(|domain| validate_domain_name(&domain).map_err(serde::de::Error::custom))
        .transpose()
}

#[derive(Debug, Clone, Copy)]
struct BuiltinProfile {
    display_name: &'static str,
    id: &'static str,
    bartender_id: &'static str,
    bartender_addr: &'static str,
    submitter_key: Option<&'static str>,
    init_chain_position: ChainPos,
    finality: &'static str,
}

/// Fully resolved network profile consumed by node startup and tooling.
#[derive(Debug)]
pub struct LyquorProfile {
    display_name: String,
    id: String,
    network_type: NetworkType,
    network_domain: String,
    sequencer: String,
    bartender_id_raw: String,
    bartender_addr: String,
    init_chain_position: ChainPos,
    finality: String,
    bartender_id: OnceLock<LyquidID>,
}

impl LyquorProfile {
    fn devnet(sequencer: String, network_domain: String) -> Self {
        let defaults = NetworkType::Devnet.defaults();
        Self {
            display_name: defaults.display_name.to_string(),
            id: defaults.id.to_string(),
            network_type: NetworkType::Devnet,
            network_domain,
            sequencer,
            bartender_id_raw: defaults.bartender_id.to_string(),
            bartender_addr: defaults.bartender_addr.to_string(),
            init_chain_position: defaults.init_chain_position,
            finality: defaults.finality.to_string(),
            bartender_id: OnceLock::new(),
        }
    }

    /// Human-readable profile name.
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// Stable lowercase profile identifier.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Sequencer endpoint configured for this profile.
    pub fn sequencer(&self) -> &str {
        &self.sequencer
    }

    /// Network type used to choose built-in defaults.
    pub fn network_type(&self) -> NetworkType {
        self.network_type
    }

    /// Network domain: the node identity namespace, doubling as the SPIFFE trust domain for
    /// node-to-node mutual TLS. The DNS suffix for external hostname publishing and ACME
    /// HTTPS serving is a separate value (`network.serving_dns_suffix`) defaulting to this one.
    pub fn network_domain(&self) -> &str {
        &self.network_domain
    }

    /// Built-in bartender Lyquid ID for this profile.
    pub fn bartender_id(&self) -> &LyquidID {
        self.bartender_id
            .get_or_init(|| LyquidID::from_str(&self.bartender_id_raw).expect("Invalid LyquidID"))
    }

    /// Built-in bartender contract address for this profile.
    pub fn bartender_addr(&self) -> &str {
        &self.bartender_addr
    }

    /// Initial sequencer position from which this profile starts recovery.
    pub fn init_chain_position(&self) -> ChainPos {
        self.init_chain_position
    }

    /// Backend finality tag used by this profile.
    pub fn finality(&self) -> &str {
        &self.finality
    }
}
