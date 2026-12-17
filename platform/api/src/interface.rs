use super::*;
use crate::call;
use anyhow;
use tower::util::BoxCloneSyncService;

/// Generic runtime stop command.
#[derive(Debug)]
pub struct Stop;

/// Request emitted by a network function when it calls another Lyquid during sequenced execution.
///
/// `origin` is the ultimate external caller when known, while `caller` is the immediate Lyquid
/// making the inter-call. `pos` preserves the sequencer position so callees can order side
/// effects and replay data consistently.
#[derive(Clone, Debug)]
pub struct OnInterCall {
    /// Ultimate origin address for the call.
    pub origin: Address,
    /// Immediate caller Lyquid.
    pub caller: LyquidID,
    /// Target callee Lyquid.
    pub callee: LyquidID,
    /// Method name on the callee.
    pub method: String,
    /// Encoded call input.
    pub input: Vec<u8>,
    /// Sequencer position of the caller execution.
    pub pos: ChainPos,
}

/// Submit a call produced by a Lyquid instance to the sequencing backend.
/// The call can be either signed or unsigned.
#[derive(Debug)]
pub struct SubmitCall {
    /// Lyquid submitting the call.
    pub lyquid: LyquidID,
    /// Encoded call parameters to submit.
    pub params: call::CallParams,
    /// Whether the guest already signed the submission.
    pub signed: bool,
}

/// Cloneable service used to submit calls to a sequencing backend.
pub type SubmitService = BoxCloneSyncService<SubmitCall, Vec<u8>, anyhow::Error>;

/// Cloneable service used to execute atomic inter-lyquid calls.
pub type InterCallService = BoxCloneSyncService<OnInterCall, Vec<u8>, anyhow::Error>;

/// Lookup request mapping an Ed25519 node identity to its registered chain address.
#[derive(Debug)]
pub struct GetAddressByEd25519 {
    /// Sequencer position at which to query the mapping.
    pub pos: ChainPos,
    /// Node identity to resolve.
    pub id: NodeID,
}

/// Lookup request mapping a chain address to its registered Ed25519 node identity.
#[derive(Debug)]
pub struct GetEd25519ByAddress {
    /// Sequencer position at which to query the mapping.
    pub pos: ChainPos,
    /// Chain address to resolve.
    pub address: Address,
}

/// Lookup request for a Lyquid's Ethereum contract address.
#[derive(Debug)]
pub struct GetEthContractAddr {
    /// Sequencer position at which to query the mapping.
    pub pos: ChainPos,
    /// Lyquid whose contract address is requested.
    pub id: LyquidID,
}

/// Oracle epoch-info fetch request used by certified-call validation.
#[derive(Debug)]
pub struct FetchOracleInfo {
    /// Sequencer position at which oracle metadata should be read.
    pub pos: ChainPos,
    /// Oracle topic namespace.
    pub topic: String,
    /// Oracle source or destination target.
    pub target: lyquor_primitives::oracle::OracleTarget,
    /// Whether the full current config is required in the response.
    pub full_config: bool,
}

/// Cloneable service for querying oracle epoch metadata.
pub type OracleInfoService =
    BoxCloneSyncService<FetchOracleInfo, Option<lyquor_primitives::oracle::OracleEpochInfo>, anyhow::Error>;
/// Cloneable service for Ed25519 node ID to chain address lookup.
pub type GetAddressByEd25519Service = BoxCloneSyncService<GetAddressByEd25519, Option<Address>, anyhow::Error>;
/// Cloneable service for chain address to Ed25519 node ID lookup.
pub type GetEd25519ByAddressService = BoxCloneSyncService<GetEd25519ByAddress, Option<NodeID>, anyhow::Error>;
/// Cloneable service for Lyquid ID to Ethereum contract address lookup.
pub type GetEthContractAddrService = BoxCloneSyncService<GetEthContractAddr, Option<Address>, anyhow::Error>;
