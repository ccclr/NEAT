//! Native postcard instruction ABI; certified calls carry original, unwrapped params.
use lyquor_primitives::oracle::OracleCert;
use lyquor_primitives::{CallParams, HashBytes, SequenceBackendID};
use serde::{Deserialize, Serialize};

pub const ADVANCE_EPOCH_METHOD: &str = "__lyquor_oracle_on_epoch_advance";
pub const INTERNAL_GROUP: &str = "oracle::internal";
pub const MAX_INSTRUCTION_BYTES: usize = 4096;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InitializeOracle {
    pub topic: String,
    pub genesis_hash: [u8; 32],
    pub seq_id: SequenceBackendID,
    pub initial_config_hash: HashBytes,
}

// Keep the wire envelope inline; its largest variant fits comfortably in an SBF stack frame.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum OracleInstruction {
    InitializeOracle(InitializeOracle),
    SvmCertifiedCall {
        cert: OracleCert,
        params: CallParams,
    },
    /// Permanently retire the direction and refund excess rent to its initializer.
    RetireOracle,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EpochAdvance {
    pub topic: String,
    pub config_delta: lyquor_primitives::oracle::OracleConfigDelta,
    pub change_count: u32,
}

/// Reject trailing bytes, including ambiguous instruction and epoch payload encodings.
pub fn decode<T: for<'a> Deserialize<'a>>(bytes: &[u8]) -> Result<T, crate::error::Error> {
    let (value, rest) = postcard::take_from_bytes(bytes).map_err(|_| crate::error::Error::InvalidInstructionData)?;
    if !rest.is_empty() {
        return Err(crate::error::Error::InvalidInstructionData);
    }
    Ok(value)
}
