//! One persistent destination account per topic, including replay state and the latest message.
use crate::error::Error as ProgramError;
use lyquor_primitives::oracle::{OracleConfig, OracleEpochInfo, OracleHeader};
use lyquor_primitives::{CallParams, HashBytes, SequenceBackendID, encode_object};
use serde::{Deserialize, Serialize};
#[cfg(feature = "legacy-sdk")] use solana_pubkey::Pubkey;

use crate::{error::OracleError, instruction::decode};

pub const ORACLE_DEST_PREFIX: &[u8] = b"oracle_dest";
pub const ORACLE_DEST_DISCRIMINATOR: &[u8; 8] = b"LYQORCL2";
pub const ORACLE_RETIRED_DISCRIMINATOR: &[u8; 8] = b"LYQRTIRD";
pub const ACCOUNT_VERSION: u8 = 2;
pub const ORACLE_DEST_SPACE: usize = 8192;
pub const MAX_COMMITTEE: usize = 16;
/// Bounded replay storage, reused after advancing the epoch.
pub const MAX_NONCE_PER_EPOCH: u32 = 128;
pub const MAX_TOPIC_BYTES: usize = 128;
pub const MAX_INPUT_BYTES: usize = 1024;
/// Epoch payloads must accommodate a complete committee delta.
pub const MAX_EPOCH_INPUT_BYTES: usize = 2048;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OracleDest {
    pub version: u8,
    pub bump: u8,
    pub authority: [u8; 32],
    pub topic: String,
    pub genesis_hash: [u8; 32],
    pub seq_id: SequenceBackendID,
    /// Trust root only; active config remains empty until certified epoch one.
    pub initial_config_hash: HashBytes,
    pub config: OracleConfig,
    pub config_hash: HashBytes,
    pub change_count: u32,
    pub epoch: u32,
    pub nonce_count: u32,
    /// Sorted unique random nonces consumed in the current epoch.
    pub used_nonce: Vec<HashBytes>,
    /// Overwritten by successful business calls; preserved across epoch advances.
    pub latest_message: Option<ReceivedMessage>,
}

impl OracleDest {
    pub fn epoch_info(&self, full_config: bool) -> OracleEpochInfo {
        OracleEpochInfo {
            epoch: self.epoch,
            config_hash: self.config_hash,
            change_count: self.change_count,
            config: (full_config && self.epoch != 0).then(|| self.config.clone()),
        }
    }
}

/// The latest certified business call for this topic, stored in its OracleDest account.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReceivedMessage {
    pub header: OracleHeader,
    pub params: CallParams,
}

#[cfg(feature = "legacy-sdk")]
pub fn oracle_dest_address(
    program: &Pubkey, authority: &Pubkey, seq_id: SequenceBackendID, topic: &str,
) -> (Pubkey, u8) {
    let topic_hash = lyquor_primitives::blake3::hash(topic.as_bytes());
    Pubkey::find_program_address(
        &[
            ORACLE_DEST_PREFIX,
            authority.as_ref(),
            seq_id.as_bytes(),
            topic_hash.as_bytes(),
        ],
        program,
    )
}

/// Discriminator, little-endian payload length, postcard payload, then zero-filled capacity.
pub fn account_bytes<T: Serialize>(discriminator: &[u8; 8], value: &T) -> Vec<u8> {
    let payload = encode_object(value);
    let mut bytes = discriminator.to_vec();
    bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&payload);
    bytes
}

pub fn read_account<T: for<'a> Deserialize<'a>>(discriminator: &[u8; 8], bytes: &[u8]) -> Result<T, ProgramError> {
    if bytes.len() < 12 || &bytes[..8] != discriminator {
        return Err(ProgramError::InvalidAccountData);
    }
    let len = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let end = 12usize.checked_add(len).ok_or(ProgramError::InvalidAccountData)?;
    let payload = bytes.get(12..end).ok_or(ProgramError::InvalidAccountData)?;
    if bytes[end..].iter().any(|byte| *byte != 0) {
        return Err(ProgramError::InvalidAccountData);
    }
    decode(payload).map_err(|_| ProgramError::InvalidAccountData)
}

pub fn write_account<T: Serialize>(discriminator: &[u8; 8], value: &T, out: &mut [u8]) -> Result<(), ProgramError> {
    if out.len() < 12 {
        return Err(ProgramError::InvalidAccountData);
    }
    // Serialize into the account directly: bounded replay storage must not cause another
    // heap-sized copy on every call. Transaction rollback covers serialization failure.
    out.fill(0);
    let len = postcard::to_slice(value, &mut out[12..])
        .map_err(|_| OracleError::LimitExceeded)?
        .len();
    out[..8].copy_from_slice(discriminator);
    out[8..12].copy_from_slice(&(len as u32).to_le_bytes());
    Ok(())
}
