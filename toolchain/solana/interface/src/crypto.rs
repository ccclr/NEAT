use crate::error::Error as ProgramError;
use crate::error::OracleError;
use lyquor_primitives::oracle::{OracleCert, OracleConfig};
#[cfg(feature = "legacy-sdk")] use solana_instruction::Instruction;
#[cfg(feature = "legacy-sdk")] use solana_sdk_ids::ed25519_program;

/// Build one self-contained batch, sharing a single copy of the signed message.
/// This helper does not sign, submit, or provide a destination adapter.
pub fn ed25519_data(cert: &OracleCert, config: &OracleConfig, message: &[u8]) -> Result<Vec<u8>, ProgramError> {
    batch_data(cert, config, message, None)
}

/// Reference signatures in the receiver instruction instead of carrying a second copy.
pub fn ed25519_data_with_signature_refs(
    cert: &OracleCert, config: &OracleConfig, message: &[u8], receiver_index: u16, signature_offsets: &[u16],
) -> Result<Vec<u8>, ProgramError> {
    if signature_offsets.len() != usize::from(config.threshold) || receiver_index == u16::MAX {
        return Err(OracleError::InvalidPrecompile.into());
    }
    batch_data(cert, config, message, Some((receiver_index, signature_offsets)))
}

fn batch_data(
    cert: &OracleCert, config: &OracleConfig, message: &[u8], signature_refs: Option<(u16, &[u16])>,
) -> Result<Vec<u8>, ProgramError> {
    crate::oracle::require_certificate_shape(cert, config)?;
    crate::oracle::validate_config(config)?;
    let count = usize::from(config.threshold);
    let base = 2 + 14 * count;
    let inline_signature_bytes = if signature_refs.is_some() { 0 } else { 64 };
    let entry_bytes = inline_signature_bytes + 32;
    let message_offset = base + entry_bytes * count;
    let message_len = u16::try_from(message.len()).map_err(|_| OracleError::LimitExceeded)?;
    let message_offset_u16 = u16::try_from(message_offset).map_err(|_| OracleError::LimitExceeded)?;
    let mut data = vec![config.threshold as u8, 0];
    for index in 0..count {
        let entry_offset = base + index * entry_bytes;
        let (signature_index, signature_offset) =
            signature_refs.map_or((u16::MAX, entry_offset as u16), |(ix, offsets)| (ix, offsets[index]));
        for value in [
            signature_offset,
            signature_index,
            (entry_offset + inline_signature_bytes) as u16,
            u16::MAX,
            message_offset_u16,
            message_len,
            u16::MAX,
        ] {
            data.extend_from_slice(&value.to_le_bytes());
        }
    }
    for index in 0..count {
        let signer = config
            .committee
            .binary_search_by_key(&cert.signers[index], |entry| entry.id)
            .map_err(|_| OracleError::InvalidCertificate)?;
        if signature_refs.is_none() {
            data.extend_from_slice(&cert.signatures[index]);
        }
        data.extend_from_slice(&config.committee[signer].key);
    }
    data.extend_from_slice(message);
    Ok(data)
}

#[cfg(feature = "legacy-sdk")]
pub fn ed25519_instruction(
    cert: &OracleCert, config: &OracleConfig, message: &[u8],
) -> Result<Instruction, ProgramError> {
    Ok(Instruction {
        program_id: ed25519_program::id(),
        accounts: vec![],
        data: ed25519_data(cert, config, message)?,
    })
}
