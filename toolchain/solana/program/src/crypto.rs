//! Bind the immediately preceding native Ed25519 verification to this certified call.
use crate::error::OracleError;
use lyquor_primitives::oracle::{OracleCert, OracleConfig};
use solana_account_info::AccountInfo;
use solana_instruction::Instruction;
use solana_instructions_sysvar::{load_current_index_checked, load_instruction_at_checked};
use solana_program_error::ProgramError;
use solana_sdk_ids::ed25519_program;

fn range(data: &[u8], offset: u16, len: usize) -> Result<&[u8], ProgramError> {
    let start = usize::from(offset);
    data.get(start..start.checked_add(len).ok_or(OracleError::InvalidPrecompile)?)
        .ok_or_else(|| OracleError::InvalidPrecompile.into())
}

pub fn verify_instruction(
    ix: &Instruction, cert: &OracleCert, config: &OracleConfig, message: &[u8], current: u16, call_data: &[u8],
) -> Result<(), ProgramError> {
    crate::oracle::validate_config(config)?;
    crate::oracle::require_certificate_shape(cert, config)?;
    let count = usize::from(config.threshold);
    if ix.program_id != ed25519_program::id() ||
        !ix.accounts.is_empty() ||
        ix.data.len() < 2 + 14 * count ||
        usize::from(ix.data[0]) != count ||
        ix.data[1] != 0
    {
        return Err(OracleError::InvalidPrecompile.into());
    }
    for index in 0..count {
        let offsets: Vec<u16> = ix.data[2 + 14 * index..2 + 14 * (index + 1)]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
            .collect();
        // Public keys and the message stay in the verified Ed25519 instruction.
        if offsets[3] != u16::MAX || offsets[6] != u16::MAX || usize::from(offsets[5]) != message.len() {
            return Err(OracleError::InvalidPrecompile.into());
        }
        let signatures = match offsets[1] {
            u16::MAX => &ix.data,
            index if index == current => call_data,
            _ => return Err(OracleError::InvalidPrecompile.into()),
        };
        let signer = config
            .committee
            .binary_search_by_key(&cert.signers[index], |entry| entry.id)
            .map_err(|_| OracleError::InvalidCertificate)?;
        if range(signatures, offsets[0], 64)? != cert.signatures[index].as_ref() ||
            range(&ix.data, offsets[2], 32)? != config.committee[signer].key.as_ref() ||
            range(&ix.data, offsets[4], message.len())? != message
        {
            return Err(OracleError::InvalidPrecompile.into());
        }
    }
    Ok(())
}

pub fn verify_oracle_cert(
    sysvar: &AccountInfo<'_>, cert: &OracleCert, config: &OracleConfig, message: &[u8], call_data: &[u8],
) -> Result<(), ProgramError> {
    let current = load_current_index_checked(sysvar)?;
    let previous = current.checked_sub(1).ok_or(OracleError::InvalidPrecompile)?;
    let ix = load_instruction_at_checked(usize::from(previous), sysvar)?;
    verify_instruction(&ix, cert, config, message, current, call_data)
}

pub use lyquor_solana_interface::crypto::ed25519_instruction;
