//! Solana oracle verifier and message receiver. No Solana sequencing backend.
pub mod crypto;
pub mod error;
pub mod instruction;
pub mod oracle;
pub mod receiver;
mod runtime;
pub mod state;
mod system;

#[cfg(not(feature = "no-entrypoint"))]
solana_program_entrypoint::entrypoint!(process_instruction);

use solana_account_info::AccountInfo;
use solana_program_error::ProgramResult;
use solana_pubkey::Pubkey;

pub fn process_instruction(program_id: &Pubkey, accounts: &[AccountInfo<'_>], data: &[u8]) -> ProgramResult {
    receiver::process_instruction(program_id, accounts, data)
}
