//! The four fixed System Program instruction layouts needed by the receiver.
//! Encoding the fixed-width fields directly avoids bringing the full native SDK and
//! Bincode serializer into the deployed program. Tests compare these bytes with the SDK.
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;
use solana_sdk_ids::system_program;

fn instruction(tag: u32, accounts: Vec<AccountMeta>, fields: &[&[u8]]) -> Instruction {
    let mut data = tag.to_le_bytes().to_vec();
    for field in fields {
        data.extend_from_slice(field);
    }
    Instruction {
        program_id: system_program::id(),
        accounts,
        data,
    }
}

pub fn create_account(payer: &Pubkey, account: &Pubkey, lamports: u64, space: u64, owner: &Pubkey) -> Instruction {
    instruction(
        0,
        vec![AccountMeta::new(*payer, true), AccountMeta::new(*account, true)],
        &[&lamports.to_le_bytes(), &space.to_le_bytes(), owner.as_ref()],
    )
}

pub fn assign(account: &Pubkey, owner: &Pubkey) -> Instruction {
    instruction(1, vec![AccountMeta::new(*account, true)], &[owner.as_ref()])
}

pub fn transfer(payer: &Pubkey, account: &Pubkey, lamports: u64) -> Instruction {
    instruction(
        2,
        vec![AccountMeta::new(*payer, true), AccountMeta::new(*account, false)],
        &[&lamports.to_le_bytes()],
    )
}

pub fn allocate(account: &Pubkey, space: u64) -> Instruction {
    instruction(8, vec![AccountMeta::new(*account, true)], &[&space.to_le_bytes()])
}
