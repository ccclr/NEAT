//! Account handling and atomic receiver writes around the shared destination verifier.
use crate::system as system_instruction;
use lyquor_primitives::oracle::OracleConfig;
use solana_account_info::AccountInfo;
use solana_cpi::{invoke, invoke_signed};
use solana_instruction::TRANSACTION_LEVEL_STACK_HEIGHT;
use solana_program_error::{ProgramError, ProgramResult};
use solana_pubkey::Pubkey;
use solana_sdk_ids::{system_program, sysvar};

use crate::{
    crypto,
    error::OracleError,
    instruction::{InitializeOracle, MAX_INSTRUCTION_BYTES, OracleInstruction, decode},
    oracle,
    state::{
        self, ACCOUNT_VERSION, MAX_TOPIC_BYTES, ORACLE_DEST_DISCRIMINATOR, ORACLE_DEST_PREFIX, ORACLE_DEST_SPACE,
        ORACLE_RETIRED_DISCRIMINATOR, OracleDest, ReceivedMessage,
    },
};

fn require_payer(payer: &AccountInfo<'_>) -> ProgramResult {
    if !payer.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !payer.is_writable || payer.owner != &system_program::id() || !payer.data_is_empty() {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(())
}

fn require_system(system: &AccountInfo<'_>) -> ProgramResult {
    if system.key != &system_program::id() || !system.executable {
        return Err(ProgramError::IncorrectProgramId);
    }
    Ok(())
}

fn create_pda<'a>(
    payer: &AccountInfo<'a>, account: &AccountInfo<'a>, system: &AccountInfo<'a>, program: &Pubkey, space: usize,
    seeds: &[&[u8]],
) -> ProgramResult {
    if !account.is_writable || account.owner != &system_program::id() || !account.data_is_empty() {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    let lamports = crate::runtime::rent()?.minimum_balance(space);
    if account.lamports() == 0 {
        invoke_signed(
            &system_instruction::create_account(payer.key, account.key, lamports, space as u64, program),
            &[payer.clone(), account.clone(), system.clone()],
            &[seeds],
        )?;
    } else {
        // An unsolicited transfer must not prevent initializing this deterministic PDA.
        let missing = lamports.saturating_sub(account.lamports());
        if missing != 0 {
            invoke(
                &system_instruction::transfer(payer.key, account.key, missing),
                &[payer.clone(), account.clone(), system.clone()],
            )?;
        }
        invoke_signed(
            &system_instruction::allocate(account.key, space as u64),
            &[account.clone(), system.clone()],
            &[seeds],
        )?;
        invoke_signed(
            &system_instruction::assign(account.key, program),
            &[account.clone(), system.clone()],
            &[seeds],
        )?;
    }
    Ok(())
}

fn initialize(program: &Pubkey, accounts: &[AccountInfo<'_>], input: InitializeOracle) -> ProgramResult {
    let [authority, dest, system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_payer(authority)?;
    require_system(system)?;
    if input.topic.is_empty() || input.topic.len() > MAX_TOPIC_BYTES || input.topic.contains("::") {
        return Err(OracleError::InvalidTopic.into());
    }
    let (expected, bump) = state::oracle_dest_address(program, authority.key, input.seq_id, &input.topic);
    if *dest.key != expected {
        return Err(ProgramError::InvalidSeeds);
    }
    let topic_hash = lyquor_primitives::blake3::hash(input.topic.as_bytes());
    create_pda(
        authority,
        dest,
        system,
        program,
        ORACLE_DEST_SPACE,
        &[
            ORACLE_DEST_PREFIX,
            authority.key.as_ref(),
            input.seq_id.as_bytes(),
            topic_hash.as_bytes(),
            &[bump],
        ],
    )?;
    let state = OracleDest {
        version: ACCOUNT_VERSION,
        bump,
        authority: authority.key.to_bytes(),
        topic: input.topic,
        genesis_hash: input.genesis_hash,
        seq_id: input.seq_id,
        initial_config_hash: input.initial_config_hash,
        config: OracleConfig {
            committee: vec![],
            threshold: 0,
        },
        config_hash: [0; 32].into(),
        change_count: 0,
        epoch: 0,
        nonce_count: 0,
        used_nonce: vec![],
        latest_message: None,
    };
    state::write_account(ORACLE_DEST_DISCRIMINATOR, &state, &mut dest.try_borrow_mut_data()?)
}

fn read_destination(program: &Pubkey, dest: &AccountInfo<'_>) -> Result<OracleDest, ProgramError> {
    if dest.owner != program || dest.data_len() != ORACLE_DEST_SPACE || !dest.is_writable {
        return Err(ProgramError::InvalidAccountData);
    }
    let state: OracleDest = state::read_account(ORACLE_DEST_DISCRIMINATOR, &dest.try_borrow_data()?)?;
    if state.version != ACCOUNT_VERSION {
        return Err(ProgramError::InvalidAccountData);
    }
    let topic_hash = lyquor_primitives::blake3::hash(state.topic.as_bytes());
    let expected = Pubkey::create_program_address(
        &[
            ORACLE_DEST_PREFIX,
            &state.authority,
            state.seq_id.as_bytes(),
            topic_hash.as_bytes(),
            &[state.bump],
        ],
        program,
    )?;
    if *dest.key != expected {
        return Err(ProgramError::InvalidSeeds);
    }
    Ok(state)
}

fn retire(program: &Pubkey, accounts: &[AccountInfo<'_>]) -> ProgramResult {
    let [authority, dest] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_payer(authority)?;
    let state = read_destination(program, dest)?;
    if authority.key.to_bytes() != state.authority {
        return Err(ProgramError::IncorrectAuthority);
    }

    // Retain a rent-exempt tombstone at the same PDA. Removing it would let the
    // initializer recreate the route with an empty replay set at the same address.
    let tombstone_len = ORACLE_RETIRED_DISCRIMINATOR.len();
    let retained = crate::runtime::rent()?.minimum_balance(tombstone_len);
    let refund = dest
        .lamports()
        .checked_sub(retained)
        .ok_or(ProgramError::InsufficientFunds)?;
    let balance = authority
        .lamports()
        .checked_add(refund)
        .ok_or(ProgramError::ArithmeticOverflow)?;

    dest.realloc(tombstone_len, false)?;
    dest.try_borrow_mut_data()?
        .copy_from_slice(ORACLE_RETIRED_DISCRIMINATOR);
    **dest.try_borrow_mut_lamports()? = retained;
    **authority.try_borrow_mut_lamports()? = balance;
    Ok(())
}

pub fn process_instruction(program: &Pubkey, accounts: &[AccountInfo<'_>], data: &[u8]) -> ProgramResult {
    // Introspection is a top-level transaction protocol, not a CPI authorization mechanism.
    if crate::runtime::get_stack_height() != TRANSACTION_LEVEL_STACK_HEIGHT {
        return Err(OracleError::RouteMismatch.into());
    }
    if data.len() > MAX_INSTRUCTION_BYTES {
        return Err(OracleError::LimitExceeded.into());
    }
    match decode(data)? {
        OracleInstruction::InitializeOracle(input) => initialize(program, accounts, input),
        OracleInstruction::RetireOracle => retire(program, accounts),
        OracleInstruction::SvmCertifiedCall { cert, params } => {
            let [dest, instructions] = accounts else {
                return Err(ProgramError::NotEnoughAccountKeys);
            };
            if instructions.key != &solana_instructions_sysvar::id() || instructions.owner != &sysvar::id() {
                return Err(ProgramError::UnsupportedSysvar);
            }
            let mut state = read_destination(program, dest)?;
            let advance = oracle::verify(&mut state, program, dest.key, &cert, &params, |config, message| {
                crypto::verify_oracle_cert(instructions, &cert, config, message, data)
            })?;
            if !advance {
                state.latest_message = Some(ReceivedMessage {
                    header: cert.header,
                    params,
                });
            }
            state::write_account(ORACLE_DEST_DISCRIMINATOR, &state, &mut dest.try_borrow_mut_data()?)
        }
    }
}
