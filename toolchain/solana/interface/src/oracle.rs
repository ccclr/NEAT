//! Mirrors toolchain/eth/src/lib/oracle.sol without Ethereum ABI or signer-address resolution.
use crate::error::Error as ProgramError;
use lyquor_primitives::oracle::{OracleCert, OracleConfig, OracleConfigDelta, OracleServiceTarget, ValidatePreimage};
use lyquor_primitives::{Address, CallParams, InputABI};
#[cfg(feature = "legacy-sdk")] use solana_pubkey::Pubkey;

use crate::{
    error::OracleError,
    instruction::{ADVANCE_EPOCH_METHOD, EpochAdvance, INTERNAL_GROUP, decode},
    state::{MAX_COMMITTEE, MAX_EPOCH_INPUT_BYTES, MAX_INPUT_BYTES, MAX_TOPIC_BYTES, OracleDest},
};

pub use crate::state::MAX_NONCE_PER_EPOCH;
pub const MIN_NONCE_NEXT_EPOCH: u32 = MAX_NONCE_PER_EPOCH * 9 / 10;

pub fn is_epoch_advance_params(params: &CallParams) -> bool {
    params.origin == Address::ZERO &&
        params.abi == InputABI::Lyquor &&
        params.group == INTERNAL_GROUP &&
        params.method == ADVANCE_EPOCH_METHOD
}

pub fn validate_config(config: &OracleConfig) -> Result<(), ProgramError> {
    if config.threshold == 0 ||
        config.committee.len() < usize::from(config.threshold) ||
        config.committee.len() > MAX_COMMITTEE ||
        !config.committee.windows(2).all(|pair| pair[0].id < pair[1].id) ||
        config.committee.iter().any(|signer| signer.key.len() != 32)
    {
        return Err(OracleError::InvalidConfig.into());
    }
    Ok(())
}

pub fn config_after_delta(config: &OracleConfig, delta: &OracleConfigDelta) -> Result<OracleConfig, ProgramError> {
    if delta.upsert.len() > MAX_COMMITTEE ||
        delta.remove.len() > MAX_COMMITTEE ||
        !delta.upsert.windows(2).all(|pair| pair[0].id < pair[1].id) ||
        !delta.remove.windows(2).all(|pair| pair[0] < pair[1]) ||
        delta
            .upsert
            .iter()
            .any(|signer| delta.remove.binary_search(&signer.id).is_ok())
    {
        return Err(OracleError::InvalidDelta.into());
    }
    let mut next = config.clone();
    next.committee
        .retain(|signer| delta.remove.binary_search(&signer.id).is_err());
    for signer in &delta.upsert {
        match next.committee.binary_search_by_key(&signer.id, |entry| entry.id) {
            Ok(index) => next.committee[index] = signer.clone(),
            Err(index) => next.committee.insert(index, signer.clone()),
        }
    }
    if let Some(threshold) = delta.threshold {
        next.threshold = threshold;
    }
    validate_config(&next)?;
    Ok(next)
}

pub fn validate_preimage(cert: &OracleCert, params: &CallParams) -> Vec<u8> {
    ValidatePreimage {
        header: cert.header,
        params: params.clone(),
        approval: true,
    }
    .to_preimage()
}

pub fn require_certificate_shape(cert: &OracleCert, config: &OracleConfig) -> Result<(), ProgramError> {
    let threshold = usize::from(config.threshold);
    if threshold == 0 ||
        cert.signers.len() != cert.signatures.len() ||
        cert.signers.len() < threshold ||
        cert.signers.len() > MAX_COMMITTEE
    {
        return Err(OracleError::InvalidCertificate.into());
    }
    // ETH verifies the first threshold entries; surplus entries are not counted.
    for (index, id) in cert.signers.iter().take(threshold).enumerate() {
        if index > 0 && cert.signers[index - 1] >= *id {
            return Err(OracleError::InvalidCertificate.into());
        }
        if config.committee.binary_search_by_key(id, |entry| entry.id).is_err() || cert.signatures[index].len() != 64 {
            return Err(OracleError::InvalidCertificate.into());
        }
    }
    Ok(())
}

/// Verify first, then apply the destination update rules with bounded, epoch-local replay state.
pub fn verify(
    state: &mut OracleDest, program: &impl DestinationKey, oracle: &impl DestinationKey, cert: &OracleCert,
    params: &CallParams, verify_signatures: impl FnOnce(&OracleConfig, &[u8]) -> Result<(), ProgramError>,
) -> Result<bool, ProgramError> {
    if state.nonce_count as usize != state.used_nonce.len() ||
        state.nonce_count > MAX_NONCE_PER_EPOCH ||
        !state
            .used_nonce
            .windows(2)
            .all(|pair| pair[0].as_bytes() < pair[1].as_bytes())
    {
        return Err(ProgramError::InvalidAccountData);
    }
    let OracleServiceTarget::SVM {
        genesis_hash,
        program_id,
        oracle_account,
    } = cert.header.target.target
    else {
        return Err(OracleError::InvalidBinding.into());
    };
    if genesis_hash != state.genesis_hash ||
        program_id != program.to_bytes() ||
        oracle_account != oracle.to_bytes() ||
        cert.header.target.seq_id != state.seq_id
    {
        return Err(OracleError::InvalidBinding.into());
    }
    if params.abi != InputABI::Lyquor {
        return Err(OracleError::RouteMismatch.into());
    }
    let advance = is_epoch_advance_params(params);
    let input_limit = if advance {
        MAX_EPOCH_INPUT_BYTES
    } else {
        MAX_INPUT_BYTES
    };
    if params.input.len() > input_limit || params.group.len() > MAX_TOPIC_BYTES + 128 || params.method.len() > 128 {
        return Err(OracleError::LimitExceeded.into());
    }
    // A malformed internal call cannot fall through to the business receiver.
    if !advance && (params.group == INTERNAL_GROUP || params.method == ADVANCE_EPOCH_METHOD) {
        return Err(OracleError::RouteMismatch.into());
    }
    let mut next_config = None;
    let change_count;
    if advance {
        if state.epoch.checked_add(1) != Some(cert.header.epoch) {
            return Err(OracleError::InvalidEpoch.into());
        }
        let payload: EpochAdvance = decode(&params.input)?;
        if payload.topic != state.topic {
            return Err(OracleError::InvalidTopic.into());
        }
        change_count = payload.change_count;
        if !payload.config_delta.upsert.is_empty() ||
            !payload.config_delta.remove.is_empty() ||
            payload.config_delta.threshold.is_some()
        {
            next_config = Some(config_after_delta(&state.config, &payload.config_delta)?);
        }
        let hash = next_config
            .as_ref()
            .map_or(state.config_hash, |config| config.to_hash().into());
        if hash != cert.header.config_hash {
            return Err(OracleError::ConfigMismatch.into());
        }
        if state.epoch == 0 {
            if next_config.is_none() {
                return Err(OracleError::Uninitialized.into());
            }
            if hash != state.initial_config_hash {
                return Err(OracleError::UnauthorizedBootstrap.into());
            }
        }
    } else {
        let topic = params
            .group
            .split_once("::")
            .map_or(params.group.as_str(), |(topic, _)| topic);
        if topic != state.topic {
            return Err(OracleError::InvalidTopic.into());
        }
        if state.epoch == 0 {
            return Err(OracleError::Uninitialized.into());
        }
        if cert.header.epoch != state.epoch {
            return Err(OracleError::InvalidEpoch.into());
        }
        if cert.header.config_hash != state.config_hash {
            return Err(OracleError::ConfigMismatch.into());
        }
        change_count = state.change_count;
    }
    let cert_config = if state.epoch == 0 {
        next_config.as_ref().ok_or(OracleError::Uninitialized)?
    } else {
        &state.config
    };
    if !advance &&
        state
            .used_nonce
            .binary_search_by(|nonce| nonce.as_bytes().cmp(cert.header.nonce.as_bytes()))
            .is_ok()
    {
        return Err(OracleError::NonceUsed.into());
    }
    require_certificate_shape(cert, cert_config)?;
    verify_signatures(cert_config, &validate_preimage(cert, params))?;
    update(state, cert, next_config, change_count)?;
    Ok(advance)
}

fn update(
    state: &mut OracleDest, cert: &OracleCert, next_config: Option<OracleConfig>, change_count: u32,
) -> Result<(), ProgramError> {
    if cert.header.epoch == state.epoch {
        if state.nonce_count >= MAX_NONCE_PER_EPOCH {
            return Err(OracleError::EpochFull.into());
        }
    } else {
        if state.epoch.checked_add(1) != Some(cert.header.epoch) {
            return Err(OracleError::InvalidEpoch.into());
        }
        if next_config.is_none() && state.nonce_count < MIN_NONCE_NEXT_EPOCH {
            return Err(OracleError::EpochAdvancedTooEarly.into());
        }
        state.epoch = cert.header.epoch;
        state.nonce_count = 0;
        state.used_nonce.clear();
        state.change_count = change_count;
        if let Some(config) = next_config {
            state.config = config;
            state.config_hash = cert.header.config_hash;
        }
    }
    let position = match state
        .used_nonce
        .binary_search_by(|nonce| nonce.as_bytes().cmp(cert.header.nonce.as_bytes()))
    {
        Ok(_) => return Err(OracleError::NonceUsed.into()),
        Err(position) => position,
    };
    // Avoid geometric Vec growth exhausting the SBF heap near the fixed capacity.
    state.used_nonce.reserve_exact(1);
    state.used_nonce.insert(position, cert.header.nonce);
    state.nonce_count += 1;
    Ok(())
}

/// SDK-independent raw destination identity.
pub trait DestinationKey {
    fn to_bytes(&self) -> [u8; 32];
}
impl DestinationKey for [u8; 32] {
    fn to_bytes(&self) -> [u8; 32] {
        *self
    }
}
#[cfg(feature = "legacy-sdk")]
impl DestinationKey for Pubkey {
    fn to_bytes(&self) -> [u8; 32] {
        Pubkey::to_bytes(*self)
    }
}
