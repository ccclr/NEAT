use super::prelude::*;
pub use lyquor_primitives::oracle::OracleConfigDelta as OracleConfigDeltaWire;
pub use lyquor_primitives::oracle::{
    OracleCert, OracleEpochInfo, OracleHeader, OracleServiceTarget, OracleTarget, SignerID,
};

mod dest;
mod protocol;
mod source;

pub use dest::OracleDest;
pub use protocol::{
    CertifiedCallParams, Proposal, ProposalAggregation, ProposalAggregationContext, ProposalInput, ProposeRequest,
    ProposeResponse, ValidateAggregation, ValidateRequest, ValidateResponse,
};
pub use source::{OracleConfig, OracleSrc, StateVar};

const ADVANCE_EPOCH_METHOD: &str = "__lyquor_oracle_on_epoch_advance";
const FINALIZE_EPOCH_METHOD: &str = "__lyquor_oracle_on_epoch_finalize";
const EPOCH_GROUP_SUFFIX: &str = "__epoch";

fn verify_oracle_cert_signatures(
    oc: &OracleCert, params: &lyquor_primitives::CallParams, threshold: u16, cipher: lyquor_primitives::Cipher,
    mut signer_key: impl FnMut(SignerID) -> Option<Bytes>,
) -> bool {
    if oc.signers.len() != oc.signatures.len() {
        return false;
    }
    let threshold = threshold as usize;
    if threshold == 0 || oc.signers.len() < threshold {
        return false;
    }

    let msg: Bytes = lyquor_primitives::oracle::ValidatePreimage {
        header: oc.header,
        params: params.clone(),
        approval: true,
    }
    .to_preimage()
    .into();

    let mut prev_id: Option<SignerID> = None;
    for (id, sig) in oc
        .signers
        .iter()
        .take(threshold)
        .zip(oc.signatures.iter().take(threshold))
    {
        if prev_id.is_some_and(|p| *id <= p) {
            return false;
        }
        prev_id = Some(*id);

        let Some(key) = signer_key(*id) else {
            return false;
        };
        if !lyquor_api::verify(msg.clone(), cipher, sig.clone(), key)
            .ok()
            .unwrap_or(false)
        {
            return false;
        }
    }
    true
}

// TODO: allow a different sequence backend ID from this Lyquid's environment.
/// Builds an oracle target for the current sequence backend and selected destination type.
pub fn oracle_target_from_address(target_addr: Address, is_evm: bool) -> LyquidResult<OracleTarget> {
    let seq_id = lyquor_api::sequence_backend_id()?;
    let target = if is_evm {
        let Some(eth_contract) = lyquor_api::eth_contract()? else {
            return Err(LyquidError::LyquorRuntime("Lyquid does not support EVM target.".into()));
        };
        OracleServiceTarget::EVM {
            target: target_addr,
            eth_contract,
        }
    } else {
        OracleServiceTarget::LVM(target_addr.into())
    };
    Ok(OracleTarget { target, seq_id })
}

/// Construct an SVM destination without truncating its identities to EVM addresses.
pub fn svm_target(
    genesis_hash: lyquor_primitives::B256, program_id: lyquor_primitives::B256, oracle_account: lyquor_primitives::B256,
) -> LyquidResult<OracleTarget> {
    Ok(OracleTarget {
        seq_id: lyquor_api::sequence_backend_id()?,
        target: OracleServiceTarget::SVM {
            genesis_hash: genesis_hash.0,
            program_id: program_id.0,
            oracle_account: oracle_account.0,
        },
    })
}

#[doc(hidden)]
#[macro_export]
macro_rules! __lyquid_define_oracle_internal_methods {
    () => {
        // Get the epoch info from the internal OracleDest state (executed at the target Lyquid).
        #[$crate::method::instance(export = eth)]
        fn __lyquor_oracle_dest_epoch_info(
            ctx: &mut _, topic: String, full_config: bool,
        ) -> LyquidResult<(
            u64,
            $crate::lyquor_primitives::B256,
            u32,
            $crate::lyquor_primitives::Bytes
        )> {
            let info = ctx
                .network
                .__internal
                .oracle_dest_epoch_info(topic.as_str(), full_config);
            Ok((
                info.epoch as u64,
                <[u8; 32]>::from(info.config_hash).into(),
                info.change_count,
                info.config
                    .map(|config| $crate::lyquor_primitives::encode_object(&config).into())
                    .unwrap_or_default(),
            ))
        }

        // Propose to advance the epoch and submit all staged changes to the oracle target state.
        #[$crate::method::instance(export = eth)]
        fn __lyquor_oracle_advance_epoch(
            ctx: &mut _, topic: String, target_addr: $crate::lyquor_primitives::Address, is_evm: bool,
        ) -> LyquidResult<bool> {
            let target = $crate::runtime::oracle::oracle_target_from_address(target_addr, is_evm)?;
            let call = $crate::runtime::oracle::StateVar::new(topic.as_str()).advance_epoch(&mut ctx, target)?;
            match call {
                Some(call) => {
                    $crate::runtime::lyquor_api::submit_call(call, false)?;
                    Ok(true)
                }
                None => Ok(false),
            }
        }

        // Submit a source-side certified finalize-epoch call for an oracle target.
        #[$crate::method::instance(export = eth)]
        fn __lyquor_oracle_finalize_epoch(
            ctx: &mut _, topic: String, target_addr: $crate::lyquor_primitives::Address, is_evm: bool,
        ) -> LyquidResult<bool> {
            let target = $crate::runtime::oracle::oracle_target_from_address(target_addr, is_evm)?;
            let call = $crate::runtime::oracle::StateVar::new(topic.as_str()).finalize_epoch(&mut ctx, target)?;
            match call {
                Some(call) => {
                    $crate::runtime::lyquor_api::submit_call(call, false)?;
                    Ok(true)
                }
                None => Ok(false),
            }
        }

        // Initialize source-side oracle staging for a target. This does not touch target state;
        // the topic becomes active only after the first epoch advance/finalize round settles.
        #[$crate::method::network(export = eth, eth_guard = creator)]
        fn __lyquor_oracle_initialize(
            ctx: &mut _,
            topic: String,
            target_addr: $crate::lyquor_primitives::Address,
            is_evm: bool,
            committee: Vec<$crate::lyquor_primitives::NodeID>,
            threshold: u16,
        ) -> LyquidResult<()> {
            let target = $crate::runtime::oracle::oracle_target_from_address(target_addr, is_evm)?;
            let oracle = $crate::runtime::oracle::StateVar::new(topic.as_str());
            // Retries must preserve the signer IDs already authorized for this target.
            if oracle.config_staging_wire(&ctx, target).is_some() {
                let existing = oracle.config_staging(&ctx, target);
                let mut keys = existing.committee.keys().map(|node| node.0.to_vec()).collect::<Vec<_>>();
                let mut requested = committee.iter().map(|node| node.0.to_vec()).collect::<Vec<_>>();
                keys.sort(); requested.sort();
                if existing.threshold == threshold && keys == requested {
                    return Ok(());
                }
                return Err($crate::LyquidError::LyquorInput);
            }
            if !oracle.initialize(&mut ctx, target, committee, threshold) {
                return Err($crate::LyquidError::LyquorInput);
            }
            Ok(())
        }

        // SVM management uses full-width destination identities and the current source namespace.
        #[$crate::method::network(export = eth, eth_guard = creator)]
        fn __lyquor_oracle_initialize_svm(
            ctx: &mut _, topic: String,
            genesis_hash: $crate::lyquor_primitives::B256,
            program_id: $crate::lyquor_primitives::B256,
            oracle_account: $crate::lyquor_primitives::B256,
            committee: Vec<$crate::lyquor_primitives::NodeID>, threshold: u16,
        ) -> LyquidResult<()> {
            let target = $crate::runtime::oracle::svm_target(genesis_hash, program_id, oracle_account)?;
            let oracle = $crate::runtime::oracle::StateVar::new(topic.as_str());
            // Retrying a matching initialization must not reallocate global signer IDs.
            if let Some(existing) = oracle.config_staging_wire(&ctx, target) {
                let mut keys = existing.committee.iter().map(|signer| signer.key.to_vec()).collect::<Vec<_>>();
                let mut requested = committee.iter().map(|node| node.0.to_vec()).collect::<Vec<_>>();
                keys.sort(); requested.sort();
                if existing.threshold == threshold && keys == requested {
                    return Ok(());
                }
                return Err($crate::LyquidError::LyquorInput);
            }
            if !oracle.initialize(&mut ctx, target, committee, threshold) {
                return Err($crate::LyquidError::LyquorInput);
            }
            Ok(())
        }

        #[$crate::method::instance(export = eth)]
        fn __lyquor_oracle_svm_source_info(
            ctx: &_, topic: String,
            genesis_hash: $crate::lyquor_primitives::B256,
            program_id: $crate::lyquor_primitives::B256,
            oracle_account: $crate::lyquor_primitives::B256,
        ) -> LyquidResult<($crate::lyquor_primitives::B256, u32, $crate::lyquor_primitives::Bytes)> {
            let target = $crate::runtime::oracle::svm_target(genesis_hash, program_id, oracle_account)?;
            let oracle = $crate::runtime::oracle::StateVar::new(topic.as_str());
            let config = oracle.config_staging_wire(&ctx, target)
                .map(|config| $crate::lyquor_primitives::encode_object(&config).into()).unwrap_or_default();
            Ok((<[u8; 32]>::from(target.seq_id).into(), oracle.get_epoch(&ctx, target), config))
        }

        #[$crate::method::instance(export = eth)]
        fn __lyquor_oracle_advance_epoch_svm(
            ctx: &mut _, topic: String,
            genesis_hash: $crate::lyquor_primitives::B256,
            program_id: $crate::lyquor_primitives::B256,
            oracle_account: $crate::lyquor_primitives::B256,
        ) -> LyquidResult<$crate::lyquor_primitives::Bytes> {
            let target = $crate::runtime::oracle::svm_target(genesis_hash, program_id, oracle_account)?;
            match $crate::runtime::oracle::StateVar::new(topic.as_str()).advance_epoch(&mut ctx, target)? {
                Some(call) => Ok($crate::runtime::lyquor_api::submit_call(call, false)?.into()),
                None => Ok($crate::lyquor_primitives::Bytes::new()),
            }
        }

        // Query the active source configuration separately from staging (which may contain later changes).
        #[$crate::method::instance(export = eth)]
        fn __lyquor_oracle_svm_finalized_info(
            ctx: &_, topic: String,
            genesis_hash: $crate::lyquor_primitives::B256,
            program_id: $crate::lyquor_primitives::B256,
            oracle_account: $crate::lyquor_primitives::B256,
        ) -> LyquidResult<(u32, $crate::lyquor_primitives::B256)> {
            let target = $crate::runtime::oracle::svm_target(genesis_hash, program_id, oracle_account)?;
            let oracle = $crate::runtime::oracle::StateVar::new(topic.as_str());
            let config = oracle.config_current(&ctx, target);
            let hash = config.to_hash(target.cipher());
            Ok((config.epoch, <[u8; 32]>::from(hash).into()))
        }

        // Finalization is certified for the source Lyquid, after querying the SVM destination.
        #[$crate::method::instance(export = eth)]
        fn __lyquor_oracle_finalize_epoch_svm(
            ctx: &mut _, topic: String,
            genesis_hash: $crate::lyquor_primitives::B256,
            program_id: $crate::lyquor_primitives::B256,
            oracle_account: $crate::lyquor_primitives::B256,
        ) -> LyquidResult<bool> {
            let target = $crate::runtime::oracle::svm_target(genesis_hash, program_id, oracle_account)?;
            let oracle = $crate::runtime::oracle::StateVar::new(topic.as_str());
            match oracle.finalize_epoch(&mut ctx, target)? {
                Some(call) => {
                    $crate::runtime::lyquor_api::submit_call(call, false)?;
                    Ok(true)
                }
                None => Ok(false),
            }
        }

        // LVM target-side epoch advance method.
        #[$crate::method::network(group = oracle::internal)]
        fn __lyquor_oracle_on_epoch_advance(
            ctx: &mut _,
            cert: $crate::runtime::oracle::OracleCert,
            input_raw: $crate::lyquor_primitives::Bytes,
        ) -> LyquidResult<bool> {
            let payload = $crate::lyquor_primitives::decode_by_fields!(
                input_raw.as_ref(),
                topic: String,
                config_delta: $crate::runtime::oracle::OracleConfigDeltaWire,
                change_count: u32
            )
            .ok_or($crate::LyquidError::LyquorInput)?;
            if !ctx
                .network
                .__internal
                .oracle_dest(payload.topic.as_str())
                .verify_epoch_advance(
                    ctx.lyquid_id,
                    ctx.caller,
                    payload.topic.as_str(),
                    &payload.config_delta,
                    payload.change_count,
                    &cert,
                )
            {
                return Err($crate::LyquidError::InputCert);
            }
            Ok(true)
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __lyquid_define_oracle_epoch_vote_handlers {
    ((oracle $name:ident) $($rest:tt)*) => {
        mod $name {
            use super::*;

            #[$crate::method::instance(group = oracle::single_phase::$name::__epoch)]
            fn validate(
                _ctx: &mut _,
                _params: CallParams,
                _extra: Bytes,
                _target: OracleTarget
            ) -> LyquidResult<bool> {
                // Route exists for epoch voting. Request path short-circuits to
                // `true` for protocol-validated epoch params before user body.
                Ok(true)
            }

            #[$crate::method::network(group = oracle::certified::$name::__epoch)]
            fn __lyquor_oracle_on_epoch_finalize(
                ctx: &mut _,
                target: $crate::runtime::oracle::OracleTarget,
                target_info: $crate::runtime::oracle::OracleEpochInfo,
            ) -> LyquidResult<bool> {
                Ok(ctx
                    .network
                    .__internal
                    .oracle_src_mut(stringify!($name))
                    .finalize_epoch(target, target_info))
            }
        }

        $crate::__lyquid_define_oracle_epoch_vote_handlers!($($rest)*);
    };
    (($($_other:tt)*) $($rest:tt)*) => {
        $crate::__lyquid_define_oracle_epoch_vote_handlers!($($rest)*);
    };
    () => {};
}
