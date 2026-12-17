//! Solana oracle destination transport; independent of Lyquor sequencing.
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use lyquor_primitives::{
    CallParams, encode_object,
    oracle::{OracleCert, OracleEpochInfo, OracleServiceTarget, OracleTarget},
};
use lyquor_solana_interface::{
    crypto::{ed25519_data, ed25519_data_with_signature_refs},
    instruction::OracleInstruction,
    oracle,
    state::{ACCOUNT_VERSION, ORACLE_DEST_DISCRIMINATOR, ORACLE_DEST_SPACE, OracleDest, read_account},
};
use serde_json::{Value, json};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_message::{
    VersionedMessage,
    v1::{Message, TransactionConfig},
};
use solana_transaction::versioned::VersionedTransaction;
use std::sync::Arc;

use crate::{Signature, SolanaRpc, TransactionSigner, interface};

/// Decode the same native envelope used by EthSubmitter, restoring signed call parameters.
pub fn certified_call(mut call: CallParams) -> Result<(OracleCert, CallParams)> {
    let envelope = lyquor_primitives::decode_by_fields!(call.input.as_ref(), cert: OracleCert, input_raw: lyquor_primitives::Bytes)
        .context("invalid certified call envelope")?;
    call.input = envelope.input_raw;
    Ok((envelope.cert, call))
}
pub fn is_svm_call(call: &CallParams) -> bool {
    certified_call(call.clone())
        .is_ok_and(|(cert, _)| matches!(cert.header.target.target, OracleServiceTarget::SVM { .. }))
}
pub(crate) fn bytes32(value: &str) -> Result<[u8; 32]> {
    bs58::decode(value)
        .into_vec()?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid 32-byte base58 value"))
}
pub(crate) fn svm(target: &OracleTarget) -> Result<([u8; 32], [u8; 32], [u8; 32])> {
    match target.target {
        OracleServiceTarget::SVM {
            genesis_hash,
            program_id,
            oracle_account,
        } => Ok((genesis_hash, program_id, oracle_account)),
        _ => anyhow::bail!("expected SVM destination"),
    }
}
#[derive(Clone)]
pub struct SolanaSubmitter {
    pub(crate) rpc: Arc<dyn SolanaRpc>,
    pub(crate) signer: Arc<dyn TransactionSigner>,
    priority_fee: u64,
}
// Loaded-account budgets are charged in 32 KiB pages. Small RPC measurements can
// omit account-loading overhead, so preserve the measured margin and reserve its full page.
fn loaded_account_budget(measured: u64) -> Result<u32> {
    const PAGE: u64 = 32 * 1024;
    let margin = measured
        .checked_mul(110)
        .context("account size overflow")?
        .div_ceil(100);
    let budget = margin
        .max(1)
        .div_ceil(PAGE)
        .checked_mul(PAGE)
        .context("account size overflow")?;
    ensure!(
        budget <= 64 * 1024 * 1024,
        "simulation exceeds loaded account resource limit"
    );
    Ok(u32::try_from(budget)?)
}

impl SolanaSubmitter {
    pub fn new(rpc: Arc<dyn SolanaRpc>, signer: Arc<dyn TransactionSigner>, priority_fee: u64) -> Self {
        Self {
            rpc,
            signer,
            priority_fee,
        }
    }
    pub fn fee_payer(&self) -> [u8; 32] {
        self.signer.public_key()
    }

    pub async fn oracle_state(&self, topic: &str, target: &OracleTarget) -> Result<Option<OracleDest>> {
        ensure!(
            !topic.is_empty() && topic.len() <= interface::state::MAX_TOPIC_BYTES && !topic.contains("::"),
            "invalid oracle topic"
        );
        let (genesis, program, account) = svm(target)?;
        let actual = self.rpc.request("getGenesisHash", json!([])).await?;
        ensure!(
            bytes32(actual.as_str().context("invalid genesis response")?)? == genesis,
            "Solana cluster mismatch"
        );
        let response = self
            .rpc
            .request(
                "getAccountInfo",
                json!([bs58::encode(account).into_string(), {"encoding":"base64", "commitment":"finalized"}]),
            )
            .await?;
        let value = response.get("value").context("missing account response value")?;
        if value.is_null() {
            return Ok(None);
        }
        ensure!(
            bytes32(value["owner"].as_str().context("missing account owner")?)? == program,
            "invalid oracle owner"
        );
        ensure!(
            value["executable"].as_bool() == Some(false),
            "oracle state cannot be executable"
        );
        let data = value["data"].as_array().context("invalid account data")?;
        ensure!(data.len() == 2 && data[1] == "base64", "unexpected account encoding");
        let data = STANDARD.decode(data[0].as_str().context("invalid base64 data")?)?;
        ensure!(data.len() == ORACLE_DEST_SPACE, "invalid oracle account size");
        let state: OracleDest = read_account(ORACLE_DEST_DISCRIMINATOR, &data)
            .map_err(|e| anyhow::anyhow!("invalid oracle account: {e}"))?;
        ensure!(
            state.version == ACCOUNT_VERSION &&
                state.topic == topic &&
                state.genesis_hash == genesis &&
                state.seq_id == target.seq_id,
            "oracle binding mismatch"
        );
        let topic_hash = lyquor_primitives::blake3::hash(topic.as_bytes());
        let (pda, bump) = Address::find_program_address(
            &[
                interface::state::ORACLE_DEST_PREFIX,
                &state.authority,
                state.seq_id.as_bytes(),
                topic_hash.as_bytes(),
            ],
            &Address::new_from_array(program),
        );
        ensure!(pda.to_bytes() == account && bump == state.bump, "invalid oracle PDA");
        ensure!(
            if state.epoch == 0 {
                state.config_hash == [0; 32].into()
            } else {
                state.config.to_hash().as_bytes() == state.config_hash.as_bytes()
            },
            "oracle config digest mismatch"
        );
        ensure!(
            state.nonce_count as usize == state.used_nonce.len() &&
                state.nonce_count <= interface::state::MAX_NONCE_PER_EPOCH,
            "invalid replay state"
        );
        ensure!(
            state.used_nonce.windows(2).all(|p| p[0].as_bytes() < p[1].as_bytes()),
            "invalid nonce ordering"
        );
        if state.epoch != 0 {
            oracle::validate_config(&state.config).map_err(|e| anyhow::anyhow!("invalid oracle config: {e}"))?;
        } else {
            ensure!(
                state.config.threshold == 0 &&
                    state.config.committee.is_empty() &&
                    state.nonce_count == 0 &&
                    state.change_count == 0 &&
                    state.latest_message.is_none(),
                "invalid bootstrap state"
            );
        }
        Ok(Some(state))
    }
    pub async fn fetch_oracle_info(
        &self, topic: &str, target: &OracleTarget, full_config: bool,
    ) -> Result<Option<OracleEpochInfo>> {
        Ok(self
            .oracle_state(topic, target)
            .await?
            .map(|state| state.epoch_info(full_config)))
    }
    /// RPC acceptance returns a signature, not a finalization guarantee. No implicit retry.
    pub async fn submit_certified_call(&self, call: CallParams) -> Result<Signature> {
        let (cert, params) = certified_call(call)?;
        let (_, program, account) = svm(&cert.header.target)?;
        let topic = if oracle::is_epoch_advance_params(&params) {
            interface::instruction::decode::<interface::instruction::EpochAdvance>(&params.input)
                .map_err(|e| anyhow::anyhow!("invalid epoch payload: {e}"))?
                .topic
        } else {
            params
                .group
                .split_once("::")
                .map_or(params.group.as_str(), |(topic, _)| topic)
                .to_owned()
        };
        let mut state = self
            .oracle_state(&topic, &cert.header.target)
            .await?
            .context("oracle account does not exist")?;
        let receiver_data = encode_object(&OracleInstruction::SvmCertifiedCall {
            cert: cert.clone(),
            params: params.clone(),
        });
        let mut precompile = None;
        oracle::verify(&mut state, &program, &account, &cert, &params, |config, message| {
            for i in 0..usize::from(config.threshold) {
                let entry = &config.committee[config
                    .committee
                    .binary_search_by_key(&cert.signers[i], |s| s.id)
                    .unwrap()];
                let key = ed25519_dalek::VerifyingKey::from_bytes(entry.key.as_ref().try_into().unwrap())
                    .map_err(|_| interface::error::OracleError::InvalidCertificate)?;
                let signature = ed25519_dalek::Signature::from_slice(&cert.signatures[i])
                    .map_err(|_| interface::error::OracleError::InvalidCertificate)?;
                key.verify_strict(message, &signature)
                    .map_err(|_| interface::error::OracleError::InvalidCertificate)?;
            }
            // Smaller committees still use the format accepted by existing receivers.
            precompile = Some(if config.threshold <= 8 {
                ed25519_data(&cert, config, message)?
            } else {
                let signatures_start =
                    receiver_data.len() - encode_object(&params).len() - encode_object(&cert.signatures).len();
                // Postcard encodes the signature count and the first 64-byte length in one byte each.
                let offsets = (0..usize::from(config.threshold))
                    .map(|index| (signatures_start + 2 + index * 65) as u16)
                    .collect::<Vec<_>>();
                ed25519_data_with_signature_refs(&cert, config, message, 1, &offsets)?
            });
            Ok(())
        })
        .map_err(|e| anyhow::anyhow!("certificate rejected: {e}"))?;
        let old = precompile.context("missing Ed25519 instruction")?;
        let instructions = vec![
            Instruction {
                program_id: "Ed25519SigVerify111111111111111111111111111".parse()?,
                accounts: vec![],
                data: old,
            },
            Instruction {
                program_id: Address::new_from_array(program),
                accounts: vec![
                    AccountMeta::new(Address::new_from_array(account), false),
                    AccountMeta::new_readonly("Sysvar1nstructions1111111111111111111111111".parse()?, false),
                ],
                data: receiver_data,
            },
        ];
        // Other broadcasts can grow the bounded replay vector after simulation.
        // Reserve the receiver's full-epoch W1 budget rather than pricing the
        // transaction solely against the stale simulated nonce occupancy.
        self.submit_instructions_with_budget(&instructions, 200_000).await
    }

    pub(crate) async fn submit_instructions(&self, instructions: &[Instruction]) -> Result<Signature> {
        self.submit_instructions_with_budget(instructions, 0).await
    }

    async fn submit_instructions_with_budget(
        &self, instructions: &[Instruction], minimum_compute_units: u32,
    ) -> Result<Signature> {
        let block = self
            .rpc
            .request("getLatestBlockhash", json!([{"commitment":"finalized"}]))
            .await?;
        let blockhash: solana_hash::Hash = block["value"]["blockhash"]
            .as_str()
            .context("invalid blockhash response")?
            .parse()?;
        let last_valid_block_height = block["value"]["lastValidBlockHeight"]
            .as_u64()
            .context("missing blockhash expiry height")?;
        let base = TransactionConfig::empty()
            .with_priority_fee(self.priority_fee)
            .with_compute_unit_limit(1_400_000)
            .with_loaded_accounts_data_size_limit(64 * 1024 * 1024);
        let build = |config| -> Result<VersionedTransaction> {
            let message = VersionedMessage::V1(Message::try_compile_with_config(
                &Address::new_from_array(self.signer.public_key()),
                instructions,
                blockhash.clone(),
                config,
            )?);
            Ok(VersionedTransaction {
                signatures: vec![self.signer.sign(&message.serialize())?.into()],
                message,
            })
        };
        let encode = |tx: &VersionedTransaction| -> Result<String> {
            let bytes = wincode::serialize(tx)?;
            ensure!(
                bytes.len() <= 4096,
                "Solana transaction exceeds 4096 bytes ({} bytes)",
                bytes.len()
            );
            Ok(STANDARD.encode(bytes))
        };
        let simulated = self
            .rpc
            .request(
                "simulateTransaction",
                json!([encode(&build(base)?)?, {"encoding":"base64", "commitment":"finalized", "sigVerify":true}]),
            )
            .await?;
        let result = simulated.get("value").context("invalid simulation response")?;
        ensure!(
            result.get("err") == Some(&Value::Null),
            "Solana simulation failed: {result}"
        );
        let units = result["unitsConsumed"].as_u64().context("missing simulation units")?;
        let loaded = result["loadedAccountsDataSize"]
            .as_u64()
            .context("missing simulated loaded account size")?;
        let units = u32::try_from(units.checked_mul(110).context("CU overflow")?.div_ceil(100))?;
        let loaded = loaded_account_budget(loaded)?;
        ensure!(
            units <= 1_400_000 && loaded <= 64 * 1024 * 1024,
            "simulation exceeds resource limits"
        );
        let tx = build(
            base.with_compute_unit_limit(units.max(minimum_compute_units).max(1))
                .with_loaded_accounts_data_size_limit(loaded.max(1)),
        )?;
        let signature: Signature = tx.signatures[0].as_ref().try_into()?;
        let response = self.rpc.request("sendTransaction", json!([encode(&tx)?, {"encoding":"base64", "skipPreflight":false, "preflightCommitment":"finalized", "maxRetries":0}])).await
            .with_context(|| format!("submission outcome unknown; signature {}, last valid block height {last_valid_block_height}", bs58::encode(signature).into_string()))?;
        ensure!(
            bs58::decode(response.as_str().context("invalid send signature")?).into_vec()? == signature,
            "RPC returned unexpected transaction signature"
        );
        Ok(signature)
    }
}

#[path = "initialize.rs"] mod initialize;
