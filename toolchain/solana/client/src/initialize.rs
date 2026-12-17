//! Initialize the existing topic PDA; no alternative trust or bootstrap state machine.
use crate::{
    Signature, SolanaSubmitter,
    interface::{
        instruction::{InitializeOracle, OracleInstruction},
        oracle::validate_config,
        state::ORACLE_DEST_PREFIX,
    },
    submitter::{bytes32, svm},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use lyquor_primitives::{
    SequenceBackendID, encode_object,
    oracle::{OracleConfig, OracleServiceTarget, OracleTarget},
};
use serde_json::json;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use std::time::Duration;

impl SolanaSubmitter {
    pub fn derive_oracle_target(
        program_id: [u8; 32], authority: [u8; 32], genesis_hash: [u8; 32], seq_id: SequenceBackendID, topic: &str,
    ) -> Result<OracleTarget> {
        ensure!(
            !topic.is_empty() && topic.len() <= crate::interface::state::MAX_TOPIC_BYTES && !topic.contains("::"),
            "invalid oracle topic"
        );
        let hash = lyquor_primitives::blake3::hash(topic.as_bytes());
        let (account, _) = Address::find_program_address(
            &[ORACLE_DEST_PREFIX, &authority, seq_id.as_bytes(), hash.as_bytes()],
            &Address::new_from_array(program_id),
        );
        Ok(OracleTarget {
            seq_id,
            target: OracleServiceTarget::SVM {
                genesis_hash,
                program_id,
                oracle_account: account.to_bytes(),
            },
        })
    }
}
impl SolanaSubmitter {
    pub async fn genesis_hash(&self) -> Result<[u8; 32]> {
        let response = self.rpc.request("getGenesisHash", json!([])).await?;
        bytes32(response.as_str().context("invalid genesis response")?)
    }
    /// Authority and rent payer are the injected signer. Existing matching accounts are a no-op.
    pub async fn initialize_oracle(
        &self, topic: &str, target: &OracleTarget, config: &OracleConfig,
    ) -> Result<Option<Signature>> {
        validate_config(config).map_err(|e| anyhow::anyhow!("invalid initial config: {e}"))?;
        let (genesis, program, account) = svm(target)?;
        ensure!(
            Self::derive_oracle_target(program, self.signer.public_key(), genesis, target.seq_id, topic)? == *target,
            "oracle account does not match initialization authority"
        );
        ensure!(self.genesis_hash().await? == genesis, "Solana cluster mismatch");
        let response = self
            .rpc
            .request(
                "getAccountInfo",
                json!([bs58::encode(account).into_string(), {"encoding":"base64","commitment":"finalized"}]),
            )
            .await?;
        let value = response.get("value").context("missing account response value")?;
        if !value.is_null() {
            // A prefunded, empty System account is still initialized through the program's CPI.
            let prefunded = value["owner"] == "11111111111111111111111111111111" &&
                value["executable"] == false &&
                value["data"][1] == "base64" &&
                STANDARD
                    .decode(value["data"][0].as_str().context("invalid account data")?)?
                    .is_empty();
            if !prefunded {
                let state = self
                    .oracle_state(topic, target)
                    .await?
                    .context("oracle account disappeared")?;
                ensure!(
                    state.authority == self.signer.public_key() &&
                        state.initial_config_hash.as_bytes() == config.to_hash().as_bytes(),
                    "existing oracle initialization conflicts with requested trust root"
                );
                return Ok(None);
            }
        }
        let instruction = Instruction {
            program_id: Address::new_from_array(program),
            accounts: vec![
                AccountMeta::new(Address::new_from_array(self.signer.public_key()), true),
                AccountMeta::new(Address::new_from_array(account), false),
                AccountMeta::new_readonly(Address::new_from_array([0; 32]), false),
            ],
            data: encode_object(&OracleInstruction::InitializeOracle(InitializeOracle {
                topic: topic.to_owned(),
                genesis_hash: genesis,
                seq_id: target.seq_id,
                initial_config_hash: config.to_hash().into(),
            })),
        };
        Ok(Some(self.submit_instructions(&[instruction]).await?))
    }
    /// Confirm the exact submitted signature; a timeout must not trigger a blind resubmission.
    pub async fn wait_for_finalized(&self, signature: &Signature, timeout: Duration) -> Result<()> {
        let signature = bs58::encode(signature).into_string();
        tokio::time::timeout(timeout, async {
            loop {
                let response = self
                    .rpc
                    .request(
                        "getSignatureStatuses",
                        json!([[signature], {"searchTransactionHistory":true}]),
                    )
                    .await?;
                let values = response["value"]
                    .as_array()
                    .context("invalid signature status response")?;
                ensure!(values.len() == 1, "invalid signature status count");
                if !values[0].is_null() {
                    ensure!(
                        values[0].get("err") == Some(&serde_json::Value::Null),
                        "Solana transaction {signature} failed: {}",
                        values[0]
                    );
                    if values[0]["confirmationStatus"] == "finalized" {
                        return Ok(());
                    }
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .with_context(|| {
            format!("waiting for finalized transaction {signature} timed out; check signature before retrying")
        })?
    }
}
