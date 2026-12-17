//! Source authorization, destination epoch advance, and source finalization orchestration.
use crate::Client;
use alloy_sol_types::{SolCall, sol};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use lyquor_eth::{EthSubmitter, Signer};
use lyquor_jsonrpc::types::{
    BlockNumber, EthCall, EthCallResp, EthCallTx, EthGetTransactionReceipt, EthGetTransactionReceiptResp,
};
use lyquor_primitives::{
    Address, B256, NodeID, SequenceBackendID, U256, decode_object,
    oracle::{OracleConfig, OracleServiceTarget, OracleTarget},
};
use lyquor_solana::{Signature, SolanaSubmitter, TransactionSigner};
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};

sol! {
    interface SvmOracleSource {
        function __lyquor_oracle_initialize_svm(string topic, bytes32 genesis_hash, bytes32 program_id, bytes32 oracle_account, bytes32[] committee, uint16 threshold) external;
        function __lyquor_oracle_svm_source_info(string topic, bytes32 genesis_hash, bytes32 program_id, bytes32 oracle_account) external returns (bytes32 seq_id, uint32 epoch, bytes config);
        function __lyquor_oracle_svm_finalized_info(string topic, bytes32 genesis_hash, bytes32 program_id, bytes32 oracle_account) external returns (uint32 epoch, bytes32 config_hash);
        function __lyquor_oracle_finalize_epoch_svm(string topic, bytes32 genesis_hash, bytes32 program_id, bytes32 oracle_account) external returns (bool);
        function __lyquor_oracle_advance_epoch_svm(string topic, bytes32 genesis_hash, bytes32 program_id, bytes32 oracle_account) external returns (bytes);
    }
}
#[derive(Debug, serde::Serialize)]
pub struct BootstrapStatus {
    pub program_id: String,
    pub oracle_account: String,
    pub sequence_backend_id: B256,
    pub target: OracleTarget,
    pub authority: String,
    pub epoch: u32,
    pub source_epoch: u32,
    pub config_hash: B256,
    pub config: OracleConfig,
    pub initialization_signature: Option<String>,
    pub advance_signature: Option<String>,
}
pub struct BootstrapOptions {
    pub topic: String,
    pub program_id: [u8; 32],
    pub genesis_hash: [u8; 32],
    pub committee: Vec<NodeID>,
    pub threshold: u16,
    pub timeout: Duration,
}
struct SourceInfo {
    seq_id: SequenceBackendID,
    epoch: u32,
    config: Option<OracleConfig>,
}
fn fields(target: &OracleTarget) -> Result<(B256, B256, B256)> {
    match target.target {
        OracleServiceTarget::SVM {
            genesis_hash,
            program_id,
            oracle_account,
        } => Ok((genesis_hash.into(), program_id.into(), oracle_account.into())),
        _ => anyhow::bail!("expected SVM target"),
    }
}
async fn call<C: SolCall>(client: &Client, source: Address, call: C) -> Result<C::Return> {
    let response: EthCallResp = client
        .request(EthCall {
            tx: EthCallTx {
                from: None,
                to: Some(source),
                gas: None,
                gas_price: None,
                value: None,
                data: Some(call.abi_encode().into()),
            },
            block_number: BlockNumber::Latest,
        })
        .await?;
    Ok(C::abi_decode_returns(&response.0)?)
}
async fn source_info(client: &Client, source: Address, topic: &str, target: &OracleTarget) -> Result<SourceInfo> {
    let (genesis_hash, program_id, oracle_account) = fields(target)?;
    let info = call(
        client,
        source,
        SvmOracleSource::__lyquor_oracle_svm_source_infoCall {
            topic: topic.into(),
            genesis_hash,
            program_id,
            oracle_account,
        },
    )
    .await?;
    Ok(SourceInfo {
        seq_id: info.seq_id.0.into(),
        epoch: info.epoch,
        config: if info.config.is_empty() {
            None
        } else {
            Some(decode_object(&info.config).context("invalid source staging config")?)
        },
    })
}
async fn poll<T, F, Fut>(timeout: Duration, mut operation: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Option<T>>>,
{
    tokio::time::timeout(timeout, async {
        loop {
            if let Some(value) = operation().await? {
                return Ok(value);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .context("oracle bootstrap timed out; inspect source and finalized destination state before retrying")?
}
fn validate_committee(config: &OracleConfig, committee: &[NodeID], threshold: u16) -> Result<()> {
    lyquor_solana::interface::oracle::validate_config(config)
        .map_err(|e| anyhow::anyhow!("unsupported Solana committee: {e}"))?;
    let mut keys = config.committee.iter().map(|s| s.key.to_vec()).collect::<Vec<_>>();
    keys.sort();
    let mut expected = committee.iter().map(|n| n.0.to_vec()).collect::<Vec<_>>();
    expected.sort();
    ensure!(
        config.threshold == threshold && keys == expected,
        "source staging committee conflicts with requested bootstrap"
    );
    Ok(())
}
/// Authorize staging, advance the destination, and certify source finalization.
pub async fn bootstrap<S: Signer + Clone + Send + Sync + 'static>(
    client: &Client, signer: &S, source: Address, solana: &SolanaSubmitter, options: &BootstrapOptions,
) -> Result<BootstrapStatus> {
    ensure!(
        !options.committee.is_empty() &&
            options.committee.len() <= lyquor_solana::interface::state::MAX_COMMITTEE &&
            options.threshold > 0 &&
            usize::from(options.threshold) <= options.committee.len(),
        "invalid Solana committee size or threshold"
    );
    let mut nodes = options.committee.clone();
    nodes.sort();
    nodes.dedup();
    ensure!(nodes.len() == options.committee.len(), "duplicate committee node");
    ensure!(
        solana.genesis_hash().await? == options.genesis_hash,
        "Solana cluster mismatch"
    );
    let probe = OracleTarget {
        seq_id: [0; 32].into(),
        target: OracleServiceTarget::SVM {
            genesis_hash: options.genesis_hash,
            program_id: options.program_id,
            oracle_account: [0; 32],
        },
    };
    let seq_id = source_info(client, source, &options.topic, &probe).await?.seq_id;
    let target = SolanaSubmitter::derive_oracle_target(
        options.program_id,
        solana.fee_payer(),
        options.genesis_hash,
        seq_id,
        &options.topic,
    )?;
    let info = source_info(client, source, &options.topic, &target).await?;
    ensure!(info.seq_id == seq_id, "source namespace changed during bootstrap");
    ensure!(info.epoch <= 1, "source has advanced beyond bootstrap; inspect status");
    if info.config.is_none() {
        let (genesis_hash, program_id, oracle_account) = fields(&target)?;
        let hash = EthSubmitter::new(client.clone(), Arc::new(signer.clone()))
            .submit_contract_call(
                source,
                SvmOracleSource::__lyquor_oracle_initialize_svmCall {
                    topic: options.topic.clone(),
                    genesis_hash,
                    program_id,
                    oracle_account,
                    committee: options.committee.iter().map(|n| n.0.into()).collect(),
                    threshold: options.threshold,
                }
                .abi_encode()
                .into(),
            )
            .await?;
        eprintln!("source authorization transaction: {hash}");
        poll(options.timeout, || async {
            let receipt: EthGetTransactionReceiptResp = client.request(EthGetTransactionReceipt(hash)).await?;
            if let Some(receipt) = receipt {
                ensure!(
                    receipt.status == U256::from(1u8),
                    "source authorization transaction reverted: {hash}"
                );
                Ok(Some(()))
            } else {
                Ok(None)
            }
        })
        .await?;
    }
    let config = poll(options.timeout, || async {
        let info = source_info(client, source, &options.topic, &target).await?;
        ensure!(
            info.seq_id == seq_id && info.epoch <= 1,
            "source state changed during authorization"
        );
        if let Some(config) = info.config {
            validate_committee(&config, &options.committee, options.threshold)?;
            Ok(Some(config))
        } else {
            Ok(None)
        }
    })
    .await?;
    let initialized = solana.initialize_oracle(&options.topic, &target, &config).await?;
    if let Some(signature) = initialized {
        eprintln!(
            "Solana initialization transaction: {}",
            bs58::encode(signature).into_string()
        );
        solana.wait_for_finalized(&signature, options.timeout).await?;
    }
    let state = solana
        .oracle_state(&options.topic, &target)
        .await?
        .context("initialized oracle is not finalized")?;
    ensure!(
        state.epoch <= 1,
        "destination has advanced beyond bootstrap; inspect status"
    );
    let mut advance_signature = None;
    if state.epoch == 0 {
        let (genesis_hash, program_id, oracle_account) = fields(&target)?;
        let submitted = call(
            client,
            source,
            SvmOracleSource::__lyquor_oracle_advance_epoch_svmCall {
                topic: options.topic.clone(),
                genesis_hash,
                program_id,
                oracle_account,
            },
        )
        .await?;
        let signature: Signature = submitted
            .as_ref()
            .try_into()
            .context("source did not return a 64-byte Solana transaction signature; check committee availability")?;
        eprintln!(
            "Solana epoch advance transaction: {}",
            bs58::encode(signature).into_string()
        );
        solana.wait_for_finalized(&signature, options.timeout).await?;
        advance_signature = Some(bs58::encode(signature).into_string());
    }
    let state = poll(options.timeout, || async {
        let state = solana
            .oracle_state(&options.topic, &target)
            .await?
            .context("oracle account disappeared")?;
        if state.epoch == 0 {
            return Ok(None);
        }
        ensure!(
            state.epoch == 1 && state.config == config && state.config_hash.as_bytes() == config.to_hash().as_bytes(),
            "destination epoch/config conflicts with bootstrap"
        );
        Ok(Some(state))
    })
    .await?;
    let source_epoch = finalize(client, source, solana, &options.topic, &target, options.timeout).await?;
    let (_, _, oracle_account) = fields(&target)?;
    Ok(BootstrapStatus {
        program_id: bs58::encode(options.program_id).into_string(),
        oracle_account: bs58::encode(oracle_account).into_string(),
        sequence_backend_id: B256::from_slice(target.seq_id.as_bytes()),
        target,
        authority: bs58::encode(solana.fee_payer()).into_string(),
        epoch: state.epoch,
        source_epoch,
        config_hash: B256::from_slice(state.config_hash.as_bytes()),
        config,
        initialization_signature: initialized.map(|s| bs58::encode(s).into_string()),
        advance_signature,
    })
}

/// Query the finalized destination, submit a source-certified finalize call, then observe source commit.
/// A successful instance call only means submitted; source state is the completion condition.
pub async fn finalize(
    client: &Client, source: Address, solana: &SolanaSubmitter, topic: &str, target: &OracleTarget, timeout: Duration,
) -> Result<u32> {
    let destination = solana
        .oracle_state(topic, target)
        .await?
        .context("oracle account not found")?;
    ensure!(destination.epoch > 0, "destination has not advanced yet");
    let info = source_info(client, source, topic, target).await?;
    ensure!(info.seq_id == target.seq_id, "source namespace mismatch");
    ensure!(info.epoch <= destination.epoch, "source epoch exceeds destination");
    let (genesis_hash, program_id, oracle_account) = fields(target)?;
    if info.epoch == destination.epoch {
        let active = call(
            client,
            source,
            SvmOracleSource::__lyquor_oracle_svm_finalized_infoCall {
                topic: topic.into(),
                genesis_hash,
                program_id,
                oracle_account,
            },
        )
        .await?;
        ensure!(
            active.epoch == destination.epoch && active.config_hash.as_slice() == destination.config_hash.as_bytes(),
            "source active configuration conflicts with destination"
        );
        return Ok(active.epoch);
    }
    ensure!(
        info.epoch.checked_add(1) == Some(destination.epoch),
        "destination must be one epoch ahead"
    );
    ensure!(
        call(
            client,
            source,
            SvmOracleSource::__lyquor_oracle_finalize_epoch_svmCall {
                topic: topic.into(),
                genesis_hash,
                program_id,
                oracle_account,
            }
        )
        .await?,
        "source did not submit finalization; inspect destination configuration and committee availability"
    );
    poll(timeout, || async {
        let info = source_info(client, source, topic, target).await?;
        ensure!(
            info.seq_id == target.seq_id,
            "source namespace changed during finalization"
        );
        ensure!(
            info.epoch <= destination.epoch,
            "source advanced beyond expected finalization"
        );
        if info.epoch != destination.epoch {
            return Ok(None);
        }
        let active = call(
            client,
            source,
            SvmOracleSource::__lyquor_oracle_svm_finalized_infoCall {
                topic: topic.into(),
                genesis_hash,
                program_id,
                oracle_account,
            },
        )
        .await?;
        ensure!(
            active.epoch == destination.epoch && active.config_hash.as_slice() == destination.config_hash.as_bytes(),
            "source finalized configuration conflicts with destination"
        );
        Ok(Some(active.epoch))
    })
    .await
}

/// Wallet-owned helper: stdin receives one base64 message, stdout returns one base58 Ed25519 signature.
/// The helper retains keys; Shaker never loads or persists a Solana private key.
pub struct CommandSigner {
    pub public_key: [u8; 32],
    pub executable: PathBuf,
}
impl TransactionSigner for CommandSigner {
    fn public_key(&self) -> [u8; 32] {
        self.public_key
    }
    fn sign(&self, message: &[u8]) -> Result<Signature> {
        let mut child = Command::new(&self.executable)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .context("failed to start wallet signer helper")?;
        writeln!(
            child.stdin.take().context("signer stdin unavailable")?,
            "{}",
            STANDARD.encode(message)
        )?;
        let output = child.wait_with_output()?;
        ensure!(output.status.success(), "wallet signer helper failed");
        let signature: Signature = bs58::decode(std::str::from_utf8(&output.stdout)?.trim())
            .into_vec()?
            .try_into()
            .map_err(|_| anyhow::anyhow!("signer returned invalid signature length"))?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&self.public_key)?;
        key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&signature))
            .context("wallet helper signature does not match authority/message")?;
        Ok(signature)
    }
}
pub fn parse_pubkey(value: &str) -> Result<[u8; 32]> {
    bs58::decode(value)
        .into_vec()?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected 32-byte base58 public key/hash"))
}
/// Invoke the installed official CLI, retaining its configured wallet and deployment authority.
pub fn deploy(program: &Path, rpc: &str, program_signer: Option<&str>) -> Result<()> {
    ensure!(program.is_file(), "SBF artifact does not exist");
    let mut command = Command::new("solana");
    command
        .env("NO_DNA", "1")
        .args(["--url", rpc, "--output", "json", "program", "deploy"])
        .arg(program);
    if let Some(signer) = program_signer {
        command.args(["--program-id", signer]);
    }
    ensure!(
        command.status().context("failed to launch Solana CLI")?.success(),
        "Solana program deployment failed"
    );
    Ok(())
}

/// CLI construction kept beside its orchestration so argument behavior is testable.
pub fn command() -> clap::Command {
    use clap::{Arg, Command};
    let arg = |name: &'static str| Arg::new(name).long(name).required(true).num_args(1);
    let destination = |name: &'static str| {
        Command::new(name).args([
            arg("rpc"),
            arg("genesis-hash"),
            arg("program-id"),
            arg("authority"),
            arg("topic"),
        ])
    };
    Command::new("solana-oracle")
        .about("Deploy, initialize, bootstrap, finalize or inspect a Solana oracle destination.")
        .subcommand_required(true)
        .subcommand(Command::new("deploy").args([
            arg("rpc"),
            arg("program"),
            Arg::new("program-id").long("program-id").num_args(1),
        ]))
        .subcommand(destination("initialize").args([arg("seq-id"), arg("config"), arg("signer-command")]))
        .subcommand(destination("status").arg(arg("seq-id")))
        .subcommand(destination("finalize").args([arg("seq-id"), arg("endpoint"), arg("source-contract")]))
        .subcommand(destination("bootstrap").args([
            arg("endpoint"),
            arg("source-contract"),
            arg("committee"),
            arg("threshold"),
            arg("signer-command"),
            Arg::new("private-key").long("private-key").num_args(1),
        ]))
}
/// Run only the requested operation. Public-cluster execution is always an operator action.
pub async fn run(matches: &clap::ArgMatches) -> Result<()> {
    let (action, args) = matches.subcommand().context("missing solana-oracle action")?;
    let get = |name: &str| {
        args.get_one::<String>(name)
            .map(String::as_str)
            .with_context(|| format!("missing --{name}"))
    };
    if action == "deploy" {
        return deploy(
            Path::new(get("program")?),
            get("rpc")?,
            args.get_one::<String>("program-id").map(String::as_str),
        );
    }
    let topic = get("topic")?;
    let program = parse_pubkey(get("program-id")?)?;
    let genesis = parse_pubkey(get("genesis-hash")?)?;
    let authority = parse_pubkey(get("authority")?)?;
    let signer_command = if action == "status" || action == "finalize" {
        PathBuf::new()
    } else {
        PathBuf::from(get("signer-command")?)
    };
    let solana = SolanaSubmitter::new(
        Arc::new(lyquor_solana::HttpRpc::new(get("rpc")?)?),
        Arc::new(CommandSigner {
            public_key: authority,
            executable: signer_command,
        }),
        0,
    );
    let timeout = Duration::from_secs(60);
    if action == "bootstrap" {
        let committee = get("committee")?
            .split(',')
            .map(|id| {
                id.parse::<NodeID>()
                    .map_err(|e| anyhow::anyhow!("invalid committee node: {e:?}"))
            })
            .collect::<Result<Vec<_>>>()?;
        let options = BootstrapOptions {
            topic: topic.into(),
            program_id: program,
            genesis_hash: genesis,
            committee,
            threshold: get("threshold")?.parse()?,
            timeout,
        };
        let client = lyquor_jsonrpc::client::ClientConfig::builder()
            .url(get("endpoint")?.parse()?)
            .build()
            .into_client(tokio_util::sync::CancellationToken::new());
        let signer = match args.get_one::<String>("private-key") {
            Some(key) => lyquor_eth::signer_from_hex(key)?,
            None => crate::devnet_signer()?,
        };
        let status = bootstrap(&client, &signer, get("source-contract")?.parse()?, &solana, &options).await?;
        println!("{}", serde_json::to_string_pretty(&status)?);
    } else {
        let seq_id = get("seq-id")?.parse::<B256>()?.0.into();
        let target = SolanaSubmitter::derive_oracle_target(program, authority, genesis, seq_id, topic)?;
        if action == "finalize" {
            let client = lyquor_jsonrpc::client::ClientConfig::builder()
                .url(get("endpoint")?.parse()?)
                .build()
                .into_client(tokio_util::sync::CancellationToken::new());
            let epoch = finalize(
                &client,
                get("source-contract")?.parse()?,
                &solana,
                topic,
                &target,
                timeout,
            )
            .await?;
            println!("{}", serde_json::json!({"target":target,"source_epoch":epoch}));
            return Ok(());
        }
        if action == "initialize" {
            let config: OracleConfig = serde_json::from_slice(&std::fs::read(get("config")?)?)?;
            if let Some(signature) = solana.initialize_oracle(topic, &target, &config).await? {
                eprintln!(
                    "Solana initialization transaction: {}",
                    bs58::encode(signature).into_string()
                );
                solana.wait_for_finalized(&signature, timeout).await?;
            }
        }
        let state = solana.oracle_state(topic, &target).await?;
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({"target":target,"state":state}))?
        );
    }
    Ok(())
}
