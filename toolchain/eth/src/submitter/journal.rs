//! Account-scoped outbox on one host. Every writer for the account must use the same local directory.
use super::*;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

struct Record {
    nonce: u64,
    intent: String,
    path: PathBuf,
}

impl Record {
    fn raw(&self) -> anyhow::Result<AlloyBytes> {
        let data = fs::read(&self.path)?;
        anyhow::ensure!(
            data.len() > 32 && alloy_primitives::keccak256(&data[32..]).as_slice() == &data[..32],
            "Corrupt signed transaction at nonce {}",
            self.nonce
        );
        Ok(AlloyBytes::copy_from_slice(&data[32..]))
    }

    fn accepted(&self) -> PathBuf {
        self.path.with_extension("accepted")
    }
}

fn lock_file(path: &Path) -> anyhow::Result<File> {
    Ok(OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path)?)
}

async fn wait_lock(path: &Path) -> anyhow::Result<File> {
    let file = lock_file(path)?;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => tokio::time::sleep(Duration::from_millis(3)).await,
            Err(error) => return Err(error.into()),
        }
    }
}

fn records(dir: &Path) -> anyhow::Result<Vec<Record>> {
    let mut rows = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_none_or(|ext| ext != "signed") {
            continue;
        }
        let (nonce, intent) = path
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(|s| s.split_once('-'))
            .context("Invalid signed outbox filename")?;
        rows.push(Record {
            nonce: nonce.parse()?,
            intent: intent.to_owned(),
            path,
        });
    }
    rows.sort_by_key(|r| r.nonce);
    anyhow::ensure!(
        rows.windows(2).all(|w| w[0].nonce != w[1].nonce),
        "Duplicate nonce in outbox"
    );
    Ok(rows)
}

fn persist(dir: &Path, nonce: u64, intent: &str, raw: &AlloyBytes) -> anyhow::Result<Record> {
    let path = dir.join(format!("{nonce}-{intent}.signed"));
    let staging = dir.join("writing.tmp");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&staging)?;
    file.write_all(alloy_primitives::keccak256(raw).as_slice())?;
    file.write_all(raw)?;
    file.sync_all()?;
    fs::rename(staging, &path)?;
    File::open(dir)?.sync_all()?;
    Ok(Record {
        nonce,
        intent: intent.to_owned(),
        path,
    })
}

pub(super) fn unix_ns() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

pub(super) fn write_timing(dir: &Path, hash: Hash, fields: String) {
    let path = dir.join(format!("{hash}.timing.jsonl"));
    let line = format!("{{\"hash\":\"{hash}\",{fields}}}\n");
    let result = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| file.write_all(line.as_bytes()));
    if let Err(error) = result {
        tracing::warn!(%hash, %error, "Could not record Ethereum submission timing");
    }
}

impl EthSubmitter {
    async fn relay_record(&self, row: &Record) -> Result<Hash, EthSubmitterError> {
        let raw = row.raw()?;
        let hash = alloy_primitives::keccak256(&raw);
        let started = Instant::now();
        for delay in [0, 250, 1000] {
            if delay != 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            let body = EthSendRawTransaction(raw.clone());
            let rpc_started = Instant::now();
            let rpc_start_unix_ns = unix_ns();
            let response = timed_rpc(
                "eth_sendRawTransaction",
                self.client.request::<_, EthSendTransactionResp>(body),
            )
            .await;
            let rpc_elapsed_ns = rpc_started.elapsed().as_nanos();
            let rpc_end_unix_ns = unix_ns();
            if let Some(dir) = row.path.parent() {
                write_timing(
                    dir,
                    hash,
                    format!(
                        r#""event":"send_rpc","nonce":{},"rpc_start_unix_ns":{},"rpc_end_unix_ns":{},"rpc_elapsed_ns":{},"accepted":{}"#,
                        row.nonce,
                        rpc_start_unix_ns,
                        rpc_end_unix_ns,
                        rpc_elapsed_ns,
                        response.as_ref().is_ok_and(|r| r.0 == hash)
                    ),
                );
            }
            if response.as_ref().is_ok_and(|r| r.0 == hash) || self.transaction_known(hash).await.unwrap_or(false) {
                lock_file(&row.accepted())?;
                tracing::info!(nonce = row.nonce, %hash, broadcast_ms = started.elapsed().as_millis() as u64,
                    "Account outbox broadcast accepted");
                return Ok(hash);
            }
        }
        Err(anyhow::anyhow!(
            "Broadcast unresolved for nonce {}, hash {hash}. Signed bytes retained.",
            row.nonce
        )
        .into())
    }

    async fn resume_record(&self, row: &Record) -> Result<Hash, EthSubmitterError> {
        let _lease = wait_lock(&row.path.with_extension("lease")).await?;
        let hash = alloy_primitives::keccak256(row.raw()?);
        if self.transaction_known(hash).await? {
            lock_file(&row.accepted())?;
            return Ok(hash);
        }
        self.relay_record(row).await
    }

    pub(super) async fn latest_nonce(&self, address: Address) -> Result<u64, EthSubmitterError> {
        let count: EthGetTransactionCountResp = timed_rpc(
            "eth_getTransactionCount",
            self.client.request(EthGetTransactionCount {
                address,
                block_number: BlockNumber::Latest,
            }),
        )
        .await?;
        Ok(count.0.try_into().context("Nonce exceeds u64")?)
    }

    pub(super) async fn journal_send<F, Fut>(
        &self, dir: &Path, address: Address, intent: Option<B256>, mut nonce_hint: Option<(u64, u64)>, sign: F,
    ) -> Result<Hash, EthSubmitterError>
    where
        F: FnOnce(u64) -> Fut,
        Fut: Future<Output = Result<AlloyBytes, EthSubmitterError>>,
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .context("Create nonce outbox")?;
        // After restart or mempool eviction, inspect the unmined tail and reuse the original bytes.
        self.journal_ready
            .get_or_try_init(|| async {
                let latest = self.latest_nonce(address).await?;
                for row in records(dir)?.into_iter().filter(|r| r.nonce >= latest) {
                    let lease = lock_file(&row.path.with_extension("lease"))?;
                    match lease.try_lock() {
                        Ok(()) => {
                            let hash = alloy_primitives::keccak256(row.raw()?);
                            if !self.transaction_known(hash).await? {
                                self.relay_record(&row).await?;
                            }
                        }
                        Err(std::fs::TryLockError::WouldBlock) => {}
                        Err(error) => return Err(anyhow::Error::from(error).into()),
                    }
                }
                Ok::<_, EthSubmitterError>(())
            })
            .await?;
        let key = intent.map(|h| h.to_string());
        let start = Instant::now();
        loop {
            let (latest, pending) = match nonce_hint.take() {
                Some(nonces) => nonces,
                None => tokio::try_join!(self.latest_nonce(address), self.pending_nonce(address, None))?,
            };
            let lock = wait_lock(&dir.join("account.lock")).await?;
            let rows = records(dir)?;
            if let Some(row) = rows.iter().find(|r| Some(&r.intent) == key.as_ref()) {
                drop(lock);
                return self.resume_record(row).await;
            }
            let next = match rows.last() {
                Some(row) => pending.max(row.nonce.checked_add(1).context("Nonce exhausted")?),
                None => pending,
            }
            .max(latest);
            // A per-record lease distinguishes a live sender from a cancelled or crashed one.
            let mut repair = None;
            for row in rows.iter().filter(|r| r.nonce >= latest) {
                if row.accepted().try_exists().context("Read outbox acknowledgement")? &&
                    !(next.saturating_sub(latest) >= 100 && row.nonce == pending)
                {
                    continue;
                }
                let lease = lock_file(&row.path.with_extension("lease"))?;
                match lease.try_lock() {
                    Ok(()) => {
                        repair = Some((row, lease));
                        break;
                    }
                    Err(std::fs::TryLockError::WouldBlock) => (),
                    Err(error) => return Err(anyhow::Error::from(error).into()),
                }
            }
            if let Some((row, _lease)) = repair {
                drop(lock);
                let hash = alloy_primitives::keccak256(row.raw()?);
                if self.transaction_known(hash).await? {
                    lock_file(&row.accepted())?;
                } else {
                    self.relay_record(row).await?;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
            if next.saturating_sub(latest) >= 100 {
                drop(lock);
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
            let raw = sign(next).await?;
            let intent = key.as_deref().unwrap_or("anonymous");
            let lease = lock_file(&dir.join(format!("{next}-{intent}.lease")))?;
            lease.try_lock().context("Claim new signed transaction")?;
            let row = persist(dir, next, intent, &raw)?;
            drop(lock);
            tracing::info!(
                nonce = next,
                allocation_ms = start.elapsed().as_millis() as u64,
                "Account outbox signed"
            );
            return self.relay_record(&row).await;
        }
    }

    pub(super) async fn existing_intent(&self, dir: &Path, intent: B256) -> Result<Option<Hash>, EthSubmitterError> {
        match fs::metadata(dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            other => {
                other.context("Read nonce outbox")?;
            }
        }
        for row in records(dir)? {
            if row.intent == intent.to_string() {
                return self.resume_record(&row).await.map(Some);
            }
        }
        Ok(None)
    }
}
