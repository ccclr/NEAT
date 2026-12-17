use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use barstrainer_client::SigningIdentity;
use barstrainer_client::proto::barstrainer_client::BarstrainerClient;
use barstrainer_client::proto::{Record, record};
use instant_acme::{
    Account, AccountCredentials, ChallengeType, Identifier, KeyAuthorization, NewAccount, NewOrder, OrderStatus,
    RetryPolicy,
};
use lyquor_api::anyhow::{self, Context as _};
use lyquor_api::log::LogClass;
use lyquor_config::config::AcmeConfig;
use lyquor_primitives::NodeID;
use lyquor_tls::TlsConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::fs::{self, OpenOptions};
use tokio::io::AsyncWriteExt;

const DNS_TXT_RECORD_TTL: u32 = 30;

const FS_PERMISSION_PRIVATE_KEY: u32 = 0o600;
const FS_PERMISSION_CERTS: u32 = 0o644;

/// ACME client configuration and barstrainer-backed DNS-01 solver.
#[derive(Clone)]
pub struct Acme {
    solver: BarstrainerDns01Solver,
    /// ACME directory URL (e.g. LetsEncrypt staging or production).
    directory_url: String,
    /// Path to persist ACME account credentials (create account if missing).
    pub account_credentials_path: std::path::PathBuf,
    /// Path to write the issued certificate chain (PEM).
    pub cert_path: std::path::PathBuf,
    /// Path to write the issued private key (PEM).
    pub key_path: std::path::PathBuf,
    /// Optional path to PEM for ACME directory TLS (e.g. Pebble test root CA).
    pub directory_root_ca_path: Option<std::path::PathBuf>,
}

impl Acme {
    /// Build ACME state paths and DNS challenge signer from node TLS configuration.
    pub fn new(
        ac: AcmeConfig, barstrainer_addr: String, dns_suffix: String, tls_config: &TlsConfig,
    ) -> anyhow::Result<Self> {
        let _signing_identity = SigningIdentity::from_tls_config(tls_config)?;
        let _node_id = tls_config.node_id().as_dns_label();
        Self::new_from_parts(
            ac,
            barstrainer_addr,
            dns_suffix,
            &tls_config.cert,
            &tls_config.key,
            tls_config.node_id(),
        )
    }

    /// Build ACME state paths and DNS challenge signer from node TLS cert/key (NNS Block 5).
    pub fn new_from_parts(
        ac: AcmeConfig, barstrainer_addr: String, dns_suffix: String, tls_cert: &[CertificateDer<'static>],
        tls_key: &PrivateKeyDer<'static>, node_id: NodeID,
    ) -> anyhow::Result<Self> {
        let signing_identity = SigningIdentity::from_parts(node_id, tls_cert, tls_key)?;
        let node_id_label = node_id.as_dns_label();

        let solver = BarstrainerDns01Solver::new(barstrainer_addr, dns_suffix.clone(), signing_identity)?;

        Ok(Self {
            solver,
            directory_url: ac.directory_url,
            account_credentials_path: Self::get_acme_account_path(&ac.storage_path),
            cert_path: Self::get_cert_path(&ac.storage_path, &node_id_label, &dns_suffix),
            key_path: Self::get_key_path(&ac.storage_path, &node_id_label, &dns_suffix),
            directory_root_ca_path: None,
        })
    }

    fn get_cert_path(acme_dir: &Path, node_id: &str, dns_suffix: &str) -> PathBuf {
        acme_dir.join(format!("./{node_id}.{dns_suffix}.pem"))
    }

    fn get_key_path(acme_dir: &Path, node_id: &str, dns_suffix: &str) -> PathBuf {
        acme_dir.join(format!("./{node_id}.{dns_suffix}.key"))
    }

    fn get_acme_account_path(acme_dir: &Path) -> PathBuf {
        acme_dir.join("./acme.json")
    }

    /// Obtain and persist a certificate chain and private key for the requested domains.
    pub async fn obtain_cert(&self, domains: &[String]) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
        obtain_cert_internal(self, domains).await
    }
}

/// DNS-01 challenge solver that presents/cleans TXT records via barstrainer.
/// Barstrainer verifies the signature with the leaf cert's public key, so we sign with the leaf key.
#[derive(Clone)]
struct BarstrainerDns01Solver {
    client: BarstrainerClient<tonic::transport::Channel>,
    dns_suffix: String,

    /// Identity used to sign ACME DNS updates.
    signing_identity: SigningIdentity,
}

impl BarstrainerDns01Solver {
    fn new(endpoint: String, dns_suffix: String, signing_identity: SigningIdentity) -> anyhow::Result<Self> {
        let client = barstrainer_client::connect(endpoint)?;
        Ok(Self {
            client,
            dns_suffix, // comes from the resolved serving domain, already validated by config.
            signing_identity,
        })
    }

    async fn upsert_txt_values(&self, fqdn: &str, values: &[String], ttl: u32) -> anyhow::Result<()> {
        let record = values
            .iter()
            .map(|value| Record {
                fqdn: fqdn.to_string(),
                data: Some(record::Data::Txt(value.clone())),
                ttl,
            })
            .collect::<Vec<_>>();

        let txt_request = self.signing_identity.build_upsert_request(&self.dns_suffix, record)?;

        self.client
            .clone()
            .upsert_record(txt_request)
            .await
            .map_err(|e| anyhow::anyhow!(e.to_string()))
            .map(|_| ())
    }

    async fn delete_txt(&self, fqdn: &str) -> anyhow::Result<()> {
        let delete = vec![Record {
            fqdn: fqdn.to_string(),
            data: Some(record::Data::Txt(String::new())),
            ttl: 0,
        }];

        let txt_delete = self.signing_identity.build_delete_request(&self.dns_suffix, delete)?;

        self.client
            .clone()
            .delete_record(txt_delete)
            .await
            .map_err(|e| anyhow::anyhow!(e.to_string()))
            .map(|_| ())
    }
}

/// Obtain a TLS certificate using ACME DNS-01 and barstrainer.
async fn obtain_cert_internal(config: &Acme, domains: &[String]) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    if domains.is_empty() {
        anyhow::bail!("at least one domain required");
    }
    let solver = &config.solver;

    // Load/Create an ACME account
    let account = load_or_create_account(
        &config.directory_url,
        &config.account_credentials_path,
        config.directory_root_ca_path.as_deref(),
    )
    .await?;

    // Create an order for domains
    let identifiers: Vec<Identifier> = domains.iter().map(|d| Identifier::Dns(d.clone())).collect();
    let new_order = NewOrder::new(&identifiers);
    let mut order = account.new_order(&new_order).await?;

    // Do the DNS-01 challenge
    let mut txt_values_by_fqdn = BTreeMap::<String, BTreeSet<String>>::new();
    let mut touched_fqdns = BTreeSet::<String>::new();
    {
        let mut authorizations = order.authorizations();
        while let Some(auth_result) = authorizations.next().await {
            let mut auth = auth_result.context("ACME authorization")?;
            let authorization_url = auth.url().to_string();
            let identifier = auth.identifier().to_string();
            let status = auth.status;
            let Some(challenge) = auth.challenge(ChallengeType::Dns01) else {
                tracing::warn!(
                    authorization_url = %authorization_url,
                    identifier = %identifier,
                    status = ?status,
                    class = %LogClass::NodeExternal,
                    "ACME authorization lacks a DNS-01 challenge"
                );
                continue;
            };
            let key_auth: KeyAuthorization = challenge.key_authorization();
            let dns_value = key_auth.dns_value();
            let domain = match challenge.identifier().identifier {
                Identifier::Dns(d) => d.as_str(),
                _ => continue,
            };
            txt_values_by_fqdn
                .entry(dns01_challenge_fqdn(domain))
                .or_default()
                .insert(dns_value);
        }
    }

    for (fqdn, values) in &txt_values_by_fqdn {
        let values = values.iter().cloned().collect::<Vec<_>>();
        touched_fqdns.insert(fqdn.clone());
        if let Err(err) = solver
            .upsert_txt_values(fqdn, &values, DNS_TXT_RECORD_TTL)
            .await
            .with_context(|| format!("upsert ACME DNS-01 TXT record for {fqdn}"))
        {
            let touched_fqdns = touched_fqdns.into_iter().collect::<Vec<_>>();
            cleanup_dns_challenge_txt_records(solver, &touched_fqdns).await;
            return Err(err);
        }
    }
    let touched_fqdns = touched_fqdns.into_iter().collect::<Vec<_>>();

    let result = async {
        let mut authorizations = order.authorizations();
        while let Some(auth_result) = authorizations.next().await {
            let mut auth = auth_result.context("ACME authorization")?;
            let Some(mut challenge) = auth.challenge(ChallengeType::Dns01) else {
                continue;
            };
            let identifier = challenge.identifier().to_string();
            let challenge_url = challenge.url.clone();
            challenge
                .set_ready()
                .await
                .with_context(|| format!("ACME set_ready for {identifier} at {challenge_url}"))?;
        }

        let retry = RetryPolicy::default();
        let status = match order.poll_ready(&retry).await {
            Ok(status) => status,
            Err(err) => {
                if order.state().status == OrderStatus::Invalid {
                    let order_url = order.url().to_string();
                    let order_error = order.state().error.clone();
                    tracing::warn!(
                        order_url = %order_url,
                        class = %LogClass::NodeExternal,
                        error = ?order_error,
                        "ACME order became invalid while polling readiness"
                    );
                }
                return Err(err).context("ACME poll_ready");
            }
        };
        if status != OrderStatus::Ready {
            let order_url = order.url().to_string();
            let order_error = order.state().error.clone();
            tracing::warn!(
                order_url = %order_url,
                status = ?status,
                class = %LogClass::NodeExternal,
                error = ?order_error,
                "ACME order did not become ready"
            );
            anyhow::bail!("ACME order not ready: {status:?}");
        }

        let key_pem = order.finalize().await.context("ACME finalize")?;
        let cert_chain = match order.poll_certificate(&retry).await {
            Ok(cert_chain) => cert_chain,
            Err(err) => {
                if order.state().status == OrderStatus::Invalid {
                    let order_url = order.url().to_string();
                    let order_error = order.state().error.clone();
                    tracing::warn!(
                        order_url = %order_url,
                        class = %LogClass::NodeExternal,
                        error = ?order_error,
                        "ACME order became invalid while polling certificate"
                    );
                }
                return Err(err).context("ACME poll_certificate");
            }
        };

        if let Some(parent) = config.cert_path.parent() {
            fs::create_dir_all(parent).await.context("create cert output dir")?;
        }
        fs_write_with_permission(&config.cert_path, cert_chain.clone(), FS_PERMISSION_CERTS)
            .await
            .context("write cert chain")?;
        fs_write_with_permission(&config.key_path, key_pem.clone(), FS_PERMISSION_PRIVATE_KEY)
            .await
            .context("write private key")?;
        tracing::info!(
            certificate_path = %config.cert_path.display(),
            private_key_path = %config.key_path.display(),
            "HTTP certificate obtained through ACME"
        );

        Ok((cert_chain.into(), key_pem.into()))
    }
    .await;

    if !touched_fqdns.is_empty() {
        if let Err(err) = &result {
            tracing::warn!(
                class = %LogClass::NodeExternal,
                error = ?err,
                "ACME certificate issuance failed; cleaning DNS-01 records"
            );
        }
        cleanup_dns_challenge_txt_records(solver, &touched_fqdns).await;
    }
    result
}

async fn cleanup_dns_challenge_txt_records(solver: &BarstrainerDns01Solver, fqdns: &[String]) {
    for fqdn in fqdns {
        if let Err(err) = solver.delete_txt(fqdn).await {
            tracing::warn!(
                fqdn = %fqdn,
                class = %LogClass::NodeExternal,
                error = ?err,
                "failed to delete ACME DNS-01 record"
            );
        }
    }
}

fn dns01_challenge_fqdn(domain: &str) -> String {
    let domain = domain.strip_prefix("*.").unwrap_or(domain);
    format!("_acme-challenge.{domain}")
}

/// Load ACME account credentials from disk or create and persist a new account.
pub async fn load_or_create_account(
    directory_url: &str, credentials_path: &Path, directory_root_ca_path: Option<&Path>,
) -> anyhow::Result<Account> {
    if directory_url.trim().is_empty() {
        anyhow::bail!("ACME directory URL is empty");
    }

    let builder = match directory_root_ca_path {
        Some(p) => Account::builder_with_root(p)
            .map_err(|e| anyhow::anyhow!("ACME account builder (with customized root CA): {e}"))?,
        None => Account::builder().map_err(|e| anyhow::anyhow!("ACME account builder: {e}"))?,
    };

    // See if we have acme.json available
    if credentials_path.exists() {
        let load_existing: Option<Account> = async {
            let data = fs::read(credentials_path)
                .await
                .context("read account credentials")
                .ok()?;
            let credentials_json: serde_json::Value = serde_json::from_slice(&data)
                .context("parse account credentials json")
                .ok()?;

            // Load existing acme.json and see if matches the current directory_url
            let is_same_directory = credentials_json.get("directory").and_then(|v| v.as_str()) == Some(directory_url);
            if is_same_directory {
                let creds: AccountCredentials = serde_json::from_value(credentials_json)
                    .context("parse account credentials")
                    .ok()?;
                let account = builder
                    .from_credentials(creds)
                    .await
                    .map_err(|e| anyhow::anyhow!("ACME account from credentials: {e}"))
                    .ok()?;
                Some(account)
            } else {
                None
            }
        }
        .await;

        // Successfully loaded
        if let Some(account) = load_existing {
            return Ok(account);
        }
    }

    // We might fail when builder trys to load acme.json
    // Reconstruct a new one here
    let builder = match directory_root_ca_path {
        Some(p) => Account::builder_with_root(p)
            .map_err(|e| anyhow::anyhow!("ACME account builder (with customized root CA): {e}"))?,
        None => Account::builder().map_err(|e| anyhow::anyhow!("ACME account builder: {e}"))?,
    };

    let new_account = NewAccount {
        contact: &[],
        terms_of_service_agreed: true,
        only_return_existing: false,
    };
    let (account, creds) = builder
        .create(&new_account, directory_url.to_string(), None)
        .await
        .map_err(|e| anyhow::anyhow!("ACME create account: {e}"))?;
    if let Some(parent) = credentials_path.parent() {
        fs::create_dir_all(parent)
            .await
            .context("create account credentials dir")?;
    }
    fs_write_with_permission(
        credentials_path,
        serde_json::to_string_pretty(&creds)?,
        FS_PERMISSION_PRIVATE_KEY,
    )
    .await
    .context("write account credentials")?;
    Ok(account)
}

/// Write a file, applying the requested mode at creation time on Unix platforms.
pub async fn fs_write_with_permission<P: AsRef<Path>, C: AsRef<[u8]>>(
    path: P, contents: C, mode: u32,
) -> std::io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);

    // Make this portable
    #[cfg(unix)]
    {
        opts.mode(mode);
    }

    let mut file = opts.open(path).await?;
    file.write_all(contents.as_ref()).await?;
    file.flush().await
}
