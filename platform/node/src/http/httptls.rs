use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::acme::Acme;
use lyquor_api::{
    anyhow,
    log::LogClass,
    subsys::{SpawnResult, TaskGroup},
};
use lyquor_tls::TlsConfig;
use rustls::ServerConfig;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::sync::{RwLock, watch};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

// If cert expires after this in days, then we renew
const TLS_CERT_RENEW_THRESHOLD: Duration = Duration::from_hours(3 * 24);
// Let check expiry once a day
const TLS_RENEW_CHECK_INTERVAL: Duration = Duration::from_hours(24);
// If we don't get our TLS cert, we retry at this 10mins frequency
const TLS_RENEW_RETRY_INTERVAL: Duration = Duration::from_mins(10);

/// Sentinel key for the NodeID-label fallback certificate group in the cert map (NNS Block 5).
const FALLBACK_CERT_KEY: &str = "";

/// Watch receiver that exposes the latest TLS acceptor to the HTTP listener.
///
/// After NNS Block 5, this wraps an SNI-aware acceptor that selects certificates based on the
/// client's requested server name.
pub struct HttpsCertReceiver(watch::Receiver<TlsAcceptor>);

impl HttpsCertReceiver {
    /// Return a clone of the currently active TLS acceptor (SNI-aware in NNS Block 5).
    pub fn acceptor(&self) -> TlsAcceptor {
        self.0.borrow().clone()
    }
}

/// Single certificate group state (one name or the NodeID-label fallback).
///
/// After NNS Block 5, multiple `CertState` instances are managed in a map, one per live node name
/// plus one for the NodeID-label fallback.
#[derive(Clone, Debug)]
struct CertState {
    /// Expiration timestamp of the certificate chain currently in use.
    cert_expiration: SystemTime,
    /// Rustls certified key (cert chain + signing key).
    certified_key: Arc<CertifiedKey>,
}

impl CertState {
    fn need_renewal(&self, threshold: Duration) -> bool {
        self.cert_expiration
            .duration_since(SystemTime::now())
            .map_or(true, |remaining| remaining < threshold)
    }

    fn is_expired(&self) -> bool {
        self.cert_expiration.duration_since(SystemTime::now()).is_err()
    }
}

/// SNI-based certificate resolver for multi-name TLS serving (NNS Block 5).
///
/// Selects certificates based on the client's SNI hostname at TLS handshake time. Falls back to
/// the NodeID-label certificate when SNI is absent or no matching name is found.
#[derive(Debug)]
struct NnsCertResolver {
    certs: Arc<RwLock<std::collections::HashMap<String, CertState>>>,
}

impl NnsCertResolver {
    fn new(certs: Arc<RwLock<std::collections::HashMap<String, CertState>>>) -> Self {
        Self { certs }
    }
}

impl ResolvesServerCert for NnsCertResolver {
    fn resolve(&self, client_hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        // Use try_read() instead of blocking_read() to avoid blocking in async context
        let Ok(certs) = self.certs.try_read() else {
            tracing::warn!("Failed to acquire read lock for TLS certificate resolver");
            return None;
        };

        // Try SNI-based lookup: extract node-label from FQDN
        if let Some(server_name) = client_hello.server_name() {
            let parts: Vec<&str> = server_name.split('.').collect();
            // Expect <lyquid>.<node>.<suffix> or <node>.<suffix> format
            if parts.len() >= 2 {
                let node_label = parts[parts.len() - 2];
                if let Some(state) = certs.get(node_label) {
                    return Some(state.certified_key.clone());
                }
            }
        }

        // Fallback to NodeID-label certificate
        certs.get(FALLBACK_CERT_KEY).map(|state| state.certified_key.clone())
    }
}

/// Inputs required to initialize and renew HTTP TLS certificates (multi-cert after NNS Block 5).
pub struct HttpsTlsConfig {
    acme: Acme,
    domains: Vec<String>,
    fallback_cert: Vec<CertificateDer<'static>>,
    fallback_key: PrivateKeyDer<'static>,
    renewal_threshold: Duration,
    live_names: watch::Receiver<HashSet<String>>,
    dns_suffix: String,
}

impl HttpsTlsConfig {
    /// Configure HTTP TLS renewal with NNS multi-certificate support.
    pub fn new(
        acme: Acme, domains: Vec<String>, fallback_cert: Vec<CertificateDer<'static>>,
        fallback_key: PrivateKeyDer<'static>, live_names: watch::Receiver<HashSet<String>>, dns_suffix: String,
    ) -> Self {
        Self {
            acme,
            domains,
            fallback_cert,
            fallback_key,
            renewal_threshold: TLS_CERT_RENEW_THRESHOLD,
            live_names,
            dns_suffix,
        }
    }

    /// Override the certificate-renewal threshold.
    pub fn with_renewal_threshold(mut self, renewal_threshold: Duration) -> Self {
        self.renewal_threshold = renewal_threshold;
        self
    }

    /// Start HTTP TLS renewal and return the active certificate-state handle and task group.
    pub async fn spawn(self) -> SpawnResult<HttpsTlsRuntime> {
        tracing::info!("preparing multi-certificate HTTP TLS with NNS support");

        // Initialize the NodeID-label fallback certificate group
        let (fallback_cert, retry_initial_bootstrap) = self.init_cert_state().await?;

        let mut cert_map = std::collections::HashMap::new();
        cert_map.insert(FALLBACK_CERT_KEY.to_string(), fallback_cert);

        let certs = Arc::new(RwLock::new(cert_map));
        let resolver = Arc::new(NnsCertResolver::new(certs.clone()));

        // Build initial SNI-aware TLS acceptor
        let acceptor = Self::build_sni_acceptor(resolver.clone())?;
        let (acceptor_tx, acceptor_rx) = watch::channel(acceptor);

        let Self {
            acme,
            domains,
            dns_suffix,
            live_names,
            renewal_threshold,
            fallback_cert,
            fallback_key,
            ..
        } = self;

        let task_group = TaskGroup::default();
        task_group.spawn_cancellable(|shutdown| {
            HttpsCertRenewer {
                acme,
                domains,
                dns_suffix,
                certs,
                live_names,
                acceptor_tx,
                resolver,
                renewal_threshold,
                retry_initial_bootstrap,
                fallback_cert,
                fallback_key,
            }
            .run(shutdown)
        });

        Ok((HttpsTlsRuntime { acceptor_rx }, task_group))
    }

    fn build_sni_acceptor(resolver: Arc<NnsCertResolver>) -> anyhow::Result<TlsAcceptor> {
        let mut config = ServerConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .cloned()
                .unwrap_or_else(|| rustls::crypto::aws_lc_rs::default_provider().into()),
        )
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
        config.alpn_protocols = vec![b"http/1.1".to_vec(), b"h2".to_vec()];
        Ok(TlsAcceptor::from(Arc::new(config)))
    }

    async fn init_cert_state(&self) -> anyhow::Result<(CertState, bool)> {
        let cert_from_disk = Self::load_cert_from_disk(&self.acme.cert_path, &self.acme.key_path)
            .await
            .and_then(|(cert, key)| HttpsCertRenewer::cert_state(cert, key))
            .ok();

        match cert_from_disk {
            Some(state) if !state.need_renewal(self.renewal_threshold) => Ok((state, false)),
            Some(state) => {
                tracing::info!(
                    domains = ?self.domains,
                    "NodeID-label HTTP TLS certificate needs renewal"
                );
                match HttpsCertRenewer::obtain_cert_state(&self.acme, &self.domains).await {
                    Ok(state) => Ok((state, false)),
                    Err(err) if !state.is_expired() => {
                        tracing::warn!(
                            fallback = "existing-certificate",
                            class = %LogClass::NodeExternal,
                            error = ?err,
                            "NodeID-label HTTP TLS renewal failed"
                        );
                        Ok((state, false))
                    }
                    Err(err) => {
                        tracing::warn!(
                            fallback = "node-certificate",
                            class = %LogClass::NodeExternal,
                            error = ?err,
                            "NodeID-label HTTP TLS renewal failed"
                        );
                        Ok((
                            HttpsCertRenewer::cert_state_from_der(&self.fallback_cert, self.fallback_key.clone_key())?,
                            true,
                        ))
                    }
                }
            }
            None => {
                tracing::info!(
                    domains = ?self.domains,
                    "obtaining initial NodeID-label HTTP TLS certificate"
                );
                match HttpsCertRenewer::obtain_cert_state(&self.acme, &self.domains).await {
                    Ok(state) => Ok((state, false)),
                    Err(err) => {
                        tracing::warn!(
                            fallback = "node-certificate",
                            class = %LogClass::NodeExternal,
                            error = ?err,
                            "initial NodeID-label HTTP TLS issuance failed"
                        );
                        Ok((
                            HttpsCertRenewer::cert_state_from_der(&self.fallback_cert, self.fallback_key.clone_key())?,
                            true,
                        ))
                    }
                }
            }
        }
    }

    async fn load_cert_from_disk(cert_path: &Path, key_path: &Path) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
        let cert_pem = tokio::fs::read(cert_path).await?;
        let key_pem = tokio::fs::read(key_path).await?;
        Ok((cert_pem, key_pem))
    }
}

/// Active HTTP TLS certificate state shared with the HTTP server.
#[derive(Clone)]
pub struct HttpsTlsRuntime {
    acceptor_rx: watch::Receiver<TlsAcceptor>,
}

impl HttpsTlsRuntime {
    /// Return a receiver that tracks the latest HTTP TLS acceptor (SNI-aware after NNS Block 5).
    pub fn cert_state_receiver(&self) -> HttpsCertReceiver {
        HttpsCertReceiver(self.acceptor_rx.clone())
    }
}

/// Private renewal worker spawned by [`HttpsTlsConfig`].
struct HttpsCertRenewer {
    /// Acme config
    acme: Acme,
    /// NodeID-label domains served under this http server
    domains: Vec<String>,
    /// DNS suffix for NNS node-name certificate groups
    dns_suffix: String,
    /// Certificate map: FALLBACK_CERT_KEY for NodeID-label, else node name
    certs: Arc<RwLock<std::collections::HashMap<String, CertState>>>,
    /// Live NNS node names from adoption worker (Block 2)
    live_names: watch::Receiver<HashSet<String>>,
    /// Acceptor channel: updated when cert map changes
    acceptor_tx: watch::Sender<TlsAcceptor>,
    /// SNI resolver built from certs map
    resolver: Arc<NnsCertResolver>,
    /// Renewal threshold. If cert expires within this duration, we will try to renew.
    renewal_threshold: Duration,
    /// True when startup had to use the node TLS cert because initial ACME bootstrap failed.
    retry_initial_bootstrap: bool,
    /// Fallback node certificate (owned copy) - reserved for future fallback logic
    #[allow(dead_code)]
    fallback_cert: Vec<CertificateDer<'static>>,
    /// Fallback private key (owned copy) - reserved for future fallback logic
    #[allow(dead_code)]
    fallback_key: PrivateKeyDer<'static>,
}

impl HttpsCertRenewer {
    async fn run(mut self, shutdown: CancellationToken) {
        loop {
            let sleep_duration = if self.retry_initial_bootstrap {
                TLS_RENEW_RETRY_INTERVAL
            } else {
                TLS_RENEW_CHECK_INTERVAL
            };

            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                changed = self.live_names.changed() => {
                    if changed.is_err() {
                        tracing::warn!("NNS adoption worker terminated, stopping TLS renewal");
                        break;
                    }
                    // Live names changed, sync certificate groups
                    self.sync_cert_groups().await;
                }
                _ = tokio::time::sleep(sleep_duration) => {
                    // Periodic renewal check for all groups
                    self.renew_all_groups().await;
                }
            }
        }
    }

    async fn sync_cert_groups(&mut self) {
        let live_names = self.live_names.borrow().clone();
        let mut certs = self.certs.write().await;

        // Add new live names
        for name in &live_names {
            if !certs.contains_key(name) {
                tracing::info!(name = %name, "obtaining certificate for new live NNS node name");
                let domains = vec![
                    format!("{name}.{}", self.dns_suffix),
                    format!("*.{name}.{}", self.dns_suffix),
                ];
                match Self::obtain_cert_state(&self.acme, &domains).await {
                    Ok(state) => {
                        certs.insert(name.clone(), state);
                        tracing::info!(name = %name, "certificate obtained for NNS node name");
                    }
                    Err(err) => {
                        tracing::warn!(
                            name = %name,
                            class = %LogClass::NodeExternal,
                            error = ?err,
                            "failed to obtain certificate for NNS node name"
                        );
                    }
                }
            }
        }

        // Remove names that are no longer live (stop renewal, but don't actively revoke)
        let removed: Vec<String> = certs
            .keys()
            .filter(|k| *k != FALLBACK_CERT_KEY && !live_names.contains(*k))
            .cloned()
            .collect();
        for key in removed {
            certs.remove(&key);
            tracing::info!(name = %key, "removed certificate for no-longer-live NNS node name");
        }

        drop(certs);
        self.rebuild_acceptor();
    }

    async fn renew_all_groups(&mut self) {
        let mut any_renewed = false;

        // Renew fallback certificate if needed
        if self.retry_initial_bootstrap || {
            let certs = self.certs.read().await;
            certs
                .get(FALLBACK_CERT_KEY)
                .is_none_or(|state| state.need_renewal(self.renewal_threshold))
        } {
            match Self::obtain_cert_state(&self.acme, &self.domains).await {
                Ok(state) => {
                    let mut certs = self.certs.write().await;
                    certs.insert(FALLBACK_CERT_KEY.to_string(), state);
                    self.retry_initial_bootstrap = false;
                    any_renewed = true;
                    tracing::info!("NodeID-label certificate renewed");
                }
                Err(err) => {
                    tracing::warn!(
                        class = %LogClass::NodeExternal,
                        error = ?err,
                        "NodeID-label certificate renewal failed"
                    );
                }
            }
        }

        // Renew each live name's certificate independently
        let live_names = self.live_names.borrow().clone();
        for name in live_names {
            let need_renewal = {
                let certs = self.certs.read().await;
                certs
                    .get(&name)
                    .is_none_or(|state| state.need_renewal(self.renewal_threshold))
            };

            if need_renewal {
                let domains = vec![
                    format!("{name}.{}", self.dns_suffix),
                    format!("*.{name}.{}", self.dns_suffix),
                ];
                match Self::obtain_cert_state(&self.acme, &domains).await {
                    Ok(state) => {
                        let mut certs = self.certs.write().await;
                        certs.insert(name.clone(), state);
                        any_renewed = true;
                        tracing::info!(name = %name, "NNS node-name certificate renewed");
                    }
                    Err(err) => {
                        tracing::warn!(
                            name = %name,
                            class = %LogClass::NodeExternal,
                            error = ?err,
                            "NNS node-name certificate renewal failed"
                        );
                    }
                }
            }
        }

        if any_renewed {
            self.rebuild_acceptor();
        }
    }

    fn rebuild_acceptor(&self) {
        match HttpsTlsConfig::build_sni_acceptor(self.resolver.clone()) {
            Ok(acceptor) => {
                self.acceptor_tx.send_replace(acceptor);
            }
            Err(err) => {
                tracing::error!(
                    class = %LogClass::NodeExternal,
                    error = ?err,
                    "failed to rebuild TLS acceptor after cert update"
                );
            }
        }
    }

    async fn obtain_cert_state(acme: &Acme, domains: &[String]) -> anyhow::Result<CertState> {
        let (cert_pem, key_pem) = acme.obtain_cert(domains).await?;
        Self::cert_state(cert_pem, key_pem)
    }

    fn cert_state(cert_pem: Vec<u8>, key_pem: Vec<u8>) -> anyhow::Result<CertState> {
        let certified_key = Self::build_certified_key(&cert_pem, &key_pem)?;
        let cert_expiration = Self::cert_expiration(&cert_pem)?;

        Ok(CertState {
            certified_key: Arc::new(certified_key),
            cert_expiration,
        })
    }

    fn cert_state_from_der(
        cert_chain: &[CertificateDer<'static>], key: PrivateKeyDer<'static>,
    ) -> anyhow::Result<CertState> {
        let certified_key = Self::build_certified_key_from_der(cert_chain, key)?;
        let cert_expiration = cert_chain
            .first()
            .map(TlsConfig::cert_expiration_der)
            .transpose()?
            .ok_or_else(|| anyhow::anyhow!("node TLS certificate chain is empty"))?;

        Ok(CertState {
            certified_key: Arc::new(certified_key),
            cert_expiration,
        })
    }

    fn build_certified_key(cert_pem: &[u8], key_pem: &[u8]) -> anyhow::Result<CertifiedKey> {
        let cert_chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<_, _>>()
            .map_err(|e| anyhow::anyhow!("failed to parse TLS cert pem: {e}"))?;
        let key = PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|e| anyhow::anyhow!("failed to parse TLS private key pem: {e}"))?;

        Self::build_certified_key_from_der(&cert_chain, key)
    }

    fn build_certified_key_from_der(
        cert_chain: &[CertificateDer<'static>], key: PrivateKeyDer<'static>,
    ) -> anyhow::Result<CertifiedKey> {
        if cert_chain.is_empty() {
            anyhow::bail!("failed to build certified key: no cert found");
        }

        // Use rustls to create the signing key from the private key DER
        let signing_key = rustls::crypto::CryptoProvider::get_default()
            .ok_or_else(|| anyhow::anyhow!("no default crypto provider installed"))?
            .key_provider
            .load_private_key(key)
            .map_err(|e| anyhow::anyhow!("failed to build signing key: {e}"))?;

        Ok(CertifiedKey::new(cert_chain.to_vec(), signing_key))
    }

    fn cert_expiration(cert_pem: &[u8]) -> anyhow::Result<std::time::SystemTime> {
        lyquor_tls::TlsConfig::cert_expiration(cert_pem).map_err(|e| anyhow::anyhow!(e.to_string()))
    }
}
