#![doc(html_no_source)] // remove it upon open-source

//! TLS identity and rustls configuration for Lyquor nodes.
//!
//! This crate binds a node's Ed25519 identity to certificate generation, certificate parsing, and
//! client/server verifier implementations. Networking, Barstrainer, and node HTTP services consume
//! the resulting rustls configuration so peer and control-plane authentication share the same
//! `NodeID` and network-domain validation rules.
//!
//! Node certificates follow the SPIFFE X509-SVID profile
//! (<https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md>): the network domain is
//! the SPIFFE trust domain, the per-node CA encodes the `NodeID` in its Ed25519 public key and
//! acts as signing certificate only, and the rotatable leaf is an SVID carrying
//! `spiffe://<network_domain>/node/<node_label>` in its URI SAN (see [`node_spiffe_id`]).
//!
//! Unlike standard SPIFFE deployments, the trust domain has no shared CA bundle: every node is
//! its own signing authority, so [`verify_cert`] additionally binds the SPIFFE ID in the leaf to
//! the `NodeID` derived from the issuing CA's public key. Without that binding, any node CA could
//! mint an SVID claiming another node's identity.

use lyquor_primitives::NodeID;
use rustls::client::danger::ServerCertVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls::{ClientConfig, ServerConfig};
use rustls_pki_types::pem::{self, PemObject};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::io;
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;

use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::DecodePrivateKey;

/// Ed25519 signing key used for node identity and oracle signatures.
pub type NodeSigningKey = SigningKey;

/// Bearer token authentication for configured operators.
pub mod auth;

mod verifier;
pub use verifier::verify_cert;
use verifier::{LyquorClientCertVerifier, LyquorServerCertVerifier, parse_ca_cert};
use x509_parser::public_key::PublicKey;

/// Deterministic node CA and leaf certificate generation from a node identity seed.
#[cfg(feature = "generator")]
pub mod generator;

/// Error types specific to TLS configuration
#[derive(Error, Debug)]
pub enum TlsError {
    #[error("IO error: {0}")]
    IoError(#[from] io::Error),

    #[error("certificate error: {0}")]
    CertificateError(String),

    #[error("key error: {0}")]
    KeyError(String),

    #[error("TLS configuration error: {0}")]
    ConfigError(rustls::Error),

    #[error("format error: {0}")]
    FormatError(String),
}

/// TLS configuration for both client and server connections
/// Client authentication is always required
pub struct TlsConfig {
    /// Node ID
    node_id: NodeID,

    /// Certificate in DER format
    pub cert: Vec<CertificateDer<'static>>,

    /// Private key in DER format
    pub key: PrivateKeyDer<'static>,

    /// Certificate verifier
    pub client_cert_verifier: Arc<dyn ClientCertVerifier>,

    /// Server certificate verifier
    pub server_cert_verifier: Arc<dyn ServerCertVerifier>,

    /// Node signing key derived from the TLS private key.
    signing_key: Arc<SigningKey>,
}

impl TlsConfig {
    /// Create a new TLS configuration from DER-encoded certificate and key data
    pub fn new(cert: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Self {
        Self::try_new(cert, key).expect("TlsConfig::new: failed to derive ed25519 signing key")
    }

    /// Create a TLS configuration from PEM-encoded data
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, TlsError> {
        let cert_der = Self::pem_to_der_certs(cert_pem)?;
        let key_der = Self::pem_to_der_key(key_pem)?;

        Self::try_new(cert_der, key_der)
    }

    fn try_new(cert: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Result<Self, TlsError> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let signing_key = Self::derive_signing_key(&key)?;
        let ca_cert = cert
            .last()
            .ok_or_else(|| TlsError::CertificateError("certificate chain is empty".to_string()))?;
        let ca_identity = Self::extract_ca_identity(ca_cert)?;
        Ok(Self {
            node_id: ca_identity.node_id,
            cert,
            key,
            client_cert_verifier: Arc::new(LyquorClientCertVerifier::new(ca_identity.trust_domain.clone())),
            server_cert_verifier: Arc::new(LyquorServerCertVerifier::new(ca_identity.trust_domain)),
            signing_key: Arc::new(signing_key),
        })
    }

    fn derive_signing_key(key: &PrivateKeyDer<'static>) -> Result<SigningKey, TlsError> {
        match SigningKey::from_pkcs8_der(key.secret_der()) {
            Ok(kp) => Ok(kp),
            Err(_) => {
                // In tests and generator-based configs we may reuse non-Ed25519 TLS keys.
                // For those cases, fall back to a deterministic dummy Ed25519 key so tests
                // can still run without requiring Ed25519-compatible fixtures.
                #[cfg(any(test, feature = "test-utils", feature = "generator"))]
                {
                    let seed = [1u8; 32];
                    Ok(SigningKey::from_bytes(&seed))
                }
                #[cfg(not(any(test, feature = "test-utils", feature = "generator")))]
                {
                    Err(TlsError::KeyError("TLS key is not an Ed25519 PKCS#8 key".into()))
                }
            }
        }
    }

    /// Create a TLS configuration from PEM files
    pub fn from_pem_files<P: AsRef<Path>>(cert_path: P, key_path: P) -> Result<Self, TlsError> {
        // Read certificate file
        let cert_pem = std::fs::read(cert_path).map_err(|e| {
            TlsError::IoError(io::Error::new(
                io::ErrorKind::NotFound,
                format!("Failed to read certificate file: {e}"),
            ))
        })?;

        // Read key file
        let key_pem = std::fs::read(key_path).map_err(|e| {
            TlsError::IoError(io::Error::new(
                io::ErrorKind::NotFound,
                format!("Failed to read key file: {e}"),
            ))
        })?;

        Self::from_pem(&cert_pem, &key_pem)
    }

    /// Check the certificate time validity for the provided unix timestamp in i64
    pub fn check_cert_validity_timestamp(cert_pem: &[u8], ts: i64) -> Result<bool, TlsError> {
        let certs = Self::pem_to_der_certs(cert_pem)?;
        let leaf = certs
            .first()
            .ok_or(TlsError::FormatError("No certificates found in PEM data".to_string()))?;
        let (_, x509) = x509_parser::parse_x509_certificate(leaf.as_ref())
            .map_err(|e| TlsError::CertificateError(format!("invalid certificate: {e}")))?;
        let validity = x509.validity();
        let t = x509_parser::time::ASN1Time::from_timestamp(ts).map_err(|e| TlsError::FormatError(e.to_string()))?;

        if validity.is_valid_at(t) {
            return Ok(true);
        }
        Ok(false)
    }

    /// Return leaf certificate expiration timestamp (unix seconds).
    pub fn cert_expiration(cert_pem: &[u8]) -> Result<std::time::SystemTime, TlsError> {
        let certs = Self::pem_to_der_certs(cert_pem)?;
        let leaf = certs
            .first()
            .ok_or(TlsError::FormatError("No certificates found in PEM data".to_string()))?;
        Self::cert_expiration_der(leaf)
    }

    /// Return certificate expiration timestamp (unix seconds) from DER data.
    pub fn cert_expiration_der(cert: &CertificateDer<'_>) -> Result<std::time::SystemTime, TlsError> {
        let (_, x509) = x509_parser::parse_x509_certificate(cert.as_ref())
            .map_err(|e| TlsError::CertificateError(format!("invalid certificate: {e}")))?;
        std::time::SystemTime::UNIX_EPOCH
            .checked_add(std::time::Duration::from_secs(
                x509.validity().not_after.timestamp() as u64
            ))
            .ok_or_else(|| TlsError::CertificateError("certificate expiration time is invalid".into()))
    }

    /// Convert PEM certificate to DER format
    fn pem_to_der_certs(pem_data: &[u8]) -> Result<Vec<CertificateDer<'static>>, TlsError> {
        let certs: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(pem_data).collect();
        match certs {
            Ok(certs) if !certs.is_empty() => Ok(certs),
            Ok(_) => Err(TlsError::FormatError("No certificates found in PEM data".to_string())),
            Err(err) => Err(TlsError::FormatError(format!(
                "Failed to parse PEM certificates: {err}"
            ))),
        }
    }

    /// Convert PEM private key to DER format
    fn pem_to_der_key(pem_data: &[u8]) -> Result<PrivateKeyDer<'static>, TlsError> {
        PrivateKeyDer::from_pem_slice(pem_data).map_err(|err| match err {
            pem::Error::NoItemsFound => TlsError::FormatError("No private keys found in PEM data".to_string()),
            err => TlsError::FormatError(format!("Failed to parse PEM private key: {err}")),
        })
    }

    fn extract_ca_identity(cert: &CertificateDer<'static>) -> Result<verifier::VerifiedCaCert, TlsError> {
        parse_ca_cert(cert).map_err(|err| TlsError::CertificateError(format!("invalid CA certificate: {err}")))
    }

    /// Return the node ID encoded in the CA certificate identity.
    pub fn node_id(&self) -> NodeID {
        self.node_id
    }

    /// Return the Ed25519 signing key associated with this node identity.
    pub fn signing_key(&self) -> Arc<NodeSigningKey> {
        self.signing_key.clone()
    }

    /// Override the oracle signing key while keeping the TLS certificate and key unchanged.
    /// This is primarily used by devnet/test generators to ensure the oracle key matches `NodeID`
    /// even when the TLS keypair is different.
    pub(crate) fn with_signing_key(mut self, signing_key: SigningKey) -> Self {
        self.signing_key = Arc::new(signing_key);
        self
    }

    /// Create a client TLS configuration
    ///
    /// The certificate will be used for both client authentication and
    /// server verification in mutual authentication.
    pub fn client_config(&self) -> Result<Arc<ClientConfig>, TlsError> {
        // Build the client config
        let mut config = ClientConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .cloned()
                .unwrap_or_else(|| rustls::crypto::aws_lc_rs::default_provider().into()),
        )
        .with_safe_default_protocol_versions()
        .map_err(TlsError::ConfigError)?
        .dangerous()
        .with_custom_certificate_verifier(self.server_cert_verifier.clone())
        .with_client_auth_cert(self.cert.clone(), self.key.clone_key())
        .map_err(TlsError::ConfigError)?;
        config.alpn_protocols = vec![b"h2".to_vec()];

        Ok(Arc::new(config))
    }

    /// Create a server TLS configuration with mandatory client authentication
    pub fn server_config(&self) -> Result<Arc<ServerConfig>, TlsError> {
        let mut config = ServerConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .cloned()
                .unwrap_or_else(|| rustls::crypto::aws_lc_rs::default_provider().into()),
        )
        .with_safe_default_protocol_versions()
        .map_err(TlsError::ConfigError)?
        .with_client_cert_verifier(self.client_cert_verifier.clone())
        .with_single_cert(self.cert.clone(), self.key.clone_key())
        .map_err(TlsError::ConfigError)?;

        config.alpn_protocols = vec![b"h2".to_vec()];

        Ok(Arc::new(config))
    }
}

/// Build the SPIFFE trust domain ID for a Lyquor network: `spiffe://<trust_domain>`.
/// The network domain acts as the trust domain.
pub fn trust_domain_id(trust_domain: &str) -> String {
    format!("spiffe://{trust_domain}")
}

/// Build the SPIFFE ID of a node: `spiffe://<trust_domain>/node/<node_label>`.
pub fn node_spiffe_id(node_id: &NodeID, trust_domain: &str) -> String {
    format!("spiffe://{trust_domain}/node/{}", node_id.as_dns_label())
}

/// Extract the node ID from the last certificate in a Lyquor certificate chain.
pub fn get_nodeid_from_cert(certificate: Option<&[CertificateDer<'_>]>) -> Option<NodeID> {
    let certs = certificate?;
    /* Last cert contains nodeid info */
    let cert = certs.last()?;
    parse_ca_cert(cert).ok().map(|ca| ca.node_id)
}

/// Extract the Ed25519 public key bytes from a certificate.
pub fn ed25519_public_key_from_cert(cert: &CertificateDer<'_>) -> Result<[u8; 32], TlsError> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert.as_ref())
        .map_err(|_| TlsError::CertificateError("invalid certificate DER".into()))?;
    let pubkey = cert.public_key();
    match pubkey.parsed() {
        Ok(PublicKey::Unknown(raw)) => {
            if raw.len() != 32 {
                return Err(TlsError::CertificateError(
                    "ed25519 public key length is invalid".into(),
                ));
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(raw);
            Ok(out)
        }
        _ => Err(TlsError::CertificateError("unsupported public key format".into())),
    }
}
