use lyquor_config::validate_domain_name;
use lyquor_primitives::NodeID;
use rustls::DigitallySignedStruct;
use rustls::OtherError;
use rustls::SignatureScheme;
use rustls::client::danger::ServerCertVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, SignatureVerificationAlgorithm, UnixTime};
use rustls::server::danger::ClientCertVerified;
use rustls::server::danger::ClientCertVerifier;
use rustls::{CertificateError, Error};
use std::sync::Arc;
use webpki::{EndEntityCert, KeyUsage};
use x509_parser::extensions::GeneralName;
use x509_parser::public_key::PublicKey;
use x509_parser::signature_algorithm::SignatureAlgorithm;

static SIG_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[webpki::aws_lc_rs::ED25519];

static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[webpki::aws_lc_rs::ED25519],
    mapping: &[(SignatureScheme::ED25519, &[webpki::aws_lc_rs::ED25519])],
};

use thiserror::Error;

/// Errors returned while parsing and validating Lyquor TLS identity certificates.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub enum TLSVerifierError {
    /// Certificate public key is missing or not a 32-byte Ed25519 key.
    #[error("invalid public key")]
    InvalidPublicKey,
    /// Certificate signature algorithm is not Ed25519.
    #[error("invalid signature algorithm")]
    InvalidSignatureAlgorithm,
    /// Certificate encoding or required fields are malformed.
    #[error("invalid format")]
    InvalidFormat,
    /// Common name does not match the expected `NodeID.trust_domain` shape.
    #[error("invalid common name")]
    InvalidCommonName,
    /// Certificate does not carry exactly one `spiffe://` URI SAN.
    #[error("invalid SPIFFE ID")]
    InvalidSpiffeId,
    /// SPIFFE ID does not match the identity the certificate claims to represent.
    #[error("SPIFFE ID does not match certificate identity")]
    SpiffeIdMismatch,
    /// Leaf violates X509-SVID constraints (CA flag or key usage bits).
    #[error("invalid leaf certificate constraints")]
    InvalidLeafConstraints,
}

/// Parsed identity from a Lyquor CA certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedCaCert {
    pub(crate) node_id: NodeID,
    pub(crate) trust_domain: String,
}

fn verify_ca_cert(
    certificate: &CertificateDer<'_>, expected_trust_domain: &str,
) -> Result<VerifiedCaCert, TLSVerifierError> {
    let verified = parse_ca_cert(certificate)?;
    if verified.trust_domain != expected_trust_domain {
        return Err(TLSVerifierError::InvalidCommonName);
    }

    Ok(verified)
}

/// Validate the end-entity certificate as an X509-SVID bound to the issuing node CA.
///
/// Enforces the validator requirements of X509-SVID §5.2 (exactly one URI SAN, `cA=false`,
/// no `keyCertSign`/`cRLSign`) plus the Lyquor-specific binding: the SPIFFE ID must be
/// `spiffe://<trust_domain>/node/<node_label>` for the `NodeID` derived from the CA public key.
/// The binding check is what prevents one node's CA from minting an SVID that claims another
/// node's identity, since Lyquor has no shared per-trust-domain CA bundle.
fn verify_leaf_svid(certificate: &CertificateDer<'_>, ca: &VerifiedCaCert) -> Result<(), TLSVerifierError> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(certificate.as_ref()).map_err(|_| TLSVerifierError::InvalidFormat)?;

    let spiffe_id = single_uri_san(&cert)?;
    if spiffe_id != crate::node_spiffe_id(&ca.node_id, &ca.trust_domain) {
        return Err(TLSVerifierError::SpiffeIdMismatch);
    }

    if cert
        .basic_constraints()
        .map_err(|_| TLSVerifierError::InvalidFormat)?
        .is_some_and(|bc| bc.value.ca)
    {
        return Err(TLSVerifierError::InvalidLeafConstraints);
    }
    let key_usage = cert
        .key_usage()
        .map_err(|_| TLSVerifierError::InvalidFormat)?
        .ok_or(TLSVerifierError::InvalidLeafConstraints)?
        .value;
    // Stricter than X509-SVID §4.3 (which also allows keyEncipherment/keyAgreement): Lyquor
    // leaves are issued with digitalSignature only, so any other bit indicates a foreign or
    // tampered certificate.
    if !key_usage.digital_signature() ||
        key_usage.non_repudiation() ||
        key_usage.key_encipherment() ||
        key_usage.data_encipherment() ||
        key_usage.key_agreement() ||
        key_usage.key_cert_sign() ||
        key_usage.crl_sign() ||
        key_usage.encipher_only() ||
        key_usage.decipher_only()
    {
        return Err(TLSVerifierError::InvalidLeafConstraints);
    }

    Ok(())
}

/// Extract the single `URI` SAN required by the SVID profile (for both leaves and signing certs).
fn single_uri_san<'a>(cert: &x509_parser::certificate::X509Certificate<'a>) -> Result<&'a str, TLSVerifierError> {
    let san = cert
        .subject_alternative_name()
        .map_err(|_| TLSVerifierError::InvalidFormat)?
        .ok_or(TLSVerifierError::InvalidSpiffeId)?;
    let uris: Vec<&str> = san
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::URI(uri) => Some(*uri),
            _ => None,
        })
        .collect();
    if uris.len() != 1 {
        return Err(TLSVerifierError::InvalidSpiffeId);
    }
    Ok(uris[0])
}

/// Parse and validate the node identity encoded in a Lyquor CA certificate.
pub(crate) fn parse_ca_cert(certificate: &CertificateDer<'_>) -> Result<VerifiedCaCert, TLSVerifierError> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(certificate.as_ref()).map_err(|_| TLSVerifierError::InvalidFormat)?;
    let pubkey = cert.public_key();

    let node_id = match pubkey.parsed() {
        Ok(PublicKey::Unknown(public_key_raw)) => {
            NodeID::try_from(public_key_raw).map_err(|_| TLSVerifierError::InvalidPublicKey)?
        }
        _ => {
            return Err(TLSVerifierError::InvalidPublicKey);
        }
    };

    let algorithm: SignatureAlgorithm<'_> =
        SignatureAlgorithm::try_from(&cert.signature_algorithm).map_err(|_| TLSVerifierError::InvalidFormat)?;

    if algorithm != SignatureAlgorithm::ED25519 {
        return Err(TLSVerifierError::InvalidSignatureAlgorithm);
    }

    let cn = cert
        .subject()
        .iter_common_name()
        .map(|cn| cn.as_str().map_err(|_| TLSVerifierError::InvalidFormat))
        .collect::<Vec<_>>();

    if cn.len() != 1 {
        return Err(TLSVerifierError::InvalidFormat);
    }

    let cn = cn[0].as_ref().map_err(|_| TLSVerifierError::InvalidFormat)?;
    let Some((node_label, trust_domain)) = cn.split_once('.') else {
        return Err(TLSVerifierError::InvalidCommonName);
    };
    if node_label != node_id.as_dns_label() {
        return Err(TLSVerifierError::InvalidCommonName);
    }
    if validate_domain_name(trust_domain).is_err() {
        return Err(TLSVerifierError::InvalidCommonName);
    }

    // The signing certificate must also carry the bare trust domain ID in its URI SAN,
    // matching the trust domain encoded in the CN. This rejects old-format or hybrid
    // signing certificates that predate the SVID profile.
    if single_uri_san(&cert)? != crate::trust_domain_id(trust_domain) {
        return Err(TLSVerifierError::SpiffeIdMismatch);
    }

    Ok(VerifiedCaCert {
        node_id,
        trust_domain: trust_domain.to_string(),
    })
}

/// Verify a certificate chain against the Lyquor trust policy.
/// `chain` must be ordered leaf-first and end with the node CA: `[leaf SVID, .., node CA]`.
pub fn verify_cert(
    chain: &[CertificateDer<'_>], expected_trust_domain: &str, now: UnixTime, key_usage: KeyUsage,
) -> Result<(), Error> {
    let (end_entity, intermediates) = chain
        .split_first()
        .ok_or_else(|| Error::InvalidCertificate(CertificateError::BadEncoding))?;

    // Parse the end entity certificate
    let cert =
        EndEntityCert::try_from(end_entity).map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;

    // The chain must contain at least [leaf SVID, node CA]: per X509-SVID §3.2 a signing
    // certificate must never be used for authentication, so a lone self-signed CA presented
    // as the end-entity is rejected.
    let Some((ca_cert, chain_intermediates)) = intermediates.split_last() else {
        return Err(Error::InvalidCertificate(CertificateError::Other(OtherError(
            Arc::new(TLSVerifierError::InvalidFormat),
        ))));
    };

    let ca_identity = verify_ca_cert(ca_cert, expected_trust_domain)
        .map_err(|e| Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(e)))))?;

    let trust_anchor = webpki::anchor_from_trusted_cert(ca_cert)
        .map_err(|e| Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(e)))))?;

    let _ = cert
        .verify_for_usage(
            SIG_ALGS,
            &[trust_anchor],
            chain_intermediates,
            now,
            key_usage,
            None,
            None,
        )
        .map_err(|e| Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(e)))))?;

    // Bind the leaf SVID's SPIFFE ID to the node identity encoded in the trusted CA.
    verify_leaf_svid(end_entity, &ca_identity)
        .map_err(|e| Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(e)))))?;

    Ok(())
}

/// A server certificate verifier that accepts Lyquor certificate chain.
#[derive(Debug)]
pub(crate) struct LyquorServerCertVerifier {
    expected_trust_domain: String,
}

impl LyquorServerCertVerifier {
    /// Create a server-certificate verifier constrained to `expected_trust_domain`.
    pub(crate) fn new(expected_trust_domain: String) -> Self {
        Self { expected_trust_domain }
    }
}

impl ServerCertVerifier for LyquorServerCertVerifier {
    fn verify_server_cert(
        &self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], _server_name: &ServerName<'_>,
        _ocsp_response: &[u8], now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let mut chain = Vec::with_capacity(1 + intermediates.len());
        chain.push(end_entity.clone());
        chain.extend(intermediates.iter().cloned());
        verify_cert(&chain, &self.expected_trust_domain, now, KeyUsage::server_auth())?;

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self, _message: &[u8], _cert: &CertificateDer<'_>, _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        unreachable!() // We're using TLS 1.3
    }

    fn verify_tls13_signature(
        &self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &SUPPORTED_SIG_ALGS)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A client certificate verifier that accepts Lyquor certificate chain.
#[derive(Debug)]
pub(crate) struct LyquorClientCertVerifier {
    expected_trust_domain: String,
}

impl LyquorClientCertVerifier {
    /// Create a client-certificate verifier constrained to `expected_trust_domain`.
    pub(crate) fn new(expected_trust_domain: String) -> Self {
        Self { expected_trust_domain }
    }
}

impl ClientCertVerifier for LyquorClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let mut chain = Vec::with_capacity(1 + intermediates.len());
        chain.push(end_entity.clone());
        chain.extend(intermediates.iter().cloned());
        verify_cert(&chain, &self.expected_trust_domain, now, KeyUsage::client_auth())?;

        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self, _message: &[u8], _cert: &CertificateDer<'_>, _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        unreachable!() // We're using TLS 1.3
    }

    fn verify_tls13_signature(
        &self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &SUPPORTED_SIG_ALGS)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
