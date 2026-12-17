use std::time::{SystemTime, UNIX_EPOCH};

use barstrainer_proto::{SignedPayload, build_signing_payload};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rustls_pki_types::{CertificateDer, UnixTime};
use tracing::{debug, instrument, trace};
use webpki::KeyUsage;
use x509_parser::parse_x509_certificate;

use lyquor_primitives::{NodeID, hex};
use lyquor_tls::{ed25519_public_key_from_cert, get_nodeid_from_cert, verify_cert};

const CLOCK_SKEW_SECS: i64 = 10;
const MAX_AUTH_WINDOW_SECS: i64 = 300;
const MAX_X5C_CERTS: usize = 5;

/// Errors returned while verifying a signed Barstrainer payload.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("missing auth: {0}")]
    Missing(String),
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
    #[error("invalid node id: {0}")]
    InvalidNodeId(String),
    #[error("invalid time window: {0}")]
    InvalidTimeWindow(String),
    #[error("internal error: {0}")]
    Internal(String),
}

/// Successfully verified Barstrainer request identity.
#[derive(Debug, Clone)]
pub struct VerifiedAuth {
    pub node_id: NodeID,
}

/// Verifier for Barstrainer signed payloads and TLS-backed node identity.
#[derive(Clone)]
pub struct AuthVerifier {
    expected_trust_domain: String,
    verifier: std::sync::Arc<dyn SignatureVerifier>,
}

impl AuthVerifier {
    /// Create a verifier constrained to the expected Lyquor trust domain.
    pub fn new(trust_domain: &str) -> Self {
        Self {
            expected_trust_domain: trust_domain.to_string(),
            verifier: std::sync::Arc::new(Ed25519Verifier),
        }
    }

    /// Verify payload signature, certificate chain, time window, and node identity.
    #[instrument(
        level = "debug",
        skip(self, payload, signature, now),
        fields(records = payload.records.len())
    )]
    pub fn verify(
        &self, payload: &SignedPayload, signature: &[u8], now: SystemTime,
    ) -> Result<VerifiedAuth, AuthError> {
        let header = payload
            .header
            .as_ref()
            .ok_or_else(|| AuthError::Missing("authorization header is required".into()))?;

        if !header.alg.eq_ignore_ascii_case("EdDSA") {
            debug!(algorithm = %header.alg, "unsupported authentication algorithm");
            return Err(AuthError::InvalidSignature("unsupported alg; expected EdDSA".into()));
        }

        if !header.curv.eq_ignore_ascii_case("Ed25519") {
            debug!(curve = %header.curv, "unsupported authentication curve");
            return Err(AuthError::InvalidSignature("unsupported curv; expected Ed25519".into()));
        }

        let cert_chain = parse_x5c_chain(&header.x5c)?;
        trace!(
            certificates = cert_chain.len(),
            "authentication certificate chain parsed"
        );
        let now_duration = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthError::InvalidTimeWindow("system time before epoch".into()))?;
        let now_unix = UnixTime::since_unix_epoch(now_duration);
        if let Err(err) = verify_cert(
            &cert_chain,
            &self.expected_trust_domain,
            now_unix,
            KeyUsage::client_auth(),
        ) {
            debug!(error = ?err, "authentication certificate chain invalid");
            return Err(AuthError::InvalidSignature(
                "x5c certificate chain verification failed".into(),
            ));
        }
        trace!("authentication certificate chain verified");
        let node_id = get_nodeid_from_cert(Some(&cert_chain)).ok_or_else(|| {
            debug!("authentication certificate lacks node identity");
            AuthError::InvalidSignature("x5c root certificate does not contain a valid NodeID key".into())
        })?;
        let pubkey = ed25519_public_key_from_cert(&cert_chain[0])
            .map_err(|err| {
                debug!(error = ?err, "authentication leaf key invalid");
                AuthError::InvalidSignature(format!("leaf certificate public key invalid: {err}"))
            })?
            .to_vec();
        debug!(
            node_id = %node_id,
            node_public_key = %hex::encode(node_id.0),
            signing_public_key = %hex::encode(&pubkey),
            "authentication keys resolved"
        );

        let now_secs = now_duration.as_secs() as i64;

        if payload.not_before > payload.not_after {
            debug!(
                not_before_secs = payload.not_before,
                not_after_secs = payload.not_after,
                "authentication validity window reversed"
            );
            return Err(AuthError::InvalidTimeWindow("not_before is after not_after".into()));
        }

        if now_secs + CLOCK_SKEW_SECS < payload.not_before {
            debug!(
                now_secs,
                not_before_secs = payload.not_before,
                clock_skew_secs = CLOCK_SKEW_SECS,
                "authentication not yet valid"
            );
            return Err(AuthError::InvalidTimeWindow("authorization not yet valid".into()));
        }
        if now_secs - CLOCK_SKEW_SECS > payload.not_after {
            debug!(
                now_secs,
                not_after_secs = payload.not_after,
                clock_skew_secs = CLOCK_SKEW_SECS,
                "authentication expired"
            );
            return Err(AuthError::InvalidTimeWindow("authorization has expired".into()));
        }

        // Stateless replay mitigation: enforce a short validity window.
        let window = payload.not_after - payload.not_before;
        if window <= 0 || window > MAX_AUTH_WINDOW_SECS {
            debug!(
                window_secs = window,
                max_window_secs = MAX_AUTH_WINDOW_SECS,
                "authentication validity window invalid"
            );
            return Err(AuthError::InvalidTimeWindow(
                "authorization window exceeds maximum allowed duration".into(),
            ));
        }

        let payload_bytes = build_signing_payload(payload).map_err(|err| AuthError::Internal(err.to_string()))?;
        trace!(
            payload_bytes = payload_bytes.len(),
            signature_bytes = signature.len(),
            "verifying authentication signature"
        );
        self.verifier.verify(&pubkey, &payload_bytes, signature)?;
        debug!("request authentication succeeded");

        Ok(VerifiedAuth { node_id })
    }
}

impl Default for AuthVerifier {
    fn default() -> Self {
        Self::new("dev.lyquor.net")
    }
}

#[instrument(level = "debug", skip(x5c), fields(certificates = x5c.len()))]
fn parse_x5c_chain(x5c: &[String]) -> Result<Vec<CertificateDer<'static>>, AuthError> {
    if x5c.is_empty() {
        debug!("authentication certificate chain missing");
        return Err(AuthError::Missing("x5c certificate chain is required".into()));
    }
    if x5c.len() > MAX_X5C_CERTS {
        debug!(
            certificates = x5c.len(),
            max_certificates = MAX_X5C_CERTS,
            "authentication certificate chain too long"
        );
        return Err(AuthError::InvalidSignature("x5c certificate chain too long".into()));
    }

    let mut certs = Vec::with_capacity(x5c.len());
    for (idx, entry) in x5c.iter().enumerate() {
        let der = STANDARD
            .decode(entry.as_bytes())
            .map_err(|_| AuthError::InvalidSignature(format!("x5c[{idx}] is not valid base64")))?;
        if der.is_empty() {
            return Err(AuthError::InvalidSignature(format!("x5c[{idx}] is empty")));
        }
        parse_x509_certificate(&der)
            .map_err(|_| AuthError::InvalidSignature(format!("x5c[{idx}] is not a valid DER certificate")))?;
        certs.push(CertificateDer::from(der));
    }
    Ok(certs)
}

/// Signed mutation method encoded into Barstrainer payloads.
pub enum Method {
    Upsert,
    Delete,
}

trait SignatureVerifier: Send + Sync {
    fn verify(&self, public_key: &[u8], payload: &[u8], signature: &[u8]) -> Result<(), AuthError>;
}

struct Ed25519Verifier;

impl SignatureVerifier for Ed25519Verifier {
    fn verify(&self, public_key: &[u8], payload: &[u8], signature: &[u8]) -> Result<(), AuthError> {
        let sig =
            Signature::from_slice(signature).map_err(|_| AuthError::InvalidSignature("signature format".into()))?;
        let pk_bytes: [u8; 32] = public_key
            .try_into()
            .map_err(|_| AuthError::InvalidSignature("public key length".into()))?;
        let pk =
            VerifyingKey::from_bytes(&pk_bytes).map_err(|_| AuthError::InvalidSignature("public key format".into()))?;
        pk.verify(payload, &sig)
            .map_err(|_| AuthError::InvalidSignature("signature verification failed".into()))
    }
}
