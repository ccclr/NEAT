#![doc(html_no_source)]

//! Client side of the Barstrainer DNS control plane.
//!
//! This crate converts a Lyquor TLS identity into the signed protobuf requests accepted by the
//! Barstrainer server. It owns request construction, authorization-window selection, DNS suffix
//! validation at the client boundary, and the lazy gRPC connector used by node DNS publishing code.
//! The wire schema and signing payload layout are shared through `barstrainer-proto`.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::pkcs8::DecodePrivateKey;
use ed25519_dalek::{Signer, SigningKey};
use lyquor_config::validate_domain_name as validate_dns_suffix;
use lyquor_primitives::NodeID;
use lyquor_tls::TlsConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tonic::transport::Channel;

pub use barstrainer_proto as proto;
pub use barstrainer_proto::build_signing_payload;

const AUTH_NOT_BEFORE_SKEW_SECS: i64 = 5;
const AUTH_WINDOW_SECS: i64 = 60;

/// Errors returned while building signed Barstrainer client requests.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("invalid dns suffix: {0}")]
    InvalidDnsSuffix(String),
    #[error("subdomain contains whitespace")]
    SubdomainWhitespace,
    #[error("subdomain contains empty labels")]
    SubdomainEmptyLabels,
    #[error("TLS key is not a valid Ed25519 PKCS#8 key")]
    InvalidSigningKey,
    #[error("system time before Unix epoch")]
    InvalidSystemTime,
    #[error("failed to encode signed payload: {0}")]
    InvalidPayload(#[from] prost::EncodeError),
}

/// Node identity and signing material used to authorize Barstrainer mutations.
#[derive(Clone)]
pub struct SigningIdentity {
    node_id: NodeID,
    signing_key: SigningKey,
    x5c: Vec<String>,
}

impl SigningIdentity {
    /// Build a signing identity from a Lyquor TLS config.
    pub fn from_tls_config(config: &TlsConfig) -> Result<Self, ClientError> {
        let signing_key =
            SigningKey::from_pkcs8_der(config.key.secret_der()).map_err(|_| ClientError::InvalidSigningKey)?;
        let x5c = config.cert.iter().map(|cert| STANDARD.encode(cert.as_ref())).collect();

        Ok(Self {
            node_id: config.node_id(),
            signing_key,
            x5c,
        })
    }

    /// Build a signing identity from node ID, cert chain, and private key (NNS Block 5).
    pub fn from_parts(
        node_id: NodeID, cert: &[CertificateDer<'static>], key: &PrivateKeyDer<'static>,
    ) -> Result<Self, ClientError> {
        let signing_key = SigningKey::from_pkcs8_der(key.secret_der()).map_err(|_| ClientError::InvalidSigningKey)?;
        let x5c = cert.iter().map(|c| STANDARD.encode(c.as_ref())).collect();

        Ok(Self {
            node_id,
            signing_key,
            x5c,
        })
    }

    /// Return the node ID carried by this signing identity.
    pub fn node_id(&self) -> &NodeID {
        &self.node_id
    }

    /// Build the protobuf authorization header for signed requests.
    pub fn authorization_header(&self) -> proto::AuthorizationHeader {
        proto::AuthorizationHeader {
            alg: "EdDSA".into(),
            curv: "Ed25519".into(),
            kid: self.node_id.to_string(),
            x5c: self.x5c.clone(),
        }
    }

    /// Build and sign an upsert request for `records`.
    pub fn build_upsert_request(
        &self, dns_suffix: &str, records: Vec<proto::Record>,
    ) -> Result<proto::UpsertRecordRequest, ClientError> {
        self.build_request(dns_suffix, "upsert", records)
            .map(|(payload, signature)| proto::UpsertRecordRequest {
                payload: Some(payload),
                signature,
            })
    }

    /// Build and sign a delete request for `records`.
    pub fn build_delete_request(
        &self, dns_suffix: &str, records: Vec<proto::Record>,
    ) -> Result<proto::DeleteRecordRequest, ClientError> {
        self.build_request(dns_suffix, "delete", records)
            .map(|(payload, signature)| proto::DeleteRecordRequest {
                payload: Some(payload),
                signature,
            })
    }

    fn build_request(
        &self, dns_suffix: &str, method: &str, records: Vec<proto::Record>,
    ) -> Result<(proto::SignedPayload, Vec<u8>), ClientError> {
        let now = current_unix_seconds()?;
        let payload = proto::SignedPayload {
            header: Some(self.authorization_header()),
            not_before: now - AUTH_NOT_BEFORE_SKEW_SECS,
            not_after: now + AUTH_WINDOW_SECS,
            dns_suffix: validate_dns_suffix(dns_suffix)
                .map_err(|err| ClientError::InvalidDnsSuffix(err.to_string()))?,
            method: method.to_string(),
            records,
        };
        let payload_bytes = build_signing_payload(&payload)?;
        let signature = self.signing_key.sign(&payload_bytes);
        Ok((payload, signature.to_bytes().to_vec()))
    }
}

/// Create a lazy gRPC client for a Barstrainer endpoint.
pub fn connect(
    addr: impl ToString,
) -> Result<proto::barstrainer_client::BarstrainerClient<Channel>, tonic::transport::Error> {
    Ok(proto::barstrainer_client::BarstrainerClient::new(
        tonic::transport::Endpoint::new(addr.to_string())?.connect_lazy(),
    ))
}

/// Normalize an optional user-supplied subdomain prefix.
pub fn normalize_subdomain(input: Option<&str>) -> Result<Option<String>, ClientError> {
    let Some(raw) = input else { return Ok(None) };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.contains(char::is_whitespace) {
        return Err(ClientError::SubdomainWhitespace);
    }

    let lower = trimmed.to_ascii_lowercase();
    let normalized = lower.trim_matches('.');
    if normalized.is_empty() {
        return Ok(None);
    }
    if normalized.contains("..") {
        return Err(ClientError::SubdomainEmptyLabels);
    }

    Ok(Some(normalized.to_string()))
}

/// Build the fully qualified DNS name controlled by `node_id`.
pub fn fqdn_for_node(node_id: &NodeID, dns_suffix: &str, subdomain: Option<&str>) -> String {
    let node_label = node_id.as_dns_label();
    match subdomain {
        Some(prefix) => format!("{prefix}.{node_label}.{dns_suffix}"),
        None => format!("{node_label}.{dns_suffix}"),
    }
}

fn current_unix_seconds() -> Result<i64, ClientError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ClientError::InvalidSystemTime)?;
    Ok(duration.as_secs() as i64)
}
