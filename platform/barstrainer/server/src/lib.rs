#![doc(html_no_source)]

//! Server side of the Barstrainer DNS control plane.
//!
//! Barstrainer accepts signed node requests, verifies the certificate-backed Lyquor identity,
//! normalizes DNS names and record values, enforces suffix ownership, and then delegates the
//! mutation to a pluggable DNS backend. The public service layer is intentionally small: gRPC
//! handlers translate protobuf requests into validated service operations, while backend modules
//! implement the storage-specific change semantics.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::SystemTime;

use barstrainer_proto as proto;
use barstrainer_proto::{DeleteRecordRequest, UpsertRecordRequest};
use lyquor_config::validate_domain_name as validate_canonical_dns_suffix;
use tracing::{field, instrument, trace};

/// Authentication and signed-payload verification for node DNS mutations.
pub mod auth;
/// Server configuration loading and validation.
pub mod config;
/// DNS backend traits and concrete provider implementations.
pub mod dns;
/// gRPC service wiring for the Barstrainer API.
pub mod grpc;
/// NNS resolver for name-shaped node labels (issue #1553).
mod nns;
mod validation;

use auth::{AuthVerifier, Method};
use config::Config;
use dns::{DnsBackend, RecordType};
use validation::{
    normalize_cname_target, normalize_fqdn, normalize_record_values, normalize_ttl, validate_fqdn_for_record,
};

/// Service-layer errors mapped to gRPC status codes.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("unauthenticated: {0}")]
    Unauthenticated(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("failed precondition: {0}")]
    FailedPrecondition(String),
    #[error("internal error: {0}")]
    Internal(String),
}

impl ServiceError {
    /// Convert this service error into a tonic status.
    pub fn into_status(self) -> tonic::Status {
        match self {
            Self::InvalidArgument(msg) => tonic::Status::invalid_argument(msg),
            Self::Unauthenticated(msg) => tonic::Status::unauthenticated(msg),
            Self::PermissionDenied(msg) => tonic::Status::permission_denied(msg),
            Self::FailedPrecondition(msg) => tonic::Status::failed_precondition(msg),
            Self::Internal(msg) => tonic::Status::internal(msg),
        }
    }
}

impl From<validation::RequestError> for ServiceError {
    fn from(err: validation::RequestError) -> Self {
        match err {
            validation::RequestError::InvalidArgument(msg) => Self::InvalidArgument(msg),
            validation::RequestError::PermissionDenied(msg) => Self::PermissionDenied(msg),
        }
    }
}

impl From<auth::AuthError> for ServiceError {
    fn from(err: auth::AuthError) -> Self {
        match err {
            auth::AuthError::Missing(msg) |
            auth::AuthError::InvalidSignature(msg) |
            auth::AuthError::InvalidNodeId(msg) => Self::Unauthenticated(msg),
            auth::AuthError::InvalidTimeWindow(msg) => Self::FailedPrecondition(msg),
            auth::AuthError::Internal(msg) => Self::Internal(msg),
        }
    }
}

impl From<dns::DnsError> for ServiceError {
    fn from(err: dns::DnsError) -> Self {
        Self::Internal(err.to_string())
    }
}

/// Barstrainer DNS mutation service core.
pub struct Barstrainer {
    config: Config,
    backend: Arc<dyn DnsBackend>,
    auth: AuthVerifier,
    nns: nns::NnsResolver,
}

impl Barstrainer {
    /// Create a Barstrainer service with default auth verification for the configured trust domain.
    pub fn new(config: Config, backend: Arc<dyn DnsBackend>) -> Self {
        let auth = AuthVerifier::new(&config.trust_domain);
        let nns = nns::NnsResolver::new(
            config.lns_url.clone(),
            config.lns_positive_cache,
            config.lns_negative_cache,
        );
        Self {
            config,
            backend,
            auth,
            nns,
        }
    }

    /// Create a Barstrainer service with an explicit auth verifier.
    pub fn new_with_auth(config: Config, backend: Arc<dyn DnsBackend>, auth: AuthVerifier) -> Self {
        let nns = nns::NnsResolver::new(
            config.lns_url.clone(),
            config.lns_positive_cache,
            config.lns_negative_cache,
        );
        Self {
            config,
            backend,
            auth,
            nns,
        }
    }

    /// Return the active service config.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Verify and apply signed DNS upsert records.
    #[instrument(
        level = "info",
        skip(self, req),
        fields(method = "upsert", node_id = field::Empty, records = field::Empty)
    )]
    pub async fn upsert_record(&self, req: UpsertRecordRequest) -> Result<(), ServiceError> {
        let payload = req
            .payload
            .ok_or_else(|| ServiceError::Unauthenticated("missing payload".into()))?;
        let span = tracing::Span::current();
        span.record("records", field::display(payload.records.len()));
        let signature = req.signature;
        let verified = self.auth.verify(&payload, &signature, SystemTime::now())?;
        span.record("node_id", field::display(&verified.node_id));
        ensure_payload_metadata(&payload, Method::Upsert, &self.config.dns_suffix)?;
        trace!("request payload metadata validated");

        if payload.records.is_empty() {
            return Err(ServiceError::InvalidArgument("records must not be empty".into()));
        }

        let mut parsed = Vec::with_capacity(payload.records.len());
        for record in payload.records {
            let parsed_record = parse_record(record, Method::Upsert, self.config.default_ttl)?;
            trace!(fqdn = %parsed_record.fqdn, record_type = parsed_record.record_type.as_str(), "DNS record parsed");
            parsed.push(parsed_record);
        }

        let aggregated = aggregate_records(Method::Upsert, parsed)?;
        trace!(record_sets = aggregated.len(), "DNS records aggregated");

        for record in aggregated {
            validate_fqdn_for_record(
                &record.fqdn,
                record.record_type,
                &self.config.dns_suffix,
                &verified.node_id,
                &self.nns,
            )
            .await?;

            match record.record_type {
                RecordType::Cname => {
                    if record.values.len() != 1 {
                        return Err(ServiceError::InvalidArgument(
                            "CNAME must contain exactly one value".into(),
                        ));
                    }
                    self.backend
                        .replace_exclusive_address_rrset(&record.fqdn, record.record_type, record.values, record.ttl)
                        .await?;
                }
                RecordType::A | RecordType::Aaaa => {
                    self.backend
                        .replace_exclusive_address_rrset(&record.fqdn, record.record_type, record.values, record.ttl)
                        .await?;
                }
                RecordType::Txt => {
                    if record.values.is_empty() {
                        self.backend.delete_rrset(&record.fqdn, record.record_type).await?;
                    } else {
                        self.backend
                            .upsert_rrset(&record.fqdn, record.record_type, record.values, record.ttl)
                            .await?;
                    }
                }
            }
        }

        Ok(())
    }

    /// Verify and apply signed DNS delete records.
    #[instrument(
        level = "info",
        skip(self, req),
        fields(method = "delete", node_id = field::Empty, records = field::Empty)
    )]
    pub async fn delete_record(&self, req: DeleteRecordRequest) -> Result<(), ServiceError> {
        let payload = req
            .payload
            .ok_or_else(|| ServiceError::Unauthenticated("missing payload".into()))?;
        let span = tracing::Span::current();
        span.record("records", field::display(payload.records.len()));
        let signature = req.signature;
        let verified = self.auth.verify(&payload, &signature, SystemTime::now())?;
        span.record("node_id", field::display(&verified.node_id));
        ensure_payload_metadata(&payload, Method::Delete, &self.config.dns_suffix)?;
        trace!("request payload metadata validated");

        if payload.records.is_empty() {
            return Err(ServiceError::InvalidArgument("records must not be empty".into()));
        }

        let mut parsed = Vec::with_capacity(payload.records.len());
        for record in payload.records {
            let parsed_record = parse_record(record, Method::Delete, self.config.default_ttl)?;
            trace!(fqdn = %parsed_record.fqdn, record_type = parsed_record.record_type.as_str(), "DNS record parsed");
            parsed.push(parsed_record);
        }

        let aggregated = aggregate_records(Method::Delete, parsed)?;
        trace!(record_sets = aggregated.len(), "DNS records aggregated");

        for record in aggregated {
            validate_fqdn_for_record(
                &record.fqdn,
                record.record_type,
                &self.config.dns_suffix,
                &verified.node_id,
                &self.nns,
            )
            .await?;

            match record.record_type {
                RecordType::Cname => {
                    self.backend.delete_rrset(&record.fqdn, record.record_type).await?;
                }
                RecordType::A | RecordType::Aaaa | RecordType::Txt => {
                    if record.delete_all {
                        self.backend.delete_rrset(&record.fqdn, record.record_type).await?;
                    } else {
                        self.backend
                            .delete_rrset_values(&record.fqdn, record.record_type, record.values)
                            .await?;
                    }
                }
            }
        }

        Ok(())
    }
}

fn ensure_payload_metadata(
    payload: &proto::SignedPayload, expected_method: Method, config_dns_suffix: &str,
) -> Result<(), ServiceError> {
    if payload.method.trim().is_empty() {
        return Err(ServiceError::FailedPrecondition("method is required".into()));
    }
    let expected = match expected_method {
        Method::Upsert => "upsert",
        Method::Delete => "delete",
    };
    if !payload.method.eq_ignore_ascii_case(expected) {
        return Err(ServiceError::FailedPrecondition(format!(
            "method mismatch: expected {expected}"
        )));
    }

    let dns_suffix = validate_canonical_dns_suffix(&payload.dns_suffix)
        .map_err(|err| ServiceError::FailedPrecondition(format!("invalid dns_suffix: {err}")))?;
    if dns_suffix != config_dns_suffix {
        return Err(ServiceError::FailedPrecondition(
            "dns_suffix does not match server configuration".into(),
        ));
    }

    Ok(())
}

struct ParsedRecord {
    fqdn: String,
    record_type: RecordType,
    values: Vec<String>,
    ttl: u32,
    ttl_raw: u32,
}

fn parse_record(record: proto::Record, method: Method, default_ttl: u32) -> Result<ParsedRecord, ServiceError> {
    let fqdn = normalize_fqdn(&record.fqdn)?;
    let ttl_raw = record.ttl;
    let ttl = normalize_ttl(ttl_raw, default_ttl);

    let data = record
        .data
        .ok_or_else(|| ServiceError::InvalidArgument("record data is required".into()))?;

    let (record_type, value, is_empty) = match data {
        proto::record::Data::A(value) => {
            let is_empty = value.trim().is_empty();
            (RecordType::A, value, is_empty)
        }
        proto::record::Data::Aaaa(value) => {
            let is_empty = value.trim().is_empty();
            (RecordType::Aaaa, value, is_empty)
        }
        proto::record::Data::Txt(value) => {
            let is_empty = value.trim().is_empty();
            (RecordType::Txt, value, is_empty)
        }
        proto::record::Data::Cname(value) => {
            let is_empty = value.trim().is_empty();
            (RecordType::Cname, value, is_empty)
        }
    };

    if matches!(method, Method::Upsert) && is_empty {
        return Err(ServiceError::InvalidArgument("record value is required".into()));
    }

    let values = if is_empty {
        Vec::new()
    } else if record_type == RecordType::Cname {
        vec![normalize_cname_target(value.trim())?]
    } else {
        normalize_record_values(record_type, vec![value])?
    };

    Ok(ParsedRecord {
        fqdn,
        record_type,
        values,
        ttl,
        ttl_raw,
    })
}

struct AggregatedRecord {
    fqdn: String,
    record_type: RecordType,
    values: Vec<String>,
    ttl: u32,
    ttl_raw: u32,
    delete_all: bool,
}

fn aggregate_records(method: Method, records: Vec<ParsedRecord>) -> Result<Vec<AggregatedRecord>, ServiceError> {
    let mut map: HashMap<(String, RecordType), AggregatedRecord> = HashMap::new();

    for record in records {
        let key = (record.fqdn.clone(), record.record_type);
        let entry = map.entry(key).or_insert_with(|| AggregatedRecord {
            fqdn: record.fqdn.clone(),
            record_type: record.record_type,
            values: Vec::new(),
            ttl: record.ttl,
            ttl_raw: record.ttl_raw,
            delete_all: false,
        });

        match method {
            Method::Upsert => {
                if entry.ttl_raw != record.ttl_raw {
                    return Err(ServiceError::InvalidArgument(
                        "ttl must match for records with same fqdn and type".into(),
                    ));
                }
                if record.values.is_empty() {
                    return Err(ServiceError::InvalidArgument("record value is required".into()));
                }
                if record.record_type == RecordType::Cname {
                    if !entry.values.is_empty() {
                        return Err(ServiceError::InvalidArgument(
                            "CNAME must contain exactly one value".into(),
                        ));
                    }
                    entry.values = record.values;
                } else {
                    entry.values.extend(record.values);
                }
            }
            Method::Delete => {
                if record.record_type == RecordType::Cname || record.values.is_empty() {
                    entry.delete_all = true;
                    entry.values.clear();
                } else if !entry.delete_all {
                    entry.values.extend(record.values);
                }
            }
        }
    }

    let mut out = Vec::with_capacity(map.len());
    for mut entry in map.into_values() {
        if !entry.delete_all && !entry.values.is_empty() {
            let mut set = BTreeSet::new();
            for value in entry.values.drain(..) {
                set.insert(value);
            }
            entry.values = set.into_iter().collect();
        }
        out.push(entry);
    }

    if matches!(method, Method::Upsert) {
        reject_mixed_address_record_types(&out)?;
    }

    Ok(out)
}

fn reject_mixed_address_record_types(records: &[AggregatedRecord]) -> Result<(), ServiceError> {
    let mut fqdn_types = HashMap::new();

    for record in records {
        if !record.record_type.is_exclusive_address_type() {
            continue;
        }

        if let Some(existing_type) = fqdn_types.insert(record.fqdn.clone(), record.record_type) &&
            existing_type != record.record_type
        {
            return Err(ServiceError::InvalidArgument(
                "upsert cannot mix A, AAAA, or CNAME for the same fqdn".into(),
            ));
        }
    }

    Ok(())
}
