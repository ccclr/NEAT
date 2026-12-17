use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use tracing::warn;

use crate::dns::RecordType;
use crate::nns::{NnsResolver, ResolveError, is_name_shaped};
use lyquor_primitives::NodeID;

const ACME_CHALLENGE_PREFIX: &str = "_acme-challenge.";
const MAX_DOMAIN_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

/// Errors returned while normalizing and authorizing record requests.
#[derive(Debug, thiserror::Error)]
pub enum RequestError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
}

/// Normalize and validate a fully qualified DNS name.
pub fn normalize_fqdn(input: &str) -> Result<String, RequestError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(RequestError::InvalidArgument("fqdn is required".into()));
    }

    let lower = trimmed.to_ascii_lowercase();
    let normalized = lower.trim_end_matches('.');
    if normalized.is_empty() {
        return Err(RequestError::InvalidArgument(
            "fqdn is empty after normalization".into(),
        ));
    }
    if normalized.len() > MAX_DOMAIN_LEN {
        return Err(RequestError::InvalidArgument("fqdn exceeds maximum length".into()));
    }

    let labels: Vec<&str> = normalized.split('.').collect();
    validate_labels(&labels)?;

    Ok(normalized.to_string())
}

/// Normalize and validate a CNAME target.
pub fn normalize_cname_target(input: &str) -> Result<String, RequestError> {
    let normalized = normalize_fqdn(input)?;
    Ok(normalized)
}

/// Return `default_ttl` when `ttl` is zero, otherwise return `ttl`.
pub fn normalize_ttl(ttl: u32, default_ttl: u32) -> u32 {
    if ttl == 0 { default_ttl } else { ttl }
}

/// Normalize record values according to record type.
pub fn normalize_record_values(record_type: RecordType, values: Vec<String>) -> Result<Vec<String>, RequestError> {
    match record_type {
        RecordType::A => normalize_ipv4_values(values),
        RecordType::Aaaa => normalize_ipv6_values(values),
        RecordType::Txt => normalize_txt_values(values),
        RecordType::Cname => normalize_cname_values(values),
    }
}

/// Validate that `node_id` is allowed to mutate `fqdn` for `record_type`.
pub async fn validate_fqdn_for_record(
    fqdn: &str, record_type: RecordType, dns_suffix: &str, node_id: &NodeID, nns: &NnsResolver,
) -> Result<(), RequestError> {
    match record_type {
        RecordType::Txt => {
            if !fqdn.starts_with(ACME_CHALLENGE_PREFIX) {
                return Err(RequestError::PermissionDenied(
                    "TXT records must target _acme-challenge names".into(),
                ));
            }
            let base = &fqdn[ACME_CHALLENGE_PREFIX.len()..];
            if base.is_empty() {
                return Err(RequestError::PermissionDenied(
                    "_acme-challenge base name is empty".into(),
                ));
            }
            ensure_allowed_suffix(base, dns_suffix)?;
            ensure_node_owns_fqdn(base, dns_suffix, node_id, nns).await?;
        }
        RecordType::A | RecordType::Aaaa | RecordType::Cname => {
            if fqdn.starts_with(ACME_CHALLENGE_PREFIX) {
                return Err(RequestError::PermissionDenied(
                    "non-TXT records may not target _acme-challenge names".into(),
                ));
            }
            ensure_allowed_suffix(fqdn, dns_suffix)?;
            ensure_node_owns_fqdn(fqdn, dns_suffix, node_id, nns).await?;
        }
    }

    Ok(())
}

fn normalize_ipv4_values(values: Vec<String>) -> Result<Vec<String>, RequestError> {
    let mut set = BTreeSet::new();
    for value in values {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(RequestError::InvalidArgument("A record value is empty".into()));
        }
        let addr = Ipv4Addr::from_str(trimmed)
            .map_err(|_| RequestError::InvalidArgument(format!("invalid IPv4 address: {trimmed}")))?;
        set.insert(addr.to_string());
    }
    Ok(set.into_iter().collect())
}

fn normalize_ipv6_values(values: Vec<String>) -> Result<Vec<String>, RequestError> {
    let mut set = BTreeSet::new();
    for value in values {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(RequestError::InvalidArgument("AAAA record value is empty".into()));
        }
        let addr = Ipv6Addr::from_str(trimmed)
            .map_err(|_| RequestError::InvalidArgument(format!("invalid IPv6 address: {trimmed}")))?;
        set.insert(addr.to_string());
    }
    Ok(set.into_iter().collect())
}

fn normalize_txt_values(values: Vec<String>) -> Result<Vec<String>, RequestError> {
    let mut set = BTreeSet::new();
    for value in values {
        set.insert(value);
    }
    Ok(set.into_iter().collect())
}

fn normalize_cname_values(values: Vec<String>) -> Result<Vec<String>, RequestError> {
    if values.len() > 1 {
        return Err(RequestError::InvalidArgument(
            "CNAME must contain exactly one value".into(),
        ));
    }
    if values.is_empty() {
        return Ok(Vec::new());
    }
    let target = normalize_cname_target(&values[0])?;
    Ok(vec![target])
}

fn validate_labels(labels: &[&str]) -> Result<(), RequestError> {
    for (idx, label) in labels.iter().enumerate() {
        if *label == "*" {
            if idx == 0 && labels.len() > 1 {
                continue;
            }
            return Err(RequestError::InvalidArgument(
                "fqdn wildcard label must appear only at the leftmost label".into(),
            ));
        }
        if label.is_empty() {
            return Err(RequestError::InvalidArgument("fqdn has empty label".into()));
        }
        if label.len() > MAX_LABEL_LEN {
            return Err(RequestError::InvalidArgument(
                "fqdn label exceeds maximum length".into(),
            ));
        }
        if !label
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        {
            return Err(RequestError::InvalidArgument(format!(
                "fqdn label contains invalid character: {label}"
            )));
        }
    }
    Ok(())
}

fn ensure_allowed_suffix(fqdn: &str, dns_suffix: &str) -> Result<(), RequestError> {
    let allowed_suffix = format!(".{dns_suffix}");
    if !fqdn.ends_with(&allowed_suffix) {
        return Err(RequestError::PermissionDenied("fqdn is outside allowed suffix".into()));
    }

    let prefix = fqdn.strip_suffix(&allowed_suffix).unwrap_or("");
    let prefix = prefix.trim_end_matches('.');
    if prefix.is_empty() {
        return Err(RequestError::PermissionDenied(
            "fqdn must include node label within allowed suffix".into(),
        ));
    }

    Ok(())
}

async fn ensure_node_owns_fqdn(
    fqdn: &str, dns_suffix: &str, node_id: &NodeID, nns: &NnsResolver,
) -> Result<(), RequestError> {
    let allowed_suffix = format!(".{dns_suffix}");
    let prefix = fqdn.strip_suffix(&allowed_suffix).unwrap_or("").trim_end_matches('.');
    if prefix.is_empty() {
        return Err(RequestError::PermissionDenied(
            "fqdn must include node label within allowed suffix".into(),
        ));
    }

    // NodeID::as_dns_label is the canonical label used across lyquor-tls.
    let own_label = node_id.as_dns_label();
    let mut labels = prefix.split('.');
    let last = labels.next_back().unwrap_or("");

    if last == own_label {
        // Today's path, byte-identical: no LNS lookup needed or performed.
        return Ok(());
    }

    // issue #1553 (NNS): a name-shaped label resolves through the LNS lyquid's registry and is
    // allowed only when it currently claims this requester's NodeID.
    if is_name_shaped(last) {
        return match nns.resolve_label(last).await {
            Ok(target_label) if target_label == own_label => Ok(()),
            Ok(_) => Err(RequestError::PermissionDenied(
                "node name is claimed by a different node".into(),
            )),
            Err(ResolveError::NotFound) => Err(RequestError::PermissionDenied(
                "node name is not claimed on-chain".into(),
            )),
            Err(ResolveError::NotConfigured) => {
                // No LNS configured: deny name-shaped labels entirely.
                Err(RequestError::PermissionDenied("fqdn is not owned by node".into()))
            }
            Err(ResolveError::Unreachable(reason)) => {
                warn!(%last, %reason, "LNS resolution failed; denying request");
                Err(RequestError::PermissionDenied("node name resolution failed".into()))
            }
        };
    }

    // Label is neither this node's own label nor name-shaped: deny.
    Err(RequestError::PermissionDenied("fqdn is not owned by node".into()))
}
