//! LNS-backed resolution of name-shaped node labels (issue #1553's barstrainer read side).
//!
//! Barstrainer authorizes DNS/ACME mutations by requiring the label left of the configured
//! suffix to be the requester's own NodeID label (`validation::ensure_node_owns_fqdn`). This
//! module adds the second recognized shape: a short human-readable name claimed through the LNS
//! lyquid's `node_names` registry (`ldk/lns/src/contract.rs`). Resolution is a plain HTTPS GET
//! against the LNS lyquid's own HTTP export (`GET {lns_url}/node/{name}`) — no JSON-RPC, no new
//! node API surface — with a short-TTL in-memory cache to bound query volume, since Barstrainer
//! itself stays stateless across requests otherwise.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tracing::warn;

/// Upper bound on how long a single LNS resolution HTTP call may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Charset/length rule for node names: `[a-z0-9-]{3,32}`, no leading/trailing `-`. Mirrors
/// `ldk/lns::contract::validate_name`'s charset check; the reserved-word list is deliberately
/// *not* duplicated here because a reserved name can never be claimed on-chain, so it always
/// resolves to "not found" and is denied through that path instead of this predicate.
/// `platform/` cannot depend on the `ldk/` guest crate (see `NNS-DESIGN.md` §7), hence this local
/// copy — keep it in sync with `validate_name` if the naming policy ever changes.
pub fn is_name_shaped(label: &str) -> bool {
    (3..=32).contains(&label.len()) &&
        !label.starts_with('-') &&
        !label.ends_with('-') &&
        label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Failure modes of an LNS name resolution.
#[derive(Debug)]
pub enum ResolveError {
    /// No LNS base URL is configured; the name-shaped branch is inert and callers should treat
    /// this the same as "no match" without having attempted any network call.
    NotConfigured,
    /// LNS answered but the name has no live claim.
    NotFound,
    /// LNS could not be reached, or answered with something other than 200/404. Kept distinct
    /// from `NotFound` so callers can log the two failure modes separately for operators.
    Unreachable(String),
}

#[derive(Clone)]
enum CacheEntry {
    Found { label: String, expires_at: Instant },
    NotFound { expires_at: Instant },
}

impl CacheEntry {
    fn is_expired(&self, now: Instant) -> bool {
        let expires_at = match self {
            Self::Found { expires_at, .. } | Self::NotFound { expires_at } => *expires_at,
        };
        now >= expires_at
    }
}

/// Resolves name-shaped node labels to NodeID labels via the LNS lyquid's HTTP export.
pub struct NnsResolver {
    client: reqwest::Client,
    base_url: Option<String>,
    positive_ttl: Duration,
    negative_ttl: Duration,
    cache: Mutex<HashMap<String, CacheEntry>>,
}

impl NnsResolver {
    /// Build a resolver. `base_url = None` disables resolution entirely: every call returns
    /// `NotConfigured` without touching the network, keeping behavior byte-identical to a
    /// deployment with no LNS configured.
    pub fn new(base_url: Option<String>, positive_ttl: Duration, negative_ttl: Duration) -> Self {
        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            client,
            base_url,
            positive_ttl,
            negative_ttl,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Resolve `name` to the NodeID label (`NodeID::as_dns_label()` form, no `Node-` prefix) that
    /// currently claims it, per the LNS `node_names` registry. Positive and negative results are
    /// cached separately with independent TTLs; network/transport errors and unexpected statuses
    /// are never cached, so a transient LNS outage recovers as soon as it clears rather than
    /// being pinned behind a TTL.
    pub async fn resolve_label(&self, name: &str) -> Result<String, ResolveError> {
        let Some(base_url) = self.base_url.as_deref() else {
            return Err(ResolveError::NotConfigured);
        };

        if let Some(cached) = self.cached(name) {
            return cached;
        }

        let url = format!("{base_url}/node/{name}");
        let response = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|err| ResolveError::Unreachable(err.to_string()))?;

        let status = response.status();
        if status.is_success() {
            let body = response
                .text()
                .await
                .map_err(|err| ResolveError::Unreachable(err.to_string()))?;
            let label = body.trim().to_string();
            self.insert(
                name,
                CacheEntry::Found {
                    label: label.clone(),
                    expires_at: Instant::now() + self.positive_ttl,
                },
            );
            Ok(label)
        } else if status == reqwest::StatusCode::NOT_FOUND {
            self.insert(
                name,
                CacheEntry::NotFound {
                    expires_at: Instant::now() + self.negative_ttl,
                },
            );
            Err(ResolveError::NotFound)
        } else {
            warn!(name, %status, "LNS resolution returned an unexpected status");
            Err(ResolveError::Unreachable(format!("unexpected status {status}")))
        }
    }

    fn cached(&self, name: &str) -> Option<Result<String, ResolveError>> {
        let mut cache = self.cache.lock().unwrap();
        match cache.get(name) {
            Some(entry) if !entry.is_expired(Instant::now()) => Some(match entry {
                CacheEntry::Found { label, .. } => Ok(label.clone()),
                CacheEntry::NotFound { .. } => Err(ResolveError::NotFound),
            }),
            Some(_) => {
                cache.remove(name);
                None
            }
            None => None,
        }
    }

    fn insert(&self, name: &str, entry: CacheEntry) {
        self.cache.lock().unwrap().insert(name.to_owned(), entry);
    }
}
