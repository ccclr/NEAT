//! Ed25519 bearer token authentication. Configuration remains the root of operator trust.

use std::{
    collections::HashMap,
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ed25519_dalek::{
    SigningKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use lyquor_config::config::AdminConfig;
use lyquor_primitives::NodeID;
use serde::{Deserialize, Serialize};

pub const CLOCK_SKEW_SECS: u64 = 10;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("{0}")]
    Unauthenticated(String),
    #[error("{0}")]
    PermissionDenied(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub aud: String,
    pub nbf: u64,
    pub exp: u64,
    pub scope: String,
}

#[derive(Debug, Clone)]
pub struct OperatorIdentity {
    pub kid: String,
    pub name: String,
    pub scopes: Vec<String>,
}

impl OperatorIdentity {
    pub fn require(&self, scope: &str) -> Result<(), AuthError> {
        if self.scopes.iter().any(|granted| granted == "*" || granted == scope) {
            Ok(())
        } else {
            Err(AuthError::PermissionDenied(format!("missing scope {scope}")))
        }
    }
}

struct ResolvedKey {
    pub key: DecodingKey,
    pub identity: OperatorIdentity,
}

pub struct OperatorKeys(HashMap<String, ([u8; 32], OperatorIdentity)>);

impl OperatorKeys {
    pub fn new(config: &AdminConfig) -> anyhow::Result<Self> {
        config.validate()?;
        let mut keys = HashMap::new();
        for operator in &config.operators {
            let key = operator.key_bytes()?;
            let kid = URL_SAFE_NO_PAD.encode(key);
            keys.insert(
                kid.clone(),
                (
                    key,
                    OperatorIdentity {
                        kid,
                        name: operator.name.clone(),
                        scopes: operator.scopes.clone(),
                    },
                ),
            );
        }
        Ok(Self(keys))
    }

    fn resolve(&self, header: &Header) -> Result<ResolvedKey, AuthError> {
        let (key, identity) = header
            .kid
            .as_ref()
            .and_then(|kid| self.0.get(kid))
            .ok_or_else(|| AuthError::Unauthenticated("unknown operator kid".into()))?;
        Ok(ResolvedKey {
            key: DecodingKey::from_ed_der(key),
            identity: identity.clone(),
        })
    }
}

pub struct Verifier {
    resolver: OperatorKeys,
    audience: NodeID,
    max_ttl: u64,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl Verifier {
    pub fn new(
        resolver: OperatorKeys, audience: NodeID, max_ttl: u64, clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Self {
        Self {
            resolver,
            audience,
            max_ttl,
            clock,
        }
    }

    pub fn verify(&self, token: &str) -> Result<OperatorIdentity, AuthError> {
        if self.resolver.0.is_empty() {
            return Err(AuthError::Unauthenticated("no operators are configured".into()));
        }
        if token.is_empty() {
            return Err(AuthError::Unauthenticated("missing bearer token".into()));
        }
        let header =
            jsonwebtoken::decode_header(token).map_err(|_| AuthError::Unauthenticated("invalid JWT header".into()))?;
        if header.alg != Algorithm::EdDSA {
            return Err(AuthError::Unauthenticated("algorithm must be EdDSA".into()));
        }
        let now = (self.clock)();
        let resolved = self.resolver.resolve(&header)?;
        // Time is validated below against the injected clock, not jsonwebtoken's wall clock.
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        validation.validate_aud = false;
        let claims = jsonwebtoken::decode::<Claims>(token, &resolved.key, &validation)
            .map_err(|_| AuthError::Unauthenticated("invalid token signature or claims".into()))?
            .claims;
        if claims.sub != resolved.identity.kid || claims.aud != self.audience.to_string() {
            return Err(AuthError::Unauthenticated("invalid subject or audience".into()));
        }
        if claims.exp <= claims.nbf ||
            claims.exp - claims.nbf > self.max_ttl ||
            claims.nbf > now.saturating_add(CLOCK_SKEW_SECS) ||
            now >= claims.exp.saturating_add(CLOCK_SKEW_SECS)
        {
            return Err(AuthError::Unauthenticated("invalid token window".into()));
        }
        let scopes: Vec<String> = claims.scope.split_whitespace().map(str::to_owned).collect();
        for scope in &scopes {
            if !lyquor_config::config::ADMIN_SCOPES.contains(&scope.as_str()) {
                return Err(AuthError::PermissionDenied("unknown scope".into()));
            }
            resolved.identity.require(scope)?;
        }
        Ok(OperatorIdentity {
            scopes,
            ..resolved.identity
        })
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before Unix epoch")
        .as_secs()
}

pub fn mint(key: &SigningKey, node_id: NodeID, scopes: &[String], ttl: u64) -> anyhow::Result<String> {
    anyhow::ensure!(ttl > 0 && ttl <= 300, "token TTL must be between 1 and 300 seconds");
    anyhow::ensure!(
        scopes
            .iter()
            .all(|s| lyquor_config::config::ADMIN_SCOPES.contains(&s.as_str())),
        "unknown scope"
    );
    let kid = URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes());
    let now = now_unix();
    let claims = Claims {
        sub: kid.clone(),
        aud: node_id.to_string(),
        nbf: now,
        exp: now + ttl,
        scope: scopes.join(" "),
    };
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(kid);
    Ok(jsonwebtoken::encode(
        &header,
        &claims,
        &EncodingKey::from_ed_der(key.to_pkcs8_der()?.as_bytes()),
    )?)
}

pub fn load_key(path: &Path) -> anyhow::Result<SigningKey> {
    let file = std::fs::File::open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        anyhow::ensure!(
            file.metadata()?.permissions().mode() & 0o077 == 0,
            "operator key must not be readable, writable, or executable by group/other"
        );
    }
    let pem = std::io::read_to_string(file)?;
    Ok(SigningKey::from_pkcs8_pem(&pem)?)
}

/// Creates a new operator key without overwriting an existing file.
pub fn generate_key(path: &Path) -> anyhow::Result<String> {
    use std::io::Write as _;
    let key = SigningKey::from_bytes(&rand::random());
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(key.to_pkcs8_pem(Default::default())?.as_bytes())?;
    Ok(format!("ed25519:{}", STANDARD.encode(key.verifying_key().as_bytes())))
}
