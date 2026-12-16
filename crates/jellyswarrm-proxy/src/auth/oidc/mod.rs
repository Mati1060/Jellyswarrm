//! OpenID Connect sign-in for the management UI: provider discovery, the
//! authorization code flow with PKCE, ID token validation and the claims
//! Jellyswarrm reads (subject, username and roles). No HTTP adapter types.
pub(crate) mod identities;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use jsonwebtoken::{jwk::Jwk, Algorithm, DecodingKey, Validation};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use tracing::{debug, warn};

use crate::config::oidc::OidcConfig;

/// Discovery documents and signing keys are reloaded after this long. An
/// unknown key ID reloads the keys at once, so key rotation needs no restart.
const CACHE_FOR: Duration = Duration::from_secs(3600);
/// How long a sign-in may take at the provider.
pub(crate) const LOGIN_TIMEOUT_SECS: i64 = 600;
const CLOCK_SKEW_SECS: u64 = 60;

#[derive(Debug, thiserror::Error)]
pub(crate) enum OidcError {
    #[error("could not read the provider's configuration: {0}")]
    Discovery(String),
    #[error("the sign-in request does not match this browser session")]
    StateMismatch,
    #[error("the sign-in took too long; start again")]
    Expired,
    #[error("the provider refused the sign-in: {0}")]
    Provider(String),
    #[error("the token exchange failed: {0}")]
    Token(String),
    #[error("the ID token is not valid: {0}")]
    InvalidIdToken(String),
}

/// The part of the discovery document this flow needs.
#[derive(Debug, Clone, Deserialize)]
struct ProviderMetadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    userinfo_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

/// What the browser session keeps between the redirect and the callback.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub(crate) struct PendingLogin {
    pub(crate) state: String,
    pub(crate) nonce: String,
    pub(crate) verifier: String,
    pub(crate) redirect_uri: String,
    pub(crate) next: Option<String>,
    pub(crate) started_at: i64,
}

pub(crate) struct AuthorizationRedirect {
    pub(crate) url: String,
    pub(crate) pending: PendingLogin,
}

/// A person the provider vouched for.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct VerifiedIdentity {
    pub(crate) issuer: String,
    pub(crate) subject: String,
    pub(crate) username: String,
    pub(crate) roles: Vec<String>,
    /// A profile picture URL, when the provider sends one.
    pub(crate) picture: Option<String>,
}

/// A downloaded profile picture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Picture {
    pub(crate) content_type: String,
    pub(crate) bytes: Vec<u8>,
}

/// Larger pictures are not copied to the servers.
const MAX_PICTURE_BYTES: usize = 5 * 1024 * 1024;
/// The image types Jellyfin stores as profile pictures.
const PICTURE_TYPES: &[&str] = &[
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/bmp",
];

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
}

#[derive(Deserialize)]
struct ErrorResponse {
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

struct Cached<T> {
    value: Arc<T>,
    loaded_at: Instant,
}

impl<T> Cached<T> {
    fn fresh(&self) -> Option<Arc<T>> {
        (self.loaded_at.elapsed() < CACHE_FOR).then(|| self.value.clone())
    }
}

pub(crate) struct OidcProvider {
    config: OidcConfig,
    http: reqwest::Client,
    metadata: RwLock<Option<Cached<ProviderMetadata>>>,
    keys: RwLock<Option<Cached<Vec<Jwk>>>>,
}

impl OidcProvider {
    pub(crate) fn new(config: OidcConfig) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent(format!("Jellyswarrm/{}", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self::with_client(config, http))
    }

    pub(crate) fn with_client(config: OidcConfig, http: reqwest::Client) -> Self {
        Self {
            config,
            http,
            metadata: RwLock::new(None),
            keys: RwLock::new(None),
        }
    }

    pub(crate) fn config(&self) -> &OidcConfig {
        &self.config
    }

    async fn metadata(&self) -> Result<Arc<ProviderMetadata>, OidcError> {
        if let Some(metadata) = self.metadata.read().await.as_ref().and_then(Cached::fresh) {
            return Ok(metadata);
        }
        let issuer = self.config.issuer_url.trim();
        let url = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );
        let metadata: ProviderMetadata = self
            .http
            .get(&url)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|e| OidcError::Discovery(e.to_string()))?
            .json()
            .await
            .map_err(|e| OidcError::Discovery(e.to_string()))?;
        // The document must describe the configured issuer (a trailing slash
        // aside), or tokens it vouches for would be accepted from another one.
        if metadata.issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
            return Err(OidcError::Discovery(format!(
                "the provider names its issuer {:?}, not the configured {:?}",
                metadata.issuer, issuer
            )));
        }
        let metadata = Arc::new(metadata);
        *self.metadata.write().await = Some(Cached {
            value: metadata.clone(),
            loaded_at: Instant::now(),
        });
        Ok(metadata)
    }

    async fn signing_keys(
        &self,
        metadata: &ProviderMetadata,
        reload: bool,
    ) -> Result<Arc<Vec<Jwk>>, OidcError> {
        if !reload {
            if let Some(keys) = self.keys.read().await.as_ref().and_then(Cached::fresh) {
                return Ok(keys);
            }
        }
        let document: Value = self
            .http
            .get(&metadata.jwks_uri)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|e| OidcError::Discovery(e.to_string()))?
            .json()
            .await
            .map_err(|e| OidcError::Discovery(e.to_string()))?;
        // Skip keys this library cannot read (encryption keys, new key types)
        // rather than rejecting the whole set.
        let keys: Vec<Jwk> = document
            .get("keys")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|key| serde_json::from_value(key.clone()).ok())
            .collect();
        let keys = Arc::new(keys);
        *self.keys.write().await = Some(Cached {
            value: keys.clone(),
            loaded_at: Instant::now(),
        });
        Ok(keys)
    }

    /// Start a sign-in: the provider URL to send the browser to, and what the
    /// browser session must keep until the callback.
    pub(crate) async fn begin(
        &self,
        redirect_uri: String,
        next: Option<String>,
    ) -> Result<AuthorizationRedirect, OidcError> {
        let metadata = self.metadata().await?;
        let pending = PendingLogin {
            state: random_token(),
            nonce: random_token(),
            verifier: random_token(),
            redirect_uri,
            next,
            started_at: chrono::Utc::now().timestamp(),
        };
        let mut url = url::Url::parse(&metadata.authorization_endpoint)
            .map_err(|e| OidcError::Discovery(e.to_string()))?;
        let mut scopes = self.config.scopes.clone();
        if !scopes.iter().any(|scope| scope == "openid") {
            scopes.insert(0, "openid".into());
        }
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", &pending.redirect_uri)
            .append_pair("scope", &scopes.join(" "))
            .append_pair("state", &pending.state)
            .append_pair("nonce", &pending.nonce)
            .append_pair("code_challenge", &pkce_challenge(&pending.verifier))
            .append_pair("code_challenge_method", "S256");
        Ok(AuthorizationRedirect {
            url: url.into(),
            pending,
        })
    }

    /// Finish a sign-in from the provider's callback parameters.
    pub(crate) async fn complete(
        &self,
        pending: &PendingLogin,
        callback: &Callback,
    ) -> Result<VerifiedIdentity, OidcError> {
        if callback.state.as_deref() != Some(pending.state.as_str()) {
            return Err(OidcError::StateMismatch);
        }
        if chrono::Utc::now().timestamp() - pending.started_at > LOGIN_TIMEOUT_SECS {
            return Err(OidcError::Expired);
        }
        if let Some(error) = &callback.error {
            return Err(OidcError::Provider(match &callback.error_description {
                Some(description) => format!("{error}: {description}"),
                None => error.clone(),
            }));
        }
        let code = callback
            .code
            .as_deref()
            .filter(|code| !code.is_empty())
            .ok_or_else(|| OidcError::Provider("no authorization code".into()))?;
        let metadata = self.metadata().await?;
        let tokens = self.exchange_code(&metadata, pending, code).await?;
        let id_token = tokens
            .id_token
            .ok_or_else(|| OidcError::Token("the response has no ID token".into()))?;
        let mut claims = self.validate_id_token(&metadata, &id_token).await?;
        if claims.get("nonce").and_then(Value::as_str) != Some(pending.nonce.as_str()) {
            return Err(OidcError::InvalidIdToken("nonce mismatch".into()));
        }
        let subject = claims
            .get("sub")
            .and_then(Value::as_str)
            .filter(|sub| !sub.is_empty())
            .ok_or_else(|| OidcError::InvalidIdToken("no subject".into()))?
            .to_owned();
        if let (Some(endpoint), Some(access_token)) =
            (&metadata.userinfo_endpoint, &tokens.access_token)
        {
            match self.userinfo(endpoint, access_token).await {
                // Claims from the ID token win; userinfo only fills gaps, and
                // only when it describes the same person.
                Ok(info) if info.get("sub").and_then(Value::as_str) == Some(&subject) => {
                    for (key, value) in info {
                        claims.entry(key).or_insert(value);
                    }
                }
                Ok(_) => warn!("Ignoring OIDC userinfo for a different subject"),
                Err(error) => warn!("Could not read OIDC userinfo: {error}"),
            }
        }
        let username = username_from_claims(&claims, &self.config.username_claim)
            .ok_or_else(|| OidcError::InvalidIdToken("no username".into()))?;
        let roles = roles_from_claims(&claims, &self.config.roles_claim);
        let picture = Some(self.config.picture_claim.trim())
            .filter(|claim| !claim.is_empty())
            .and_then(|claim| claims.get(claim))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|url| url.starts_with("https://") || url.starts_with("http://"))
            .map(String::from);
        debug!(%username, ?roles, "OIDC sign-in verified");
        Ok(VerifiedIdentity {
            issuer: metadata.issuer.clone(),
            subject,
            username,
            roles,
            picture,
        })
    }

    async fn exchange_code(
        &self,
        metadata: &ProviderMetadata,
        pending: &PendingLogin,
        code: &str,
    ) -> Result<TokenResponse, OidcError> {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", pending.redirect_uri.as_str()),
            ("code_verifier", pending.verifier.as_str()),
        ];
        let mut request = self.http.post(&metadata.token_endpoint);
        let secret = self.config.client_secret.as_str();
        let methods = metadata
            .token_endpoint_auth_methods_supported
            .as_deref()
            .unwrap_or_default();
        let use_post = !secret.is_empty()
            && methods.iter().any(|m| m == "client_secret_post")
            && !methods.iter().any(|m| m == "client_secret_basic");
        if secret.is_empty() || use_post {
            form.push(("client_id", self.config.client_id.as_str()));
            if use_post {
                form.push(("client_secret", secret));
            }
        } else {
            // RFC 6749 section 2.3.1: both parts are form-encoded first.
            let encode = |value: &str| -> String {
                url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
            };
            request = request.basic_auth(encode(&self.config.client_id), Some(encode(secret)));
        }
        let response = request
            .form(&form)
            .send()
            .await
            .map_err(|e| OidcError::Token(e.to_string()))?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(OidcError::Token(
                match serde_json::from_str::<ErrorResponse>(&body) {
                    Ok(error) => match error.error_description {
                        Some(description) => format!("{}: {description}", error.error),
                        None => error.error,
                    },
                    Err(_) => format!("HTTP {status}"),
                },
            ));
        }
        response
            .json()
            .await
            .map_err(|e| OidcError::Token(e.to_string()))
    }

    async fn validate_id_token(
        &self,
        metadata: &ProviderMetadata,
        token: &str,
    ) -> Result<Map<String, Value>, OidcError> {
        let header = jsonwebtoken::decode_header(token)
            .map_err(|e| OidcError::InvalidIdToken(e.to_string()))?;
        if !is_signature_algorithm(header.alg) {
            return Err(OidcError::InvalidIdToken(format!(
                "unsupported signature algorithm {:?}",
                header.alg
            )));
        }
        let mut key = None;
        for reload in [false, true] {
            let keys = self.signing_keys(metadata, reload).await?;
            key = select_key(&keys, header.kid.as_deref(), header.alg);
            if key.is_some() {
                break;
            }
        }
        let key = key.ok_or_else(|| OidcError::InvalidIdToken("unknown signing key".into()))?;
        let key =
            DecodingKey::from_jwk(&key).map_err(|e| OidcError::InvalidIdToken(e.to_string()))?;
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[metadata.issuer.as_str()]);
        validation.set_audience(&[self.config.client_id.as_str()]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.leeway = CLOCK_SKEW_SECS;
        let claims = jsonwebtoken::decode::<Map<String, Value>>(token, &key, &validation)
            .map_err(|e| OidcError::InvalidIdToken(e.to_string()))?
            .claims;
        // With several audiences, the token must be issued to this client.
        if let Some(azp) = claims.get("azp").and_then(Value::as_str) {
            if azp != self.config.client_id {
                return Err(OidcError::InvalidIdToken("issued to another client".into()));
            }
        }
        Ok(claims)
    }

    /// Download a profile picture. Only images of a type Jellyfin accepts and
    /// at most 5 MiB are returned.
    pub(crate) async fn fetch_picture(&self, url: &str) -> Result<Picture, String> {
        let mut response = self
            .http
            .get(url)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|e| e.to_string())?;
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(|value| value.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let content_type = match content_type.as_str() {
            "image/jpg" => "image/jpeg".to_owned(),
            other if PICTURE_TYPES.contains(&other) => content_type,
            other => return Err(format!("unsupported picture type {other:?}")),
        };
        if response
            .content_length()
            .is_some_and(|length| length > MAX_PICTURE_BYTES as u64)
        {
            return Err("the picture is too large".into());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
            if bytes.len() + chunk.len() > MAX_PICTURE_BYTES {
                return Err("the picture is too large".into());
            }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.is_empty() {
            return Err("the picture is empty".into());
        }
        Ok(Picture {
            content_type,
            bytes,
        })
    }

    async fn userinfo(
        &self,
        endpoint: &str,
        access_token: &str,
    ) -> Result<Map<String, Value>, reqwest::Error> {
        self.http
            .get(endpoint)
            .bearer_auth(access_token)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
    }
}

/// The query string of the provider's redirect back to Jellyswarrm.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct Callback {
    pub(crate) code: Option<String>,
    pub(crate) state: Option<String>,
    pub(crate) error: Option<String>,
    pub(crate) error_description: Option<String>,
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Only asymmetric signatures: an HMAC key would be the client secret, and
/// `none` is never acceptable.
fn is_signature_algorithm(alg: Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::EdDSA
    )
}

fn select_key(keys: &[Jwk], kid: Option<&str>, alg: Algorithm) -> Option<Jwk> {
    let usable = |key: &&Jwk| {
        !matches!(
            key.common.public_key_use,
            Some(jsonwebtoken::jwk::PublicKeyUse::Encryption)
        )
    };
    match kid {
        Some(kid) => keys
            .iter()
            .filter(usable)
            .find(|key| key.common.key_id.as_deref() == Some(kid))
            .cloned(),
        // Without a key ID, use the only key that can verify this algorithm.
        None => {
            let mut candidates = keys.iter().filter(usable).filter(|key| {
                matches!(
                    (&key.algorithm, alg),
                    (
                        jsonwebtoken::jwk::AlgorithmParameters::RSA(_),
                        Algorithm::RS256
                            | Algorithm::RS384
                            | Algorithm::RS512
                            | Algorithm::PS256
                            | Algorithm::PS384
                            | Algorithm::PS512
                    ) | (
                        jsonwebtoken::jwk::AlgorithmParameters::EllipticCurve(_),
                        Algorithm::ES256 | Algorithm::ES384
                    ) | (
                        jsonwebtoken::jwk::AlgorithmParameters::OctetKeyPair(_),
                        Algorithm::EdDSA
                    )
                )
            });
            match (candidates.next(), candidates.next()) {
                (Some(key), None) => Some(key.clone()),
                _ => None,
            }
        }
    }
}

/// The configured claim, or `sub` when it is missing or empty.
pub(crate) fn username_from_claims(claims: &Map<String, Value>, claim: &str) -> Option<String> {
    let claim = claim.trim();
    let claim = if claim.is_empty() {
        "preferred_username"
    } else {
        claim
    };
    [claim, "sub"]
        .into_iter()
        .filter_map(|name| claims.get(name).and_then(Value::as_str))
        .map(str::trim)
        .find(|value| !value.is_empty())
        .map(String::from)
}

/// Roles at a dotted claim path (`\.` is a literal dot). Strings and arrays of
/// strings both count; anything else is ignored.
pub(crate) fn roles_from_claims(claims: &Map<String, Value>, path: &str) -> Vec<String> {
    let segments = split_claim_path(path.trim());
    let Some((first, rest)) = segments.split_first() else {
        return Vec::new();
    };
    let mut value = claims.get(first.as_str());
    for segment in rest {
        value = value.and_then(|value| match value {
            Value::Object(map) => map.get(segment.as_str()),
            _ => None,
        });
    }
    let mut roles = Vec::new();
    match value {
        Some(Value::String(role)) => roles.push(role.clone()),
        Some(Value::Array(items)) => roles.extend(items.iter().filter_map(|item| match item {
            Value::String(role) => Some(role.clone()),
            Value::Number(number) => Some(number.to_string()),
            _ => None,
        })),
        _ => {}
    }
    roles
}

fn split_claim_path(path: &str) -> Vec<String> {
    if path.is_empty() {
        return Vec::new();
    }
    let mut segments = vec![String::new()];
    let mut chars = path.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'.') => {
                chars.next();
                segments.last_mut().expect("one segment").push('.');
            }
            '.' => segments.push(String::new()),
            c => segments.last_mut().expect("one segment").push(c),
        }
    }
    segments
}

#[cfg(test)]
pub(crate) mod tests;
