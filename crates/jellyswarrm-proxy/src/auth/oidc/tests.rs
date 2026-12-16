use super::*;
use jsonwebtoken::{EncodingKey, Header};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;
use wiremock::{
    matchers::{body_string_contains, header, method, path},
    Mock, MockServer, ResponseTemplate,
};

/// A provider on a mock server that signs ID tokens with a fresh Ed25519 key.
pub(crate) struct TestProvider {
    pub(crate) server: MockServer,
    key: EncodingKey,
}

impl TestProvider {
    pub(crate) async fn start() -> Self {
        let server = MockServer::start().await;
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let issuer = server.uri();
        Mock::given(method("GET"))
            .and(path("/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/authorize"),
                "token_endpoint": format!("{issuer}/token"),
                "jwks_uri": format!("{issuer}/jwks"),
                "userinfo_endpoint": format!("{issuer}/userinfo"),
                "token_endpoint_auth_methods_supported": ["client_secret_basic"],
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"keys": [
                // An encryption key the library cannot use must not break the set.
                {"kty": "RSA", "use": "enc", "alg": "RSA-OAEP-256", "kid": "enc", "n": "AQAB", "e": "AQAB"},
                {"kty": "OKP", "crv": "Ed25519", "use": "sig", "kid": "signing",
                 "x": URL_SAFE_NO_PAD.encode(pair.public_key().as_ref())},
            ]})))
            .mount(&server)
            .await;
        Self {
            server,
            key: EncodingKey::from_ed_der(pkcs8.as_ref()),
        }
    }

    pub(crate) fn issuer(&self) -> String {
        self.server.uri()
    }

    pub(crate) fn config(&self) -> OidcConfig {
        OidcConfig {
            issuer_url: self.issuer(),
            client_id: "jellyswarrm".into(),
            client_secret: "client-secret".into(),
            roles_claim: "entitlements".into(),
            ..Default::default()
        }
    }

    pub(crate) fn id_token(&self, claims: Value) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("signing".into());
        jsonwebtoken::encode(&header, &claims, &self.key).unwrap()
    }

    /// Answer the next code exchange with an ID token for these claims.
    pub(crate) async fn issue(&self, code: &str, claims: Value, userinfo: Value) {
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains(format!("code={code}")))
            .and(header(
                "authorization",
                "Basic amVsbHlzd2Fycm06Y2xpZW50LXNlY3JldA==",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": format!("access-{code}"),
                "token_type": "Bearer",
                "id_token": self.id_token(claims),
            })))
            .mount(&self.server)
            .await;
        Mock::given(method("GET"))
            .and(path("/userinfo"))
            .and(header(
                "authorization",
                format!("Bearer access-{code}").as_str(),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(userinfo))
            .mount(&self.server)
            .await;
    }

    pub(crate) fn claims(&self, pending: &PendingLogin, extra: Value) -> Value {
        let now = chrono::Utc::now().timestamp();
        let mut claims = json!({
            "iss": self.issuer(),
            "aud": "jellyswarrm",
            "sub": "subject-1",
            "exp": now + 300,
            "iat": now,
            "nonce": pending.nonce,
        });
        for (key, value) in extra.as_object().unwrap() {
            claims[key] = value.clone();
        }
        claims
    }
}

async fn begin(provider: &OidcProvider) -> PendingLogin {
    let redirect = provider
        .begin("https://jellyswarrm.example/ui/oidc/callback".into(), None)
        .await
        .unwrap();
    let url = url::Url::parse(&redirect.url).unwrap();
    let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(query["response_type"], "code");
    assert_eq!(query["client_id"], "jellyswarrm");
    assert_eq!(query["state"], redirect.pending.state);
    assert_eq!(query["code_challenge_method"], "S256");
    assert_eq!(
        query["code_challenge"],
        pkce_challenge(&redirect.pending.verifier)
    );
    assert!(query["scope"].split(' ').any(|scope| scope == "openid"));
    redirect.pending
}

fn callback(pending: &PendingLogin, code: &str) -> Callback {
    Callback {
        code: Some(code.into()),
        state: Some(pending.state.clone()),
        ..Default::default()
    }
}

#[tokio::test]
async fn a_signed_id_token_yields_the_username_and_entitlements() {
    let test = TestProvider::start().await;
    let provider = OidcProvider::with_client(test.config(), reqwest::Client::new());
    let pending = begin(&provider).await;
    test.issue(
        "code-1",
        test.claims(&pending, json!({"preferred_username": "alice"})),
        json!({"sub": "subject-1", "entitlements": ["jellyfin-users", "jellyfin-admins"],
               "picture": "https://cdn.example.com/alice.png"}),
    )
    .await;
    let identity = provider
        .complete(&pending, &callback(&pending, "code-1"))
        .await
        .unwrap();
    assert_eq!(
        identity,
        VerifiedIdentity {
            issuer: test.issuer(),
            subject: "subject-1".into(),
            username: "alice".into(),
            roles: vec!["jellyfin-users".into(), "jellyfin-admins".into()],
            picture: Some("https://cdn.example.com/alice.png".into()),
        }
    );
}

#[tokio::test]
async fn forged_or_replayed_responses_are_rejected() {
    let test = TestProvider::start().await;
    let provider = OidcProvider::with_client(test.config(), reqwest::Client::new());
    let pending = begin(&provider).await;

    let wrong_state = Callback {
        state: Some("other".into()),
        ..callback(&pending, "code")
    };
    assert!(matches!(
        provider.complete(&pending, &wrong_state).await,
        Err(OidcError::StateMismatch)
    ));

    let expired = PendingLogin {
        started_at: pending.started_at - LOGIN_TIMEOUT_SECS - 1,
        ..pending.clone()
    };
    assert!(matches!(
        provider
            .complete(&expired, &callback(&pending, "code"))
            .await,
        Err(OidcError::Expired)
    ));

    test.issue(
        "bad-nonce",
        test.claims(&pending, json!({"nonce": "replayed"})),
        json!({}),
    )
    .await;
    assert!(matches!(
        provider
            .complete(&pending, &callback(&pending, "bad-nonce"))
            .await,
        Err(OidcError::InvalidIdToken(_))
    ));

    test.issue(
        "other-client",
        test.claims(&pending, json!({"aud": "another-app"})),
        json!({}),
    )
    .await;
    assert!(matches!(
        provider
            .complete(&pending, &callback(&pending, "other-client"))
            .await,
        Err(OidcError::InvalidIdToken(_))
    ));

    test.issue(
        "expired-token",
        test.claims(
            &pending,
            json!({"exp": chrono::Utc::now().timestamp() - 600}),
        ),
        json!({}),
    )
    .await;
    assert!(matches!(
        provider
            .complete(&pending, &callback(&pending, "expired-token"))
            .await,
        Err(OidcError::InvalidIdToken(_))
    ));

    let denied = Callback {
        error: Some("access_denied".into()),
        ..callback(&pending, "")
    };
    assert!(matches!(
        provider.complete(&pending, &denied).await,
        Err(OidcError::Provider(_))
    ));
}

#[tokio::test]
async fn a_token_signed_with_a_symmetric_key_is_rejected() {
    let test = TestProvider::start().await;
    let provider = OidcProvider::with_client(test.config(), reqwest::Client::new());
    let pending = begin(&provider).await;
    let forged = jsonwebtoken::encode(
        &Header::new(Algorithm::HS256),
        &test.claims(&pending, json!({})),
        &EncodingKey::from_secret(b"client-secret"),
    )
    .unwrap();
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("code=forged"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"access_token": "a", "id_token": forged})),
        )
        .mount(&test.server)
        .await;
    assert!(matches!(
        provider
            .complete(&pending, &callback(&pending, "forged"))
            .await,
        Err(OidcError::InvalidIdToken(_))
    ));
}

#[tokio::test]
async fn discovery_must_describe_the_configured_issuer() {
    let test = TestProvider::start().await;
    let provider = OidcProvider::with_client(
        OidcConfig {
            issuer_url: format!("{}/", test.issuer()),
            ..test.config()
        },
        reqwest::Client::new(),
    );
    // A trailing slash alone is tolerated.
    assert!(provider.begin("https://x/cb".into(), None).await.is_ok());

    let other = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": "https://evil.example",
            "authorization_endpoint": "https://evil.example/a",
            "token_endpoint": "https://evil.example/t",
            "jwks_uri": "https://evil.example/k",
        })))
        .mount(&other)
        .await;
    let provider = OidcProvider::with_client(
        OidcConfig {
            issuer_url: other.uri(),
            ..test.config()
        },
        reqwest::Client::new(),
    );
    assert!(matches!(
        provider.begin("https://x/cb".into(), None).await,
        Err(OidcError::Discovery(_))
    ));
}

#[test]
fn usernames_fall_back_to_the_subject() {
    let claims = json!({"sub": "abc", "preferred_username": "", "email": "a@example.com"});
    let claims = claims.as_object().unwrap();
    assert_eq!(
        username_from_claims(claims, "preferred_username").as_deref(),
        Some("abc")
    );
    assert_eq!(
        username_from_claims(claims, "email").as_deref(),
        Some("a@example.com")
    );
}

#[test]
fn roles_are_read_from_nested_and_escaped_paths() {
    let claims = json!({
        "entitlements": ["a", "b"],
        "groups": "single",
        "realm_access": {"roles": ["admin"]},
        "https://example.com/roles": [1, "x"],
    });
    let claims = claims.as_object().unwrap();
    assert_eq!(roles_from_claims(claims, "entitlements"), ["a", "b"]);
    assert_eq!(roles_from_claims(claims, "groups"), ["single"]);
    assert_eq!(roles_from_claims(claims, "realm_access.roles"), ["admin"]);
    assert_eq!(
        roles_from_claims(claims, r"https://example\.com/roles"),
        ["1", "x"]
    );
    assert!(roles_from_claims(claims, "missing.path").is_empty());
    assert!(roles_from_claims(claims, "").is_empty());
}

#[tokio::test]
async fn pictures_must_be_small_images() {
    let test = TestProvider::start().await;
    let provider = OidcProvider::with_client(test.config(), reqwest::Client::new());
    for (route, content_type, body) in [
        ("/ok.png", "image/png; charset=binary", vec![1u8, 2, 3]),
        ("/page.html", "text/html", b"<html>".to_vec()),
        ("/huge.jpg", "image/jpeg", vec![0u8; MAX_PICTURE_BYTES + 1]),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", content_type)
                    .set_body_bytes(body),
            )
            .mount(&test.server)
            .await;
    }
    let base = test.issuer();
    assert_eq!(
        provider.fetch_picture(&format!("{base}/ok.png")).await,
        Ok(Picture {
            content_type: "image/png".into(),
            bytes: vec![1, 2, 3]
        })
    );
    assert!(provider
        .fetch_picture(&format!("{base}/page.html"))
        .await
        .is_err());
    assert!(provider
        .fetch_picture(&format!("{base}/huge.jpg"))
        .await
        .is_err());
}
