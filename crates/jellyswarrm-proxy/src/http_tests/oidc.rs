//! OpenID Connect sign-in through the production router: login page, redirect
//! to the provider, callback, and the signed-in management session.
use super::support::Fixture;
use crate::{
    auth::oidc::tests::TestProvider,
    config::{oidc::OidcConfig, AppConfig},
};
use axum::http::StatusCode;
use serde_json::json;

fn session_cookie(response: &reqwest::Response) -> String {
    response
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(|value| value.split(';').next().unwrap().to_owned())
        .next_back()
        .expect("a session cookie")
}

#[tokio::test]
async fn a_provider_sign_in_opens_a_management_session() {
    let provider = TestProvider::start().await;
    let f = Fixture::with_config(AppConfig {
        oidc: Some(OidcConfig {
            auto_create_users: true,
            link_backends: false,
            button_label: "Sign in with Authentik".into(),
            ..provider.config()
        }),
        ..Default::default()
    })
    .await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let page = client
        .get(format!("{}/ui/login", f.url))
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let page = page.text().await.unwrap();
    assert!(page.contains("Sign in with Authentik"));
    assert!(page.contains("/proxy/ui/oidc/login"));

    let start = client
        .get(format!("{}/ui/oidc/login?next=/proxy/ui/", f.url))
        .send()
        .await
        .unwrap();
    assert!(start.status().is_redirection());
    let cookie = session_cookie(&start);
    let location =
        url::Url::parse(start.headers()[reqwest::header::LOCATION].to_str().unwrap()).unwrap();
    assert!(location.as_str().starts_with(&provider.issuer()));
    let query: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
    assert_eq!(query["redirect_uri"], format!("{}/ui/oidc/callback", f.url));

    let now = chrono::Utc::now().timestamp();
    provider
        .issue(
            "the-code",
            json!({
                "iss": provider.issuer(), "aud": "jellyswarrm", "sub": "subject-9",
                "exp": now + 300, "iat": now, "nonce": query["nonce"],
                "preferred_username": "frank",
            }),
            json!({"sub": "subject-9"}),
        )
        .await;

    // Without the browser session that started it, the callback is refused.
    let foreign = client
        .get(format!(
            "{}/ui/oidc/callback?code=the-code&state={}",
            f.url, query["state"]
        ))
        .send()
        .await
        .unwrap();
    assert!(foreign.headers()[reqwest::header::LOCATION]
        .to_str()
        .unwrap()
        .ends_with("/ui/login"));

    let done = client
        .get(format!(
            "{}/ui/oidc/callback?code=the-code&state={}",
            f.url, query["state"]
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert!(done.status().is_redirection());
    assert_eq!(done.headers()[reqwest::header::LOCATION], "/proxy/ui/");
    let cookie = session_cookie(&done);

    let servers = client
        .get(format!("{}/ui/user/servers", f.url))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(servers.status(), StatusCode::OK);
    assert!(servers.text().await.unwrap().contains("Welcome, frank"));

    // The web client's sign-in page offers single sign-on.
    let branding: serde_json::Value = client
        .get(format!("{}/Branding/Configuration", f.url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(branding["LoginDisclaimer"]
        .as_str()
        .unwrap()
        .contains("/proxy/ui/oidc/login?next=/proxy/ui/oidc/web"));
    // The bundled web client keeps this link in the current tab (web/sso-login.js).
    assert!(branding["LoginDisclaimer"]
        .as_str()
        .unwrap()
        .contains("class=\"jellyswarrm-sso "));

    // The web client sign-in page approves its own Quick Connect request.
    let page = client
        .get(format!("{}/ui/oidc/web", f.url))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    assert!(page
        .text()
        .await
        .unwrap()
        .contains("const base = \"/proxy\""));
    let request: serde_json::Value = client
        .post(format!("{}/QuickConnect/Initiate", f.url))
        .header(
            "Authorization",
            r#"MediaBrowser Client="Jellyfin Web", Device="Firefox", DeviceId="web-1", Version="10.11.0""#,
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let approve = |cookie: Option<&str>| {
        let mut request_builder = client
            .post(format!("{}/ui/oidc/web/approve", f.url))
            .json(&json!({"code": request["Code"]}));
        if let Some(cookie) = cookie {
            request_builder = request_builder.header(reqwest::header::COOKIE, cookie);
        }
        request_builder.send()
    };
    assert!(!approve(None).await.unwrap().status().is_success());
    assert_eq!(
        approve(Some(&cookie)).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    let state: serde_json::Value = client
        .get(format!(
            "{}/QuickConnect/Connect?Secret={}",
            f.url,
            request["Secret"].as_str().unwrap()
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(state["Authenticated"], true);

    // The state is single use.
    let replay = client
        .get(format!(
            "{}/ui/oidc/callback?code=the-code&state={}",
            f.url, query["state"]
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert!(replay.headers()[reqwest::header::LOCATION]
        .to_str()
        .unwrap()
        .ends_with("/ui/login"));
}

#[tokio::test]
async fn without_oidc_the_login_page_has_no_single_sign_on() {
    let f = Fixture::new().await;
    let page = reqwest::get(format!("{}/ui/login", f.url))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!page.contains("oidc/login"));
    assert!(page.contains("name=\"username\""));
    let start = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .get(format!("{}/ui/oidc/login", f.url))
        .send()
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::NOT_FOUND);
}
