//! Management UI routes for OpenID Connect sign-in: the redirect to the
//! provider and the callback that signs the browser in.
use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use axum_messages::Messages;
use serde::Deserialize;
use tracing::{error, warn};

use crate::{
    application::oidc::{BackendLink, SignIn},
    auth::oidc::{Callback, PendingLogin},
    config::oidc::OidcConfig,
    http::state::{AdapterPaths, ManagementState},
    ui::auth::{admin_ui_user, AuthSession, AuthenticatedUser, UiUser, UserRole},
};

const PENDING_KEY: &str = "oidc.pending";

#[derive(Debug, Deserialize)]
pub(crate) struct StartQuery {
    next: Option<String>,
}

pub(crate) async fn start(
    State(state): State<ManagementState>,
    State(paths): State<AdapterPaths>,
    auth_session: AuthSession,
    messages: Messages,
    headers: HeaderMap,
    Query(StartQuery { next }): Query<StartQuery>,
) -> Response {
    let Some(oidc) = state.oidc.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let public_address = state.settings.read().await.public_address.clone();
    let redirect_uri = redirect_uri(
        oidc.provider().config(),
        &public_address,
        &paths.ui_route(),
        &headers,
    );
    let next = next.filter(|next| is_local_path(next));
    let redirect = match oidc.provider().begin(redirect_uri, next).await {
        Ok(redirect) => redirect,
        Err(error) => {
            error!("Could not start OIDC sign-in: {error}");
            messages.error("Single sign-on is unavailable right now. Try again later.");
            return Redirect::to(&login_url(&paths)).into_response();
        }
    };
    if let Err(error) = auth_session
        .session
        .insert(PENDING_KEY, &redirect.pending)
        .await
    {
        error!("Could not store OIDC sign-in state: {error}");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    Redirect::to(&redirect.url).into_response()
}

pub(crate) async fn callback(
    State(state): State<ManagementState>,
    State(paths): State<AdapterPaths>,
    mut auth_session: AuthSession,
    messages: Messages,
    Query(callback): Query<Callback>,
) -> Response {
    let Some(oidc) = state.oidc.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let fail = |messages: Messages, text: String| {
        messages.error(text);
        Redirect::to(&login_url(&paths)).into_response()
    };
    // One use only: the state is gone whether or not this attempt succeeds.
    let pending: Option<PendingLogin> = match auth_session.session.remove(PENDING_KEY).await {
        Ok(pending) => pending,
        Err(error) => {
            error!("Could not read OIDC sign-in state: {error}");
            None
        }
    };
    let Some(pending) = pending else {
        return fail(
            messages,
            "The sign-in expired or was started in another browser. Try again.".into(),
        );
    };
    let identity = match oidc.provider().complete(&pending, &callback).await {
        Ok(identity) => identity,
        Err(error) => {
            warn!("OIDC sign-in failed: {error}");
            return fail(messages, format!("Single sign-on failed: {error}."));
        }
    };
    // Signing the Jellyfin web client in needs a user account, also for an
    // administrator.
    let web_client = format!("/{}/oidc/web", paths.ui_route());
    let as_user = pending.next.as_deref() == Some(web_client.as_str());
    let (user, local) = match oidc.resolve_for(&identity, as_user).await {
        Ok(SignIn::Admin) => (admin_ui_user(&state.credentials), None),
        Ok(SignIn::User(local)) => (
            UiUser {
                id: local.id.clone(),
                username: local.original_username.clone(),
                local_credential: local.local_credential.clone(),
                role: UserRole::User,
            },
            Some(local),
        ),
        Err(error) => {
            warn!("OIDC user {} could not sign in: {error}", identity.username);
            return fail(messages, error.to_string());
        }
    };
    if auth_session.login(&user).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let messages = messages.success(format!("Successfully logged in as {}", user.username));

    if let Some(local) = local.filter(|_| oidc.provider().config().link_backends) {
        let results = oidc.link_backends(&local, &identity).await;
        let linked: Vec<_> = results
            .iter()
            .filter(|(_, link)| *link == BackendLink::Linked)
            .map(|(name, _)| name.as_str())
            .collect();
        if !linked.is_empty() {
            messages.success(format!("Connected {}", linked.join(", ")));
        }
    }

    Redirect::to(
        &pending
            .next
            .filter(|next| is_local_path(next))
            .unwrap_or_else(|| format!("/{}", paths.ui_route())),
    )
    .into_response()
}

/// Where the Jellyfin web client's "Sign in with SSO" button points: provider
/// sign-in first, then the page that signs the web client in.
pub(crate) fn web_client_sign_in_url(paths: &AdapterPaths) -> String {
    let ui = paths.ui_route();
    format!("/{ui}/oidc/login?next=/{ui}/oidc/web")
}

/// Sign the bundled Jellyfin web client in as the signed-in user, without a
/// password. The page lets the web client set up its own storage in a hidden
/// frame, starts a Quick Connect request as that browser's device, approves it
/// for the user through this session, redeems it, and stores the resulting
/// login where the web client keeps its credentials, as the Jellyfin SSO
/// plugin does.
pub(crate) async fn web_client(
    State(paths): State<AdapterPaths>,
    AuthenticatedUser(user): AuthenticatedUser,
) -> Response {
    let base = paths
        .url_prefix()
        .map(|prefix| format!("/{prefix}"))
        .unwrap_or_default();
    let approve = format!("/{}/oidc/web/approve", paths.ui_route());
    let fallback = format!("/{}", paths.ui_route());
    let js_string = |value: &str| serde_json::to_string(value).expect("string");
    let page = WEB_CLIENT_PAGE
        .replace("__BASE__", &js_string(&base))
        .replace("__APPROVE__", &js_string(&approve))
        .replace("__FALLBACK__", &js_string(&fallback))
        .replace(
            "__USER__",
            &askama::filters::escape(&user.username, askama::filters::Html)
                .map(|escaped| escaped.to_string())
                .unwrap_or_default(),
        );
    (
        [(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        )],
        axum::response::Html(page),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub(crate) struct ApproveRequest {
    code: String,
}

/// The web client sign-in page's approval of its own Quick Connect code.
pub(crate) async fn web_client_approve(
    State(state): State<ManagementState>,
    AuthenticatedUser(user): AuthenticatedUser,
    axum::Json(request): axum::Json<ApproveRequest>,
) -> Response {
    match crate::ui::user::devices::approve_code(&state, &user, &request.code).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(message) => (StatusCode::BAD_REQUEST, message).into_response(),
    }
}

const WEB_CLIENT_PAGE: &str = r#"<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Signing in…</title>
<style>body{font-family:sans-serif;background:#101010;color:#ddd;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}a{color:#00a4dc}</style>
</head><body><p id="status">Signing in __USER__…</p>
<iframe id="client" sandbox="allow-same-origin allow-scripts allow-forms" style="position:absolute;width:0;height:0;border:0"></iframe>
<script>
const base = __BASE__, approveUrl = __APPROVE__, fallback = __FALLBACK__;
const sleep = ms => new Promise(r => setTimeout(r, ms));
function fail(message) {
  document.getElementById('status').innerHTML = '';
  const p = document.getElementById('status');
  p.textContent = 'Could not sign in to Jellyfin: ' + message + ' ';
  const a = document.createElement('a'); a.href = fallback; a.textContent = 'Back to Jellyswarrm';
  p.appendChild(a);
}
function deviceName() {
  const ua = navigator.userAgent;
  for (const [name, test] of [['Edge', /Edg\//], ['Opera', /OPR\//], ['Firefox', /Firefox\//], ['Chrome', /Chrome\//], ['Safari', /Safari\//]])
    if (test.test(ua)) return name;
  return 'Web Browser';
}
async function main() {
  localStorage.removeItem('jellyfin_credentials');
  document.getElementById('client').src = base + '/web/index.html';
  for (let i = 0; ; i++) {
    const creds = JSON.parse(localStorage.getItem('jellyfin_credentials') || 'null');
    if (localStorage.getItem('_deviceId2') && creds && creds.Servers && creds.Servers[0] && creds.Servers[0].Id) break;
    if (i > 300) return fail('the web client did not start.');
    await sleep(100);
  }
  const deviceId = localStorage.getItem('_deviceId2');
  const header = `MediaBrowser Client="Jellyfin Web", Device="${deviceName()}", DeviceId="${deviceId}", Version="10.11.0"`;
  const json = { 'Content-Type': 'application/json', 'Accept': 'application/json' };
  let response = await fetch(base + '/QuickConnect/Initiate', { method: 'POST', headers: { ...json, 'Authorization': header } });
  if (!response.ok) return fail('Quick Connect is unavailable.');
  const request = await response.json();
  response = await fetch(approveUrl, { method: 'POST', credentials: 'same-origin', headers: json, body: JSON.stringify({ code: request.Code }) });
  if (!response.ok) return fail(await response.text());
  response = await fetch(base + '/Users/AuthenticateWithQuickConnect', { method: 'POST', headers: { ...json, 'Authorization': header }, body: JSON.stringify({ Secret: request.Secret }) });
  if (!response.ok) return fail('no server accepted the sign-in. Check that your servers are connected.');
  const login = await response.json();
  const user = login.User;
  user.EnableAutoLogin = true;
  localStorage.setItem('user-' + user.Id + '-' + user.ServerId, JSON.stringify(user));
  const creds = JSON.parse(localStorage.getItem('jellyfin_credentials'));
  creds.Servers[0].AccessToken = login.AccessToken;
  creds.Servers[0].UserId = user.Id;
  localStorage.setItem('jellyfin_credentials', JSON.stringify(creds));
  localStorage.setItem('enableAutoLogin', 'true');
  window.location.replace(base + '/web/index.html');
}
main().catch(error => fail(String(error)));
</script></body></html>"#;

fn login_url(paths: &AdapterPaths) -> String {
    format!("/{}/login", paths.ui_route())
}

/// Only paths on this site, so the sign-in cannot redirect elsewhere.
fn is_local_path(next: &str) -> bool {
    next.starts_with('/') && !next.starts_with("//") && !next.contains('\\')
}

/// The callback URL: the configured one, else the public address when it is a
/// full URL, else the address the browser used (respecting a reverse proxy's
/// `X-Forwarded-*` headers).
fn redirect_uri(
    config: &OidcConfig,
    public_address: &str,
    ui_route: &str,
    headers: &HeaderMap,
) -> String {
    let configured = config.redirect_url.trim();
    if !configured.is_empty() {
        return configured.to_owned();
    }
    let path = format!("/{}/oidc/callback", ui_route.trim_matches('/'));
    let public_address = public_address.trim().trim_end_matches('/');
    if public_address.starts_with("https://") || public_address.starts_with("http://") {
        return format!("{public_address}{path}");
    }
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(',').next())
            .map(str::trim)
            .filter(|value| !value.is_empty())
    };
    let scheme = header("x-forwarded-proto").unwrap_or("http");
    let host = header("x-forwarded-host")
        .or_else(|| header("host"))
        .unwrap_or(public_address);
    format!("{scheme}://{host}{path}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uri_prefers_configuration_then_public_address_then_request() {
        let mut headers = HeaderMap::new();
        headers.insert("host", "internal:3000".parse().unwrap());
        headers.insert("x-forwarded-proto", "https".parse().unwrap());
        headers.insert("x-forwarded-host", "media.example.com".parse().unwrap());
        let mut config = OidcConfig::default();
        assert_eq!(
            redirect_uri(&config, "localhost:3000", "ui", &headers),
            "https://media.example.com/ui/oidc/callback"
        );
        assert_eq!(
            redirect_uri(&config, "https://swarm.example.com/", "proxy/ui", &headers),
            "https://swarm.example.com/proxy/ui/oidc/callback"
        );
        config.redirect_url = "https://fixed.example/cb".into();
        assert_eq!(
            redirect_uri(&config, "localhost:3000", "ui", &headers),
            "https://fixed.example/cb"
        );
        assert_eq!(
            redirect_uri(
                &OidcConfig::default(),
                "localhost:3000",
                "ui",
                &HeaderMap::new()
            ),
            "http://localhost:3000/ui/oidc/callback"
        );
    }

    #[test]
    fn only_local_paths_are_followed_after_sign_in() {
        assert!(is_local_path("/ui/user"));
        assert!(!is_local_path("//evil.example"));
        assert!(!is_local_path("https://evil.example"));
        assert!(!is_local_path("/\\evil.example"));
    }
}
