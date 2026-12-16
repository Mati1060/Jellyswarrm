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
    ui::auth::{admin_ui_user, AuthSession, UiUser, UserRole},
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
    let (user, local) = match oidc.resolve(&identity).await {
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
        let results = oidc.link_backends(&local, &identity.username).await;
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
