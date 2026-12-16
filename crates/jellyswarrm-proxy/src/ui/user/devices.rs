//! Sign in a Jellyfin app by approving the Quick Connect code it shows, from a
//! browser already signed in to Jellyswarrm. This is how people who sign in by
//! single sign-on, and have no password to type into an app, sign their apps in.
use axum::{extract::State, response::Html, Form};
use serde::Deserialize;
use tracing::info;

use crate::{
    http::state::ManagementState,
    ui::auth::{AuthenticatedUser, UiUser},
};

#[derive(Deserialize)]
pub(crate) struct ApproveDeviceForm {
    pub(crate) code: String,
}

fn notice(success: bool, text: &str) -> Html<String> {
    let (color, icon) = if success {
        ("#2e7d32", "fa-check-circle")
    } else {
        ("#c62828", "fa-exclamation-circle")
    };
    Html(format!(
        r#"<div role="alert" style="background-color: {color}; color: white; padding: 0.75rem; border-radius: 0.25rem;"><i class="fas {icon}" style="margin-right: 0.5rem;"></i> {text}</div>"#
    ))
}

/// Approve an app's Quick Connect code for the signed-in user.
pub(crate) async fn approve_code(
    state: &ManagementState,
    user: &UiUser,
    code: &str,
) -> Result<(), &'static str> {
    // The administrator has no local account for an app to sign in as.
    match state.user_authorization.get_user_by_id(&user.id).await {
        Ok(Some(_)) => {}
        Ok(None) => return Err("Only user accounts can sign in apps."),
        Err(_) => return Err("Database error"),
    }
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.is_empty() || !code.chars().all(|c| c.is_ascii_digit()) {
        return Err("Enter the code your app shows.");
    }
    if state
        .quick_connect
        .approve(&code.as_str().into(), user.id.clone())
    {
        info!(
            "Approved Quick Connect code for {} from the web UI",
            user.username
        );
        Ok(())
    } else {
        Err("That code is unknown or expired. Start Quick Connect in the app again.")
    }
}

pub(crate) async fn approve_device(
    State(state): State<ManagementState>,
    AuthenticatedUser(user): AuthenticatedUser,
    Form(form): Form<ApproveDeviceForm>,
) -> Html<String> {
    match approve_code(&state, &user, &form.code).await {
        Ok(()) => notice(true, "Approved. Your app signs in within a few seconds."),
        Err(message) => notice(false, message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::quick_connect::ConnectSecret,
        test_support::adapters::AdapterFixture,
        ui::auth::{admin_ui_user, UserRole},
    };

    #[tokio::test]
    async fn signed_in_users_approve_their_own_app_codes() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        crate::persistence::MIGRATOR.run(&pool).await.unwrap();
        let fixture = AdapterFixture::new(pool, crate::config::AppConfig::default()).await;
        let state = fixture.management.clone();
        let local = state
            .user_authorization
            .create_user("viewer", &"pw".into())
            .await
            .unwrap();
        let user = UiUser {
            id: local.id.clone(),
            username: "viewer".into(),
            local_credential: local.local_credential.clone(),
            role: UserRole::User,
        };
        let session = state.quick_connect.initiate(
            "device".into(),
            "TV".into(),
            "Jellyfin".into(),
            "1".into(),
        );
        let approve = |code: &str, user: UiUser| {
            approve_device(
                State(state.clone()),
                AuthenticatedUser(user),
                Form(ApproveDeviceForm { code: code.into() }),
            )
        };

        let Html(html) = approve("12a", user.clone()).await;
        assert!(html.contains("Enter the code"));
        let Html(html) = approve(&session.code, admin_ui_user(&state.credentials)).await;
        assert!(html.contains("Only user accounts"));
        assert!(
            !state
                .quick_connect
                .poll(&ConnectSecret::from(session.secret.as_str()))
                .unwrap()
                .authenticated
        );

        let spaced = format!("{} {}", &session.code[..3], &session.code[3..]);
        let Html(html) = approve(&spaced, user.clone()).await;
        assert!(html.contains("Approved"), "{html}");
        let redemption = state
            .quick_connect
            .begin_redemption(&ConnectSecret::from(session.secret.as_str()))
            .ok()
            .unwrap();
        assert_eq!(redemption.user_id(), local.id.as_str());
    }
}
