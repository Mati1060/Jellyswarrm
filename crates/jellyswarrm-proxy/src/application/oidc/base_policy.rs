//! The Jellyfin policy an account starts with when Jellyswarrm creates it.
//! Jellyfin's own default opens every library, so it is never left in place.
use serde_json::{json, Map, Value};

/// Limit a new account to nothing but signing in and playing media, until an
/// administrator or the SSO plugin's rules grant libraries.
pub(super) fn restrict(policy: &mut Map<String, Value>) {
    let restricted = json!({
        "IsAdministrator": false,
        "IsHidden": true,
        "EnableAllFolders": false,
        "EnabledFolders": [],
        "EnableContentDownloading": false,
        "EnableContentDeletion": false,
        "EnableContentDeletionFromFolders": [],
        "EnableLiveTvAccess": false,
        "EnableLiveTvManagement": false,
        "EnableSubtitleManagement": false,
        "EnableCollectionManagement": false,
        "EnablePublicSharing": false,
        "EnableRemoteControlOfOtherUsers": false,
        "EnableSharedDeviceControl": false,
        "EnableMediaPlayback": true,
        // Jellyswarrm and redirected players reach the server remotely.
        "EnableRemoteAccess": true,
    });
    if let Value::Object(restricted) = restricted {
        policy.extend(restricted);
    }
}

/// The template user's policy for a new account, which keeps its own sign-in
/// providers and is never an administrator, disabled or shown at sign-in.
pub(super) fn from_template(
    template: &Map<String, Value>,
    new_user: &Map<String, Value>,
) -> Map<String, Value> {
    let mut policy = template.clone();
    for provider in ["AuthenticationProviderId", "PasswordResetProviderId"] {
        match new_user.get(provider) {
            Some(own) => policy.insert(provider.into(), own.clone()),
            None => policy.remove(provider),
        };
    }
    policy.insert("IsAdministrator".into(), false.into());
    policy.insert("IsDisabled".into(), false.into());
    policy.insert("IsHidden".into(), true.into());
    policy
}
