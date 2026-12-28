//! OpenID Connect settings for the management UI sign-in. Read once at startup;
//! changes take effect after a restart.
use serde::{Deserialize, Deserializer, Serialize};
use std::{collections::BTreeMap, fmt};

/// `[oidc]` in `jellyswarrm.toml`, or `JELLYSWARRM_OIDC__<KEY>` variables.
/// OIDC is enabled when `issuer_url` and `client_id` are set.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) struct OidcConfig {
    /// The provider's issuer, exactly as its discovery document states it.
    #[serde(default)]
    pub(crate) issuer_url: String,
    #[serde(default)]
    pub(crate) client_id: String,
    /// Empty for a public client, which then relies on PKCE alone.
    #[serde(default)]
    pub(crate) client_secret: String,
    /// The callback URL registered at the provider, such as
    /// `https://jellyswarrm.example.com/ui/oidc/callback`. When empty it is
    /// built from `public_address` (if it has a scheme) or the request.
    #[serde(default)]
    pub(crate) redirect_url: String,
    #[serde(default = "default_scopes", deserialize_with = "string_list")]
    pub(crate) scopes: Vec<String>,
    /// The claim that names the Jellyswarrm user. Falls back to `sub`, as the
    /// Jellyfin SSO plugin does, so both pick the same name.
    #[serde(default = "default_username_claim")]
    pub(crate) username_claim: String,
    /// Where roles are read from: a claim name, or a dotted path into a JSON
    /// claim such as `realm_access.roles`. A literal dot is written `\.`.
    #[serde(default = "default_roles_claim")]
    pub(crate) roles_claim: String,
    /// When not empty, only people holding one of these roles (or an admin
    /// role) may sign in.
    #[serde(default, deserialize_with = "string_list")]
    pub(crate) allowed_roles: Vec<String>,
    /// People holding one of these roles sign in as the Jellyswarrm administrator.
    #[serde(default, deserialize_with = "string_list")]
    pub(crate) admin_roles: Vec<String>,
    /// Create a Jellyswarrm user on first sign-in when none has this name.
    #[serde(default, deserialize_with = "flag")]
    pub(crate) auto_create_users: bool,
    /// After sign-in, link the user's accounts on every backend that has
    /// administrator credentials, through admin-approved Quick Connect.
    #[serde(default = "default_true", deserialize_with = "flag")]
    pub(crate) link_backends: bool,
    /// When the SSO plugin has no link for the user on a backend, use the
    /// backend account with the same name, as the plugin itself would.
    #[serde(default = "default_true", deserialize_with = "flag")]
    pub(crate) link_by_name: bool,
    /// Apply the Jellyfin SSO plugin's role rules (library folders, admin,
    /// Live TV) on each server at sign-in, as the plugin does when someone
    /// signs in to that server directly.
    #[serde(default = "default_true", deserialize_with = "flag")]
    pub(crate) apply_plugin_access: bool,
    /// Create missing backend accounts while linking.
    #[serde(default, deserialize_with = "flag")]
    pub(crate) create_backend_users: bool,
    /// The backend user whose policy (libraries and permissions) new accounts
    /// copy. When empty they start without libraries.
    #[serde(default)]
    pub(crate) backend_user_template: String,
    /// The claim holding a profile picture URL, set on every linked server
    /// at each sign-in. Empty turns this off.
    #[serde(default = "default_picture_claim")]
    pub(crate) picture_claim: String,
    #[serde(default = "default_button_label")]
    pub(crate) button_label: String,
    /// Hide the password form on the login page. `?local=1` still shows it,
    /// so a broken provider cannot lock the administrator out.
    #[serde(default, deserialize_with = "flag")]
    pub(crate) disable_password_login: bool,
    /// `backend_user_template` for single servers, by server name. An empty
    /// value means no template there.
    #[serde(default)]
    pub(crate) backend_user_templates: BTreeMap<String, String>,
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            issuer_url: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            redirect_url: String::new(),
            scopes: default_scopes(),
            username_claim: default_username_claim(),
            roles_claim: default_roles_claim(),
            allowed_roles: Vec::new(),
            admin_roles: Vec::new(),
            auto_create_users: false,
            link_backends: true,
            link_by_name: true,
            apply_plugin_access: true,
            create_backend_users: false,
            backend_user_template: String::new(),
            picture_claim: default_picture_claim(),
            button_label: default_button_label(),
            disable_password_login: false,
            backend_user_templates: BTreeMap::new(),
        }
    }
}

impl OidcConfig {
    pub(crate) fn is_enabled(&self) -> bool {
        !self.issuer_url.trim().is_empty() && !self.client_id.trim().is_empty()
    }

    /// The template user for new accounts on this server, if any.
    pub(crate) fn backend_template(&self, server: &str) -> Option<&str> {
        // Environment variable names reach us in lowercase.
        let template = self
            .backend_user_templates
            .iter()
            .find(|(name, _)| name.trim().to_lowercase() == server.trim().to_lowercase())
            .map_or(&self.backend_user_template, |(_, template)| template)
            .trim();
        (!template.is_empty()).then_some(template)
    }
}

impl fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcConfig")
            .field("issuer_url", &self.issuer_url)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &(!self.client_secret.is_empty()).then_some("[redacted]"),
            )
            .field("redirect_url", &self.redirect_url)
            .field("scopes", &self.scopes)
            .field("username_claim", &self.username_claim)
            .field("roles_claim", &self.roles_claim)
            .field("allowed_roles", &self.allowed_roles)
            .field("admin_roles", &self.admin_roles)
            .field("auto_create_users", &self.auto_create_users)
            .field("link_backends", &self.link_backends)
            .field("link_by_name", &self.link_by_name)
            .field("apply_plugin_access", &self.apply_plugin_access)
            .field("create_backend_users", &self.create_backend_users)
            .field("backend_user_template", &self.backend_user_template)
            .field("backend_user_templates", &self.backend_user_templates)
            .field("picture_claim", &self.picture_claim)
            .field("button_label", &self.button_label)
            .field("disable_password_login", &self.disable_password_login)
            .finish()
    }
}

fn default_scopes() -> Vec<String> {
    ["openid", "profile", "email"].map(String::from).to_vec()
}
fn default_username_claim() -> String {
    "preferred_username".into()
}
fn default_roles_claim() -> String {
    "groups".into()
}
fn default_picture_claim() -> String {
    "picture".into()
}
fn default_button_label() -> String {
    "Sign in with SSO".into()
}
fn default_true() -> bool {
    true
}

/// A list from TOML, or one string from an environment variable, separated by
/// commas or whitespace.
fn string_list<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        One(String),
        Many(Vec<String>),
    }
    Ok(match Raw::deserialize(deserializer)? {
        Raw::One(value) => value
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|part| !part.is_empty())
            .map(String::from)
            .collect(),
        Raw::Many(values) => values
            .into_iter()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .collect(),
    })
}

/// A boolean from TOML, or `true`/`false`/`1`/`0`/`yes`/`no` from the environment.
fn flag<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Bool(bool),
        Text(String),
    }
    match Raw::deserialize(deserializer)? {
        Raw::Bool(value) => Ok(value),
        Raw::Text(text) => match text.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Ok(true),
            "false" | "0" | "no" | "off" | "" => Ok(false),
            other => Err(serde::de::Error::custom(format!(
                "expected true or false, found {other:?}"
            ))),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_lists_and_defaults() {
        let config: OidcConfig = toml::from_str(
            r#"
            issuer_url = "https://auth.example.com/application/o/jellyswarrm/"
            client_id = "jellyswarrm"
            roles_claim = "entitlements"
            admin_roles = ["jellyfin-admins"]
            "#,
        )
        .unwrap();
        assert!(config.is_enabled());
        assert_eq!(config.scopes, ["openid", "profile", "email"]);
        assert_eq!(config.username_claim, "preferred_username");
        assert_eq!(config.admin_roles, ["jellyfin-admins"]);
        assert!(config.link_backends && config.link_by_name);
        assert!(!config.auto_create_users && !config.create_backend_users);
    }

    #[test]
    fn environment_strings_become_lists_and_flags() {
        let config: OidcConfig = serde_json::from_value(serde_json::json!({
            "issuer_url": "https://auth.example.com",
            "client_id": "id",
            "scopes": "openid profile entitlements",
            "allowed_roles": "jellyfin-users, jellyfin-admins",
            "auto_create_users": "true",
            "link_by_name": "0",
        }))
        .unwrap();
        assert_eq!(config.scopes, ["openid", "profile", "entitlements"]);
        assert_eq!(config.allowed_roles, ["jellyfin-users", "jellyfin-admins"]);
        assert!(config.auto_create_users);
        assert!(!config.link_by_name);
    }

    #[test]
    fn templates_can_differ_per_server() {
        let mut config = OidcConfig::default();
        assert_eq!(config.backend_template("Media"), None);
        config.backend_user_template = "template".into();
        config.backend_user_templates = [("media", "movies-only"), ("plain", "")]
            .map(|(k, v)| (k.into(), v.into()))
            .into();
        assert_eq!(config.backend_template("Media"), Some("movies-only"));
        assert_eq!(config.backend_template("plain"), None);
        assert_eq!(config.backend_template("other"), Some("template"));
    }

    #[test]
    fn debug_output_hides_the_client_secret() {
        let config = OidcConfig {
            client_secret: "very-secret".into(),
            ..Default::default()
        };
        assert!(!format!("{config:?}").contains("very-secret"));
        assert!(!OidcConfig::default().is_enabled());
    }
}
