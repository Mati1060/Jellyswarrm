//! The Jellyfin SSO plugin's role rules, applied the way the plugin applies
//! them when someone signs in to a server directly: which roles may sign in,
//! which make an administrator, which library folders and Live TV rights each
//! role grants. The rules are read from each server's own plugin settings, so
//! every server keeps its own mapping. Roles compare exactly, as in the plugin.
use serde_json::{Map, Value};

/// The plugin's settings for the provider with this issuer. With no provider
/// for the issuer, the only provider configured, if there is just one.
pub(super) fn provider_config<'a>(providers: &'a Value, issuer: &str) -> Option<&'a Value> {
    let providers = providers.as_object()?;
    let issuer = issuer.trim().trim_end_matches('/');
    providers
        .values()
        .find(|config| {
            field(config, "OidEndpoint")
                .and_then(Value::as_str)
                .is_some_and(|endpoint| endpoint.trim().trim_end_matches('/') == issuer)
        })
        .or_else(|| match providers.len() {
            1 => providers.values().next(),
            _ => None,
        })
}

/// What the plugin would grant for these roles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PluginAccess {
    pub(super) allowed: bool,
    pub(super) admin: bool,
    enable_authorization: bool,
    enable_all_folders: bool,
    folders: Vec<String>,
    live_tv: bool,
    live_tv_management: bool,
    preserve_admin: bool,
    content_downloading: Option<bool>,
    content_downloading_every_login: bool,
    default_provider: Option<String>,
}

fn field<'a>(config: &'a Value, name: &str) -> Option<&'a Value> {
    config
        .as_object()?
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

fn flag(config: &Value, name: &str) -> bool {
    field(config, name)
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn strings(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(String::from)
        .collect()
}

pub(super) fn evaluate(config: &Value, roles: &[String]) -> PluginAccess {
    let allowed_roles = strings(field(config, "Roles"));
    let admin_roles = strings(field(config, "AdminRoles"));
    let live_tv_roles = strings(field(config, "LiveTvRoles"));
    let live_tv_management_roles = strings(field(config, "LiveTvManagementRoles"));
    let folder_roles = flag(config, "EnableFolderRoles");
    let live_tv_by_role = flag(config, "EnableLiveTvRoles");
    let holds = |list: &[String]| roles.iter().any(|role| list.contains(role));

    let mut folders = if folder_roles {
        Vec::new()
    } else {
        strings(field(config, "EnabledFolders"))
    };
    if folder_roles {
        for map in field(config, "FolderRoleMapping")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let role = field(map, "Role").and_then(Value::as_str).map(str::trim);
            if role.is_some_and(|role| roles.iter().any(|held| held == role)) {
                folders.extend(strings(field(map, "Folders")));
            }
        }
    }
    let default_provider = field(config, "DefaultProvider")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|provider| !provider.is_empty())
        .map(String::from);
    PluginAccess {
        allowed: allowed_roles.is_empty() || holds(&allowed_roles),
        admin: holds(&admin_roles),
        enable_authorization: flag(config, "EnableAuthorization"),
        enable_all_folders: flag(config, "EnableAllFolders"),
        folders,
        live_tv: flag(config, "EnableLiveTv") || (live_tv_by_role && holds(&live_tv_roles)),
        live_tv_management: flag(config, "EnableLiveTvManagement")
            || (live_tv_by_role && holds(&live_tv_management_roles)),
        preserve_admin: flag(config, "PreserveAdminPermissions"),
        content_downloading: field(config, "EnableContentDownloading").and_then(Value::as_bool),
        content_downloading_every_login: flag(config, "ApplyContentDownloadPermissionOnEveryLogin"),
        default_provider,
    }
}

/// Write the access into a Jellyfin user policy. Returns whether it changed.
pub(super) fn apply(
    policy: &mut Map<String, Value>,
    access: &PluginAccess,
    new_user: bool,
) -> bool {
    let before = policy.clone();
    if access.enable_authorization {
        let was_admin = policy
            .get("IsAdministrator")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let admin = access.admin || (access.preserve_admin && was_admin);
        policy.insert("IsAdministrator".into(), admin.into());
        policy.insert("EnableAllFolders".into(), access.enable_all_folders.into());
        if !access.enable_all_folders {
            let folders: Vec<Value> = access
                .folders
                .iter()
                .filter_map(|folder| uuid::Uuid::parse_str(folder.trim()).ok())
                .map(|id| Value::String(id.simple().to_string()))
                .collect();
            policy.insert("EnabledFolders".into(), Value::Array(folders));
        }
        if let Some(downloading) = access
            .content_downloading
            .filter(|_| new_user || access.content_downloading_every_login)
        {
            policy.insert("EnableContentDownloading".into(), downloading.into());
        }
    }
    policy.insert("EnableLiveTvAccess".into(), access.live_tv.into());
    policy.insert(
        "EnableLiveTvManagement".into(),
        access.live_tv_management.into(),
    );
    if let Some(provider) = &access.default_provider {
        policy.insert("AuthenticationProviderId".into(), provider.clone().into());
    }
    *policy != before
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const MOVIES: &str = "11111111-1111-1111-1111-111111111111";
    const KIDS: &str = "22222222-2222-2222-2222-222222222222";

    fn config() -> Value {
        json!({
            "OidEndpoint": "https://auth.example.com/",
            "EnableAuthorization": true,
            "Roles": ["jellyfin"],
            "AdminRoles": ["jellyfin-admin"],
            "EnableFolderRoles": true,
            "FolderRoleMapping": [
                {"Role": "movies", "Folders": [MOVIES]},
                {"Role": "kids", "Folders": [KIDS, "not-an-id"]},
            ],
            "EnableLiveTvRoles": true,
            "LiveTvRoles": ["tv"],
        })
    }

    fn roles(roles: &[&str]) -> Vec<String> {
        roles.iter().map(|role| role.to_string()).collect()
    }

    #[test]
    fn entitlements_choose_folders_admin_and_live_tv() {
        let access = evaluate(&config(), &roles(&["jellyfin", "movies", "tv"]));
        assert!(access.allowed && !access.admin && access.live_tv);
        let mut policy = json!({
            "IsAdministrator": true, "EnableAllFolders": true, "EnabledFolders": [],
            "AuthenticationProviderId": "kept", "EnableLiveTvAccess": false,
        })
        .as_object()
        .unwrap()
        .clone();
        assert!(apply(&mut policy, &access, false));
        assert_eq!(policy["IsAdministrator"], false);
        assert_eq!(policy["EnableAllFolders"], false);
        assert_eq!(policy["EnabledFolders"], json!([MOVIES.replace('-', "")]));
        assert_eq!(policy["EnableLiveTvAccess"], true);
        assert_eq!(policy["AuthenticationProviderId"], "kept");
        // Applying the same access again changes nothing.
        assert!(!apply(&mut policy, &access, false));

        let kids = evaluate(&config(), &roles(&["jellyfin", "kids", "Movies"]));
        apply(&mut policy, &kids, false);
        assert_eq!(policy["EnabledFolders"], json!([KIDS.replace('-', "")]));

        assert!(!evaluate(&config(), &roles(&["movies"])).allowed);
        assert!(evaluate(&config(), &roles(&["jellyfin-admin"])).admin);
    }

    #[test]
    fn without_authorization_only_live_tv_is_managed() {
        let mut config = config();
        config["EnableAuthorization"] = json!(false);
        let mut policy = json!({"IsAdministrator": true, "EnabledFolders": [MOVIES]})
            .as_object()
            .unwrap()
            .clone();
        apply(&mut policy, &evaluate(&config, &roles(&["kids"])), false);
        assert_eq!(policy["IsAdministrator"], true);
        assert_eq!(policy["EnabledFolders"], json!([MOVIES]));
        assert_eq!(policy["EnableLiveTvAccess"], false);
    }

    #[test]
    fn the_provider_for_the_issuer_is_chosen() {
        let providers = json!({"a": {"OidEndpoint": "https://other"}, "b": config()});
        assert_eq!(
            provider_config(&providers, "https://auth.example.com"),
            Some(&providers["b"])
        );
        assert_eq!(provider_config(&providers, "https://unknown"), None);
        let single = json!({"only": {"OidEndpoint": "https://other"}});
        assert_eq!(
            provider_config(&single, "https://unknown"),
            Some(&single["only"])
        );
    }
}
