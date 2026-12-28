//! OpenID Connect sign-in workflow: decide which local account a verified
//! provider identity signs in as, then link that person's existing accounts on
//! the backends, so they never have to connect a server by hand.
//!
//! Backend accounts are found the way the Jellyfin SSO plugin finds them: by
//! the plugin's own links from provider usernames to Jellyfin users, then by
//! name. A token for the account comes from Quick Connect: the backend's
//! administrator approves the request on the user's behalf, so no backend
//! password is read, needed or changed.
use std::{sync::Arc, time::Duration};

use jellyfin_api::{ClientInfo, JellyfinClient};
use serde_json::Value;
use tracing::{error, info, warn};

use crate::{
    auth::{
        mapping_authentication::mapping_device_id,
        models::MappingAuth,
        oidc::{identities, OidcProvider, Picture, VerifiedIdentity},
        service::{LocalUser, ServerMapping},
        UserAuthorizationService,
    },
    config::AdminCredentials,
    domain::security::{decrypt_password, generate_token, HashedPassword, Password},
    servers::{storage::Server, ServerStorageService},
};

/// One backend can take this long to link before it is skipped.
const LINK_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
pub(crate) enum SignInError {
    #[error("Your account does not have access to Jellyswarrm.")]
    NotAllowed,
    #[error("There is no Jellyswarrm account named {0}. Ask the administrator to create it.")]
    NoAccount(String),
    #[error("The Jellyswarrm account {0} is already linked to another sign-in.")]
    LinkedElsewhere(String),
    #[error("Database error")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug)]
pub(crate) enum SignIn {
    Admin,
    User(Box<LocalUser>),
}

/// What happened on one backend when linking a user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BackendLink {
    Linked,
    AlreadyLinked,
    NoAdministrator,
    NoAccount,
    QuickConnectDisabled,
    /// The server's SSO plugin does not let this person's roles in.
    NotAllowed,
    Failed(String),
}

#[derive(Clone)]
pub(crate) struct OidcSignIn {
    provider: Arc<OidcProvider>,
    user_authorization: Arc<UserAuthorizationService>,
    server_storage: Arc<ServerStorageService>,
    credentials: AdminCredentials,
}

impl OidcSignIn {
    pub(crate) fn new(
        provider: Arc<OidcProvider>,
        user_authorization: Arc<UserAuthorizationService>,
        server_storage: Arc<ServerStorageService>,
        credentials: AdminCredentials,
    ) -> Self {
        Self {
            provider,
            user_authorization,
            server_storage,
            credentials,
        }
    }

    pub(crate) fn provider(&self) -> &OidcProvider {
        &self.provider
    }

    /// The local account this identity signs in as, for the management UI.
    #[cfg(test)]
    pub(crate) async fn resolve(&self, identity: &VerifiedIdentity) -> Result<SignIn, SignInError> {
        self.resolve_for(identity, false).await
    }

    /// The local account this identity signs in as. With `as_user`, an
    /// administrator signs in as their own user account instead, created if
    /// they have none: the Jellyfin web client and apps need a user account,
    /// and Jellyswarrm's administrator has none to sign them in as.
    pub(crate) async fn resolve_for(
        &self,
        identity: &VerifiedIdentity,
        as_user: bool,
    ) -> Result<SignIn, SignInError> {
        let config = self.provider.config();
        let holds = |roles: &[String]| identity.roles.iter().any(|role| roles.contains(role));
        let admin = holds(&config.admin_roles);
        if admin && !as_user {
            info!("OIDC user {} signs in as administrator", identity.username);
            return Ok(SignIn::Admin);
        }
        if !admin && !config.allowed_roles.is_empty() && !holds(&config.allowed_roles) {
            warn!(
                "OIDC user {} holds none of the allowed roles",
                identity.username
            );
            return Err(SignInError::NotAllowed);
        }

        let pool = &self.user_authorization.pool;
        if let Some(user_id) =
            identities::find_user(pool, &identity.issuer, &identity.subject).await?
        {
            if let Some(user) = self.user_authorization.get_user_by_id(&user_id).await? {
                return Ok(SignIn::User(Box::new(user)));
            }
        }

        let user = match self
            .user_authorization
            .get_user_by_username(&identity.username)
            .await?
        {
            Some(user) => user,
            None if config.auto_create_users || admin => {
                self.create_user(&identity.username).await?
            }
            None => return Err(SignInError::NoAccount(identity.username.clone())),
        };
        if identities::has_other_identity(pool, &identity.issuer, &identity.subject, &user.id)
            .await?
        {
            return Err(SignInError::LinkedElsewhere(user.original_username));
        }
        let linked = identities::link(pool, &identity.issuer, &identity.subject, &user.id).await?;
        info!(
            "Linked OIDC subject {} to Jellyswarrm user {}",
            identity.subject, user.original_username
        );
        if linked == user.id {
            return Ok(SignIn::User(Box::new(user)));
        }
        // A concurrent sign-in linked this identity first.
        self.user_authorization
            .get_user_by_id(&linked)
            .await?
            .map(|user| SignIn::User(Box::new(user)))
            .ok_or_else(|| SignInError::NoAccount(identity.username.clone()))
    }

    /// The new user gets a random password nobody knows: they sign in through
    /// the provider, and their apps through Quick Connect.
    async fn create_user(&self, username: &str) -> Result<LocalUser, sqlx::Error> {
        let password = Password::from(format!("{}{}", generate_token(), generate_token()));
        match self
            .user_authorization
            .create_user(username, &password)
            .await
        {
            Ok(user) => {
                info!("Created Jellyswarrm user {username} from OIDC sign-in");
                Ok(user)
            }
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => self
                .user_authorization
                .get_user_by_username(username)
                .await?
                .ok_or(sqlx::Error::RowNotFound),
            Err(error) => Err(error),
        }
    }

    /// Link the user's account on every backend that has none yet, and copy
    /// the provider's profile picture to every backend account of theirs.
    pub(crate) async fn link_backends(
        &self,
        user: &LocalUser,
        identity: &VerifiedIdentity,
    ) -> Vec<(String, BackendLink)> {
        let username = identity.username.as_str();
        let servers = match self.server_storage.list_servers().await {
            Ok(servers) => servers,
            Err(error) => {
                warn!("Could not list servers to link {username}: {error}");
                return Vec::new();
            }
        };
        let mappings = match self.user_authorization.list_server_mappings(&user.id).await {
            Ok(mappings) => mappings,
            Err(error) => {
                warn!("Could not list mappings to link {username}: {error}");
                return Vec::new();
            }
        };
        let picture = match &identity.picture {
            Some(url) => match self.provider.fetch_picture(url).await {
                Ok(picture) => Some(picture),
                Err(error) => {
                    warn!("Could not download the profile picture of {username}: {error}");
                    None
                }
            },
            None => None,
        };
        let key: HashedPassword = (&self.credentials.password()).into();
        let mut results = Vec::with_capacity(servers.len());
        for server in servers {
            let mapping = mappings.iter().find(|m| m.server_id == server.id);
            let outcome = tokio::time::timeout(
                LINK_TIMEOUT,
                self.sync_backend(&server, user, identity, mapping, picture.as_ref(), &key),
            )
            .await
            .unwrap_or_else(|_| BackendLink::Failed("timed out".into()));
            match &outcome {
                BackendLink::Linked => info!("Linked {username} on {} by OIDC", server.name),
                BackendLink::Failed(reason) => {
                    warn!("Could not link {username} on {}: {reason}", server.name)
                }
                _ => {}
            }
            results.push((server.name, outcome));
        }
        results
    }

    async fn sync_backend(
        &self,
        server: &Server,
        user: &LocalUser,
        identity: &VerifiedIdentity,
        mapping: Option<&ServerMapping>,
        picture: Option<&Picture>,
        key: &HashedPassword,
    ) -> BackendLink {
        let config = self.provider.config();
        let username = identity.username.as_str();
        let linked = if mapping.is_some() {
            BackendLink::AlreadyLinked
        } else {
            BackendLink::Linked
        };
        // An existing connection needs the administrator only for updates.
        if mapping.is_some() && picture.is_none() && !config.apply_plugin_access {
            return linked;
        }
        let admin = match self.admin_client(server, key).await {
            Ok(Some(admin)) => Arc::new(admin),
            Ok(None) if mapping.is_some() => return linked,
            Ok(None) => return BackendLink::NoAdministrator,
            Err(error) => return BackendLink::Failed(error),
        };
        let providers = match admin.sso_oid_providers().await {
            Ok(providers) => Some(providers),
            // The plugin is not installed.
            Err(jellyfin_api::error::Error::NotFound) => None,
            Err(error) => {
                warn!(
                    "Could not read SSO plugin settings on {}: {error}",
                    server.name
                );
                None
            }
        };
        let access = providers
            .as_ref()
            .filter(|_| config.apply_plugin_access)
            .and_then(|providers| plugin::provider_config(providers, &config.issuer_url))
            .map(|plugin| plugin::evaluate(plugin, &identity.roles));
        if access.as_ref().is_some_and(|access| !access.allowed) {
            info!(
                "The SSO plugin on {} does not allow {username}; not linking",
                server.name
            );
            return BackendLink::NotAllowed;
        }

        let (remote_id, new_user) = match mapping {
            Some(mapping) => match &mapping.auth {
                MappingAuth::QuickConnect {
                    backend_user_id, ..
                } => (Some(backend_user_id.clone()), false),
                MappingAuth::Password { username, .. } => {
                    match find_by_name(&admin, username).await {
                        Ok(id) => (id, false),
                        Err(error) => {
                            warn!("Could not find {username} on {}: {error}", server.name);
                            (None, false)
                        }
                    }
                }
            },
            None => match self
                .link_backend(
                    &admin,
                    server,
                    user,
                    username,
                    providers.as_ref(),
                    access.as_ref(),
                    key,
                )
                .await
            {
                Ok((id, created)) => (Some(id), created),
                Err(outcome) => return outcome,
            },
        };
        let Some(remote_id) = remote_id else {
            return linked;
        };
        // A new account got its access before it was connected.
        if let Some(access) = access.as_ref().filter(|_| !new_user) {
            if let Err(error) = apply_access(&admin, &remote_id, access, false).await {
                warn!(
                    "Could not apply library access for {username} on {}: {error}",
                    server.name
                );
            }
        }
        if let Some(picture) = picture {
            match admin
                .set_user_image(&remote_id, &picture.content_type, &picture.bytes)
                .await
            {
                Ok(()) => info!("Set the profile picture of {username} on {}", server.name),
                Err(error) => warn!(
                    "Could not set the profile picture of {username} on {}: {error}",
                    server.name
                ),
            }
        }
        linked
    }

    /// The server's administrator, signed in. `None` when none is stored.
    async fn admin_client(
        &self,
        server: &Server,
        key: &HashedPassword,
    ) -> Result<Option<JellyfinClient>, String> {
        let admin = match self.server_storage.get_server_admin(server.id).await {
            Ok(Some(admin)) => admin,
            Ok(None) => return Ok(None),
            Err(error) => return Err(format!("reading administrator: {error}")),
        };
        let password = decrypt_password(&admin.password, key)
            .map_err(|error| format!("decrypting administrator password: {error}"))?;
        let client = JellyfinClient::new(server.url.as_str(), crate::config::CLIENT_INFO.clone())
            .map_err(|error| format!("client: {error}"))?;
        client
            .authenticate_by_name(&admin.username, password.as_str())
            .await
            .map_err(|error| format!("administrator sign-in: {error}"))?;
        Ok(Some(client))
    }

    /// Connect the user's account on this backend. Returns its backend ID and
    /// whether the account was created.
    #[allow(clippy::too_many_arguments)]
    async fn link_backend(
        &self,
        admin_client: &Arc<JellyfinClient>,
        server: &Server,
        user: &LocalUser,
        username: &str,
        providers: Option<&Value>,
        access: Option<&plugin::PluginAccess>,
        key: &HashedPassword,
    ) -> Result<(String, bool), BackendLink> {
        let (remote_id, created) = match self
            .find_backend_user(admin_client, username, providers)
            .await
        {
            Ok(Some(id)) => (id, false),
            Ok(None) if self.provider.config().create_backend_users => {
                let account = NewAccount {
                    username: username.to_owned(),
                    server: server.name.clone(),
                    template: self
                        .provider
                        .config()
                        .backend_template(&server.name)
                        .map(str::to_owned),
                    access: access.cloned(),
                };
                // In a task of its own, so that a closed browser tab or the link
                // timeout can't stop between creating the account and limiting it.
                let created = tokio::spawn(account.create(admin_client.clone())).await;
                match created {
                    Ok(Ok(id)) => (id, true),
                    Ok(Err(outcome)) => return Err(outcome),
                    Err(error) => return Err(failed("creating account", &error)),
                }
            }
            Ok(None) => return Err(BackendLink::NoAccount),
            Err(error) => return Err(failed("finding account", &error)),
        };

        let user_client = JellyfinClient::new(
            server.url.as_str(),
            ClientInfo {
                device_id: mapping_device_id(server, &user.id),
                ..crate::config::CLIENT_INFO.clone()
            },
        )
        .map_err(|error| failed("client", &error))?;
        match user_client.quick_connect_enabled().await {
            Ok(true) => {}
            Ok(false) => return Err(BackendLink::QuickConnectDisabled),
            Err(error) => return Err(failed("checking Quick Connect", &error)),
        }
        let request = user_client
            .initiate_quick_connect()
            .await
            .map_err(|error| failed("starting Quick Connect", &error))?;
        match admin_client
            .authorize_quick_connect(&request.code, Some(&remote_id))
            .await
        {
            Ok(true) => {}
            Ok(false) => return Err(BackendLink::Failed("Quick Connect was not approved".into())),
            Err(error) => return Err(failed("approving Quick Connect", &error)),
        }
        let auth: jellyfin_api::models::AuthResponse = user_client
            .authenticate_with_quick_connect(&request.secret)
            .await
            .map_err(|error| failed("redeeming Quick Connect", &error))?;
        if auth.access_token.is_empty() || !same_backend_id(&auth.user.id, &remote_id) {
            return Err(BackendLink::Failed(
                "the backend signed in another account".into(),
            ));
        }
        self.user_authorization
            .add_quick_connect_mapping(
                &user.id,
                server,
                &auth.user.name,
                &auth.user.id,
                &auth.access_token,
                key,
            )
            .await
            .map_err(|error| failed("saving the connection", &error))?;
        Ok((auth.user.id, created))
    }

    /// The backend account for this username: the SSO plugin's link first,
    /// then (when allowed) the account with the same name.
    async fn find_backend_user(
        &self,
        admin: &JellyfinClient,
        username: &str,
        providers: Option<&Value>,
    ) -> Result<Option<String>, jellyfin_api::error::Error> {
        let link = providers.and_then(|providers| {
            sso_plugin_link(providers, &self.provider.config().issuer_url, username)
        });
        let link_by_name = self.provider.config().link_by_name;
        if link.is_none() && !link_by_name {
            return Ok(None);
        }
        let users = admin.get_users().await?;
        // The plugin keeps links to deleted users; like the plugin, skip
        // those and look the account up by name.
        if let Some(link) = link {
            if let Some(user) = users.iter().find(|user| same_backend_id(&user.id, &link)) {
                return Ok(Some(user.id.clone()));
            }
            warn!("The SSO plugin links {username} to user {link}, which does not exist");
        }
        if !link_by_name {
            return Ok(None);
        }
        Ok(users
            .into_iter()
            .find(|user| user.name.eq_ignore_ascii_case(username))
            .map(|user| user.id))
    }
}

fn failed(what: &str, error: &dyn std::fmt::Display) -> BackendLink {
    BackendLink::Failed(format!("{what}: {error}"))
}

/// A backend account to create for someone who has none.
struct NewAccount {
    username: String,
    server: String,
    /// The backend user whose policy it gets, instead of the restricted one.
    template: Option<String>,
    /// The SSO plugin's rules, applied on top.
    access: Option<plugin::PluginAccess>,
}

impl NewAccount {
    /// Create and limit the account. One that can't be limited is deleted again,
    /// because Jellyfin gives new accounts every library.
    async fn create(self, admin: Arc<JellyfinClient>) -> Result<String, BackendLink> {
        let Self {
            username, server, ..
        } = &self;
        // Never passwordless: an empty password would let anyone in.
        let password = format!("{}{}", generate_token(), generate_token());
        let id = admin
            .create_user(username, Some(&password))
            .await
            .map_err(|error| failed("creating account", &error))?
            .id;
        if let Err(reason) = self.limit(&admin, &id).await {
            if let Err(error) = admin.delete_user(&id).await {
                error!(
                    "{username} on {server} still has Jellyfin's default rights, and could not be deleted: {error}"
                );
            }
            return Err(failed("limiting the new account", &reason));
        }
        let policy = match self.template {
            Some(_) => "template",
            None => "restricted",
        };
        info!("Created {username} on {server} with {policy} policy");
        Ok(id)
    }

    async fn limit(&self, admin: &JellyfinClient, id: &str) -> Result<(), String> {
        let read = |error| format!("reading policy: {error}");
        let write = |error| format!("writing policy: {error}");
        let mut policy = user_policy(admin, id).await.map_err(read)?;
        match &self.template {
            Some(name) => {
                let template = find_by_name(admin, name)
                    .await
                    .map_err(|error| format!("finding template user {name}: {error}"))?
                    // The new account can't be its own template.
                    .filter(|template| !same_backend_id(template, id))
                    .ok_or_else(|| format!("there is no template user {name}"))?;
                let template = user_policy(admin, &template).await.map_err(read)?;
                policy = base_policy::from_template(&template, &policy);
            }
            None => base_policy::restrict(&mut policy),
        }
        admin
            .update_user_policy(id, &Value::Object(policy))
            .await
            .map_err(write)?;
        if let Some(access) = &self.access {
            apply_access(admin, id, access, true).await.map_err(write)?;
        }
        Ok(())
    }
}

async fn user_policy(
    admin: &JellyfinClient,
    id: &str,
) -> Result<serde_json::Map<String, Value>, jellyfin_api::error::Error> {
    let user = admin.get_user_json(id).await?;
    user.get("Policy")
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| jellyfin_api::error::Error::InvalidResponse("the user has no policy".into()))
}

/// Write the plugin's access rules into the backend user's policy.
async fn apply_access(
    admin: &JellyfinClient,
    remote_id: &str,
    access: &plugin::PluginAccess,
    new_user: bool,
) -> Result<(), jellyfin_api::error::Error> {
    let mut policy = user_policy(admin, remote_id).await?;
    if plugin::apply(&mut policy, access, new_user) {
        admin
            .update_user_policy(remote_id, &Value::Object(policy))
            .await?;
    }
    Ok(())
}

async fn find_by_name(
    admin: &JellyfinClient,
    username: &str,
) -> Result<Option<String>, jellyfin_api::error::Error> {
    Ok(admin
        .get_users()
        .await?
        .into_iter()
        .find(|user| user.name.eq_ignore_ascii_case(username))
        .map(|user| user.id))
}

/// Jellyfin writes user IDs with and without dashes.
fn same_backend_id(a: &str, b: &str) -> bool {
    let normalize = |id: &str| id.replace('-', "").to_ascii_lowercase();
    normalize(a) == normalize(b)
}

/// The Jellyfin user the SSO plugin linked to `username`. Providers whose
/// endpoint is this issuer are searched first; when none is, all of them are.
pub(crate) fn sso_plugin_link(providers: &Value, issuer: &str, username: &str) -> Option<String> {
    let providers: Vec<&Value> = providers.as_object()?.values().collect();
    let field = |config: &Value, name: &str| -> Option<Value> {
        config
            .as_object()?
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone())
    };
    let issuer = issuer.trim().trim_end_matches('/');
    let same_issuer: Vec<&Value> = providers
        .iter()
        .copied()
        .filter(|config| {
            field(config, "OidEndpoint")
                .and_then(|endpoint| endpoint.as_str().map(str::to_owned))
                .is_some_and(|endpoint| endpoint.trim().trim_end_matches('/') == issuer)
        })
        .collect();
    let searched = if same_issuer.is_empty() {
        providers
    } else {
        same_issuer
    };
    let links: Vec<serde_json::Map<String, Value>> = searched
        .into_iter()
        .filter_map(|config| field(config, "CanonicalLinks"))
        .filter_map(|links| links.as_object().cloned())
        .collect();
    let exact = links.iter().find_map(|links| links.get(username));
    let any_case = || {
        links.iter().find_map(|links| {
            links
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(username))
                .map(|(_, id)| id)
        })
    };
    exact
        .or_else(any_case)
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty() && *id != "00000000-0000-0000-0000-000000000000")
        .map(String::from)
}

mod base_policy;
mod plugin;

#[cfg(test)]
mod tests;
