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
use tracing::{info, warn};

use crate::{
    auth::{
        mapping_authentication::mapping_device_id,
        oidc::{identities, OidcProvider, VerifiedIdentity},
        service::LocalUser,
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

    /// The local account this identity signs in as.
    pub(crate) async fn resolve(&self, identity: &VerifiedIdentity) -> Result<SignIn, SignInError> {
        let config = self.provider.config();
        let holds = |roles: &[String]| identity.roles.iter().any(|role| roles.contains(role));
        if holds(&config.admin_roles) {
            info!("OIDC user {} signs in as administrator", identity.username);
            return Ok(SignIn::Admin);
        }
        if !config.allowed_roles.is_empty() && !holds(&config.allowed_roles) {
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
            None if config.auto_create_users => self.create_user(&identity.username).await?,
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

    /// Link the user's account on every backend that has none yet.
    pub(crate) async fn link_backends(
        &self,
        user: &LocalUser,
        username: &str,
    ) -> Vec<(String, BackendLink)> {
        let servers = match self.server_storage.list_servers().await {
            Ok(servers) => servers,
            Err(error) => {
                warn!("Could not list servers to link {username}: {error}");
                return Vec::new();
            }
        };
        let mapped: Vec<_> = match self.user_authorization.list_server_mappings(&user.id).await {
            Ok(mappings) => mappings.into_iter().map(|m| m.server_id).collect(),
            Err(error) => {
                warn!("Could not list mappings to link {username}: {error}");
                return Vec::new();
            }
        };
        let key: HashedPassword = (&self.credentials.password()).into();
        let mut results = Vec::with_capacity(servers.len());
        for server in servers {
            let outcome = if mapped.contains(&server.id) {
                BackendLink::AlreadyLinked
            } else {
                tokio::time::timeout(
                    LINK_TIMEOUT,
                    self.link_backend(&server, user, username, &key),
                )
                .await
                .unwrap_or_else(|_| BackendLink::Failed("timed out".into()))
            };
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

    async fn link_backend(
        &self,
        server: &Server,
        user: &LocalUser,
        username: &str,
        key: &HashedPassword,
    ) -> BackendLink {
        let failed = |what: &str, error: &dyn std::fmt::Display| {
            BackendLink::Failed(format!("{what}: {error}"))
        };
        let admin = match self.server_storage.get_server_admin(server.id).await {
            Ok(Some(admin)) => admin,
            Ok(None) => return BackendLink::NoAdministrator,
            Err(error) => return failed("reading administrator", &error),
        };
        let password = match decrypt_password(&admin.password, key) {
            Ok(password) => password,
            Err(error) => return failed("decrypting administrator password", &error),
        };
        let admin_client =
            match JellyfinClient::new(server.url.as_str(), crate::config::CLIENT_INFO.clone()) {
                Ok(client) => client,
                Err(error) => return failed("client", &error),
            };
        if let Err(error) = admin_client
            .authenticate_by_name(&admin.username, password.as_str())
            .await
        {
            return failed("administrator sign-in", &error);
        }

        let remote_id = match self.find_backend_user(&admin_client, username).await {
            Ok(Some(id)) => id,
            Ok(None) if self.provider.config().create_backend_users => {
                // Never passwordless: an empty password would let anyone in.
                let password = format!("{}{}", generate_token(), generate_token());
                match admin_client.create_user(username, Some(&password)).await {
                    Ok(created) => {
                        info!("Created {username} on {} for OIDC sign-in", server.name);
                        created.id
                    }
                    Err(error) => return failed("creating account", &error),
                }
            }
            Ok(None) => return BackendLink::NoAccount,
            Err(error) => return failed("finding account", &error),
        };

        let user_client = match JellyfinClient::new(
            server.url.as_str(),
            ClientInfo {
                device_id: mapping_device_id(server, &user.id),
                ..crate::config::CLIENT_INFO.clone()
            },
        ) {
            Ok(client) => client,
            Err(error) => return failed("client", &error),
        };
        match user_client.quick_connect_enabled().await {
            Ok(true) => {}
            Ok(false) => return BackendLink::QuickConnectDisabled,
            Err(error) => return failed("checking Quick Connect", &error),
        }
        let request = match user_client.initiate_quick_connect().await {
            Ok(request) => request,
            Err(error) => return failed("starting Quick Connect", &error),
        };
        match admin_client
            .authorize_quick_connect(&request.code, Some(&remote_id))
            .await
        {
            Ok(true) => {}
            Ok(false) => return BackendLink::Failed("Quick Connect was not approved".into()),
            Err(error) => return failed("approving Quick Connect", &error),
        }
        let auth: jellyfin_api::models::AuthResponse = match user_client
            .authenticate_with_quick_connect(&request.secret)
            .await
        {
            Ok(auth) => auth,
            Err(error) => return failed("redeeming Quick Connect", &error),
        };
        if auth.access_token.is_empty() || !same_backend_id(&auth.user.id, &remote_id) {
            return BackendLink::Failed("the backend signed in another account".into());
        }
        match self
            .user_authorization
            .add_quick_connect_mapping(
                &user.id,
                server,
                &auth.user.name,
                &auth.user.id,
                &auth.access_token,
                key,
            )
            .await
        {
            Ok(_) => BackendLink::Linked,
            Err(error) => failed("saving the connection", &error),
        }
    }

    /// The backend account for this username: the SSO plugin's link first,
    /// then (when allowed) the account with the same name.
    async fn find_backend_user(
        &self,
        admin: &JellyfinClient,
        username: &str,
    ) -> Result<Option<String>, jellyfin_api::error::Error> {
        match admin.sso_oid_providers().await {
            Ok(providers) => {
                if let Some(id) =
                    sso_plugin_link(&providers, &self.provider.config().issuer_url, username)
                {
                    return Ok(Some(id));
                }
            }
            // The plugin is not installed.
            Err(jellyfin_api::error::Error::NotFound) => {}
            Err(error) => warn!("Could not read SSO plugin links: {error}"),
        }
        if !self.provider.config().link_by_name {
            return Ok(None);
        }
        Ok(admin
            .get_users()
            .await?
            .into_iter()
            .find(|user| user.name.eq_ignore_ascii_case(username))
            .map(|user| user.id))
    }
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

#[cfg(test)]
mod tests;
