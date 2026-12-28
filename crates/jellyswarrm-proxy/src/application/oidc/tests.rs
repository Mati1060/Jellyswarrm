use super::*;
use crate::{
    auth::{models::MappingAuth, oidc::tests::TestProvider},
    config::{oidc::OidcConfig, AppConfig, MediaStreamingMode},
    domain::{ids::ServerId, security::encrypt_password},
    persistence::MIGRATOR,
};
use serde_json::json;
use wiremock::{
    matchers::{body_partial_json, header_regex, method, path, query_param},
    Mock, MockServer, ResponseTemplate,
};

struct Fixture {
    sign_in: OidcSignIn,
    users: Arc<UserAuthorizationService>,
    storage: Arc<ServerStorageService>,
    credentials: AdminCredentials,
}

async fn fixture(config: OidcConfig) -> Fixture {
    let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
    MIGRATOR.run(&pool).await.unwrap();
    let storage = Arc::new(ServerStorageService::new(pool.clone()));
    let users = Arc::new(UserAuthorizationService::new(pool));
    let credentials = AppConfig::default().admin_credentials();
    let provider = Arc::new(OidcProvider::with_client(config, reqwest::Client::new()));
    Fixture {
        sign_in: OidcSignIn::new(
            provider,
            users.clone(),
            storage.clone(),
            credentials.clone(),
        ),
        users,
        storage,
        credentials,
    }
}

fn config() -> OidcConfig {
    OidcConfig {
        issuer_url: "https://auth.example.com/".into(),
        client_id: "jellyswarrm".into(),
        roles_claim: "entitlements".into(),
        ..Default::default()
    }
}

fn identity(subject: &str, username: &str, roles: &[&str]) -> VerifiedIdentity {
    VerifiedIdentity {
        issuer: "https://auth.example.com/".into(),
        subject: subject.into(),
        username: username.into(),
        roles: roles.iter().map(|role| role.to_string()).collect(),
        picture: None,
    }
}

fn user(sign_in: Result<SignIn, SignInError>) -> LocalUser {
    match sign_in {
        Ok(SignIn::User(user)) => *user,
        other => panic!("expected a user sign-in, got {other:?}"),
    }
}

#[tokio::test]
async fn existing_users_are_linked_by_name_and_then_by_subject() {
    let test = fixture(config()).await;
    let alice = test.users.create_user("Alice", &"pw".into()).await.unwrap();

    let signed_in = user(test.sign_in.resolve(&identity("s-1", "alice", &[])).await);
    assert_eq!(signed_in.id, alice.id);
    // The link holds even after the provider renames the person.
    let renamed = user(test.sign_in.resolve(&identity("s-1", "alice2", &[])).await);
    assert_eq!(renamed.id, alice.id);
    // Another provider identity cannot take over the linked account by name.
    assert!(matches!(
        test.sign_in.resolve(&identity("s-2", "alice", &[])).await,
        Err(SignInError::LinkedElsewhere(_))
    ));
    assert!(matches!(
        test.sign_in.resolve(&identity("s-3", "nobody", &[])).await,
        Err(SignInError::NoAccount(_))
    ));
}

#[tokio::test]
async fn roles_decide_access_and_administration() {
    let test = fixture(OidcConfig {
        allowed_roles: vec!["jellyfin-users".into()],
        admin_roles: vec!["jellyfin-admins".into()],
        auto_create_users: true,
        ..config()
    })
    .await;
    assert!(matches!(
        test.sign_in
            .resolve(&identity("s-1", "admin", &["jellyfin-admins"]))
            .await,
        Ok(SignIn::Admin)
    ));
    assert!(matches!(
        test.sign_in
            .resolve(&identity("s-2", "guest", &["other"]))
            .await,
        Err(SignInError::NotAllowed)
    ));
    let created = user(
        test.sign_in
            .resolve(&identity("s-3", "bob", &["jellyfin-users"]))
            .await,
    );
    assert_eq!(created.original_username, "bob");
    // Nobody can sign in with the generated password's absence.
    assert!(!created
        .local_credential
        .verify_async(&"".into())
        .await
        .unwrap());
}

#[tokio::test]
async fn administrators_sign_in_as_their_user_account_for_jellyfin() {
    let test = fixture(OidcConfig {
        allowed_roles: vec!["jellyfin-users".into()],
        admin_roles: vec!["jellyfin-admins".into()],
        ..config()
    })
    .await;
    let mati = identity("s-1", "mati", &["jellyfin-admins"]);
    assert!(matches!(
        test.sign_in.resolve_for(&mati, false).await,
        Ok(SignIn::Admin)
    ));
    // Created although users are not created automatically, and allowed
    // without an allowed role.
    let created = user(test.sign_in.resolve_for(&mati, true).await);
    assert_eq!(created.original_username, "mati");
    let again = user(test.sign_in.resolve_for(&mati, true).await);
    assert_eq!(again.id, created.id);
    // Others still need an account.
    assert!(matches!(
        test.sign_in
            .resolve_for(&identity("s-2", "bob", &["jellyfin-users"]), true)
            .await,
        Err(SignInError::NoAccount(_))
    ));
}

#[test]
fn sso_plugin_links_prefer_the_matching_provider() {
    let providers = json!({
        "other": {"OidEndpoint": "https://other.example", "CanonicalLinks": {"alice": "wrong"}},
        "main": {"OidEndpoint": "https://auth.example.com", "CanonicalLinks": {"Alice": "1111-2222"}},
    });
    assert_eq!(
        sso_plugin_link(&providers, "https://auth.example.com/", "alice").as_deref(),
        Some("1111-2222")
    );
    // An unknown issuer searches every provider.
    assert_eq!(
        sso_plugin_link(&providers, "https://new.example", "alice").as_deref(),
        Some("wrong")
    );
    assert_eq!(
        sso_plugin_link(&providers, "https://auth.example.com", "bob"),
        None
    );
    assert_eq!(sso_plugin_link(&json!([]), "x", "alice"), None);
}

/// A Jellyfin backend with the SSO plugin, an administrator, and Quick Connect.
async fn start_backend(test: &Fixture, plugin_links: Value) -> (MockServer, ServerId) {
    let backend = MockServer::start().await;
    let server = test
        .storage
        .add_server("media", &backend.uri(), 1, MediaStreamingMode::Proxy)
        .await
        .unwrap();
    let password =
        encrypt_password(&"admin-pw".into(), &test.credentials.password().into()).unwrap();
    test.storage
        .add_server_admin(server, "root", &password)
        .await
        .unwrap();
    Mock::given(method("POST"))
        .and(path("/Users/AuthenticateByName"))
        .and(body_partial_json(
            json!({"Username": "root", "Pw": "admin-pw"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "AccessToken": "admin-token", "User": {"Id": "root-id", "Name": "root"}
        })))
        .mount(&backend)
        .await;
    Mock::given(method("GET"))
        .and(path("/sso/OID/Get"))
        .and(header_regex("authorization", "admin-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(plugin_links))
        .mount(&backend)
        .await;
    Mock::given(method("GET"))
        .and(path("/Users"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"Id": "namesake-id", "Name": "Carol"},
            {"Id": "aaaabbbb", "Name": "Alice B"}
        ])))
        .mount(&backend)
        .await;
    Mock::given(method("GET"))
        .and(wiremock::matchers::path_regex("^/Users/[^/]+$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "Id": "x", "Policy": {
                "IsAdministrator": false, "EnableAllFolders": true, "EnabledFolders": [],
                "EnableLiveTvAccess": true, "AuthenticationProviderId": "p",
                "PasswordResetProviderId": "r"
            }
        })))
        .mount(&backend)
        .await;
    Mock::given(method("GET"))
        .and(path("/QuickConnect/Enabled"))
        .respond_with(ResponseTemplate::new(200).set_body_json(true))
        .mount(&backend)
        .await;
    Mock::given(method("POST"))
        .and(path("/QuickConnect/Initiate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "Secret": "qc-secret", "Code": "424242", "Authenticated": false
        })))
        .mount(&backend)
        .await;
    (backend, server)
}

async fn expect_approval(backend: &MockServer, remote_id: &str, name: &str) {
    Mock::given(method("POST"))
        .and(path("/QuickConnect/Authorize"))
        .and(query_param("code", "424242"))
        .and(query_param("userId", remote_id))
        .and(header_regex("authorization", "admin-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(true))
        .expect(1)
        .mount(backend)
        .await;
    Mock::given(method("POST"))
        .and(path("/Users/AuthenticateWithQuickConnect"))
        .and(body_partial_json(json!({"Secret": "qc-secret"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "AccessToken": "user-token",
            "User": {"Id": remote_id.replace('-', ""), "Name": name}
        })))
        .expect(1)
        .mount(backend)
        .await;
}

#[tokio::test]
async fn backends_are_linked_through_the_sso_plugin_and_quick_connect() {
    let test = fixture(config()).await;
    let alice = test.users.create_user("alice", &"pw".into()).await.unwrap();
    let (backend, server) = start_backend(
        &test,
        json!({"authentik": {
            "OidEndpoint": "https://auth.example.com/",
            "CanonicalLinks": {"alice": "aaaa-bbbb"}
        }}),
    )
    .await;
    expect_approval(&backend, "aaaabbbb", "alice").await;

    let results = test
        .sign_in
        .link_backends(&alice, &identity("s", "alice", &[]))
        .await;
    assert_eq!(results, [("media".to_string(), BackendLink::Linked)]);
    let mappings = test.users.list_server_mappings(&alice.id).await.unwrap();
    assert_eq!(mappings.len(), 1);
    assert_eq!(mappings[0].server_id, server);
    assert!(matches!(
        &mappings[0].auth,
        MappingAuth::QuickConnect { backend_user_id, .. } if backend_user_id == "aaaabbbb"
    ));

    // A second sign-in leaves the existing connection alone.
    assert_eq!(
        test.sign_in
            .link_backends(&alice, &identity("s", "alice", &[]))
            .await,
        [("media".to_string(), BackendLink::AlreadyLinked)]
    );
}

#[tokio::test]
async fn without_a_plugin_link_the_same_name_is_used_only_when_allowed() {
    let test = fixture(config()).await;
    let carol = test.users.create_user("carol", &"pw".into()).await.unwrap();
    let (backend, _) = start_backend(&test, json!({})).await;
    expect_approval(&backend, "namesake-id", "Carol").await;
    assert_eq!(
        test.sign_in
            .link_backends(&carol, &identity("s", "carol", &[]))
            .await,
        [("media".to_string(), BackendLink::Linked)]
    );

    let strict = fixture(OidcConfig {
        link_by_name: false,
        ..config()
    })
    .await;
    let carol = strict
        .users
        .create_user("carol", &"pw".into())
        .await
        .unwrap();
    let _backend = start_backend(&strict, json!({})).await;
    assert_eq!(
        strict
            .sign_in
            .link_backends(&carol, &identity("s", "carol", &[]))
            .await,
        [("media".to_string(), BackendLink::NoAccount)]
    );
}

#[tokio::test]
async fn a_plugin_link_to_a_deleted_user_falls_back_to_the_name() {
    let test = fixture(config()).await;
    let carol = test.users.create_user("carol", &"pw".into()).await.unwrap();
    let (backend, _) = start_backend(
        &test,
        json!({"authentik": {
            "OidEndpoint": "https://auth.example.com/",
            "CanonicalLinks": {"carol": "dead-beef"}
        }}),
    )
    .await;
    expect_approval(&backend, "namesake-id", "Carol").await;
    assert_eq!(
        test.sign_in
            .link_backends(&carol, &identity("s", "carol", &[]))
            .await,
        [("media".to_string(), BackendLink::Linked)]
    );
}

#[tokio::test]
async fn servers_without_administrator_credentials_are_skipped() {
    let test = fixture(config()).await;
    let dave = test.users.create_user("dave", &"pw".into()).await.unwrap();
    test.storage
        .add_server("plain", "http://127.0.0.1:9", 1, MediaStreamingMode::Proxy)
        .await
        .unwrap();
    assert_eq!(
        test.sign_in
            .link_backends(&dave, &identity("s", "dave", &[]))
            .await,
        [("plain".to_string(), BackendLink::NoAdministrator)]
    );
}

#[tokio::test]
async fn a_full_sign_in_resolves_the_verified_identity() {
    let provider = TestProvider::start().await;
    let test = fixture(OidcConfig {
        auto_create_users: true,
        ..provider.config()
    })
    .await;
    let pending = test
        .sign_in
        .provider()
        .begin("https://swarm.example/ui/oidc/callback".into(), None)
        .await
        .unwrap()
        .pending;
    provider
        .issue(
            "code",
            provider.claims(&pending, json!({"preferred_username": "erin"})),
            json!({"sub": "subject-1", "entitlements": ["jellyfin-users"]}),
        )
        .await;
    let identity = test
        .sign_in
        .provider()
        .complete(
            &pending,
            &crate::auth::oidc::Callback {
                code: Some("code".into()),
                state: Some(pending.state.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let erin = user(test.sign_in.resolve(&identity).await);
    assert_eq!(erin.original_username, "erin");
}

const MOVIES: &str = "11111111111111111111111111111111";

#[tokio::test]
async fn entitlements_set_library_access_and_the_picture_on_each_sign_in() {
    let provider = TestProvider::start().await;
    Mock::given(method("GET"))
        .and(path("/avatar.png"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/png")
                .set_body_bytes(vec![0x89, b'P', b'N']),
        )
        .mount(&provider.server)
        .await;
    let test = fixture(OidcConfig {
        issuer_url: "https://auth.example.com/".into(),
        ..provider.config()
    })
    .await;
    let alice = test.users.create_user("alice", &"pw".into()).await.unwrap();
    let (backend, _) = start_backend(
        &test,
        json!({"authentik": {
            "OidEndpoint": "https://auth.example.com",
            "CanonicalLinks": {"alice": "aaaa-bbbb"},
            "EnableAuthorization": true,
            "Roles": ["jellyfin"],
            "EnableFolderRoles": true,
            "FolderRoleMapping": [{"Role": "movies", "Folders": [MOVIES]}],
        }}),
    )
    .await;
    expect_approval(&backend, "aaaabbbb", "alice").await;
    Mock::given(method("POST"))
        .and(path("/Users/aaaabbbb/Policy"))
        .and(body_partial_json(json!({
            "EnableAllFolders": false,
            "EnabledFolders": [MOVIES],
            "IsAdministrator": false,
            "EnableLiveTvAccess": false,
            "PasswordResetProviderId": "r",
        })))
        .respond_with(ResponseTemplate::new(204))
        .expect(2)
        .mount(&backend)
        .await;
    Mock::given(method("POST"))
        .and(path("/UserImage"))
        .and(query_param("userId", "aaaabbbb"))
        .and(wiremock::matchers::body_string("iVBO"))
        .respond_with(ResponseTemplate::new(204))
        .expect(2)
        .mount(&backend)
        .await;

    let signed_in = VerifiedIdentity {
        picture: Some(format!("{}/avatar.png", provider.issuer())),
        ..identity("s", "alice", &["jellyfin", "movies"])
    };
    assert_eq!(
        test.sign_in.link_backends(&alice, &signed_in).await,
        [("media".to_string(), BackendLink::Linked)]
    );
    // The next sign-in updates access and picture on the existing connection.
    assert_eq!(
        test.sign_in.link_backends(&alice, &signed_in).await,
        [("media".to_string(), BackendLink::AlreadyLinked)]
    );

    // Without an allowed role the plugin's server is not linked.
    let bob = test.users.create_user("bob", &"pw".into()).await.unwrap();
    assert_eq!(
        test.sign_in
            .link_backends(&bob, &identity("t", "bob", &["movies"]))
            .await,
        [("media".to_string(), BackendLink::NotAllowed)]
    );
}

const NEW: &str = "cccc";

fn new_user_policy() -> Value {
    json!({
        "IsAdministrator": false, "IsHidden": false, "IsDisabled": false,
        "EnableAllFolders": true, "EnabledFolders": [],
        "EnableContentDownloading": true, "EnableRemoteAccess": true,
        "AuthenticationProviderId": "own", "PasswordResetProviderId": "own-reset",
        "MaxActiveSessions": 0,
    })
}

fn template_policy() -> Value {
    json!({
        "IsAdministrator": true, "IsHidden": false, "IsDisabled": true,
        "EnableAllFolders": false, "EnabledFolders": [MOVIES],
        "EnableContentDownloading": true, "EnableRemoteAccess": true,
        "AuthenticationProviderId": "other", "PasswordResetProviderId": "other-reset",
        "MaxActiveSessions": 3,
    })
}

struct NewUser {
    outcome: BackendLink,
    /// Requests that change the backend or connect to it, in order.
    requests: Vec<&'static str>,
    policies: Vec<Value>,
    mappings: usize,
}

/// Sign a person without a backend account in. The backend remembers the
/// policies it is sent.
async fn sign_in_new_user(config: OidcConfig, providers: Value, policy_status: u16) -> NewUser {
    let test = fixture(OidcConfig {
        create_backend_users: true,
        ..config
    })
    .await;
    let erin = test.users.create_user("erin", &"pw".into()).await.unwrap();
    let (backend, _) = start_backend(&test, providers).await;
    let policy = Arc::new(std::sync::Mutex::new(new_user_policy()));
    let mock = |verb: &str, route: String, response: ResponseTemplate| {
        Mock::given(method(verb))
            .and(path(route))
            .respond_with(response)
            .with_priority(1)
    };
    let ok = |body: Value| ResponseTemplate::new(200).set_body_json(body);
    mock(
        "GET",
        "/Users".into(),
        ok(json!([{"Id": "dddd", "Name": "Template"}, {"Id": NEW, "Name": "erin"}])),
    )
    // The first lookup, before the account is created, does not find it.
    .with_priority(2)
    .mount(&backend)
    .await;
    mock(
        "GET",
        "/Users".into(),
        ok(json!([{"Id": "dddd", "Name": "Template"}])),
    )
    .up_to_n_times(1)
    .mount(&backend)
    .await;
    mock(
        "POST",
        "/Users/New".into(),
        ok(json!({"Id": NEW, "Name": "erin"})),
    )
    .mount(&backend)
    .await;
    mock(
        "GET",
        "/Users/dddd".into(),
        ok(json!({"Id": "dddd", "Policy": template_policy()})),
    )
    .mount(&backend)
    .await;
    let stored = policy.clone();
    Mock::given(method("GET"))
        .and(path(format!("/Users/{NEW}")))
        .respond_with(move |_: &wiremock::Request| {
            ResponseTemplate::new(200)
                .set_body_json(json!({"Id": NEW, "Policy": *stored.lock().unwrap()}))
        })
        .with_priority(1)
        .mount(&backend)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/Users/{NEW}/Policy")))
        .respond_with(move |request: &wiremock::Request| {
            *policy.lock().unwrap() = request.body_json().unwrap();
            ResponseTemplate::new(policy_status)
        })
        .mount(&backend)
        .await;
    mock(
        "DELETE",
        format!("/Users/{NEW}"),
        ResponseTemplate::new(204),
    )
    .mount(&backend)
    .await;
    mock("POST", "/QuickConnect/Authorize".into(), ok(json!(true)))
        .mount(&backend)
        .await;
    mock(
        "POST",
        "/Users/AuthenticateWithQuickConnect".into(),
        ok(json!({"AccessToken": "user-token", "User": {"Id": NEW, "Name": "erin"}})),
    )
    .mount(&backend)
    .await;

    let mut results = test
        .sign_in
        .link_backends(&erin, &identity("s", "erin", &["movies"]))
        .await;
    let mut requests = Vec::new();
    let mut policies = Vec::new();
    for request in backend.received_requests().await.unwrap() {
        match (request.method.as_str(), request.url.path()) {
            ("POST", "/Users/New") => requests.push("create"),
            ("POST", "/Users/cccc/Policy") => {
                requests.push("policy");
                policies.push(request.body_json().unwrap());
            }
            ("DELETE", "/Users/cccc") => requests.push("delete"),
            (_, "/QuickConnect/Enabled") => requests.push("quick connect"),
            _ => {}
        }
    }
    NewUser {
        outcome: results.remove(0).1,
        requests,
        policies,
        mappings: test
            .users
            .list_server_mappings(&erin.id)
            .await
            .unwrap()
            .len(),
    }
}

fn plugin_rules() -> Value {
    json!({"authentik": {
        "OidEndpoint": "https://auth.example.com",
        "EnableAuthorization": true,
        "EnableFolderRoles": true,
        "FolderRoleMapping": [{"Role": "movies", "Folders": [MOVIES]}],
    }})
}

fn without_plugin_access() -> OidcConfig {
    OidcConfig {
        apply_plugin_access: false,
        // Rights here give none on the backends.
        admin_roles: vec!["movies".into()],
        ..config()
    }
}

#[tokio::test]
async fn new_backend_accounts_are_restricted_before_they_are_connected() {
    let new = sign_in_new_user(without_plugin_access(), plugin_rules(), 204).await;
    assert_eq!(new.outcome, BackendLink::Linked);
    assert_eq!(new.requests, ["create", "policy", "quick connect"]);
    assert_eq!(new.mappings, 1);
    let policy = &new.policies[0];
    for right in [
        "IsAdministrator",
        "EnableAllFolders",
        "EnableContentDownloading",
        "EnableContentDeletion",
        "EnableLiveTvAccess",
        "EnableLiveTvManagement",
        "EnableSubtitleManagement",
        "EnableCollectionManagement",
        "EnablePublicSharing",
        "EnableRemoteControlOfOtherUsers",
        "EnableSharedDeviceControl",
    ] {
        assert_eq!(policy[right], false, "{right}");
    }
    for right in ["IsHidden", "EnableMediaPlayback", "EnableRemoteAccess"] {
        assert_eq!(policy[right], true, "{right}");
    }
    assert_eq!(policy["EnabledFolders"], json!([]));
    assert_eq!(policy["EnableContentDeletionFromFolders"], json!([]));
    // The rest of the policy is sent back as it was.
    assert_eq!(policy["AuthenticationProviderId"], "own");
    assert_eq!(policy["MaxActiveSessions"], 0);
}

#[tokio::test]
async fn new_backend_accounts_copy_the_template_user() {
    let config = OidcConfig {
        backend_user_template: "template".into(),
        ..without_plugin_access()
    };
    let new = sign_in_new_user(config, json!({}), 204).await;
    assert_eq!(new.outcome, BackendLink::Linked);
    assert_eq!(new.requests, ["create", "policy", "quick connect"]);
    let mut expected = template_policy();
    expected["AuthenticationProviderId"] = "own".into();
    expected["PasswordResetProviderId"] = "own-reset".into();
    expected["IsAdministrator"] = false.into();
    expected["IsDisabled"] = false.into();
    expected["IsHidden"] = true.into();
    assert_eq!(new.policies, [expected]);
}

#[tokio::test]
async fn new_backend_accounts_that_cannot_be_limited_are_deleted() {
    for (template, status, expected) in [
        // No such user, and the new account itself.
        ("nobody", 204, vec!["create", "delete"]),
        ("erin", 204, vec!["create", "delete"]),
        ("", 500, vec!["create", "policy", "delete"]),
    ] {
        let config = OidcConfig {
            backend_user_template: template.into(),
            ..without_plugin_access()
        };
        let new = sign_in_new_user(config, json!({}), status).await;
        assert!(matches!(new.outcome, BackendLink::Failed(_)), "{template}");
        assert_eq!(new.requests, expected, "{template}");
        assert_eq!(new.mappings, 0, "{template}");
    }
}

#[tokio::test]
async fn plugin_folders_are_applied_on_top_of_the_base_policy() {
    let new = sign_in_new_user(config(), plugin_rules(), 204).await;
    assert_eq!(new.outcome, BackendLink::Linked);
    assert_eq!(
        new.requests,
        ["create", "policy", "policy", "quick connect"]
    );
    assert_eq!(new.policies[0]["EnabledFolders"], json!([]));
    assert_eq!(new.policies[1]["EnabledFolders"], json!([MOVIES]));
    assert_eq!(new.policies[1]["EnableAllFolders"], false);
    assert_eq!(new.policies[1]["EnableContentDownloading"], false);
}
