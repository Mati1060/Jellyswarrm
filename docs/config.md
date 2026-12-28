# Jellyswarrm Configuration Documentation  

Jellyswarrm stores its configuration in a **TOML** file located at:  
`./data/jellyswarrm.toml` (inside the container).  

The SQLite database is stored at:  
`./data/jellyswarrm.db`.  

To persist your configuration and database across container restarts, mount a volume to the `./data` directory.  

You can override the default configuration in two ways:  
1. Provide your own `jellyswarrm.toml` file and mount it into the container.  
2. Use environment variables to override individual settings.  

---

## Configuration Options  

The table below lists all available configuration options:  

| Variable | Default Value | Environment Key | Description |
|----------|---------------|-----------------|-------------|
| `server_id` | *Generated UUID (32 hex chars)* | `JELLYSWARRM_SERVER_ID` | Unique identifier for the proxy server instance. |
| `public_address` | `localhost:3000` | `JELLYSWARRM_PUBLIC_ADDRESS` | Public address where the proxy is accessible. |
| `server_name` | `Jellyswarrm Proxy` | `JELLYSWARRM_SERVER_NAME` | Display name for the proxy server. |
| `host` | `0.0.0.0` | `JELLYSWARRM_HOST` | Host address the server binds to. |
| `port` | `3000` | `JELLYSWARRM_PORT` | Port number for the proxy server. |
| `include_server_name_in_media` | `true` | `JELLYSWARRM_INCLUDE_SERVER_NAME_IN_MEDIA` | Append the server name to media titles in responses. |
| `username` | `admin` | `JELLYSWARRM_USERNAME` | Default admin username. |
| `password` | `jellyswarrm` | `JELLYSWARRM_PASSWORD` | Default admin password (⚠️ change this in production). |
| `session_key` | *Generated 64-byte key* | `JELLYSWARRM_SESSION_KEY` | Base64-encoded session encryption key. |
| `timeout` | `20` | `JELLYSWARRM_TIMEOUT` | Request timeout in seconds. |
| `preconfigured_servers` | `[]` | `JELLYSWARRM_PRECONFIGURED_SERVERS` | Optional list of preconfigured Jellyfin servers (`url`, `name`, `priority`, `media_streaming_mode`). Higher `priority` numbers are preferred (1–999); see **Priority** in [ui.md](ui.md). |
| `ui_route` | `ui` | `JELLYSWARRM_UI_ROUTE` | URL path segment for accessing the web UI (e.g., `/ui`). |
| `url_prefix` | *(none)* | `JELLYSWARRM_URL_PREFIX` | Optional URL prefix for all routes (useful for reverse proxy setups). |
| `server_background_check_interval_secs` | `30` | `JELLYSWARRM_SERVER_BACKGROUND_CHECK_INTERVAL_SECS` | Interval in seconds for background server health checks. |
| `auto_create_users_on_login` | `true` | `JELLYSWARRM_AUTO_CREATE_USERS_ON_LOGIN` | Automatically create local users on successful upstream login. |
| `login_idle_expiry_days` | `0` | — | Days of inactivity before a player must sign in again. Zero disables expiry. Named API keys have independent backend sessions and do not expire. Restart after changing this setting. |
| `preserve_upstream_device_ids` | `false` | `JELLYSWARRM_PRESERVE_UPSTREAM_DEVICE_IDS` | Set to `true` and restart if a backend requires approved client device IDs. By default each login gets its own backend device ID. With preservation enabled, Jellyfin can revoke an earlier backend token when the same device signs in again. |
| `merge_libraries` | `true` | `JELLYSWARRM_MERGE_LIBRARIES` | Merge libraries with matching names across servers into virtual libraries. When caching is enabled, background refreshes reuse verified source results and fetch changed sources again. |
| `deduplicate_media` | `true` | `JELLYSWARRM_DEDUPLICATE_MEDIA` | Merge matching movies, series, seasons, episodes, music artists, albums and tracks across servers. Music uses MusicBrainz artist, release and track IDs. When a track ID is missing, the recording ID is matched within its release when known. Titles alone never merge items. Also merges the home feeds: *Recently Added*, *Continue Watching* (resumes from the most recently played version) and *Next Up* (one entry per matched show, at the furthest episode any server reports). Legacy key `deduplicate_movies` / env `JELLYSWARRM_DEDUPLICATE_MOVIES` still loads. |
| `catalog_cache_size_mb` | `256` | `JELLYSWARRM_CATALOG_CACHE_SIZE_MB` | Estimated cache memory budget in MiB for library listings. Item data is stored once and shared by every user's listings, so another user's listing mostly adds their watched state. The budget includes compressed per-source results used to refresh merged listings. A separate filter and detail cache uses up to 1/32 of this budget, capped at 16 MiB. Active scans and the separately bounded 30-second My Media and admin discovery caches use additional memory. `0` disables automatic catalog preloading, catalog caching and management library caching. Requires a restart. |
| `catalog_cache_fresh_secs` | `300` | `JELLYSWARRM_CATALOG_CACHE_FRESH_SECS` | Seconds before a listing is due for a background check. Saved user mappings allow preloading the media and search indexes, single-server and merged library grids and filters before client login. The worker revisits standard listings every 30–300 seconds and checks for backend notifications every 30 seconds. Complete recursive inventories can skip a scan when backend events or change probes show no updates. Each source gets a full scan at the first scheduled check after 30 minutes. Requires a restart. |
| `catalog_cache_max_age_secs` | `604800` | `JELLYSWARRM_CATALOG_CACHE_MAX_AGE_SECS` | Maximum age in seconds for a cached listing, including time spent on disk. A restart preserves the original expiration. Before expiration, a listing can be served while it refreshes in the background. At least `catalog_cache_fresh_secs`. Requires a restart. |
| `catalog_cache_disk_mb` | `1024` | `JELLYSWARRM_CATALOG_CACHE_DISK_MB` | Disk budget in MiB for library listings kept in `<data>/cache/catalog`, so they load instantly after a restart. Listings are compressed and contain no credentials. `0` keeps listings in memory only. Requires a restart. |
| `prefer_best_version` | `false` | `JELLYSWARRM_PREFER_BEST_VERSION` | With `deduplicate_media`, preselect the highest-quality version when opening a merged item. Video versions are ranked by resolution, HDR format, then bitrate in 5 Mbit/s steps. Audio-only streams are ranked by bitrate. Selecting a specific version keeps that version first. Playback started without a version (for example from the home screen) uses the preselected version, unless it resumes the position of another version, the user started another version of the item before, or is continuing a series on the same device. |

---

## Single sign-on (OpenID Connect)

Jellyswarrm can sign people in to its web UI through an OpenID Connect provider such as Authentik, Authelia, Keycloak or Pocket ID. The bundled Jellyfin web client gets a **Sign in with SSO** button on its sign-in page (in the login disclaimer): it signs in at the provider and then signs the web client in without a password. Other Jellyfin apps can't use a provider directly, so people sign them in with **Quick Connect**: they choose Quick Connect in the app and enter the code under **Sign in an app** on the Jellyswarrm **Servers** page.

OIDC is off until `issuer_url` and `client_id` are set. Settings are read at startup, so restart after changing them.

### Provider setup

1. Create a confidential OAuth2/OpenID client at the provider.
2. Register the redirect URI `https://<your Jellyswarrm address>/ui/oidc/callback`. Include the `url_prefix` if you use one, for example `https://example.com/proxy/ui/oidc/callback`.
3. Allow the scopes `openid profile`, plus any scope that carries your role claim (for example `groups` or `entitlements`).

### Example

```toml
[oidc]
issuer_url = "https://auth.example.com/application/o/jellyswarrm/"
client_id = "jellyswarrm"
client_secret = "…"
scopes = ["openid", "profile", "email", "entitlements"]
roles_claim = "entitlements"
allowed_roles = ["jellyfin-users"]
admin_roles = ["jellyfin-admins"]
auto_create_users = true
```

With environment variables, use a double underscore for the section, for example `JELLYSWARRM_OIDC__ISSUER_URL`, `JELLYSWARRM_OIDC__CLIENT_SECRET` and `JELLYSWARRM_OIDC__ADMIN_ROLES=jellyfin-admins`. List values from the environment are separated by commas or spaces.

| Setting | Default | Description |
|---------|---------|-------------|
| `issuer_url` | *(none)* | The provider's issuer, as its `/.well-known/openid-configuration` states it. |
| `client_id` | *(none)* | Client ID registered at the provider. |
| `client_secret` | *(empty)* | Client secret. Leave empty for a public client, which then relies on PKCE alone. |
| `redirect_url` | *(derived)* | The callback URL registered at the provider. When empty, it is built from `public_address` if that starts with `http://` or `https://`, otherwise from the request (honouring `X-Forwarded-Proto` and `X-Forwarded-Host`). |
| `scopes` | `openid profile email` | Scopes requested at sign-in. `openid` is always included. |
| `username_claim` | `preferred_username` | Claim that names the Jellyswarrm user. Falls back to `sub`, as the Jellyfin SSO plugin does. |
| `roles_claim` | `groups` | Claim holding roles or groups. A dotted path reaches into a JSON claim (`realm_access.roles`); write a literal dot as `\.`. |
| `allowed_roles` | `[]` | When not empty, only people with one of these roles (or an admin role) may sign in. |
| `admin_roles` | `[]` | People with one of these roles sign in to the management UI as the Jellyswarrm administrator. The **Sign in with SSO** button in the Jellyfin web client signs them in as their own user account instead, which is created for them if it does not exist yet. |
| `auto_create_users` | `false` | Create a Jellyswarrm user on first sign-in when none has that name. The user gets a random password that nobody knows. |
| `link_backends` | `true` | Connect the user's existing accounts on every server after sign-in. See below. |
| `link_by_name` | `true` | When the SSO plugin has no link for the user on a server, use the server account with the same name. The plugin itself does the same. |
| `apply_plugin_access` | `true` | On servers with the SSO plugin, apply the plugin's role rules (allowed roles, admin roles, library folders per role, Live TV) at each sign-in, as the plugin does. See below. |
| `create_backend_users` | `false` | Create missing accounts on servers while linking. New accounts get the policy of `backend_user_template`, or without one a restricted policy: no libraries, downloads or Live TV until the server's administrator grants them (or `apply_plugin_access` does). They are never administrators. |
| `backend_user_template` | empty | Name of a user on the servers whose policy (libraries and permissions) new accounts copy. On a server without this user, no account is created. |
| `backend_user_templates` | `{}` | A different template user for single servers, by server name, such as `{ "Media" = "movies-only" }` or `JELLYSWARRM_OIDC__BACKEND_USER_TEMPLATES__MEDIA`. An empty name means the restricted policy on that server. |
| `picture_claim` | `picture` | Claim with a profile picture URL. The picture (PNG, JPEG, GIF, WebP or BMP, up to 5 MiB) is set on every connected server at each sign-in. Empty turns this off. |
| `button_label` | `Sign in with SSO` | Text of the sign-in button. |
| `disable_password_login` | `false` | Hide the password form. Open `/ui/login?local=1` to show it anyway, so a broken provider can't lock the administrator out. |

### How accounts are matched

On first sign-in the provider identity (issuer and subject) is linked to the Jellyswarrm user with the same username, or to a new one with `auto_create_users`. Later sign-ins use that link, so a username change at the provider doesn't move it to another account. A Jellyswarrm user can be linked to only one identity per provider.

### Connecting servers automatically

With `link_backends`, every server that has administrator credentials in Jellyswarrm and no connection for the user yet gets one at sign-in:

1. Jellyswarrm looks up the user's account on the server. If the [Jellyfin SSO plugin](https://github.com/9p4/jellyfin-plugin-sso) (or a fork such as [K0lin/jellyfin-plugin-sso](https://github.com/K0lin/jellyfin-plugin-sso)) is installed, its own links from provider usernames to Jellyfin users are used first. Otherwise, or when it has none, the account with the same name is used if `link_by_name` is on.
2. Jellyswarrm starts a Quick Connect request on the server, approves it for that account with the server's administrator account, and saves the resulting token as the user's connection.

No server password is read, needed or changed, so this also works for accounts the SSO plugin created, which can't sign in with a password. Each server needs Quick Connect turned on (Dashboard → General) and the same username claim as Jellyswarrm. Servers that are skipped can still be connected by hand on the Servers page.

### Library access from roles

People who only use Jellyswarrm never sign in to the servers directly, so the SSO plugin never gets to apply its role rules there. With `apply_plugin_access`, Jellyswarrm reads each server's plugin settings for the same provider (matched by `OidEndpoint`, or the only provider configured) and applies them at every sign-in, the same way the plugin would:

- If the plugin's **Roles** are set and the person holds none of them, that server is not connected.
- With **Enable Authorization**, admin roles set or remove administrator rights (respecting **Preserve Admin Permissions**), and the library folders come from **Enabled Folders**, or from **Folder Role Mapping** when **Enable Folder Roles** is on. Content downloading follows the plugin's setting.
- Live TV access and management follow the plugin's settings and **Live TV Roles**.

Each server keeps its own mapping, so a role can open different libraries on different servers. Roles are read from Jellyswarrm's `roles_claim`, so set it to the same claim as the plugin's **Role Claim**. Roles compare exactly, including case, as in the plugin. Losing every allowed role stops new connections but doesn't remove one that already exists; the library folders are still reduced to what the remaining roles grant.

---

### Catalog memory

For a smaller cache, try `JELLYSWARRM_CATALOG_CACHE_SIZE_MB=64` and restart the proxy. This budget covers retained listings and their search indexes. Total process memory also includes SQLite, active scans and other caches. If the logs show `Catalog listing exceeds the cache budget and is not retained`, raise the budget to avoid rescanning that listing on repeated requests.

Home uses the viewer’s complete, current inventories for Recently Added, Continue Watching and Next Up. Jellyswarrm prepares common row orders during indexing. It can reuse up to 512 small result windows of at most 100 positions each. Missing metadata, ambiguous viewing history or changes to playback or library access can require a backend request.

For very large libraries, size the cache for the active inventories. With deduplication enabled, a simulated inventory of 2,048,000 unique items from 64 servers retained about 1.4 GiB of Rust heap for one viewer. The debug test process, including its mock servers, peaked at 3.8 GiB during indexing. The benchmark used a 4 GiB catalog budget. The default 256 MiB budget cannot hold that inventory. The cache budget limits retained catalog data. Allow additional memory for indexing, database work, and concurrent requests. Metadata, provider matches, distinct library views and additional users affect the space needed.

The Docker image sets `MIMALLOC_PURGE_DELAY=0` to return unused memory to the operating system promptly. For a standalone binary, set the same environment variable before starting the process.

### Notes
- The `session_key` is generated as a secure 64-byte key if not specified, and is stored in the config file for reuse.  
- Each server now has its own streaming mode (`Redirect` or `Proxy`). For preconfigured servers, omit `media_streaming_mode` to use the default `Redirect`.
- An environment variable overrides the top-level key of the same name, e.g. `JELLYSWARRM_SERVER_BACKGROUND_CHECK_INTERVAL_SECS`. A double underscore reaches a nested key, e.g. `JELLYSWARRM_DEBUG_USER__USERNAME`.
- Configuration files are resolved from the data directory (`./data` by default), which can be overridden with `JELLYSWARRM_DATA_DIR`.

Upgrading to per-login credentials signs players out once. Existing named API keys keep their values and authenticate each mapped backend on first use. For Jellyfin device allowlists, approve the integration device `jellyswarrm-key-<key id>` for password mappings. A Quick Connect mapping uses its own durable credential. Placeholder player device IDs always receive fresh upstream IDs. When a real ID is preserved, Jellyfin may retire the previous upstream token even if the proxy cannot finish saving its replacement.

After registering a server, link it to each user who should have access. Signed-in players can use the new mapping without signing in again. The bundled web client refreshes Home when it receives the change over WebSocket. Other clients can request their library list again. The server must be healthy before Jellyswarrm connects.

If Jellyfin rejects a saved password, automatic sign-in for that mapping pauses across players, keys and restarts. Update the mapping credentials to resume. Temporary sign-in failures have a ten-minute retry delay per login. Editing the mapping clears that delay.

---

### Unauthenticated requests

Requests that have no dedicated route in Jellyswarrm go to the catch-all and are forwarded to a backend server. Requests that carry a valid Jellyswarrm access token (a login token or API key issued by the proxy) are forwarded for any path. The token can be in `Authorization` or `X-Emby-Authorization` with `Token=`, in `X-Emby-Token` or `X-MediaBrowser-Token`, or in the `api_key` query parameter. A token the proxy does not recognise gets a local `401`, the same answer Jellyfin gives for an invalid token, so clients with a stale session are sent back to the login screen. Requests **without** a token are forwarded only when the path is one of the endpoints Jellyfin serves anonymously. Every other unauthenticated request gets a local `404` and never reaches a backend. This stops internet scanners from probing backends through the proxy. Without it, backend admins can see the proxy's IP as the attacker, and fail2ban can ban it.

Default public routes (case-insensitive):

```
/System/Ping, /System/Info/Public, /Branding/**, /QuickConnect/**, /web/**,
/Items/*/Images/*/**, /Users/*/Images/*/**, /Persons/*/Images/*/**,
/Artists/*/Images/*/**, /Genres/*/Images/*/**, /MusicGenres/*/Images/*/**,
/Studios/*/Images/*/**
```

A client or plugin may make other unauthenticated calls. You can allow those with `JELLYSWARRM_EXTRA_PUBLIC_ROUTES`, a comma-separated list in the same syntax. `*` matches exactly one path segment, and a trailing `**` matches the rest of the path:

```bash
JELLYSWARRM_EXTRA_PUBLIC_ROUTES="/Intros/Public/**,/SomePlugin/*/Logo"
```

This setting is read from the environment at startup only.
