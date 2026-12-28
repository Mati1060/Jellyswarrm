//! Serve embedded web assets and the root index, preserving exact `/web` lookup semantics.
use super::embedded::{self, CachePolicy};
use crate::servers::ServerStorageService;
use axum::{
    body::Body,
    extract::{Request, State},
    http::StatusCode,
    response::Response,
};
use percent_encoding::percent_decode_str;
use rust_embed::RustEmbed;
use std::sync::{Arc, LazyLock};
use tracing::{debug, error};
#[derive(RustEmbed)]
#[folder = "static/"]
pub(crate) struct Asset;

/// Version metadata belonging to the embedded Jellyfin web assets.
#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct JellyfinUiVersion {
    pub(crate) version: String,
    pub(crate) commit: String,
}
impl Default for JellyfinUiVersion {
    fn default() -> Self {
        Self {
            version: "unknown".into(),
            commit: "unknown".into(),
        }
    }
}
fn embedded_version() -> Option<JellyfinUiVersion> {
    let Some(file) = Asset::get("ui-version.env") else {
        tracing::error!("Failed to load Jellyfin UI version info from embedded resources");
        return None;
    };
    let content = String::from_utf8_lossy(&file.data);
    let mut result = JellyfinUiVersion::default();
    for line in content.lines() {
        if let Some(version) = line.strip_prefix("UI_VERSION=") {
            result.version = version.into();
        } else if let Some(commit) = line.strip_prefix("UI_COMMIT=") {
            result.commit = commit.into();
        }
    }
    Some(result)
}
pub(crate) static JELLYFIN_UI_VERSION: LazyLock<Option<JellyfinUiVersion>> =
    LazyLock::new(embedded_version);

pub(super) async fn index_handler(
    State(state): State<Arc<ServerStorageService>>,
    req: Request,
) -> Result<Response<Body>, StatusCode> {
    let servers = state.list_servers().await.map_err(|e| {
        error!("Failed to list servers: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    if servers.is_empty() {
        // No servers configured, redirect to UI management
        Ok(Response::builder()
            .status(StatusCode::TEMPORARY_REDIRECT)
            .header("Location", "/ui")
            .body(Body::empty())
            .map_err(|e| {
                error!("Failed to build redirect response: {}", e);
                StatusCode::INTERNAL_SERVER_ERROR
            })?)
    } else {
        // Servers exist, return the index.html page
        let Some(content) = Asset::get("index.html") else {
            // Fallback if index.html is not found in assets
            error!("index.html not found in static assets");
            return Err(StatusCode::NOT_FOUND);
        };
        let response = embedded::respond(
            content,
            "index.html",
            CachePolicy::Revalidate,
            req.method(),
            req.headers(),
        );
        Ok(embedded::compress(req.headers(), response).await)
    }
}

/// Map a request path to the embedded asset key. Clients like the official WebOS
/// app load the UI from `<server>/web/index.html`, but the dist is embedded with
/// root-relative keys, so strip the `/web/` prefix (and map bare `/web` to
/// `index.html`). Unprefixed paths pass through unchanged.
fn normalize_asset_lookup_path(path: &str) -> String {
    if path == "web" || path == "web/" {
        // Bare /web (or /web/) serves the UI entry point just like /.
        return "index.html".to_string();
    }

    match path.strip_prefix("web/") {
        Some(rest) => {
            if rest.is_empty() {
                "index.html".to_string()
            } else {
                rest.to_string()
            }
        }
        None => path.to_string(),
    }
}

/// Webpack puts a content hash either in the file name (`73.<hash>.chunk.js`) or,
/// for the entry scripts, in the query that `index.html` adds to them
/// (`runtime.bundle.js?<hash>`). The query is only trusted when this build's own
/// `index.html` uses it: during a rolling upgrade another version's hash can arrive
/// here, and must not pin this version's file.
fn cache_policy(path: &str, query: Option<&str>, index: &str) -> CachePolicy {
    let is_hash = |part: &str| part.len() == 20 && part.bytes().all(|b| b.is_ascii_hexdigit());
    let name = path.rsplit('/').next().unwrap_or(path);
    let named_by_hash = name.split('.').skip(1).any(is_hash);
    let queried_by_hash =
        || query.is_some_and(|query| is_hash(query) && index.contains(&format!("{path}?{query}")));
    if named_by_hash || queried_by_hash() {
        CachePolicy::Immutable
    } else {
        CachePolicy::Revalidate
    }
}

/// The embedded file a request names, if any.
pub(super) fn serve(req: &Request) -> Option<Response<Body>> {
    // check if a resource was requested
    let path = req.uri().path();
    debug!("Using generic processing for path: {}", path);
    let path = path.strip_prefix('/').unwrap_or(path);
    let path = if path.is_empty() { "index.html" } else { path };
    let decoded_path = normalize_asset_lookup_path(&percent_decode_str(path).decode_utf8_lossy());
    let content = Asset::get(&decoded_path)?;
    let query = req.uri().query();
    let index = query.and_then(|_| Asset::get("index.html"));
    let index = index
        .as_ref()
        .map(|index| String::from_utf8_lossy(&index.data));
    let policy = cache_policy(&decoded_path, query, index.as_deref().unwrap_or_default());
    Some(embedded::respond(
        content,
        &decoded_path,
        policy,
        req.method(),
        req.headers(),
    ))
}

#[cfg(test)]
mod cache_policy_tests {
    use super::{cache_policy, CachePolicy};

    const INDEX: &str = r#"<script defer src="runtime.bundle.js?9b005073309e735e543f"></script>"#;

    #[test]
    fn content_hashed_urls_are_immutable() {
        for (path, query) in [
            ("runtime.bundle.js", Some("9b005073309e735e543f")),
            ("73.f5cd7b617bcb047bfaa4.chunk.js", None),
            ("main.jellyfin.f5cd7b617bcb047bfaa4.css", None),
            ("fonts/noto-sans.f5cd7b617bcb047bfaa4.woff2", None),
        ] {
            assert_eq!(
                cache_policy(path, query, INDEX),
                CachePolicy::Immutable,
                "{path}"
            );
        }
    }

    #[test]
    fn other_urls_are_revalidated() {
        for (path, query) in [
            ("index.html", None),
            ("config.json", None),
            ("serviceworker.js", None),
            ("runtime.bundle.js", None),
            // Another build's hash, and queries that are no hash.
            ("runtime.bundle.js", Some("00000000000000000000")),
            ("runtime.bundle.js", Some("v=1")),
            ("config.json", Some("9b005073309e735e543f")),
            ("themes/dark/theme.css", None),
            // Hash-like, but not a separate part of the name.
            ("f5cd7b617bcb047bfaa4", None),
            ("f5cd7b617bcb047bfaa4/config.json", None),
        ] {
            assert_eq!(
                cache_policy(path, query, INDEX),
                CachePolicy::Revalidate,
                "{path}"
            );
        }
    }
}

#[cfg(test)]
mod web_asset_path_tests {
    use super::normalize_asset_lookup_path;

    #[test]
    fn keeps_root_level_paths_unchanged() {
        assert_eq!(normalize_asset_lookup_path("index.html"), "index.html");
        assert_eq!(
            normalize_asset_lookup_path("main.jellyfin.bundle.js"),
            "main.jellyfin.bundle.js"
        );
        assert_eq!(
            normalize_asset_lookup_path("fonts/noto-sans-latin-400-normal.woff2"),
            "fonts/noto-sans-latin-400-normal.woff2"
        );
    }

    #[test]
    fn maps_web_root_to_index_html() {
        assert_eq!(normalize_asset_lookup_path("web"), "index.html");
        assert_eq!(normalize_asset_lookup_path("web/"), "index.html");
    }

    #[test]
    fn strips_web_prefix_for_embedded_assets() {
        assert_eq!(normalize_asset_lookup_path("web/index.html"), "index.html");
        assert_eq!(
            normalize_asset_lookup_path("web/manifest.json"),
            "manifest.json"
        );
        // Query strings never reach this function (path only), but hashed names must
        // survive the strip.
        assert_eq!(
            normalize_asset_lookup_path(
                "web/fonts/noto-sans-latin-400-normal.f5cd7b617bcb047bfaa4.woff2"
            ),
            "fonts/noto-sans-latin-400-normal.f5cd7b617bcb047bfaa4.woff2"
        );
    }

    #[test]
    fn does_not_strip_when_prefix_is_not_exactly_web_slash() {
        // "webfonts" starts with "web" but not with the "web/" directory prefix.
        assert_eq!(
            normalize_asset_lookup_path("webfonts/some-font.ttf"),
            "webfonts/some-font.ttf"
        );
        // Upstream API paths are untouched and keep falling through to proxying.
        assert_eq!(
            normalize_asset_lookup_path("Users/abc/Items"),
            "Users/abc/Items"
        );
    }
}
