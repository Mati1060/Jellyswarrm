//! HTTP caching and compression for files embedded in the binary.
use axum::{
    body::Body,
    extract::Request,
    http::{
        header::{ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_TYPE, ETAG, IF_NONE_MATCH, VARY},
        HeaderMap, HeaderValue, Method, StatusCode,
    },
    response::{IntoResponse, Response},
};
use rust_embed::EmbeddedFile;
use std::convert::Infallible;
use tower::{service_fn, Layer, ServiceExt};
use tower_http::compression::{
    predicate::{DefaultPredicate, NotForContentType, Predicate},
    CompressionLayer,
};

/// How long a client may reuse an embedded file without asking again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CachePolicy {
    /// The URL names this exact content, so it never changes.
    Immutable,
    /// The URL outlives upgrades: store it, but check the `ETag` before each use.
    Revalidate,
}

impl CachePolicy {
    fn header_value(self) -> HeaderValue {
        HeaderValue::from_static(match self {
            Self::Immutable => "public, max-age=31536000, immutable",
            Self::Revalidate => "no-cache",
        })
    }
}

/// Answer a request for an embedded file, with 304 when the client already has it.
pub(crate) fn respond(
    file: EmbeddedFile,
    path: &str,
    policy: CachePolicy,
    method: &Method,
    headers: &HeaderMap,
) -> Response {
    // Weak, because the compressed and plain forms of a file share the tag.
    let etag = format!("W/\"{}\"", hex::encode(file.metadata.sha256_hash()));
    let not_modified = matches!(*method, Method::GET | Method::HEAD) && matches(headers, &etag);
    let caching = [
        (CACHE_CONTROL, policy.header_value()),
        (
            ETAG,
            HeaderValue::from_str(&etag).expect("a hex digest is a valid header value"),
        ),
        (VARY, HeaderValue::from_static("accept-encoding")),
    ];
    if not_modified {
        return (StatusCode::NOT_MODIFIED, caching).into_response();
    }
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    (
        caching,
        [(CONTENT_TYPE, mime.as_ref())],
        Body::from(file.data.into_owned()),
    )
        .into_response()
}

/// `If-None-Match` uses weak comparison: `W/` prefixes are ignored.
fn matches(headers: &HeaderMap, etag: &str) -> bool {
    let opaque = etag.trim_start_matches("W/");
    headers
        .get_all(IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .any(|candidate| candidate == "*" || candidate.trim_start_matches("W/") == opaque)
}

/// gzip and brotli for text-like responses. Media and web fonts are already compressed.
pub(crate) fn compression_layer() -> CompressionLayer<impl Predicate> {
    CompressionLayer::new().compress_when(
        DefaultPredicate::new()
            .and(NotForContentType::const_new("font/woff"))
            .and(NotForContentType::const_new("audio/"))
            .and(NotForContentType::const_new("video/")),
    )
}

/// Compress a single response. The catch-all route serves embedded files next to
/// proxied media, which a layer on the whole route would also process.
pub(crate) async fn compress(headers: &HeaderMap, response: Response) -> Response {
    let mut request = Request::new(Body::empty());
    for value in headers.get_all(ACCEPT_ENCODING) {
        request.headers_mut().append(ACCEPT_ENCODING, value.clone());
    }
    let mut response = Some(response);
    let service = service_fn(move |_: Request| {
        let response = response.take().expect("oneshot calls the service once");
        std::future::ready(Ok::<_, Infallible>(response))
    });
    match compression_layer().layer(service).oneshot(request).await {
        Ok(response) => response.into_response(),
        Err(never) => match never {},
    }
}
