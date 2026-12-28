//! Embedded files are cacheable, revalidate cheaply and are compressed.
use super::*;
use reqwest::{header::HeaderMap, Response};

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .build()
        .unwrap()
}

async fn get(url: &str, headers: &[(&str, &str)]) -> Response {
    let mut request = client().get(url);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.send().await.unwrap()
}

fn value<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .unwrap_or_else(|| panic!("missing {name}"))
        .to_str()
        .unwrap()
}

#[tokio::test]
async fn embedded_files_revalidate_with_their_etag() {
    let f = Fixture::new().await;
    for path in [
        "/",
        "/web",
        "/web/",
        "/web/index.html",
        "/ui/resources/custom.css",
    ] {
        let url = format!("{}{path}", f.url);
        let response = get(&url, &[]).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(value(response.headers(), "cache-control"), "no-cache");
        let etag = value(response.headers(), "etag").to_owned();
        assert!(!response.bytes().await.unwrap().is_empty());

        let strong = etag.trim_start_matches("W/");
        for candidate in [&etag, strong, &format!("\"other\", {etag}"), "*"] {
            let response = get(&url, &[("If-None-Match", candidate)]).await;
            assert_eq!(
                response.status(),
                StatusCode::NOT_MODIFIED,
                "{path} {candidate}"
            );
            assert_eq!(value(response.headers(), "etag"), etag);
            assert_eq!(value(response.headers(), "cache-control"), "no-cache");
            assert!(response.bytes().await.unwrap().is_empty());
        }
        let response = get(&url, &[("If-None-Match", "\"other\"")]).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }
    f.no_upstream_requests().await;
}

#[tokio::test]
async fn embedded_files_are_compressed_when_the_client_accepts_it() {
    let f = Fixture::new().await;
    for path in ["/", "/web/", "/ui/resources/custom.css", "/ui/login"] {
        let url = format!("{}{path}", f.url);
        let plain = get(&url, &[]).await;
        assert!(!plain.headers().contains_key("content-encoding"), "{path}");
        let plain = plain.bytes().await.unwrap();
        for (accepted, encoding) in [("gzip", "gzip"), ("gzip, deflate, br, zstd", "br")] {
            let response = get(&url, &[("Accept-Encoding", accepted)]).await;
            assert_eq!(
                value(response.headers(), "content-encoding"),
                encoding,
                "{path}"
            );
            assert!(response
                .headers()
                .get_all("vary")
                .iter()
                .any(|vary| vary.to_str().unwrap().contains("accept-encoding")));
            // reqwest's default client decodes both encodings.
            let decoded = reqwest::Client::new()
                .get(&url)
                .header("Accept-Encoding", accepted)
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap();
            // The login page can differ between requests; static files cannot.
            if path != "/ui/login" {
                assert_eq!(decoded, plain, "{path}");
            }
        }
    }
    // Web fonts are compressed already.
    let font = get(
        &format!(
            "{}/ui/resources/fontawesome/webfonts/fa-solid-900.woff2",
            f.url
        ),
        &[("Accept-Encoding", "gzip, br")],
    )
    .await;
    assert_eq!(font.status(), StatusCode::OK);
    assert!(!font.headers().contains_key("content-encoding"));
}
