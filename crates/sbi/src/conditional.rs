//! Conditional GET (TS 29.500 §5.2.2; RFC 9110 §13.1.2): a cacheable
//! resource is served with an `ETag`, and 304 without a body to a consumer
//! that names it in `If-None-Match`.
//!
//! The entity tag is made of the content, so that it is the same from every
//! instance of the NF and after a restart, and needs nothing kept.

use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// `router`, whose GETs are of cacheable resources: a consumer may use an
/// answer for `max_age` (`Cache-Control`), then asks whether it still
/// holds. An answer that has a `Cache-Control` already is left as it is.
pub fn cacheable(router: Router, max_age: Duration) -> Router {
    let cache_control =
        HeaderValue::from_str(&format!("max-age={}", max_age.as_secs())).expect("digits are a valid header value");
    router.route_layer(axum::middleware::from_fn(move |request: Request, next: Next| {
        let cache_control = cache_control.clone();
        async move { conditional(request, next, cache_control).await }
    }))
}

async fn conditional(request: Request, next: Next, cache_control: HeaderValue) -> Response {
    if request.method() != Method::GET {
        return next.run(request).await;
    }
    let named = names(request.headers());
    let response = next.run(request).await;
    if response.status() != StatusCode::OK || response.headers().contains_key(header::CACHE_CONTROL) {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let body = match to_bytes(body, usize::MAX).await {
        Ok(body) => body,
        Err(e) => {
            tracing::error!(error = %e, "reading a response to tag it failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    // Members of a JSON object in one order: the models have maps without
    // any, and a strong validator is of the very octets sent.
    let body = match serde_json::from_slice::<Value>(&body) {
        Ok(mut json) => {
            // Not sorted by itself with serde_json's `preserve_order`,
            // which a build of the whole workspace has.
            json.sort_all_objects();
            json.to_string().into()
        }
        Err(_) => body,
    };
    let etag = entity_tag(&body);
    let unchanged = named.iter().any(|n| n == "*" || n == &etag);
    let Ok(etag) = HeaderValue::from_str(&etag) else {
        return Response::from_parts(parts, Body::from(body));
    };
    parts.headers.insert(header::ETAG, etag);
    parts.headers.insert(header::CACHE_CONTROL, cache_control);
    if unchanged {
        parts.status = StatusCode::NOT_MODIFIED;
        parts.headers.remove(header::CONTENT_TYPE);
        parts.headers.remove(header::CONTENT_LENGTH);
        return Response::from_parts(parts, Body::empty());
    }
    parts.headers.insert(header::CONTENT_LENGTH, body.len().into());
    Response::from_parts(parts, Body::from(body))
}

/// The strong validator of a representation (RFC 9110 §8.8.3).
pub fn entity_tag(content: &[u8]) -> String {
    let digest = Sha256::digest(content);
    let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("\"{hex}\"")
}

/// The entity tags in `If-None-Match`, which compares weakly (RFC 9110
/// §13.1.2).
fn names(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|tag| {
            let tag = tag.trim();
            tag.strip_prefix("W/").unwrap_or(tag).to_string()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use axum::routing::get;

    use super::*;
    use crate::Json;

    async fn data() -> Json<HashMap<String, u32>> {
        Json((0..20).map(|i| (format!("dnn-{i}"), i)).collect())
    }

    #[tokio::test]
    async fn a_get_is_conditional() {
        let app = Router::new()
            .route("/data", get(data).put(data))
            .route("/none", get(async || StatusCode::NOT_FOUND))
            .route("/once", get(async || ([(header::CACHE_CONTROL, "no-store")], "{}")));
        let app = cacheable(app, Duration::from_secs(60));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let root = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        crate::tls::crypto_provider();
        let client = reqwest::Client::new();
        let get = |path: &str, tag: Option<String>| {
            let mut request = client.get(format!("{root}{path}"));
            if let Some(tag) = tag {
                request = request.header(header::IF_NONE_MATCH, tag);
            }
            async move { request.send().await.unwrap() }
        };

        let first = get("/data", None).await;
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(first.headers()[header::CACHE_CONTROL], "max-age=60");
        let etag = first.headers()[header::ETAG].to_str().unwrap().to_string();
        let body = first.bytes().await.unwrap();
        assert_eq!(etag, entity_tag(&body));
        // A map without an order, the same each time.
        for _ in 0..5 {
            assert_eq!(get("/data", None).await.headers()[header::ETAG], etag.as_str());
        }

        for tag in [
            etag.clone(),
            format!("W/{etag}"),
            format!("\"other\", {etag}"),
            "*".into(),
        ] {
            let same = get("/data", Some(tag.clone())).await;
            assert_eq!(same.status(), StatusCode::NOT_MODIFIED, "{tag}");
            assert_eq!(same.headers()[header::ETAG], etag.as_str());
            assert!(!same.headers().contains_key(header::CONTENT_TYPE));
            assert!(same.bytes().await.unwrap().is_empty());
        }
        let other = get("/data", Some("\"other\"".into())).await;
        assert_eq!(other.status(), StatusCode::OK);
        assert_eq!(other.bytes().await.unwrap(), body);

        // Only what a GET found, and may be kept.
        let put = client.put(format!("{root}/data")).send().await.unwrap();
        assert!(!put.headers().contains_key(header::ETAG));
        for path in ["/none", "/once"] {
            assert!(
                !get(path, Some("*".into())).await.headers().contains_key(header::ETAG),
                "{path}"
            );
        }
    }
}
