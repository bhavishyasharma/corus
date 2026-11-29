//! The UDSF over HTTP/2, as an NF keeping its contexts there uses it.

use std::time::Duration;

use axum::Router;
use axum::routing::post;
use corus_sbi::client::SbiClient;
use corus_sbi::multipart::{Part, decode_mixed, encode_mixed};
use http::{HeaderMap, Method, StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

async fn start() -> (String, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!(
        "http://{}/nudsf-dr/v1/amf-realm/ue-contexts",
        listener.local_addr().unwrap()
    );
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(corus_udsf::serve(listener, corus_udsf::Config::default(), async {
        let _ = stopped.await;
    }));
    (root, stop)
}

fn record(meta: Value, blocks: &[(&str, &str, &[u8])]) -> (String, Vec<u8>) {
    let mut parts = vec![Part::new("meta", "application/json", meta.to_string().into_bytes())];
    for (id, ty, body) in blocks {
        parts.push(Part::new(*id, ty, body.to_vec()));
    }
    encode_mixed(&parts)
}

async fn send(
    method: Method,
    url: &str,
    body: Option<(String, Vec<u8>)>,
    headers: &[(header::HeaderName, String)],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    SbiClient::new()
        .unwrap()
        .send_raw(
            method,
            url,
            body.as_ref().map(|(t, b)| (t.as_str(), b.clone())),
            headers,
        )
        .await
        .unwrap()
}

fn parts(headers: &HeaderMap, body: &[u8]) -> Vec<Part> {
    decode_mixed(headers[header::CONTENT_TYPE].to_str().unwrap(), body).unwrap()
}

fn cause(body: &[u8]) -> String {
    serde_json::from_slice::<Value>(body).unwrap()["cause"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

#[tokio::test]
async fn records_meta_and_blocks() {
    let (root, _stop) = start().await;
    let url = format!("{root}/records/ue-1");
    let ctx: &[u8] = &[0, 1, 2, 0xff, b'\r', b'\n'];

    // Create, only if absent.
    let body = record(
        json!({ "tags": { "supi": ["imsi-001010000000001"], "guti": ["5g-guti-1"] } }),
        &[("ue-context", "application/octet-stream", ctx)],
    );
    let none = [(header::IF_NONE_MATCH, "*".to_string())];
    let (status, headers, created) = send(Method::PUT, &url, Some(body.clone()), &none).await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(
        headers[header::LOCATION]
            .to_str()
            .unwrap()
            .ends_with("/amf-realm/ue-contexts/records/ue-1")
    );
    let etag = headers[header::ETAG].to_str().unwrap().to_string();
    assert!(headers.contains_key(header::LAST_MODIFIED));
    assert_eq!(parts(&headers, &created)[1].body, ctx);
    let (status, _, again) = send(Method::PUT, &url, Some(body), &none).await;
    assert_eq!(
        (status, cause(&again)),
        (StatusCode::PRECONDITION_FAILED, "PRECONDITION_FAILED".into())
    );

    // Read it back; not modified with its ETag.
    let (status, headers, got) = send(Method::GET, &url, None, &[]).await;
    assert_eq!(status, StatusCode::OK);
    let got = parts(&headers, &got);
    assert_eq!(got[0].content_id, "meta");
    let meta: Value = serde_json::from_slice(&got[0].body).unwrap();
    assert_eq!(meta["tags"]["supi"], json!(["imsi-001010000000001"]));
    assert_eq!(
        (got[1].content_id.as_str(), got[1].body.as_slice()),
        ("ue-context", ctx)
    );
    let (status, _, _) = send(Method::GET, &url, None, &[(header::IF_NONE_MATCH, etag.clone())]).await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);

    // Replace, only at that ETag, and get the Record before.
    let body = record(json!({ "tags": { "supi": ["imsi-001010000000001"] } }), &[]);
    let stale = [(header::IF_MATCH, "\"0\"".to_string())];
    let (status, _, _) = send(Method::PUT, &url, Some(body.clone()), &stale).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (status, headers, previous) = send(
        Method::PUT,
        &format!("{url}?get-previous=true"),
        Some(body),
        &[(header::IF_MATCH, etag.clone())],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        parts(&headers, &previous).len(),
        2,
        "the Record before: meta and its Block"
    );
    assert_ne!(headers[header::ETAG].to_str().unwrap(), etag);

    // Meta: read and patch.
    let (_, _, meta) = send(Method::GET, &format!("{url}/meta"), None, &[]).await;
    assert!(
        serde_json::from_slice::<Value>(&meta).unwrap()["tags"]
            .get("guti")
            .is_none()
    );
    let patch = json!([{ "op": "add", "path": "/tags/guti", "value": ["5g-guti-2"] }]);
    let (status, _, _) = send(
        Method::PATCH,
        &format!("{url}/meta"),
        Some(("application/json-patch+json".into(), patch.to_string().into_bytes())),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, _, meta) = send(Method::GET, &format!("{url}/meta"), None, &[]).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&meta).unwrap()["tags"]["guti"],
        json!(["5g-guti-2"])
    );

    // Blocks.
    let block = format!("{url}/blocks/sm-1");
    let (status, _, _) = send(Method::GET, &format!("{url}/blocks"), None, &[]).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = send(Method::PUT, &block, Some(("text/plain".into(), b"psi 1".to_vec())), &[]).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _, _) = send(
        Method::PUT,
        &block,
        Some(("text/plain".into(), b"psi 1, 2".to_vec())),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, headers, got) = send(Method::GET, &block, None, &[]).await;
    assert_eq!((status, got.as_slice()), (StatusCode::OK, &b"psi 1, 2"[..]));
    assert_eq!(headers[header::CONTENT_TYPE], "text/plain");
    let (_, headers, all) = send(Method::GET, &format!("{url}/blocks"), None, &[]).await;
    assert_eq!(parts(&headers, &all)[0].content_id, "sm-1");
    let (status, _, _) = send(Method::DELETE, &block, None, &[]).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, gone) = send(Method::GET, &block, None, &[]).await;
    assert_eq!(
        (status, cause(&gone)),
        (StatusCode::NOT_FOUND, "BLOCK_NOT_FOUND".into())
    );

    // Delete, with the Record.
    let (status, headers, deleted) = send(Method::DELETE, &format!("{url}?get-previous=true"), None, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(parts(&headers, &deleted)[0].content_id, "meta");
    let (status, _, gone) = send(Method::GET, &url, None, &[]).await;
    assert_eq!(
        (status, cause(&gone)),
        (StatusCode::NOT_FOUND, "RECORD_NOT_FOUND".into())
    );
    let (status, _, _) = send(
        Method::PUT,
        &url,
        Some(("application/json".into(), b"{}".to_vec())),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

fn percent(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[tokio::test]
async fn search_and_bulk_delete() {
    let (root, _stop) = start().await;
    for (id, supi, tac) in [("a", "imsi-1", "1"), ("b", "imsi-2", "1"), ("c", "imsi-3", "2")] {
        let body = record(
            json!({ "tags": { "supi": [supi], "tac": [tac] } }),
            &[("ctx", "text/plain", id.as_bytes())],
        );
        let (status, _, _) = send(Method::PUT, &format!("{root}/records/{id}"), Some(body), &[]).await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let search = |filter: Value, extra: &str| format!("{root}/records?filter={}{extra}", percent(&filter.to_string()));
    let in_tac_1 = json!({ "op": "EQ", "tag": "tac", "value": "1" });

    let (status, _, d) = send(Method::GET, &search(in_tac_1.clone(), ""), None, &[]).await;
    assert_eq!(status, StatusCode::OK);
    let d: Value = serde_json::from_slice(&d).unwrap();
    assert_eq!(d["count"], 2);
    assert_eq!(
        d["references"],
        json!(["amf-realm/ue-contexts/records/a", "amf-realm/ue-contexts/records/b"])
    );
    let (_, _, d) = send(
        Method::GET,
        &search(in_tac_1.clone(), "&count-indicator=true"),
        None,
        &[],
    )
    .await;
    let d: Value = serde_json::from_slice(&d).unwrap();
    assert_eq!((d["count"].clone(), d.get("references")), (json!(2), None));
    let (_, _, d) = send(Method::GET, &search(in_tac_1.clone(), "&limit-range=1"), None, &[]).await;
    let d: Value = serde_json::from_slice(&d).unwrap();
    assert_eq!(
        (d["count"].clone(), d["references"].as_array().unwrap().len()),
        (json!(2), 1)
    );
    let not = json!({ "cond": "NOT", "units": [in_tac_1.clone()] });
    let (_, _, d) = send(Method::GET, &search(not, ""), None, &[]).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&d).unwrap()["references"],
        json!(["amf-realm/ue-contexts/records/c"])
    );

    // The Records themselves.
    let (status, headers, body) = send(
        Method::GET,
        &search(
            json!({ "op": "EQ", "tag": "supi", "value": "imsi-2" }),
            "&retrieve-records=META_AND_BLOCKS",
        ),
        None,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let got = parts(&headers, &body);
    let ids: Vec<&str> = got.iter().map(|p| p.content_id.as_str()).collect();
    assert_eq!(ids, ["descriptor", "b/meta", "b/ctx"]);
    assert_eq!(got[2].body, b"b");

    let (status, _, _) = send(
        Method::GET,
        &search(json!({ "op": "EQ", "tag": "tac", "value": "9" }), ""),
        None,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, bad) = send(
        Method::GET,
        &search(json!({ "op": "LIKE", "tag": "tac", "value": "1" }), ""),
        None,
        &[],
    )
    .await;
    assert_eq!(
        (status, cause(&bad)),
        (StatusCode::BAD_REQUEST, "INVALID_QUERY_PARAM".into())
    );

    // Bulk delete.
    let (status, _, deleted) = send(Method::DELETE, &search(in_tac_1.clone(), ""), None, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&deleted).unwrap()["recordIdList"],
        json!(["a", "b"])
    );
    let (status, _, _) = send(Method::DELETE, &search(in_tac_1, ""), None, &[]).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = send(Method::DELETE, &format!("{root}/records"), None, &[]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "bulk delete needs a filter");
}

#[tokio::test]
async fn expired_records_are_removed_and_called_back() {
    // Where the expired Record goes.
    let (tx, mut rx) = mpsc::channel::<(String, Vec<Part>)>(4);
    let app = Router::new().route(
        "/expired",
        post(move |headers: HeaderMap, body: axum::body::Bytes| {
            let tx = tx.clone();
            async move {
                let location = headers[header::CONTENT_LOCATION].to_str().unwrap().to_string();
                let parts = decode_mixed(headers[header::CONTENT_TYPE].to_str().unwrap(), &body).unwrap();
                let _ = tx.send((location, parts)).await;
                StatusCode::NO_CONTENT
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let callback = format!("http://{}/expired", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });

    let (root, _stop) = start().await;
    let ttl = (chrono::Utc::now() + chrono::Duration::seconds(1)).to_rfc3339();
    let body = record(
        json!({ "ttl": ttl, "callbackReference": callback, "tags": { "supi": ["imsi-1"] } }),
        &[("timer", "text/plain", b"t3512")],
    );
    let url = format!("{root}/records/timer-1");
    assert_eq!(send(Method::PUT, &url, Some(body), &[]).await.0, StatusCode::CREATED);
    assert_eq!(send(Method::GET, &url, None, &[]).await.0, StatusCode::OK);

    let (location, parts) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("the expiry callback")
        .unwrap();
    assert!(
        location.ends_with("/amf-realm/ue-contexts/records/timer-1"),
        "{location}"
    );
    assert_eq!(parts[1].body, b"t3512");
    assert_eq!(send(Method::GET, &url, None, &[]).await.0, StatusCode::NOT_FOUND);
}
