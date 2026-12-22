//! The ConfigMap store (ADR 0006 §6) against a fake Kubernetes API that
//! keeps one ConfigMap the way the API server does: a resourceVersion that
//! changes with every write, merge patches refused with 409 when they carry
//! an older one, and only a known bearer token let in.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use corus_mns::Store;
use corus_mns::store::Cluster;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const NAMESPACE: &str = "corus";
const NAME: &str = "corus-amf-nrm";

struct Api {
    map: Mutex<Value>,
    token: Mutex<String>,
    patches: Mutex<Vec<Value>>,
}

type Shared = Arc<Api>;

fn status(code: StatusCode, message: &str) -> Response {
    (
        code,
        axum::Json(json!({ "kind": "Status", "status": "Failure", "message": message, "code": code.as_u16() })),
    )
        .into_response()
}

/// The refusal, if the request may not have the ConfigMap.
fn refused(api: &Api, headers: &HeaderMap, namespace: &str, name: &str) -> Option<Response> {
    let token = format!("Bearer {}", api.token.lock().unwrap());
    if headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) != Some(token.as_str()) {
        return Some(status(StatusCode::UNAUTHORIZED, "Unauthorized"));
    }
    if namespace != NAMESPACE || name != NAME {
        return Some(status(
            StatusCode::NOT_FOUND,
            &format!("configmaps \"{name}\" not found"),
        ));
    }
    None
}

async fn read(
    State(api): State<Shared>,
    Path((namespace, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if let Some(r) = refused(&api, &headers, &namespace, &name) {
        return r;
    }
    axum::Json(api.map.lock().unwrap().clone()).into_response()
}

async fn patch(
    State(api): State<Shared>,
    Path((namespace, name)): Path<(String, String)>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if let Some(r) = refused(&api, &headers, &namespace, &name) {
        return r;
    }
    if headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) != Some("application/merge-patch+json") {
        return status(StatusCode::UNSUPPORTED_MEDIA_TYPE, "not a merge patch");
    }
    let patch: Value = serde_json::from_str(&body).unwrap();
    api.patches.lock().unwrap().push(patch.clone());
    let mut map = api.map.lock().unwrap();
    let current = map["metadata"]["resourceVersion"].as_str().unwrap().to_string();
    if let Some(precondition) = patch["metadata"]["resourceVersion"].as_str()
        && precondition != current
    {
        return status(
            StatusCode::CONFLICT,
            "Operation cannot be fulfilled on configmaps: the object has been modified",
        );
    }
    json_patch::merge(&mut map, &patch);
    let next = current.parse::<u64>().unwrap() + 1;
    map["metadata"]["resourceVersion"] = json!(next.to_string());
    axum::Json(map.clone()).into_response()
}

/// The fake API with an empty ConfigMap as the chart creates it, and a
/// cluster pointing at it.
async fn api() -> (Shared, Cluster) {
    let shared = Arc::new(Api {
        map: Mutex::new(json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": NAME,
                "namespace": NAMESPACE,
                "resourceVersion": "100",
                "labels": { "app.kubernetes.io/managed-by": "Helm" },
            },
        })),
        token: Mutex::new("first".to_string()),
        patches: Mutex::default(),
    });
    let app = Router::new()
        .route(
            "/api/v1/namespaces/{namespace}/configmaps/{name}",
            get(read).patch(patch),
        )
        .with_state(shared.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    let token_file = token_file("first");
    (
        shared,
        Cluster {
            api: format!("http://{addr}"),
            namespace: NAMESPACE.to_string(),
            token_file,
            ca_file: None,
        },
    )
}

fn token_file(token: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("corus-mns-token-{}", uuid::Uuid::new_v4()));
    std::fs::write(&path, format!("{token}\n")).unwrap();
    path
}

/// The tree goes into the ConfigMap's data with its version, the chart's
/// labels stay, and a new process reads the tree back.
#[tokio::test]
async fn keeps_the_tree() {
    let (api, cluster) = api().await;
    let store = Store::config_map(&cluster, NAME).await.unwrap();
    assert_eq!(store.load().await.unwrap(), None);
    let tree = json!({ "ManagedElement": [{ "id": "a" }] });
    store.save(&tree).await.unwrap();
    {
        let map = api.map.lock().unwrap();
        assert_eq!(map["data"]["version"], "1");
        assert_eq!(
            serde_json::from_str::<Value>(map["data"]["nrm.json"].as_str().unwrap()).unwrap(),
            tree
        );
        assert_eq!(map["metadata"]["labels"]["app.kubernetes.io/managed-by"], "Helm");
    }
    // Every write names the resourceVersion it read.
    assert_eq!(api.patches.lock().unwrap()[0]["metadata"]["resourceVersion"], "100");

    let again = Store::config_map(&cluster, NAME).await.unwrap();
    let stored = again.load_versioned().await.unwrap().unwrap();
    assert_eq!((stored.tree, stored.version), (tree, 1));
    again.save(&json!({ "ManagedElement": [{ "id": "b" }] })).await.unwrap();
    let stored = store.load_versioned().await.unwrap().unwrap();
    assert_eq!(stored.version, 2);
    assert_eq!(stored.tree, json!({ "ManagedElement": [{ "id": "b" }] }));
}

/// A write that something else got ahead of is refused, and nothing of it
/// is kept.
#[tokio::test]
async fn refuses_a_stale_write() {
    let (api, cluster) = api().await;
    let ours = Store::config_map(&cluster, NAME).await.unwrap();
    let theirs = Store::config_map(&cluster, NAME).await.unwrap();
    let write = ours.begin().await.unwrap();
    theirs.save(&json!({ "theirs": true })).await.unwrap();
    let error = write.commit(&json!({ "ours": true })).await.unwrap_err();
    assert!(error.to_string().contains("changed since they were read"), "{error}");
    let map = api.map.lock().unwrap();
    assert_eq!(map["data"]["version"], "1");
    assert_eq!(map["data"]["nrm.json"], r#"{"theirs":true}"#);
}

/// A missing ConfigMap and a refused token show when the store opens.
#[tokio::test]
async fn opening_shows_what_is_wrong() {
    let (_api, cluster) = api().await;
    let error = Store::config_map(&cluster, "corus-smf-nrm").await.unwrap_err();
    assert!(error.to_string().contains("does not exist"), "{error}");
    let stranger = Cluster {
        token_file: token_file("someone-else"),
        ..cluster
    };
    let error = Store::config_map(&stranger, NAME).await.unwrap_err();
    assert!(error.to_string().contains("not ours to use"), "{error}");
}

/// The token is read for every request: the kubelet rotates it.
#[tokio::test]
async fn follows_a_rotated_token() {
    let (api, cluster) = api().await;
    let store = Store::config_map(&cluster, NAME).await.unwrap();
    *api.token.lock().unwrap() = "second".to_string();
    std::fs::write(&cluster.token_file, "second").unwrap();
    store.save(&json!({})).await.unwrap();
    assert_eq!(store.load_versioned().await.unwrap().unwrap().version, 1);
}

/// The bootstrap names the ConfigMap.
#[test]
fn bootstrap_names_the_config_map() {
    let config: corus_mns::StoreConfig =
        toml::from_str("kind = \"kubernetes\"\nconfig-map = \"corus-amf-nrm\"").unwrap();
    assert!(matches!(config, corus_mns::StoreConfig::Kubernetes { config_map } if config_map == NAME));
}
