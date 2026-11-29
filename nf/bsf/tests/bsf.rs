//! The BSF over HTTP/2: register, discover, update and deregister PCF
//! bindings, as PCFs and AFs use it.

use corus_sbi::client::{ClientError, SbiClient};
use http::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

async fn start() -> (String, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}/nbsf-management/v1", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(corus_bsf::serve(listener, corus_bsf::Config::default(), async {
        let _ = stopped.await;
    }));
    (root, stop)
}

fn binding(ip: &str, supi: &str) -> Value {
    json!({
        "supi": supi,
        "ipv4Addr": ip,
        "dnn": "internet",
        "snssai": { "sst": 1 },
        "pcfId": "a5f0c7d2-0000-4000-8000-000000000001",
        "pcfIpEndPoints": [{ "ipv4Address": "127.0.0.1", "port": 7783 }],
    })
}

fn status(r: Result<impl std::fmt::Debug, ClientError>) -> (StatusCode, String) {
    match r {
        Err(ClientError::Problem(p)) => (p.status, p.cause().unwrap_or_default().to_string()),
        other => panic!("expected a problem, got {other:?}"),
    }
}

#[tokio::test]
async fn bindings() {
    let (root, _stop) = start().await;
    let client = SbiClient::new().unwrap();

    // Register.
    let created = client
        .post::<_, Value>(
            &format!("{root}/pcfBindings"),
            &binding("10.45.0.2", "imsi-001010000000001"),
        )
        .await
        .unwrap();
    assert_eq!(created.status, StatusCode::CREATED);
    let location = created.headers[http::header::LOCATION].to_str().unwrap().to_string();
    assert!(location.starts_with(&format!("{root}/pcfBindings/")), "{location}");

    // Discover by the UE's address, with and without the DNN and slice.
    let found = client
        .get::<Value>(&format!("{root}/pcfBindings?ipv4Addr=10.45.0.2"))
        .await
        .unwrap();
    assert_eq!(found.status, StatusCode::OK);
    assert_eq!(found.body.unwrap()["supi"], "imsi-001010000000001");
    let found = client
        .get::<Value>(&format!(
            "{root}/pcfBindings?ipv4Addr=10.45.0.2&dnn=internet&snssai=%7B%22sst%22%3A1%7D"
        ))
        .await
        .unwrap();
    assert_eq!(found.status, StatusCode::OK);
    let none = client
        .get::<Value>(&format!("{root}/pcfBindings?ipv4Addr=10.45.0.2&dnn=ims"))
        .await
        .unwrap();
    assert_eq!(none.status, StatusCode::NO_CONTENT);
    assert!(none.body.is_none());

    // Update the address (merge patch).
    let patched = client
        .send::<_, Value>(
            Method::PATCH,
            &location,
            Some(("application/merge-patch+json", &json!({ "ipv4Addr": "10.45.0.7" }))),
        )
        .await
        .unwrap();
    assert_eq!(patched.body.unwrap()["ipv4Addr"], "10.45.0.7");
    let moved = client
        .get::<Value>(&format!("{root}/pcfBindings?ipv4Addr=10.45.0.7"))
        .await
        .unwrap();
    assert_eq!(moved.status, StatusCode::OK);
    assert_eq!(
        status(
            client
                .send::<_, Value>(
                    Method::PATCH,
                    &location,
                    Some(("application/merge-patch+json", &json!({ "supi": "imsi-2" }))),
                )
                .await
        ),
        (StatusCode::BAD_REQUEST, "MANDATORY_IE_INCORRECT".into()),
        "the SUPI is not patchable"
    );

    // Deregister.
    assert_eq!(
        client.delete::<Value>(&location).await.unwrap().status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        status(client.delete::<Value>(&location).await),
        (StatusCode::NOT_FOUND, "RESOURCE_NOT_FOUND".into())
    );
    let gone = client
        .get::<Value>(&format!("{root}/pcfBindings?ipv4Addr=10.45.0.7"))
        .await
        .unwrap();
    assert_eq!(gone.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn bad_requests() {
    let (root, _stop) = start().await;
    let client = SbiClient::new().unwrap();
    // No DNN.
    let mut b = binding("10.45.0.2", "imsi-1");
    b.as_object_mut().unwrap().remove("dnn");
    assert_eq!(
        status(client.post::<_, Value>(&format!("{root}/pcfBindings"), &b).await),
        (StatusCode::BAD_REQUEST, "MANDATORY_IE_MISSING".into())
    );
    // No UE address.
    let mut b = binding("10.45.0.2", "imsi-1");
    b.as_object_mut().unwrap().remove("ipv4Addr");
    assert_eq!(
        status(client.post::<_, Value>(&format!("{root}/pcfBindings"), &b).await),
        (StatusCode::BAD_REQUEST, "MANDATORY_IE_MISSING".into())
    );
    // A query that names no UE.
    assert_eq!(
        status(client.get::<Value>(&format!("{root}/pcfBindings?dnn=internet")).await),
        (StatusCode::BAD_REQUEST, "MANDATORY_QUERY_PARAM_MISSING".into())
    );
    assert_eq!(
        status(client.get::<Value>(&format!("{root}/pcfBindings?ipv4Addr=nope")).await),
        (StatusCode::BAD_REQUEST, "INVALID_QUERY_PARAM".into())
    );
}
