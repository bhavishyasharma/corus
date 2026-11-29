//! The 5G-EIR over HTTP/2, as the AMF uses it.

use corus_sbi::client::{ClientError, SbiClient};
use http::StatusCode;
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const CONFIG: &str = r#"
[[equipment]]
imei = "356938035643809"
status = "blacklisted"
[[equipment]]
tac = "35693803"
status = "greylisted"
[[equipment]]
tac = "49015420"
status = "whitelisted"
"#;

async fn start() -> (String, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}/n5g-eir-eic/v1", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel::<()>();
    let config = corus_eir::Config::from_toml(CONFIG).unwrap();
    tokio::spawn(corus_eir::serve(listener, config, async {
        let _ = stopped.await;
    }));
    (root, stop)
}

async fn check(root: &str, query: &str) -> Result<Value, ClientError> {
    Ok(SbiClient::new()
        .unwrap()
        .get::<Value>(&format!("{root}/equipment-status{query}"))
        .await?
        .body
        .unwrap_or_default())
}

fn problem(r: Result<Value, ClientError>) -> (StatusCode, String) {
    match r {
        Err(ClientError::Problem(p)) => (p.status, p.cause().unwrap_or_default().to_string()),
        other => panic!("expected a problem, got {other:?}"),
    }
}

#[tokio::test]
async fn equipment_status() {
    let (root, _stop) = start().await;
    let status = |v: Value| v["status"].as_str().unwrap_or_default().to_string();
    assert_eq!(
        status(
            check(&root, "?pei=imei-490154203237518&supi=imsi-001010000000001")
                .await
                .unwrap()
        ),
        "WHITELISTED"
    );
    // The IMEISV of the blacklisted IMEI; the IMEI's own entry wins over
    // its TAC's.
    assert_eq!(
        status(check(&root, "?pei=imeisv-3569380356438091").await.unwrap()),
        "BLACKLISTED"
    );
    assert_eq!(
        status(check(&root, "?pei=imei-356938031111112").await.unwrap()),
        "GREYLISTED"
    );
    assert_eq!(
        problem(check(&root, "?pei=imei-111111111111111").await),
        (StatusCode::NOT_FOUND, "ERROR_EQUIPMENT_UNKNOWN".into())
    );
    assert_eq!(
        problem(check(&root, "?pei=mac-00-11-22-33-44-55").await),
        (StatusCode::NOT_FOUND, "ERROR_EQUIPMENT_UNKNOWN".into())
    );
    assert_eq!(
        problem(check(&root, "?supi=imsi-001010000000001").await),
        (StatusCode::BAD_REQUEST, "MANDATORY_QUERY_PARAM_MISSING".into())
    );
    assert_eq!(
        problem(check(&root, "?pei=imei-12").await),
        (StatusCode::BAD_REQUEST, "INVALID_QUERY_PARAM".into())
    );
}
