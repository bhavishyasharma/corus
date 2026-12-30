//! Topology hiding (TS 33.501 §5.9.3.2) between two SEPPs: what a partner
//! learns of a PLMN's NFs, and that it can still use them.

mod common;

use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::response::IntoResponse;
use common::{Network, Scratch, fqdn, network};
use corus_sbi::client::SbiClient;
use corus_sepp::config::TopologyHiding;
use http::{HeaderMap, HeaderName, Method, StatusCode};
use serde_json::{Value, json};
use tokio::net::TcpListener;

/// An NF of `from` sends to `target` through its SEPP.
async fn through(
    from: &Network,
    target: &str,
    path: &str,
    more: &[(&'static str, &str)],
    body: &Value,
) -> (StatusCode, HeaderMap, Value) {
    let client = SbiClient::with_tls(Duration::from_secs(5), None).unwrap();
    let headers: Vec<_> = [("3gpp-sbi-target-apiroot", target)]
        .iter()
        .chain(more)
        .map(|(n, v)| (HeaderName::from_static(n), v.to_string()))
        .collect();
    let body = Some(("application/json", body.to_string().into_bytes()));
    let url = format!("{}{path}", from.sbi_root);
    let (status, headers, body) = client.send_raw(Method::POST, &url, body, &headers).await.unwrap();
    (status, headers, serde_json::from_slice(&body).unwrap_or_default())
}

#[tokio::test]
async fn a_partner_uses_nfs_it_does_not_know() {
    let scratch = Scratch::new();
    let (mut a, mut b) = (network("510", &scratch).await, network("520", &scratch).await);

    // B's SMF, which tells all of itself.
    let smf = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = smf.local_addr().unwrap().port();
    let name = fqdn("smf-0", "520");
    let root = format!("http://{name}:{port}");
    corus_sbi::client::learn(&name, "127.0.0.1".parse().unwrap());
    let answers = {
        let root = root.clone();
        move |request: Request| async move {
            let path = request.uri().path().to_string();
            let body = axum::body::to_bytes(request.into_body(), 1 << 20).await.unwrap();
            let own = [
                ("location", format!("{root}/nsmf-pdusession/v1/pdu-sessions/1")),
                ("server", format!("SMF-{}", fqdn("smf-0", "520"))),
                ("via", "2.0 SCP-scp.internal".to_string()),
            ];
            if path.ends_with("/refused") {
                let problem = r#"{"status":403,"cause":"X","detail":"udm-0.internal"}"#;
                let problem_type = [("content-type", "application/problem+json")];
                return (StatusCode::FORBIDDEN, own, problem_type, problem).into_response();
            }
            let profile = json!({
                "nfInstanceId": "1", "ipv4Addresses": ["10.9.9.9"],
                "nfServices": [{ "serviceInstanceId": "1", "scheme": "http", "fqdn": fqdn("smf-0", "520"),
                    "ipEndPoints": [{ "ipv4Address": "10.9.9.9", "port": port }] }],
            });
            let got: Value = serde_json::from_slice(&body).unwrap();
            (own, axum::Json(json!({ "got": got, "profile": profile }))).into_response()
        }
    };
    tokio::spawn(corus_sbi::server::serve_as_is(
        smf,
        Router::new().fallback(answers),
        std::future::pending(),
    ));

    let hiding = |key: &str, visible: &[String]| {
        Some(TopologyHiding {
            key: key.repeat(32),
            visible: visible.to_vec(),
        })
    };
    let (mut ca, mut cb) = (a.config(&b), b.config(&a));
    ca.topology_hiding = hiding("aa", &[]);
    cb.topology_hiding = hiding("bb", &[fqdn("ausf", "520")]);
    let _a = a.start(ca).await;
    let sepp_b = b.start(cb.clone()).await;

    // By a visible name: what B's echoing NF gets does not name A's.
    let (status, _, body) = through(
        &a,
        &b.nf,
        "/nausf-auth/v1/x",
        &[
            ("via", "2.0 SCP-scp.internal"),
            ("user-agent", "AMF-amf-0.internal"),
            ("x-forwarded-for", "10.8.8.8"),
        ],
        &json!({ "callback": format!("{}/cb/1", a.nf) }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let got: Value = serde_json::from_str(body["body"].as_str().unwrap()).unwrap();
    // B's NF echoed it: A's SEPP opened it again only in names it finds,
    // and this one is text.
    let hidden = got["callback"].as_str().unwrap().strip_suffix("/cb/1").unwrap();
    assert!(hidden.starts_with("http://nf-") && !hidden.contains("ausf"), "{hidden}");
    let headers = &body["headers"];
    assert_eq!(headers["via"], format!("2.0 SEPP-{}, 2.0 SEPP-{}", a.fqdn(), b.fqdn()));
    assert_eq!(headers["user-agent"], "AMF");
    assert!(headers["x-forwarded-for"].is_null());
    assert!(!body.to_string().contains("internal"), "{body}");

    // B's callback to it arrives.
    let (status, _, body) = through(&b, hidden, "/cb/1", &[], &json!({ "own": hidden })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["uri"], "/cb/1");
    let got: Value = serde_json::from_str(body["body"].as_str().unwrap()).unwrap();
    assert_eq!(got["own"], a.nf, "to its owner by its own name");

    // B's SMF by its own name: not there.
    let session = json!({ "vsmfPduSessionUri": format!("{}/vsmf/1", a.nf) });
    let (status, _, body) = through(&a, &root, "/nsmf-pdusession/v1/x", &[], &session).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["cause"], "MANDATORY_IE_INCORRECT");

    // By its hidden one, as B's SEPP gives it.
    let give = json!({ "smf": format!("{root}/x") });
    let (_, _, body) = through(&b, &a.nf.replace("ausf", "nrf"), "/cb/2", &[], &give).await;
    assert_eq!(
        body["cause"], "TARGET_NF_NOT_REACHABLE",
        "A has no NRF, but its name is visible"
    );
    let (_, _, body) = through(&b, hidden, "/cb/2", &[], &give).await;
    let got: Value = serde_json::from_str(body["body"].as_str().unwrap()).unwrap();
    let smf = got["smf"].as_str().unwrap().strip_suffix("/x").unwrap().to_string();
    let use_smf = async |path: &str| through(&a, &smf, path, &[], &session).await;
    let (status, headers, body) = use_smf("/nsmf-pdusession/v1/pdu-sessions").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        headers["location"],
        format!("{smf}/nsmf-pdusession/v1/pdu-sessions/1").as_str()
    );
    assert_eq!(headers["server"], "SMF");
    let vias: Vec<_> = headers.get_all("via").iter().map(|v| v.to_str().unwrap()).collect();
    assert_eq!(
        vias,
        [format!("2.0 SEPP-{}", b.fqdn()), format!("2.0 SEPP-{}", a.fqdn())]
    );
    assert_eq!(body["got"], session, "A's own name is A's NF's again");
    let service = &body["profile"]["nfServices"][0];
    assert_eq!(format!("http://{}", service["fqdn"].as_str().unwrap()), smf);
    assert_eq!(service["ipEndPoints"], json!([{ "port": 80 }]));
    let all = format!("{headers:?} {body}");
    assert!(
        !all.contains("10.9.9.9") && !all.contains("smf-0") && !all.contains("internal"),
        "{all}"
    );

    let (status, _, body) = use_smf("/nsmf-pdusession/v1/refused").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, json!({ "status": 403, "cause": "X" }));

    // The name is still good when B's SEPP has started again.
    sepp_b.stop().await;
    let _b = b.start(cb).await;
    let (status, _, body) = use_smf("/nsmf-pdusession/v1/pdu-sessions").await;
    assert_eq!(status, StatusCode::OK, "{body}");
}
