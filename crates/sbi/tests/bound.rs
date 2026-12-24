//! Requests about a bound resource reach another NF of the set when the
//! bound one is gone or unreachable (TS 29.500 §6.12; ADR 0024).

use axum::Router;
use axum::extract::{Path, RawQuery};
use axum::routing::{get, post};
use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::nrf::{Bound, NrfClient};
use corus_sbi::server;
use http::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const SET: &str = "set001-region01.amfset.5gc.mnc001.mcc001";
const DEAD: &str = "11111111-1111-4111-8111-111111111111";
const GONE: &str = "22222222-2222-4222-8222-222222222222";
const ALIVE: &str = "33333333-3333-4333-8333-333333333333";

fn profile(id: &str, port: u16) -> Value {
    json!({
        "nfInstanceId": id,
        "nfType": "AMF",
        "nfStatus": "REGISTERED",
        "nfSetIdList": [SET],
        "nfServices": [{
            "serviceInstanceId": "comm",
            "serviceName": "namf-comm",
            "versions": [{ "apiVersionInUri": "v1", "apiFullVersion": "1.0.0" }],
            "scheme": "http",
            "nfServiceStatus": "REGISTERED",
            "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }],
        }],
    })
}

async fn serve(router: Router) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(server::serve(listener, router, std::future::pending()));
    port
}

/// A port nothing listens on.
async fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

/// An AMF that answers with its own name, and an NRF that knows it and a
/// dead one (registered, but nothing listens), but not a third (gone).
async fn start() -> (NrfClient, u16) {
    corus_sbi::tls::crypto_provider();
    let answer = || async { axum::Json(json!({ "by": ALIVE })) };
    let amf = serve(
        Router::new()
            .route("/namf-comm/v1/ping", post(answer))
            .route("/callbacks/ue/1", post(answer)),
    )
    .await;
    let dead = closed_port().await;
    let nrf = serve(
        Router::new()
            .route(
                "/nnrf-nfm/v1/nf-instances/{id}",
                get(move |Path(id): Path<String>| async move {
                    match id.as_str() {
                        DEAD => Ok(axum::Json(profile(DEAD, dead))),
                        ALIVE => Ok(axum::Json(profile(ALIVE, amf))),
                        _ => Err(StatusCode::NOT_FOUND),
                    }
                }),
            )
            .route(
                "/nnrf-disc/v1/nf-instances",
                get(move |RawQuery(query): RawQuery| async move {
                    let query = query.unwrap_or_default();
                    let instances = if query.contains(&corus_sbi::nrf::percent(SET)) {
                        vec![profile(DEAD, dead), profile(ALIVE, amf)]
                    } else {
                        vec![]
                    };
                    axum::Json(json!({ "validityPeriod": 0, "nfInstances": instances }))
                }),
            ),
    )
    .await;
    (
        NrfClient::new(SbiClient::new().unwrap(), &format!("http://127.0.0.1:{nrf}")),
        dead,
    )
}

fn to(id: &'static str, set: Option<&'static str>) -> Bound<'static> {
    Bound {
        nf_instance_id: id,
        nf_set: set,
        target_nf_type: "AMF",
        requester_nf_type: "SMF",
        service: "namf-comm",
    }
}

async fn ping(client: &SbiClient, root: String) -> Result<Value, ClientError> {
    let r = client
        .post::<_, Value>(&format!("{root}/namf-comm/v1/ping"), &json!({}))
        .await?;
    Ok(r.body.unwrap_or_default())
}

#[tokio::test]
async fn an_unreachable_nf_is_replaced_by_another_of_its_set() {
    let (nrf, _) = start().await;
    let client = SbiClient::new().unwrap();
    let (by, answer) = nrf
        .send_bound(&to(DEAD, Some(SET)), |root| ping(&client, root))
        .await
        .unwrap();
    assert_eq!(by, ALIVE);
    assert_eq!(answer["by"], ALIVE);
}

#[tokio::test]
async fn a_deregistered_nf_is_replaced_by_another_of_its_set() {
    let (nrf, _) = start().await;
    let client = SbiClient::new().unwrap();
    let (by, _) = nrf
        .send_bound(&to(GONE, Some(SET)), |root| ping(&client, root))
        .await
        .unwrap();
    assert_eq!(by, ALIVE);
}

#[tokio::test]
async fn without_a_set_there_is_no_other() {
    let (nrf, _) = start().await;
    let client = SbiClient::new().unwrap();
    let e = nrf
        .send_bound(&to(DEAD, None), |root| ping(&client, root))
        .await
        .unwrap_err();
    assert!(corus_sbi::nrf::unreachable(&e), "{e}");
    let e = nrf
        .send_bound(&to(GONE, None), |root| ping(&client, root))
        .await
        .unwrap_err();
    assert!(
        matches!(&e, ClientError::Problem(p) if p.status == StatusCode::GATEWAY_TIMEOUT),
        "{e}"
    );
    let (by, _) = nrf
        .send_bound(&to(ALIVE, None), |root| ping(&client, root))
        .await
        .unwrap();
    assert_eq!(by, ALIVE);
}

#[tokio::test]
async fn a_callback_goes_to_the_same_path_at_another_nf_of_the_set() {
    let (nrf, dead) = start().await;
    let client = SbiClient::new().unwrap();
    let uri = format!("http://127.0.0.1:{dead}/callbacks/ue/1");
    let post = |uri: String| {
        let client = &client;
        async move {
            let r = client.post::<_, Value>(&uri, &json!({})).await?;
            Ok::<_, ClientError>(r.body.unwrap_or_default())
        }
    };
    let answer = nrf.send_callback(&uri, Some((DEAD, SET)), "UDSF", post).await.unwrap();
    assert_eq!(answer["by"], ALIVE);
    let e = nrf.send_callback(&uri, None, "UDSF", post).await.unwrap_err();
    assert!(corus_sbi::nrf::unreachable(&e), "{e}");
}
