//! The SCP between NFs: requests routed to the producer a consumer names
//! (Model C), or to one the SCP discovers (Model D).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::nrf::{NrfClient, NrfConfig};
use http::{Method, StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

struct Core {
    scp: String,
    scp_state: Arc<corus_scp::Scp>,
    eir: String,
    eir_id: uuid::Uuid,
    bsf: String,
    nrf: String,
    _stops: Vec<oneshot::Sender<()>>,
}

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", l.local_addr().unwrap());
    (l, root)
}

fn stopper(stops: &mut Vec<oneshot::Sender<()>>) -> impl Future<Output = ()> + Send + 'static {
    let (tx, rx) = oneshot::channel();
    stops.push(tx);
    async move {
        let _ = rx.await;
    }
}

async fn start() -> Core {
    let mut stops = Vec::new();
    let (l, nrf_root) = listener().await;
    tokio::spawn(corus_nrf::serve(l, corus_nrf::Config::default(), stopper(&mut stops)));
    let nrf = |id: Option<uuid::Uuid>| NrfConfig {
        api_root: nrf_root.clone(),
        nf_instance_id: id,
        advertise: None,
        scp: None,
        fqdn: None,
        ..Default::default()
    };

    let eir_id = uuid::Uuid::new_v4();
    let (l, eir) = listener().await;
    let mut config =
        corus_eir::Config::from_toml("[[equipment]]\ntac = \"43708161\"\nstatus = \"whitelisted\"").unwrap();
    config.nrf = Some(nrf(Some(eir_id)));
    tokio::spawn(corus_eir::serve(l, config, stopper(&mut stops)));

    let (l, bsf) = listener().await;
    let config = corus_bsf::Config {
        nrf: Some(nrf(None)),
        ..Default::default()
    };
    tokio::spawn(corus_bsf::serve(l, config, stopper(&mut stops)));

    let (l, scp) = listener().await;
    let config = corus_scp::Config {
        nrf: Some(nrf(None)),
        ..Default::default()
    };
    let (started, state) = oneshot::channel();
    tokio::spawn(corus_scp::serve_with(l, config, stopper(&mut stops), move |s| {
        let _ = started.send(s);
    }));
    let scp_state = state.await.unwrap();

    // Until the EIR and the SCP are registered.
    let client = NrfClient::new(SbiClient::new().unwrap(), &nrf_root);
    for (target, service) in [("5G_EIR", "n5g-eir-eic"), ("BSF", "nbsf-management")] {
        for _ in 0..100 {
            if client
                .discover_api_root(target, "AMF", service)
                .await
                .unwrap()
                .is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    Core {
        scp,
        scp_state,
        eir,
        eir_id,
        bsf,
        nrf: nrf_root,
        _stops: stops,
    }
}

fn cause(r: Result<impl std::fmt::Debug, ClientError>) -> (StatusCode, String) {
    match r {
        Err(ClientError::Problem(p)) => (p.status, p.cause().unwrap_or_default().to_string()),
        other => panic!("expected a problem, got {other:?}"),
    }
}

#[tokio::test]
async fn model_c_through_the_scp() {
    let core = start().await;
    let via_scp = SbiClient::new().unwrap().with_scp(Some(&core.scp));

    // A GET with a query, answered by the producer.
    let r = via_scp
        .get::<Value>(&format!(
            "{}/n5g-eir-eic/v1/equipment-status?pei=imeisv-4370816125816151",
            core.eir
        ))
        .await
        .unwrap();
    assert_eq!(r.body.unwrap()["status"], "WHITELISTED");
    // The producer's problem comes back as it is.
    assert_eq!(
        cause(
            via_scp
                .get::<Value>(&format!(
                    "{}/n5g-eir-eic/v1/equipment-status?pei=imei-111111111111111",
                    core.eir
                ))
                .await
        ),
        (StatusCode::NOT_FOUND, "ERROR_EQUIPMENT_UNKNOWN".into())
    );

    // A POST with a body: its Location is the producer's.
    let binding = json!({ "ipv4Addr": "10.45.0.2", "dnn": "internet", "snssai": { "sst": 1 }, "supi": "imsi-1" });
    let created = via_scp
        .post::<_, Value>(&format!("{}/nbsf-management/v1/pcfBindings", core.bsf), &binding)
        .await
        .unwrap();
    assert_eq!(created.status, StatusCode::CREATED);
    let location = created.headers[header::LOCATION].to_str().unwrap().to_string();
    assert!(location.starts_with(&core.bsf), "{location}");
    // And a DELETE of it, through the SCP too.
    assert_eq!(
        via_scp.delete::<Value>(&location).await.unwrap().status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(core.scp_state.forwarded.load(Ordering::Relaxed), 4);

    // A producer that is not there.
    assert_eq!(
        cause(
            via_scp
                .get::<Value>("http://127.0.0.1:1/nudm-sdm/v2/imsi-1/am-data")
                .await
        ),
        (StatusCode::GATEWAY_TIMEOUT, "TARGET_NF_NOT_REACHABLE".into())
    );
}

#[tokio::test]
async fn model_d_delegated_discovery() {
    let core = start().await;
    let raw = SbiClient::new().unwrap();
    let url = format!(
        "{}/n5g-eir-eic/v1/equipment-status?pei=imeisv-4370816125816151",
        core.scp
    );
    let discovery = |target: &str| {
        vec![
            (
                header::HeaderName::from_static("3gpp-sbi-discovery-target-nf-type"),
                target.to_string(),
            ),
            (
                header::HeaderName::from_static("3gpp-sbi-discovery-requester-nf-type"),
                "AMF".to_string(),
            ),
            (
                header::HeaderName::from_static("3gpp-sbi-discovery-service-names"),
                "n5g-eir-eic".to_string(),
            ),
        ]
    };
    let (status, headers, body) = raw
        .send_raw(Method::GET, &url, None, &discovery("5G_EIR"))
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["status"], "WHITELISTED");
    assert_eq!(headers["3gpp-sbi-producer-id"], core.eir_id.to_string().as_str());

    // No producer of the type.
    let (status, _, body) = raw.send_raw(Method::GET, &url, None, &discovery("UDM")).await.unwrap();
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["cause"],
        "TARGET_NF_NOT_REACHABLE"
    );

    // Neither a target nor discovery.
    let (status, _, _) = raw.send_raw(Method::GET, &url, None, &[]).await.unwrap();
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// With complete profiles from the NRF, the SCP authorizes each consumer
/// itself, from one discovery; and a producer that deregisters is dropped
/// at once, by the NRF's notification (TS 29.510 §5.3.2.1, §5.2.2.6).
#[tokio::test]
async fn complete_profiles_kept_current() {
    let core = start().await;
    let raw = SbiClient::new().unwrap();
    // A UDM whose Nudm_SDM is for AMFs only.
    let ok = || async { axum::Json("ok".to_string()) };
    let (l, _) = listener().await;
    let addr = l.local_addr().unwrap();
    tokio::spawn(corus_sbi::server::serve(
        l,
        axum::Router::new().route("/nudm-sdm/v2/{supi}/nssai", axum::routing::get(ok)),
        std::future::pending(),
    ));
    let udm_id = uuid::Uuid::new_v4();
    let nrf_root = core.scp_state.config.nrf.as_ref().unwrap().api_root.clone();
    let instance = format!("{nrf_root}/nnrf-nfm/v1/nf-instances/{udm_id}");
    raw.put::<_, Value>(
        &instance,
        &json!({
            "nfInstanceId": udm_id,
            "nfType": "UDM",
            "nfStatus": "REGISTERED",
            "nfServices": [{
                "serviceInstanceId": "sdm",
                "serviceName": "nudm-sdm",
                "versions": [{ "apiVersionInUri": "v2", "apiFullVersion": "2.0.0" }],
                "scheme": "http",
                "nfServiceStatus": "REGISTERED",
                "ipEndPoints": [{ "ipv4Address": addr.ip().to_string(), "port": addr.port() }],
                "allowedNfTypes": ["AMF"],
            }],
        }),
    )
    .await
    .unwrap();
    let url = format!("{}/nudm-sdm/v2/imsi-001010000000001/nssai", core.scp);
    let ask = |requester: &str| {
        let raw = raw.clone();
        let url = url.clone();
        let headers = vec![
            (
                header::HeaderName::from_static("3gpp-sbi-discovery-target-nf-type"),
                "UDM".to_string(),
            ),
            (
                header::HeaderName::from_static("3gpp-sbi-discovery-requester-nf-type"),
                requester.to_string(),
            ),
            (
                header::HeaderName::from_static("3gpp-sbi-discovery-service-names"),
                "nudm-sdm".to_string(),
            ),
        ];
        async move { raw.send_raw(Method::GET, &url, None, &headers).await.unwrap().0 }
    };
    assert_eq!(ask("AMF").await, StatusCode::OK);
    // An SMF may not: the SCP says so from the same profiles.
    assert_eq!(ask("SMF").await, StatusCode::GATEWAY_TIMEOUT);

    // Subscribed to UDMs, it learns the UDM is gone without waiting for
    // the discovery result to expire (an hour).
    for _ in 0..100 {
        if core.scp_state.status.watching() == ["UDM"] {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(core.scp_state.status.watching(), ["UDM"]);
    raw.delete::<Value>(&instance).await.unwrap();
    let mut gone = false;
    for _ in 0..100 {
        if ask("AMF").await == StatusCode::GATEWAY_TIMEOUT {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(gone, "the SCP still routes to the deregistered UDM");
}

/// An AMF's profile in an AMF Set, its service at `port`.
fn amf_profile(id: &str, port: u16) -> corus_sbi_models::NnrfNfManagementNfProfile {
    serde_json::from_value(json!({
        "nfInstanceId": id,
        "nfType": "AMF",
        "nfStatus": "REGISTERED",
        "ipv4Addresses": ["127.0.0.1"],
        "nfSetIdList": ["set001-region01.amfset.5gc.mnc001.mcc001"],
        "nfServices": [{
            "serviceInstanceId": "comm",
            "serviceName": "namf-comm",
            "versions": [{ "apiVersionInUri": "v1", "apiFullVersion": "1.0.0" }],
            "scheme": "http",
            "nfServiceStatus": "REGISTERED",
            "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }],
        }],
    }))
    .unwrap()
}

#[tokio::test]
async fn a_bound_target_gone_another_of_its_set_answers() {
    use axum::routing::post;
    let core = start().await;
    let (dead_id, alive_id) = (uuid::Uuid::new_v4().to_string(), uuid::Uuid::new_v4().to_string());
    // The AMF that answers, and one whose port nothing listens on.
    let (l, _) = listener().await;
    let alive_port = l.local_addr().unwrap().port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::<(String, bool)>::new()));
    let record = |seen: Arc<std::sync::Mutex<Vec<(String, bool)>>>| {
        move |uri: http::Uri, headers: http::HeaderMap| async move {
            let routing = headers.contains_key(corus_sbi::binding::ROUTING_BINDING);
            seen.lock().unwrap().push((uri.path().to_string(), routing));
            axum::Json(json!({ "ok": true }))
        }
    };
    let router = axum::Router::new()
        .route(
            "/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages",
            post(record(seen.clone())),
        )
        .route("/callbacks/ue/{supi}", post(record(seen.clone())));
    let mut stops = Vec::new();
    tokio::spawn(corus_sbi::server::serve(l, router, stopper(&mut stops)));
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let nrf = NrfClient::new(SbiClient::new().unwrap(), &core.nrf);
    nrf.register(&amf_profile(&dead_id, dead_port)).await.unwrap();
    nrf.register(&amf_profile(&alive_id, alive_port)).await.unwrap();

    let binding = corus_sbi::binding::bound(&dead_id, Some("set001-region01.amfset.5gc.mnc001.mcc001")).unwrap();
    let via_scp = SbiClient::new()
        .unwrap()
        .with_scp(Some(&core.scp))
        .routed(Some(&binding));
    let dead = format!("http://127.0.0.1:{dead_port}");

    // A service request: to the set's other AMF, which the SCP names.
    let r = via_scp
        .post::<_, Value>(
            &format!("{dead}/namf-comm/v1/ue-contexts/imsi-1/n1-n2-messages"),
            &json!({}),
        )
        .await
        .unwrap();
    assert_eq!(r.body.unwrap()["ok"], true);
    assert_eq!(r.headers["3gpp-sbi-producer-id"].to_str().unwrap(), alive_id);
    // A callback: the same path at the other AMF.
    let r = via_scp
        .post::<_, Value>(&format!("{dead}/callbacks/ue/imsi-1"), &json!({}))
        .await
        .unwrap();
    assert_eq!(r.headers["3gpp-sbi-producer-id"].to_str().unwrap(), alive_id);
    // The routing binding is the SCP's: not passed on.
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            ("/namf-comm/v1/ue-contexts/imsi-1/n1-n2-messages".to_string(), false),
            ("/callbacks/ue/imsi-1".to_string(), false),
        ]
    );

    // Without a routing binding, the target is simply not reachable.
    let plain = SbiClient::new().unwrap().with_scp(Some(&core.scp));
    assert_eq!(
        cause(
            plain
                .post::<_, Value>(&format!("{dead}/callbacks/ue/imsi-1"), &json!({}))
                .await
        ),
        (StatusCode::GATEWAY_TIMEOUT, "TARGET_NF_NOT_REACHABLE".into())
    );
}
