//! The corus SMF as the H-SMF of home-routed sessions (ADR 0019 step 1):
//! a fake V-SMF creates and releases sessions on the `pdu-sessions`
//! resource, and hears when the H-SMF releases one itself.

mod common;

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use corus_nas::gsm::{self, GsmBody, GsmMessage};
use corus_pfcp::ies::OuterHeaderCreation;
use corus_pfcp::types::{ie as t, message as m};
use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::multipart::{NAS, Part};
use http::{Method, StatusCode, header};
use serde_json::{Value, json};

const V_UPF: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 1);
const V_UPF_TEID: u32 = 0xab;

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..200 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {what}");
}

/// A V-SMF's callback: the status notifications it is sent.
async fn fake_vsmf() -> (String, Arc<Mutex<Vec<Value>>>) {
    let notified = Arc::new(Mutex::new(Vec::new()));
    let seen = notified.clone();
    let app = axum::Router::new().route(
        "/vsmf/{id}",
        axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
            let seen = seen.clone();
            async move {
                seen.lock().unwrap().push(body);
                StatusCode::NO_CONTENT
            }
        }),
    );
    let (l, root) = listener().await;
    tokio::spawn(async move { axum::serve(l, app).await });
    (root, notified)
}

fn establishment_request(psi: u8) -> Vec<u8> {
    let mut sm = GsmMessage::new(
        psi,
        1,
        GsmBody::EstablishmentRequest {
            integrity_protection_max_data_rate: [0xff, 0xff],
        },
    );
    sm.ies.set(gsm::iei::PDU_SESSION_TYPE, vec![1]).unwrap();
    sm.encode().unwrap()
}

/// `PduSessionCreateData` as a V-SMF sends it.
fn create_data(vsmf: &str, psi: u8, dnn: &str) -> Value {
    json!({
        "supi": SUPI,
        "pduSessionId": psi,
        "dnn": dnn,
        "sNssai": { "sst": 1 },
        "hplmnSnssai": { "sst": 1 },
        "vsmfId": uuid::Uuid::new_v4().to_string(),
        "vsmfPduSessionUri": format!("{vsmf}/vsmf/{psi}"),
        "servingNetwork": { "mcc": "001", "mnc": "01" },
        "anType": "3GPP_ACCESS",
        "ratType": "NR",
        "requestType": "INITIAL_REQUEST",
        "vcnTunnelInfo": { "ipv4Addr": V_UPF.to_string(), "gtpTeid": format!("{V_UPF_TEID:08X}") },
        "n1SmInfoFromUe": { "contentId": "n1" },
    })
}

async fn create(
    smf_api: &str,
    body: &Value,
    psi: u8,
) -> Result<corus_sbi::client::SbiResponse<corus_sbi::multipart::Multipart<Value>>, ClientError> {
    SbiClient::new()
        .unwrap()
        .send_multipart::<_, Value>(
            Method::POST,
            &format!("{smf_api}/nsmf-pdusession/v1/pdu-sessions"),
            body,
            &[Part::new("n1", NAS, establishment_request(psi))],
        )
        .await
}

/// The anchor's downlink goes to the V-UPF.
fn downlink_to_v_upf(upf: &FakeUpf) -> bool {
    upf.received(m::SESSION_MODIFICATION_REQUEST).iter().any(|m| {
        m.ie(t::UPDATE_FAR)
            .and_then(|f| f.child(t::UPDATE_FORWARDING_PARAMETERS))
            .and_then(|p| p.child(t::OUTER_HEADER_CREATION))
            .and_then(|o| OuterHeaderCreation::from_ie(o).ok())
            == Some(OuterHeaderCreation::v4(V_UPF_TEID, V_UPF))
    })
}

#[tokio::test]
async fn home_routed_session_created_and_released_by_the_v_smf() {
    let core = Core::start_with_smf().await;
    let (upf, smf, api) = (
        core.upf.as_ref().unwrap(),
        core.smf.as_ref().unwrap(),
        core.smf_api.as_deref().unwrap(),
    );
    let (vsmf, notified) = fake_vsmf().await;

    let created = create(api, &create_data(&vsmf, 5, "internet"), 5).await.unwrap();
    assert_eq!(created.status, StatusCode::CREATED);
    let location = created.headers[header::LOCATION].to_str().unwrap().to_string();
    assert!(location.contains("/nsmf-pdusession/v1/pdu-sessions/"), "{location}");
    let body = created.body.unwrap();
    let data = &body.json;
    assert_eq!(data["pduSessionType"], "IPV4");
    assert_eq!(data["sscMode"], "SSC_MODE_1");
    assert!(data["ueIpv4Address"].is_string());
    assert!(data["hcnTunnelInfo"]["ipv4Addr"].is_string());
    assert!(data["hcnTunnelInfo"]["gtpTeid"].as_str().is_some_and(|t| t.len() == 8));
    assert!(data["sessionAmbr"]["uplink"].is_string());
    assert!(data["hSmfInstanceId"].is_string());
    let flows = data["qosFlowsSetupList"].as_array().unwrap();
    assert_eq!(flows[0]["qfi"], 1);
    assert_eq!(flows[0]["defaultQosRuleInd"], true);
    assert!(flows[0]["qosFlowProfile"]["5qi"].is_number());
    // The accept, for the V-SMF to pass to the UE.
    let accept = body
        .parts
        .iter()
        .find(|p| p.content_id == data["n1SmInfoToUe"]["contentId"].as_str().unwrap())
        .unwrap();
    let accept = GsmMessage::decode(&accept.body).unwrap();
    assert_eq!(accept.pdu_session_id, 5);
    assert!(matches!(accept.body, GsmBody::EstablishmentAccept { .. }));

    // The anchor tunnels downlink to the V-UPF, and no N1N2 went to an AMF.
    assert_eq!(upf.received(m::SESSION_ESTABLISHMENT_REQUEST).len(), 1);
    until("the downlink to the V-UPF", || downlink_to_v_upf(upf)).await;
    assert_eq!(smf.session_count(), 1);

    // Not yet: modification (ADR 0019 step 2).
    let modify = SbiClient::new()
        .unwrap()
        .post::<_, Value>(&format!("{location}/modify"), &json!({}))
        .await;
    assert!(matches!(modify, Err(ClientError::Problem(e)) if e.status == StatusCode::NOT_IMPLEMENTED));

    // The V-SMF releases it.
    let released = SbiClient::new()
        .unwrap()
        .post::<_, Value>(&format!("{location}/release"), &json!({}))
        .await
        .unwrap();
    assert_eq!(released.status, StatusCode::NO_CONTENT);
    assert_eq!(smf.session_count(), 0);
    until("the PFCP session deleted", || {
        upf.received(m::SESSION_DELETION_REQUEST).len() == 1
    })
    .await;
    // It knows: no notification.
    assert!(notified.lock().unwrap().is_empty());
    // Gone.
    let again = SbiClient::new()
        .unwrap()
        .post::<_, Value>(&format!("{location}/release"), &json!({}))
        .await;
    assert!(matches!(again, Err(ClientError::Problem(e)) if e.status == StatusCode::NOT_FOUND));
}

/// The H-SMF releases a session itself (its anchor restarted): the V-SMF
/// gets a status notification.
#[tokio::test]
async fn h_smf_release_notifies_the_v_smf() {
    let core = Core::start_with_smf().await;
    let (upf, smf, api) = (
        core.upf.as_ref().unwrap(),
        core.smf.as_ref().unwrap(),
        core.smf_api.as_deref().unwrap(),
    );
    let (vsmf, notified) = fake_vsmf().await;
    create(api, &create_data(&vsmf, 5, "internet"), 5).await.unwrap();
    assert_eq!(smf.session_count(), 1);

    upf.restart(true).await;
    until("the session released", || smf.session_count() == 0).await;
    until("the V-SMF notified", || !notified.lock().unwrap().is_empty()).await;
    assert_eq!(
        notified.lock().unwrap()[0],
        json!({ "statusInfo": { "resourceStatus": "RELEASED" } })
    );
}

/// A rejected session: `PduSessionCreateError` with the reject for the UE.
/// A create without the V-UPF's tunnel is not one.
#[tokio::test]
async fn home_routed_session_rejected() {
    let core = Core::start_with_smf().await;
    let (smf, api) = (core.smf.as_ref().unwrap(), core.smf_api.as_deref().unwrap());
    let (vsmf, _) = fake_vsmf().await;

    let Err(ClientError::ProblemWithParts { problem, parts }) = create(api, &create_data(&vsmf, 5, "nowhere"), 5).await
    else {
        panic!("not rejected");
    };
    assert_eq!(problem.status, StatusCode::FORBIDDEN);
    assert_eq!(problem.problem.cause.as_deref(), Some("DNN_DENIED"));
    let reject = GsmMessage::decode(&parts[0].body).unwrap();
    assert!(matches!(reject.body, GsmBody::EstablishmentReject { cause: 27 }));

    let mut body = create_data(&vsmf, 5, "internet");
    body.as_object_mut().unwrap().remove("vcnTunnelInfo");
    let Err(ClientError::Problem(problem)) = create(api, &body, 5).await else {
        panic!("not refused");
    };
    assert_eq!(problem.status, StatusCode::BAD_REQUEST);
    assert_eq!(smf.session_count(), 0);
}
