//! The corus SMF as the H-SMF of home-routed sessions (ADR 0019 step 1):
//! a fake V-SMF creates and releases sessions on the `pdu-sessions`
//! resource, and hears when the H-SMF releases one itself.

mod common;

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::response::IntoResponse;
use common::*;
use corus_nas::gsm::{self, GsmBody, GsmMessage};
use corus_pfcp::ies::OuterHeaderCreation;
use corus_pfcp::types::{ie as t, message as m};
use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::multipart::{Multipart, NAS, Part};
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

/// A V-SMF: the status notifications it is sent, and the H-SMF's
/// modifications and releases, which the UE completes (unless the V-SMF
/// is `down`).
struct FakeVsmf {
    root: String,
    notified: Arc<Mutex<Vec<Value>>>,
    /// Each `VsmfUpdateData`, with the command for the UE.
    modified: Arc<Mutex<Vec<(Value, GsmMessage)>>>,
    down: Arc<AtomicBool>,
}

async fn fake_vsmf() -> FakeVsmf {
    let notified = Arc::new(Mutex::new(Vec::new()));
    let modified = Arc::new(Mutex::new(Vec::new()));
    let down = Arc::new(AtomicBool::new(false));
    let (n, m, d) = (notified.clone(), modified.clone(), down.clone());
    let app = axum::Router::new()
        .route(
            "/vsmf/{id}",
            axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
                let n = n.clone();
                async move {
                    n.lock().unwrap().push(body);
                    StatusCode::NO_CONTENT
                }
            }),
        )
        .route(
            "/vsmf/{id}/modify",
            axum::routing::post(move |Multipart { json, parts }: Multipart<Value>| {
                let (m, d) = (m.clone(), d.clone());
                async move {
                    if d.load(Ordering::SeqCst) {
                        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                    }
                    let id = json["n1SmInfoToUe"]["contentId"].as_str().unwrap();
                    let n1 = &parts.iter().find(|p| p.content_id == id).unwrap().body;
                    let command = GsmMessage::decode(n1).unwrap();
                    let (psi, pti) = (command.pdu_session_id, command.pti);
                    m.lock().unwrap().push((json, command.clone()));
                    let answer = match command.body {
                        GsmBody::ModificationCommand => GsmBody::ModificationComplete,
                        GsmBody::ReleaseCommand { .. } => GsmBody::ReleaseComplete,
                        _ => return StatusCode::NO_CONTENT.into_response(),
                    };
                    let answer = GsmMessage::new(psi, pti, answer).encode().unwrap();
                    Multipart::new(
                        json!({ "n1SmInfoFromUe": { "contentId": "n1" } }),
                        vec![Part::new("n1", NAS, answer)],
                    )
                    .into_response()
                }
            }),
        );
    let (l, root) = listener().await;
    tokio::spawn(async move { axum::serve(l, app).await });
    FakeVsmf {
        root,
        notified,
        modified,
        down,
    }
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
    create_with(&SbiClient::new().unwrap(), smf_api, body, psi).await
}

/// [`create`], sent by `client`.
async fn create_with(
    client: &SbiClient,
    smf_api: &str,
    body: &Value,
    psi: u8,
) -> Result<corus_sbi::client::SbiResponse<corus_sbi::multipart::Multipart<Value>>, ClientError> {
    client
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
    let vsmf = fake_vsmf().await;

    let created = create(api, &create_data(&vsmf.root, 5, "internet"), 5).await.unwrap();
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

    // Not yet: retrieval (F11).
    let retrieve = SbiClient::new()
        .unwrap()
        .post::<_, Value>(&format!("{location}/retrieve"), &json!({}))
        .await;
    assert!(matches!(retrieve, Err(ClientError::Problem(e)) if e.status == StatusCode::NOT_IMPLEMENTED));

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
    assert!(vsmf.notified.lock().unwrap().is_empty());
    // Gone.
    let again = SbiClient::new()
        .unwrap()
        .post::<_, Value>(&format!("{location}/release"), &json!({}))
        .await;
    assert!(matches!(again, Err(ClientError::Problem(e)) if e.status == StatusCode::NOT_FOUND));
}

/// The H-SMF releases a session itself (its anchor restarted): the
/// RELEASE COMMAND goes through the V-SMF, whose answer carries the UE's
/// RELEASE COMPLETE. The V-SMF knows: no status notification.
#[tokio::test]
async fn network_release_through_the_v_smf() {
    let core = Core::start_with_smf().await;
    let (upf, smf, api) = (
        core.upf.as_ref().unwrap(),
        core.smf.as_ref().unwrap(),
        core.smf_api.as_deref().unwrap(),
    );
    let vsmf = fake_vsmf().await;
    create(api, &create_data(&vsmf.root, 5, "internet"), 5).await.unwrap();

    upf.restart(true).await;
    until("the session released", || smf.session_count() == 0).await;
    let modified = vsmf.modified.lock().unwrap().clone();
    assert_eq!(modified.len(), 1);
    assert_eq!(modified[0].0["requestIndication"], "NW_REQ_PDU_SES_REL");
    assert_eq!(modified[0].0["n1smCause"], "27");
    assert_eq!(modified[0].1.body, GsmBody::ReleaseCommand { cause: 39 });
    assert!(vsmf.notified.lock().unwrap().is_empty());
}

/// A V-SMF that cannot be reached: the session goes all the same, and the
/// V-SMF gets a status notification.
#[tokio::test]
async fn release_with_the_v_smf_down_notifies_it() {
    let core = Core::start_with_smf().await;
    let (upf, smf, api) = (
        core.upf.as_ref().unwrap(),
        core.smf.as_ref().unwrap(),
        core.smf_api.as_deref().unwrap(),
    );
    let vsmf = fake_vsmf().await;
    create(api, &create_data(&vsmf.root, 5, "internet"), 5).await.unwrap();
    vsmf.down.store(true, Ordering::SeqCst);

    upf.restart(true).await;
    until("the session released", || smf.session_count() == 0).await;
    until("the V-SMF notified", || !vsmf.notified.lock().unwrap().is_empty()).await;
    assert_eq!(
        vsmf.notified.lock().unwrap()[0],
        json!({ "statusInfo": { "resourceStatus": "RELEASED" } })
    );
}

/// `/modify` from the V-SMF with a 5GSM message or a new tunnel.
async fn modify(location: &str, body: Value, n1: Option<GsmMessage>) -> (StatusCode, Option<GsmMessage>) {
    let mut body = body;
    let parts: Vec<Part> = n1
        .map(|m| {
            body["n1SmInfoFromUe"] = json!({ "contentId": "n1" });
            vec![Part::new("n1", NAS, m.encode().unwrap())]
        })
        .unwrap_or_default();
    let r = SbiClient::new()
        .unwrap()
        .send_multipart::<_, Value>(Method::POST, &format!("{location}/modify"), &body, &parts)
        .await
        .unwrap();
    let n1 = r.body.and_then(|b| {
        let id = b.json["n1SmInfoToUe"]["contentId"].as_str()?.to_string();
        GsmMessage::decode(&b.parts.iter().find(|p| p.content_id == id)?.body).ok()
    });
    (r.status, n1)
}

/// The UE asks through the V-SMF: a modification, then a release. Between
/// them the UE moves to another V-UPF.
#[tokio::test]
async fn ue_requested_modification_v_upf_change_and_release() {
    let core = Core::start_with_smf().await;
    let (upf, smf, api) = (
        core.upf.as_ref().unwrap(),
        core.smf.as_ref().unwrap(),
        core.smf_api.as_deref().unwrap(),
    );
    let vsmf = fake_vsmf().await;
    let created = create(api, &create_data(&vsmf.root, 5, "internet"), 5).await.unwrap();
    let location = created.headers[header::LOCATION].to_str().unwrap().to_string();

    let (status, command) = modify(
        &location,
        json!({ "requestIndication": "UE_REQ_PDU_SES_MOD" }),
        Some(GsmMessage::new(5, 3, GsmBody::ModificationRequest)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let command = command.unwrap();
    assert_eq!((command.body, command.pti), (GsmBody::ModificationCommand, 3));

    // Another V-UPF: the anchor's downlink follows.
    let before = upf.received(m::SESSION_MODIFICATION_REQUEST).len();
    let (status, _) = modify(
        &location,
        json!({
            "requestIndication": "PDU_SES_MOB",
            "vcnTunnelInfo": { "ipv4Addr": "10.9.0.2", "gtpTeid": "000000CD" },
            "ratType": "NR",
        }),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let modifications = upf.received(m::SESSION_MODIFICATION_REQUEST);
    assert_eq!(modifications.len(), before + 1);
    let ohc = modifications[before]
        .ie(t::UPDATE_FAR)
        .and_then(|f| f.child(t::UPDATE_FORWARDING_PARAMETERS))
        .and_then(|p| p.child(t::OUTER_HEADER_CREATION))
        .and_then(|o| OuterHeaderCreation::from_ie(o).ok());
    assert_eq!(ohc, Some(OuterHeaderCreation::v4(0xcd, Ipv4Addr::new(10, 9, 0, 2))));

    let (status, command) = modify(
        &location,
        json!({ "requestIndication": "UE_REQ_PDU_SES_REL" }),
        Some(GsmMessage::new(5, 4, GsmBody::ReleaseRequest)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(matches!(command.unwrap().body, GsmBody::ReleaseCommand { .. }));
    let (status, _) = modify(
        &location,
        json!({ "requestIndication": "UE_REQ_PDU_SES_REL" }),
        Some(GsmMessage::new(5, 4, GsmBody::ReleaseComplete)),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(smf.session_count(), 0);
    assert!(vsmf.notified.lock().unwrap().is_empty());
}

fn voice_decision() -> Value {
    json!({
        "sessRules": { "s1": {
            "sessRuleId": "s1",
            "authSessAmbr": { "uplink": "100 Mbps", "downlink": "100 Mbps" },
            "authDefQos": { "5qi": 9, "arp": { "priorityLevel": 8, "preemptCap": "MAY_PREEMPT", "preemptVuln": "PREEMPTABLE" } },
        } },
        "pccRules": { "voice": {
            "pccRuleId": "voice",
            "flowInfos": [{ "flowDescription": "permit out 17 from 10.201.0.2 5000 to assigned", "flowDirection": "BIDIRECTIONAL" }],
            "precedence": 10,
            "refQosData": ["qos-voice"],
        } },
        "qosDecs": { "qos-voice": {
            "qosId": "qos-voice", "5qi": 1, "arp": { "priorityLevel": 2 }, "qnc": true,
            "maxbrUl": "128 Kbps", "maxbrDl": "128 Kbps", "gbrUl": "64 Kbps", "gbrDl": "64 Kbps",
        } },
    })
}

/// A PCF decision changes the session: the MODIFICATION COMMAND and the
/// flows go to the V-SMF, and the UE's COMPLETE in its answer ends the
/// procedure, so the next change goes too.
#[tokio::test]
async fn network_modification_through_the_v_smf() {
    let mut plain = voice_decision();
    plain.as_object_mut().unwrap().remove("pccRules");
    plain.as_object_mut().unwrap().remove("qosDecs");
    let pcf = FakePcf::start(plain).await;
    let core = Core::start_with_fake_pcf(&pcf).await;
    let api = core.smf_api.as_deref().unwrap();
    let vsmf = fake_vsmf().await;
    create(api, &create_data(&vsmf.root, 5, "internet"), 5).await.unwrap();

    let (status, _) = pcf.update_notify(voice_decision()).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    until("the modification at the V-SMF", || {
        vsmf.modified.lock().unwrap().len() == 1
    })
    .await;
    let (request, command) = vsmf.modified.lock().unwrap()[0].clone();
    assert_eq!(request["requestIndication"], "NW_REQ_PDU_SES_MOD");
    assert_eq!(command.body, GsmBody::ModificationCommand);
    let flows = request["qosFlowsAddModRequestList"].as_array().unwrap();
    assert_eq!(flows.len(), 1);
    let voice = &flows[0];
    assert_eq!(voice["qfi"], 2);
    assert_eq!(voice["qosFlowProfile"]["5qi"], 1);
    assert_eq!(voice["qosFlowProfile"]["gbrQosFlowInfo"]["guaFbrUl"], "64 Kbps");
    assert!(voice["qosRules"].is_string());
    assert!(request.get("sessionAmbr").is_none());

    // Answered: a new Session-AMBR goes too.
    let mut faster = voice_decision();
    faster["sessRules"]["s1"]["authSessAmbr"] = json!({ "uplink": "200 Mbps", "downlink": "200 Mbps" });
    pcf.update_notify(faster).await;
    until("the second modification", || vsmf.modified.lock().unwrap().len() == 2).await;
    let (request, _) = vsmf.modified.lock().unwrap()[1].clone();
    assert_eq!(request["sessionAmbr"]["uplink"], "200 Mbps");
    assert!(request.get("qosFlowsAddModRequestList").is_none());
}

/// A rejected session: `PduSessionCreateError` with the reject for the UE.
/// A create without the V-UPF's tunnel is not one.
#[tokio::test]
async fn home_routed_session_rejected() {
    let core = Core::start_with_smf().await;
    let (smf, api) = (core.smf.as_ref().unwrap(), core.smf_api.as_deref().unwrap());
    let vsmf = fake_vsmf().await;

    let Err(ClientError::ProblemWithParts { problem, parts }) =
        create(api, &create_data(&vsmf.root, 5, "nowhere"), 5).await
    else {
        panic!("not rejected");
    };
    assert_eq!(problem.status, StatusCode::FORBIDDEN);
    assert_eq!(problem.problem.cause.as_deref(), Some("DNN_DENIED"));
    let reject = GsmMessage::decode(&parts[0].body).unwrap();
    assert!(matches!(reject.body, GsmBody::EstablishmentReject { cause: 27 }));

    let mut body = create_data(&vsmf.root, 5, "internet");
    body.as_object_mut().unwrap().remove("vcnTunnelInfo");
    let Err(ClientError::Problem(problem)) = create(api, &body, 5).await else {
        panic!("not refused");
    };
    assert_eq!(problem.status, StatusCode::BAD_REQUEST);

    // A V-SMF that comes from another PLMN than the serving one it names.
    let from = SbiClient::new().unwrap().with_header(
        http::HeaderName::from_static("3gpp-sbi-originating-network-id"),
        "001-03".into(),
    );
    let body = create_data(&vsmf.root, 5, "internet");
    let Err(ClientError::Problem(problem)) = create_with(&from, api, &body, 5).await else {
        panic!("not refused");
    };
    assert_eq!(problem.status, StatusCode::FORBIDDEN);
    assert_eq!(smf.session_count(), 0);
}
