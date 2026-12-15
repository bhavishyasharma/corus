//! The corus SMF as the V-SMF of home-routed sessions (ADR 0019 step 3),
//! driven as an AMF would through `sm-contexts` (with `hSmfUri`), with a
//! fake AMF for its N1N2 transfers and a fake H-SMF.

mod common;

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::response::IntoResponse;
use bitvec::prelude::*;
use common::*;
use corus_nas::gsm::{self, GsmBody, GsmMessage};
use corus_ngap::*;
use corus_pfcp::ies::OuterHeaderCreation;
use corus_pfcp::types::{ie as t, message as m};
use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::multipart::{Multipart, NAS, NGAP, Part};
use http::{Method, StatusCode, header};
use serde_json::{Value, json};

const H_UPF: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 1);
const H_UPF_TEID: u32 = 0x99;
const GNB_N3: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);
const GNB_TEID: u32 = 0x77;

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..200 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {what}");
}

type Seen = Arc<Mutex<Vec<(String, Value, Vec<Part>)>>>;

/// An AMF: the N1N2 transfers and status notifications it gets.
async fn fake_amf() -> (String, Seen) {
    let seen: Seen = Arc::default();
    let s = seen.clone();
    let app = axum::Router::new().fallback(axum::routing::post(
        move |uri: http::Uri, Multipart { json, parts }: Multipart<Value>| {
            let s = s.clone();
            async move {
                s.lock().unwrap().push((uri.path().to_string(), json, parts));
                axum::Json(json!({ "cause": "N1_N2_TRANSFER_INITIATED" }))
            }
        },
    ));
    let (l, root) = listener().await;
    tokio::spawn(async move { axum::serve(l, app).await });
    (root, seen)
}

fn accept(psi: u8, pti: u8) -> Vec<u8> {
    GsmMessage::new(
        psi,
        pti,
        GsmBody::EstablishmentAccept {
            pdu_session_type: 1,
            ssc_mode: 1,
            qos_rules: vec![0x01, 0x00, 0x06, 0x31, 0x31, 0x01, 0x01, 0xff, 0x01],
            session_ambr: vec![0x06, 0x00, 0x64, 0x06, 0x00, 0x64],
        },
    )
    .encode()
    .unwrap()
}

/// An H-SMF: what it is sent, by path. It creates sessions (rejecting DNN
/// "nowhere"), answers the UE's modification and release requests with
/// commands, and takes releases.
async fn fake_h_smf() -> (String, Seen) {
    let seen: Seen = Arc::default();
    let s = seen.clone();
    let (l, root) = listener().await;
    let base = root.clone();
    let app = axum::Router::new().fallback(axum::routing::post(
        move |uri: http::Uri, Multipart { json, parts }: Multipart<Value>| {
            let (s, base) = (s.clone(), base.clone());
            async move {
                let path = uri.path().to_string();
                s.lock().unwrap().push((path.clone(), json.clone(), parts.clone()));
                let n1 = |key: &str| {
                    let id = json[key]["contentId"].as_str()?;
                    GsmMessage::decode(&parts.iter().find(|p| p.content_id == id)?.body).ok()
                };
                let with_n1 = |status, body: Value, n1: Vec<u8>| {
                    (status, Multipart::new(body, vec![Part::new("n1", NAS, n1)])).into_response()
                };
                if path.ends_with("/pdu-sessions") {
                    let request = n1("n1SmInfoFromUe").unwrap();
                    let (psi, pti) = (request.pdu_session_id, request.pti);
                    if json["dnn"] == "nowhere" {
                        let reject = GsmMessage::new(psi, pti, GsmBody::EstablishmentReject { cause: 27 });
                        let body = json!({ "error": { "status": 403, "cause": "DNN_DENIED" }, "n1SmInfoToUe": { "contentId": "n1" } });
                        return with_n1(StatusCode::FORBIDDEN, body, reject.encode().unwrap());
                    }
                    let body = json!({
                        "pduSessionType": "IPV4",
                        "sscMode": "SSC_MODE_1",
                        "hcnTunnelInfo": { "ipv4Addr": H_UPF.to_string(), "gtpTeid": format!("{H_UPF_TEID:08X}") },
                        "sessionAmbr": { "uplink": "100 Mbps", "downlink": "100 Mbps" },
                        "qosFlowsSetupList": [
                            { "qfi": 1, "qosRules": "AQ==", "qosFlowProfile": { "5qi": 9, "arp": { "priorityLevel": 8 } } },
                        ],
                        "ueIpv4Address": "10.45.0.7",
                        "n1SmInfoToUe": { "contentId": "n1" },
                    });
                    let mut r = with_n1(StatusCode::CREATED, body, accept(psi, pti));
                    r.headers_mut().insert(
                        header::LOCATION,
                        format!("{base}/nsmf-pdusession/v1/pdu-sessions/1").parse().unwrap(),
                    );
                    return r;
                }
                if path.ends_with("/modify") {
                    let request = n1("n1SmInfoFromUe");
                    let answer = match request.as_ref().map(|m| &m.body) {
                        Some(GsmBody::ModificationRequest) => GsmBody::ModificationCommand,
                        Some(GsmBody::ReleaseRequest) => GsmBody::ReleaseCommand { cause: 36 },
                        _ => return StatusCode::NO_CONTENT.into_response(),
                    };
                    let request = request.unwrap();
                    let command = GsmMessage::new(request.pdu_session_id, request.pti, answer);
                    return with_n1(
                        StatusCode::OK,
                        json!({ "n1SmInfoToUe": { "contentId": "n1" } }),
                        command.encode().unwrap(),
                    );
                }
                StatusCode::NO_CONTENT.into_response()
            }
        },
    ));
    tokio::spawn(async move { axum::serve(l, app).await });
    (root, seen)
}

struct Visited {
    core: Core,
    amf: Seen,
    amf_root: String,
    h_smf: Seen,
    h_smf_root: String,
}

async fn start() -> Visited {
    start_with(|_| {}).await
}

/// [`start`], with the SMF's configuration changed by `tweak`.
async fn start_with(tweak: impl FnOnce(&mut corus_smf::Config) + Send + 'static) -> Visited {
    let (amf_root, amf) = fake_amf().await;
    let root = amf_root.clone();
    let core = Core::start_with_smf_tweak(Box::new(move |c: &mut corus_smf::Config| {
        c.amf_api_root = Some(root);
        tweak(c);
    }))
    .await;
    let (h_smf_root, h_smf) = fake_h_smf().await;
    Visited {
        core,
        amf,
        amf_root,
        h_smf,
        h_smf_root,
    }
}

impl Visited {
    fn smf_api(&self) -> &str {
        self.core.smf_api.as_deref().unwrap()
    }

    fn upf(&self) -> &FakeUpf {
        self.core.upf.as_ref().unwrap()
    }

    fn smf(&self) -> &corus_smf::Smf {
        self.core.smf.as_ref().unwrap()
    }

    /// `POST /sm-contexts` with `hSmfUri`, as an AMF.
    async fn create(&self, dnn: &str) -> Result<corus_sbi::client::SbiResponse<Multipart<Value>>, ClientError> {
        let mut sm = GsmMessage::new(
            5,
            1,
            GsmBody::EstablishmentRequest {
                integrity_protection_max_data_rate: [0xff, 0xff],
            },
        );
        sm.ies.set(gsm::iei::PDU_SESSION_TYPE, vec![1]).unwrap();
        let body = json!({
            "supi": SUPI,
            "pduSessionId": 5,
            "dnn": dnn,
            "sNssai": { "sst": 1 },
            "servingNfId": uuid::Uuid::new_v4().to_string(),
            "servingNetwork": { "mcc": "001", "mnc": "01" },
            "anType": "3GPP_ACCESS",
            "ratType": "NR",
            "smContextStatusUri": format!("{}/status", self.amf_root),
            "ueLocation": ue_location("000001"),
            "hSmfUri": format!("{}/nsmf-pdusession/v1", self.h_smf_root),
            "n1SmMsg": { "contentId": "n1" },
        });
        SbiClient::new()
            .unwrap()
            .send_multipart::<_, Value>(
                Method::POST,
                &format!("{}/nsmf-pdusession/v1/sm-contexts", self.smf_api()),
                &body,
                &[Part::new("n1", NAS, sm.encode().unwrap())],
            )
            .await
    }

    /// A session set up, its user plane active: its SM context URI.
    async fn active(&self) -> String {
        self.active_failing(&[]).await
    }

    /// [`Visited::active`], with the gNB failing QoS flows `failed`.
    async fn active_failing(&self, failed: &[u8]) -> String {
        let created = self.create("internet").await.unwrap();
        let location = created.headers[header::LOCATION].to_str().unwrap().to_string();
        until("the N1N2 transfer", || self.amf.lock().unwrap().len() == 1).await;
        let (status, _) = self
            .update(
                &location,
                json!({ "n2SmInfo": { "contentId": "n2" }, "n2SmInfoType": "PDU_RES_SETUP_RSP" }),
                vec![Part::new("n2", NGAP, setup_response_transfer(failed))],
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        location
    }

    /// `/modify` on the SM context, as an AMF: its status and N1 answer.
    async fn update(&self, location: &str, body: Value, parts: Vec<Part>) -> (StatusCode, Option<GsmMessage>) {
        let r = SbiClient::new()
            .unwrap()
            .send_multipart::<_, Value>(Method::POST, &format!("{location}/modify"), &body, &parts)
            .await
            .unwrap();
        let n1 = r.body.and_then(|b| {
            let id = b.json["n1SmMsg"]["contentId"].as_str()?.to_string();
            GsmMessage::decode(&b.parts.iter().find(|p| p.content_id == id)?.body).ok()
        });
        (r.status, n1)
    }

    /// A 5GSM message from the UE.
    async fn ue_sends(&self, location: &str, message: GsmMessage) -> (StatusCode, Option<GsmMessage>) {
        self.update(
            location,
            json!({ "n1SmMsg": { "contentId": "n1" } }),
            vec![Part::new("n1", NAS, message.encode().unwrap())],
        )
        .await
    }

    /// The V-SMF's callback URI the H-SMF was given.
    fn vsmf_uri(&self) -> String {
        let seen = self.h_smf.lock().unwrap();
        seen[0].1["vsmfPduSessionUri"].as_str().unwrap().to_string()
    }

    fn h_smf_paths(&self) -> Vec<String> {
        self.h_smf.lock().unwrap().iter().map(|(p, _, _)| p.clone()).collect()
    }
}

/// A `UserLocation` in NR tracking area `tac`.
fn ue_location(tac: &str) -> Value {
    json!({ "nrLocation": {
        "tai": { "plmnId": { "mcc": "001", "mnc": "01" }, "tac": tac },
        "ncgi": { "plmnId": { "mcc": "001", "mnc": "01" }, "nrCellId": "000000010" },
    } })
}

/// The gNB's PDU Session Resource Setup Response Transfer: its tunnel, and
/// the QoS flows `failed` it could not set up.
fn setup_response_transfer(failed: &[u8]) -> Vec<u8> {
    let transfer = PDUSessionResourceSetupResponseTransfer {
        dl_qos_flow_per_tnl_information: QosFlowPerTNLInformation {
            up_transport_layer_information: UPTransportLayerInformation::GTPTunnel(GTPTunnel {
                transport_layer_address: TransportLayerAddress(BitVec::from_slice(&GNB_N3.octets())),
                gtp_teid: GTP_TEID(GNB_TEID.to_be_bytes().to_vec()),
                ie_extensions: None,
            }),
            associated_qos_flow_list: AssociatedQosFlowList(vec![AssociatedQosFlowItem {
                qos_flow_identifier: QosFlowIdentifier(1),
                qos_flow_mapping_indication: None,
                ie_extensions: None,
            }]),
            ie_extensions: None,
        },
        additional_dl_qos_flow_per_tnl_information: None,
        security_result: None,
        qos_flow_failed_to_setup_list: (!failed.is_empty()).then(|| {
            QosFlowListWithCause(
                failed
                    .iter()
                    .map(|q| QosFlowWithCauseItem {
                        qos_flow_identifier: QosFlowIdentifier(*q),
                        cause: Cause::RadioNetwork(CauseRadioNetwork(CauseRadioNetwork::UNSPECIFIED)),
                        ie_extensions: None,
                    })
                    .collect(),
            )
        }),
        ie_extensions: None,
    };
    encode_value(&transfer).unwrap()
}

/// A FAR's tunnel in the UPF's modifications.
fn far_tunnel(upf: &FakeUpf, far: u32) -> Option<OuterHeaderCreation> {
    upf.received(m::SESSION_MODIFICATION_REQUEST)
        .iter()
        .rev()
        .find_map(|m| {
            let f = m.ie(t::UPDATE_FAR)?;
            if corus_pfcp::ies::far_id(far).value != f.child(t::FAR_ID)?.value {
                return None;
            }
            f.child(t::UPDATE_FORWARDING_PARAMETERS)
                .and_then(|p| p.child(t::OUTER_HEADER_CREATION))
                .and_then(|o| OuterHeaderCreation::from_ie(o).ok())
        })
}

#[tokio::test]
async fn visited_session_set_up_and_released_by_the_amf() {
    let v = start().await;
    let location = v.active().await;

    // The session at the H-SMF: the UE's request, the V-UPF's N9 tunnel,
    // the V-SMF's callback.
    let (path, create, parts) = v.h_smf.lock().unwrap()[0].clone();
    assert_eq!(path, "/nsmf-pdusession/v1/pdu-sessions");
    assert!(create["vcnTunnelInfo"]["gtpTeid"].is_string());
    assert!(
        create["vsmfPduSessionUri"]
            .as_str()
            .unwrap()
            .contains("/nsmf-callback/v1/vsmf/")
    );
    assert_eq!(create["hplmnSnssai"], json!({ "sst": 1 }));
    assert!(create.get("hSmfUri").is_none());
    let request = GsmMessage::decode(&parts[0].body).unwrap();
    assert!(matches!(request.body, GsmBody::EstablishmentRequest { .. }));

    // The V-UPF: an edge whose uplink goes to the H-UPF, downlink to the
    // gNB.
    assert_eq!(v.upf().received(m::SESSION_ESTABLISHMENT_REQUEST).len(), 1);
    assert_eq!(far_tunnel(v.upf(), 1), Some(OuterHeaderCreation::v4(H_UPF_TEID, H_UPF)));
    assert_eq!(far_tunnel(v.upf(), 2), Some(OuterHeaderCreation::v4(GNB_TEID, GNB_N3)));

    // The H-SMF's accept, and a setup request for the gNB, to the AMF.
    let (_, transfer, parts) = v.amf.lock().unwrap()[0].clone();
    assert_eq!(
        transfer["n2InfoContainer"]["smInfo"]["n2InfoContent"]["ngapIeType"],
        "PDU_RES_SETUP_REQ"
    );
    let n1 = parts.iter().find(|p| p.content_id == "n1").unwrap();
    assert_eq!(n1.body, accept(5, 1));

    // The AMF releases it: at the H-SMF too.
    let released = SbiClient::new()
        .unwrap()
        .post::<_, Value>(&format!("{location}/release"), &json!({}))
        .await
        .unwrap();
    assert_eq!(released.status, StatusCode::NO_CONTENT);
    assert!(
        v.h_smf_paths()
            .contains(&"/nsmf-pdusession/v1/pdu-sessions/1/release".to_string())
    );
    assert_eq!(v.smf().session_count(), 0);
    until("the V-UPF session deleted", || {
        v.upf().received(m::SESSION_DELETION_REQUEST).len() == 1
    })
    .await;
}

/// The H-SMF's reject reaches the UE; the V-UPF session goes.
#[tokio::test]
async fn h_smf_reject_passed_on() {
    let v = start().await;
    let Err(ClientError::ProblemWithParts { problem, parts }) = v.create("nowhere").await else {
        panic!("not rejected");
    };
    assert_eq!(problem.status, StatusCode::FORBIDDEN);
    assert_eq!(problem.problem.cause.as_deref(), Some("DNN_DENIED"));
    let reject = GsmMessage::decode(&parts[0].body).unwrap();
    assert_eq!(reject.body, GsmBody::EstablishmentReject { cause: 27 });
    assert_eq!(v.smf().session_count(), 0);
    until("the V-UPF session deleted", || {
        v.upf().received(m::SESSION_DELETION_REQUEST).len() == 1
    })
    .await;
}

/// The UE's requests go to the H-SMF, and its commands to the UE.
#[tokio::test]
async fn ue_requests_relayed_to_the_h_smf() {
    let v = start().await;
    let location = v.active().await;

    let (status, command) = v
        .ue_sends(&location, GsmMessage::new(5, 3, GsmBody::ModificationRequest))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(command.unwrap().body, GsmBody::ModificationCommand);
    let (_, modify, _) = v.h_smf.lock().unwrap()[1].clone();
    assert_eq!(modify["requestIndication"], "UE_REQ_PDU_SES_MOD");
    // Where the UE is, as the AMF last said.
    assert_eq!(modify["ueLocation"], ue_location("000001"));

    let (status, command) = v
        .ue_sends(&location, GsmMessage::new(5, 4, GsmBody::ReleaseRequest))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(command.unwrap().body, GsmBody::ReleaseCommand { cause: 36 });
    let (status, _) = v
        .ue_sends(&location, GsmMessage::new(5, 4, GsmBody::ReleaseComplete))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, complete, _) = v.h_smf.lock().unwrap()[3].clone();
    assert_eq!(complete["requestIndication"], "UE_REQ_PDU_SES_REL");
    assert_eq!(v.smf().session_count(), 0);
    // The AMF hears the SM context is gone.
    until("the AMF notified", || {
        v.amf
            .lock()
            .unwrap()
            .iter()
            .any(|(p, b, _)| p == "/status" && b["statusInfo"]["resourceStatus"] == "RELEASED")
    })
    .await;
}

/// `/modify` from the H-SMF (`VsmfUpdateData`) with a command for the UE.
async fn h_smf_modify(uri: &str, body: Value, command: GsmMessage) -> (StatusCode, Option<GsmMessage>) {
    let mut body = body;
    body["n1SmInfoToUe"] = json!({ "contentId": "n1" });
    let r = SbiClient::new()
        .unwrap()
        .send_multipart::<_, Value>(
            Method::POST,
            &format!("{uri}/modify"),
            &body,
            &[Part::new("n1", NAS, command.encode().unwrap())],
        )
        .await
        .unwrap();
    let n1 = r.body.and_then(|b| {
        let id = b.json["n1SmInfoFromUe"]["contentId"].as_str()?.to_string();
        GsmMessage::decode(&b.parts.iter().find(|p| p.content_id == id)?.body).ok()
    });
    (r.status, n1)
}

/// The N1N2 transfer number `i` to the AMF: its N2 type.
fn n2_type(amf: &Seen, i: usize) -> Value {
    amf.lock().unwrap()[i].1["n2InfoContainer"]["smInfo"]["n2InfoContent"]["ngapIeType"].clone()
}

/// The H-SMF modifies the session, then releases it: each command goes to
/// the UE with the gNB's part, and the UE's answer back in the answer.
#[tokio::test]
async fn h_smf_modification_and_release_reach_the_ue() {
    let v = start().await;
    let location = v.active().await;
    let uri = v.vsmf_uri();

    let request = json!({
        "requestIndication": "NW_REQ_PDU_SES_MOD",
        "sessionAmbr": { "uplink": "200 Mbps", "downlink": "200 Mbps" },
        "qosFlowsAddModRequestList": [{
            "qfi": 2,
            "qosFlowProfile": { "5qi": 1, "arp": { "priorityLevel": 2 }, "gbrQosFlowInfo": {
                "maxFbrUl": "128 Kbps", "maxFbrDl": "128 Kbps", "guaFbrUl": "64 Kbps", "guaFbrDl": "64 Kbps" } },
        }],
    });
    let modifying = tokio::spawn({
        let uri = uri.clone();
        async move { h_smf_modify(&uri, request, GsmMessage::new(5, 0, GsmBody::ModificationCommand)).await }
    });
    until("the command to the UE", || v.amf.lock().unwrap().len() == 2).await;
    assert_eq!(n2_type(&v.amf, 1), "PDU_RES_MOD_REQ");
    let (status, _) = v
        .ue_sends(&location, GsmMessage::new(5, 0, GsmBody::ModificationComplete))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, answer) = modifying.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer.unwrap().body, GsmBody::ModificationComplete);

    let releasing = tokio::spawn({
        let uri = uri.clone();
        async move {
            h_smf_modify(
                &uri,
                json!({ "requestIndication": "NW_REQ_PDU_SES_REL" }),
                GsmMessage::new(5, 0, GsmBody::ReleaseCommand { cause: 39 }),
            )
            .await
        }
    });
    until("the release to the UE", || v.amf.lock().unwrap().len() == 3).await;
    assert_eq!(n2_type(&v.amf, 2), "PDU_RES_REL_CMD");
    v.ue_sends(&location, GsmMessage::new(5, 0, GsmBody::ReleaseComplete))
        .await;
    let (status, answer) = releasing.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer.unwrap().body, GsmBody::ReleaseComplete);
    assert_eq!(v.smf().session_count(), 0);
    // The H-SMF knows: not asked to release.
    assert!(!v.h_smf_paths().iter().any(|p| p.ends_with("/release")));
}

/// The H-SMF's status notification RELEASED ends the session here.
#[tokio::test]
async fn h_smf_status_notification_releases() {
    let v = start().await;
    v.active().await;
    let uri = v.vsmf_uri();
    let r = SbiClient::new()
        .unwrap()
        .post::<_, Value>(&uri, &json!({ "statusInfo": { "resourceStatus": "RELEASED" } }))
        .await
        .unwrap();
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(v.smf().session_count(), 0);
    until("the V-UPF session deleted", || {
        v.upf().received(m::SESSION_DELETION_REQUEST).len() == 1
    })
    .await;
}

/// Flows the gNB could not set up: the H-SMF hears, and the visited
/// session no longer has them.
#[tokio::test]
async fn failed_flows_told_to_the_h_smf() {
    let v = start().await;
    v.active_failing(&[2]).await;
    until("the H-SMF told", || v.h_smf.lock().unwrap().len() == 2).await;
    let (path, modify, _) = v.h_smf.lock().unwrap()[1].clone();
    assert_eq!(path, "/nsmf-pdusession/v1/pdu-sessions/1/modify");
    assert_eq!(modify["requestIndication"], "NW_REQ_PDU_SES_MOD");
    assert_eq!(modify["qosFlowsRelNotifyList"], json!([{ "qfi": 2 }]));
    assert_eq!(modify["ueLocation"], ue_location("000001"));
    assert_eq!(v.smf().session_count(), 1);
}

/// The PATH_SWITCH_REQ transfer: the target gNB's tunnel, flow 1 accepted.
fn path_switch_transfer(gnb: Ipv4Addr, teid: u32) -> Vec<u8> {
    let transfer = PathSwitchRequestTransfer {
        dl_ngu_up_tnl_information: UPTransportLayerInformation::GTPTunnel(GTPTunnel {
            transport_layer_address: TransportLayerAddress(BitVec::from_slice(&gnb.octets())),
            gtp_teid: GTP_TEID(teid.to_be_bytes().to_vec()),
            ie_extensions: None,
        }),
        dl_ngu_tnl_information_reused: None,
        user_plane_security_information: None,
        qos_flow_accepted_list: QosFlowAcceptedList(vec![QosFlowAcceptedItem {
            qos_flow_identifier: QosFlowIdentifier(1),
            ie_extensions: None,
        }]),
        ie_extensions: None,
    };
    encode_value(&transfer).unwrap()
}

/// A path switch to a tracking area the V-UPF does not serve: a new V-UPF
/// there, its uplink to the H-UPF and downlink to the target; the H-SMF
/// moves its downlink to the new V-UPF's N9 (PDU_SES_MOB); the old V-UPF
/// goes a little later.
#[tokio::test]
async fn v_upf_changes_on_path_switch() {
    let near = FakeUpf::start().await;
    let a2 = near.addr;
    let v = start_with(move |c| {
        c.upfs[0].tacs = vec!["000001".into()];
        c.upfs.push(corus_smf::config::UpfConfig {
            n4: a2,
            tacs: vec!["000002".into()],
            ..Default::default()
        });
    })
    .await;
    let location = v.active().await;
    assert!(near.received(m::SESSION_ESTABLISHMENT_REQUEST).is_empty());

    let target = Ipv4Addr::new(10, 0, 0, 10);
    let (status, _) = v
        .update(
            &location,
            json!({
                "n2SmInfo": { "contentId": "n2" },
                "n2SmInfoType": "PATH_SWITCH_REQ",
                "ueLocation": ue_location("000002"),
            }),
            vec![Part::new("n2", NGAP, path_switch_transfer(target, 0x88))],
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // The new V-UPF: uplink to the H-UPF from the start, downlink to the
    // target.
    let established = near.received(m::SESSION_ESTABLISHMENT_REQUEST);
    assert_eq!(established.len(), 1);
    let uplink = established[0]
        .all(t::CREATE_FAR)
        .find(|f| f.child(t::FAR_ID) == Some(&corus_pfcp::ies::far_id(1)))
        .and_then(|f| {
            f.child(t::FORWARDING_PARAMETERS)?
                .child(t::OUTER_HEADER_CREATION)
                .cloned()
        })
        .map(|o| OuterHeaderCreation::from_ie(&o).unwrap());
    assert_eq!(uplink, Some(OuterHeaderCreation::v4(H_UPF_TEID, H_UPF)));
    assert_eq!(far_tunnel(&near, 2), Some(OuterHeaderCreation::v4(0x88, target)));

    // The H-SMF: the new V-UPF's N9 tunnel, and where the UE is.
    let n9 = {
        let response = &near.responses(m::SESSION_ESTABLISHMENT_RESPONSE)[0];
        let created = response
            .all(t::CREATED_PDR)
            .find(|c| c.child(t::PDR_ID) == Some(&corus_pfcp::ies::pdr_id(2)))
            .unwrap();
        match corus_pfcp::ies::FTeid::from_ie(created.child(t::F_TEID).unwrap()).unwrap() {
            corus_pfcp::ies::FTeid::Assigned { teid, .. } => teid,
            other => panic!("{other:?}"),
        }
    };
    let (path, modify, _) = v.h_smf.lock().unwrap()[1].clone();
    assert_eq!(path, "/nsmf-pdusession/v1/pdu-sessions/1/modify");
    assert_eq!(modify["requestIndication"], "PDU_SES_MOB");
    assert_eq!(modify["vcnTunnelInfo"]["gtpTeid"], format!("{n9:08X}"));
    assert_eq!(modify["ueLocation"], ue_location("000002"));

    // The old V-UPF goes; the session stays, on the new one.
    until("the old V-UPF session deleted", || {
        v.upf().received(m::SESSION_DELETION_REQUEST).len() == 1
    })
    .await;
    assert_eq!(v.smf().session_count(), 1);

    // Released by the AMF: on the new V-UPF.
    SbiClient::new()
        .unwrap()
        .post::<_, Value>(&format!("{location}/release"), &json!({}))
        .await
        .unwrap();
    until("the new V-UPF session deleted", || {
        near.received(m::SESSION_DELETION_REQUEST).len() == 1
    })
    .await;
}
