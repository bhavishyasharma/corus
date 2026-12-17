//! Network slice-specific authentication and authorization (TS 23.502
//! §4.2.9, TS 24.501 §5.4.7): S-NSSAIs subject to it are pending until the
//! AMF has relayed EAP between the UE and the NSSAAF (TS 29.526), then
//! allowed, or rejected (#3); with none allowed, the UE is deregistered
//! (#62). The NSSAAF may revoke an S-NSSAI later.

mod common;

use std::sync::{Arc, Mutex};

use base64::Engine;
use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::gsm;
use corus_nas::security::header_type;
use corus_nas::types::{Nssai, SNssai};
use serde_json::{Value, json};

const SLICE: SNssai = SNssai {
    sst: 1,
    sd: None,
    mapped_sst: None,
    mapped_sd: None,
};
const AUTHENTICATED: SNssai = SNssai {
    sst: 1,
    sd: Some([0, 0, 1]),
    mapped_sst: None,
    mapped_sd: None,
};

/// The UE's secret for the AAA server's challenge.
const SECRET: u8 = 0x2a;
const MSISDN: &str = "8613800000001";

fn b64(v: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(v)
}

fn unb64(v: &Value) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(v.as_str().unwrap())
        .unwrap()
}

/// An NSSAAF before a AAA server with one challenge: its EAP-Request, to
/// which the UE answers with the secret.
#[derive(Clone, Default)]
struct FakeNssaaf {
    root: String,
    /// The `SliceAuthInfo`s it got.
    created: Arc<Mutex<Vec<Value>>>,
}

impl FakeNssaaf {
    async fn start() -> Self {
        use axum::routing::{post, put};
        let (l, root) = listener().await;
        let nssaaf = FakeNssaaf {
            root,
            ..Default::default()
        };
        let created = nssaaf.created.clone();
        let base = "/nnssaaf-nssaa/v1/slice-authentications";
        let app = axum::Router::new()
            .route(
                base,
                post(move |axum::Json(info): axum::Json<Value>| async move {
                    created.lock().unwrap().push(info.clone());
                    let context = json!({
                        "gpsi": info["gpsi"],
                        "snssai": info["snssai"],
                        "authCtxId": "ctx-1",
                        // EAP-Request, type MD5-Challenge, one octet.
                        "eapMessage": b64(&[1, 2, 0, 6, 4, 0]),
                    });
                    (
                        http::StatusCode::CREATED,
                        [(http::header::LOCATION, format!("{base}/ctx-1"))],
                        axum::Json(context),
                    )
                }),
            )
            .route(
                &format!("{base}/{{id}}"),
                put(|axum::Json(data): axum::Json<Value>| async move {
                    let response = unb64(&data["eapMessage"]);
                    let ok = response.last() == Some(&SECRET);
                    axum::Json(json!({
                        "gpsi": data["gpsi"],
                        "snssai": data["snssai"],
                        "eapMessage": b64(&[if ok { 3 } else { 4 }, 2, 0, 4]),
                        "authResult": if ok { "EAP_SUCCESS" } else { "EAP_FAILURE" },
                    }))
                }),
            );
        tokio::spawn(async move { axum::serve(l, app).await });
        nssaaf
    }

    fn created(&self) -> Vec<Value> {
        self.created.lock().unwrap().clone()
    }
}

/// A core whose subscriber needs NSSAA for `nssaa` of its two slices.
async fn core_with(nssaaf: &FakeNssaaf, nssaa: &[&str]) -> Core {
    let root = nssaaf.root.clone();
    Core::start_with_profile_and(
        corus_udr::provision::Profile {
            msisdn: Some(MSISDN.into()),
            nssaa_slices: nssaa.iter().map(|s| s.to_string()).collect(),
            ..default_profile()
        },
        Box::new(move |c| c.nssaaf.api_root = Some(root)),
    )
    .await
}

fn nssai(message: &GmmMessage, iei: u8) -> Option<Vec<SNssai>> {
    message.ies.get(iei).map(|v| Nssai::decode(v).unwrap().0)
}

/// Answer NSSAA for `s_nssai` as the UE: its identity, then `secret`; the
/// RESULT's EAP code.
async fn authenticate(gnb: &mut Gnb, ue: &mut Ue, amf_id: u64, s_nssai: SNssai, secret: u8) -> u8 {
    for _ in 0..2 {
        let command = ue.read(&gnb.downlink().await.nas);
        let GmmBody::NssaaCommand {
            s_nssai: asked,
            eap_message,
        } = command.body
        else {
            panic!("expected NSSAA COMMAND, got {command:?}")
        };
        assert_eq!(asked, s_nssai);
        let (id, kind) = (eap_message[1], eap_message[4]);
        let mut answer = vec![2, id, 0, 0, kind];
        answer.extend(if kind == 1 { b"ue@slice".to_vec() } else { vec![secret] });
        answer[3] = answer.len() as u8;
        send_protected(
            gnb,
            ue,
            amf_id,
            RAN_ID,
            GmmBody::NssaaComplete {
                s_nssai,
                eap_message: answer,
            },
        )
        .await;
    }
    let result = ue.read(&gnb.downlink().await.nas);
    let GmmBody::NssaaResult {
        s_nssai: of,
        eap_message,
    } = result.body
    else {
        panic!("expected NSSAA RESULT, got {result:?}")
    };
    assert_eq!(of, s_nssai);
    eap_message[0]
}

#[tokio::test]
async fn a_slice_is_pending_until_nssaa_allows_it() {
    let nssaaf = FakeNssaaf::start().await;
    let core = core_with(&nssaaf, &["1:000001"]).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    assert_eq!(nssai(&accept, iei::ALLOWED_NSSAI), Some(vec![SLICE]));
    assert_eq!(nssai(&accept, iei::PENDING_NSSAI), Some(vec![AUTHENTICATED]));
    let GmmBody::RegistrationAccept { result } = &accept.body else {
        unreachable!()
    };
    assert_eq!(result[0] & 0x10, 0, "a slice is allowed meanwhile");

    assert_eq!(authenticate(&mut gnb, &mut ue, amf_id, AUTHENTICATED, SECRET).await, 3);
    let created = nssaaf.created();
    assert_eq!(created[0]["gpsi"], format!("msisdn-{MSISDN}"));
    assert_eq!(created[0]["snssai"], json!({ "sst": 1, "sd": "000001" }));
    assert_eq!(unb64(&created[0]["eapIdRsp"])[5..], *b"ue@slice");

    let command = ue.read(&gnb.downlink().await.nas);
    assert_eq!(command.body, GmmBody::ConfigurationUpdateCommand);
    assert_eq!(nssai(&command, iei::ALLOWED_NSSAI), Some(vec![SLICE, AUTHENTICATED]));
    assert_eq!(command.ies.get(iei::REJECTED_NSSAI), None);
    assert_eq!(command.ies.get(iei::PENDING_NSSAI), None);
}

#[tokio::test]
async fn a_slice_that_fails_nssaa_is_rejected() {
    let nssaaf = FakeNssaaf::start().await;
    let core = core_with(&nssaaf, &["1:000001"]).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;

    assert_eq!(authenticate(&mut gnb, &mut ue, amf_id, AUTHENTICATED, 0).await, 4);
    let command = ue.read(&gnb.downlink().await.nas);
    assert_eq!(nssai(&command, iei::ALLOWED_NSSAI), Some(vec![SLICE]));
    // 1:000001, four octets, cause #3.
    assert_eq!(command.ies.get(iei::REJECTED_NSSAI), Some(&[0x43, 1, 0, 0, 1][..]));
}

/// With every slice pending, the UE is connected without a UE context in
/// the gNB; NSSAA allowing one sets it up.
#[tokio::test]
async fn with_every_slice_pending_the_context_waits() {
    let nssaaf = FakeNssaaf::start().await;
    let core = core_with(&nssaaf, &["1", "1:000001"]).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let amf_id = authenticate_and_secure(&mut gnb, &mut ue).await;
    let downlink = gnb.downlink().await;
    assert!(downlink.kgnb.is_none(), "no initial context setup");
    let accept = ue.read(&downlink.nas);
    assert_eq!(nssai(&accept, iei::ALLOWED_NSSAI), None);
    assert_eq!(nssai(&accept, iei::PENDING_NSSAI), Some(vec![SLICE, AUTHENTICATED]));
    let GmmBody::RegistrationAccept { result } = &accept.body else {
        unreachable!()
    };
    assert_eq!(result[0] & 0x10, 0x10, "NSSAA to be performed");
    send_protected(&gnb, &mut ue, amf_id, RAN_ID, GmmBody::RegistrationComplete).await;

    assert_eq!(authenticate(&mut gnb, &mut ue, amf_id, SLICE, SECRET).await, 3);
    assert_eq!(authenticate(&mut gnb, &mut ue, amf_id, AUTHENTICATED, 0).await, 4);
    let setup = gnb.downlink().await;
    assert!(setup.kgnb.is_some(), "initial context setup at last");
    let command = ue.read(&setup.nas);
    assert_eq!(command.body, GmmBody::ConfigurationUpdateCommand);
    assert_eq!(nssai(&command, iei::ALLOWED_NSSAI), Some(vec![SLICE]));
    assert_eq!(command.ies.get(iei::REJECTED_NSSAI), Some(&[0x43, 1, 0, 0, 1][..]));
}

/// NSSAA fails for every slice: the UE is deregistered, #62.
#[tokio::test]
async fn no_slice_left_deregisters_the_ue() {
    let nssaaf = FakeNssaaf::start().await;
    let core = core_with(&nssaaf, &["1", "1:000001"]).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let amf_id = authenticate_and_secure(&mut gnb, &mut ue).await;
    ue.read(&gnb.downlink().await.nas);
    send_protected(&gnb, &mut ue, amf_id, RAN_ID, GmmBody::RegistrationComplete).await;

    assert_eq!(authenticate(&mut gnb, &mut ue, amf_id, SLICE, 0).await, 4);
    assert_eq!(authenticate(&mut gnb, &mut ue, amf_id, AUTHENTICATED, 0).await, 4);
    let request = ue.read(&gnb.downlink().await.nas);
    assert!(
        matches!(request.body, GmmBody::DeregistrationRequestUeTerminated { .. }),
        "{request:?}"
    );
    assert_eq!(request.ies.get(iei::CAUSE), Some(&[62][..]));
    assert_eq!(
        request.ies.get(iei::DEREGISTRATION_REJECTED_NSSAI),
        Some(&[0x13, 1, 0x43, 1, 0, 0, 1][..])
    );
}

/// The AAA server revokes the slice: no longer allowed.
#[tokio::test]
async fn a_revoked_slice_is_no_longer_allowed() {
    let nssaaf = FakeNssaaf::start().await;
    let core = core_with(&nssaaf, &["1:000001"]).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    authenticate(&mut gnb, &mut ue, amf_id, AUTHENTICATED, SECRET).await;
    let command = ue.read(&gnb.downlink().await.nas);
    assert_eq!(nssai(&command, iei::ALLOWED_NSSAI), Some(vec![SLICE, AUTHENTICATED]));
    let complete = ue.protect(
        header_type::INTEGRITY_PROTECTED_AND_CIPHERED,
        &GmmMessage::new(GmmBody::ConfigurationUpdateComplete),
    );
    gnb.uplink_nas(amf_id, RAN_ID, complete).await;

    let uri = nssaaf.created()[0]["revocNotifUri"].as_str().unwrap().to_string();
    let client = corus_sbi::client::SbiClient::new().unwrap();
    let notification = json!({
        "notifType": "SLICE_REVOCATION",
        "gpsi": format!("msisdn-{MSISDN}"),
        "snssai": { "sst": 1, "sd": "000001" },
    });
    let response = client.post::<_, Value>(&uri, &notification).await.unwrap();
    assert_eq!(response.status, http::StatusCode::NO_CONTENT);

    let command = ue.read(&gnb.downlink().await.nas);
    assert_eq!(command.body, GmmBody::ConfigurationUpdateCommand);
    assert_eq!(nssai(&command, iei::ALLOWED_NSSAI), Some(vec![SLICE]));
    assert_eq!(command.ies.get(iei::REJECTED_NSSAI), Some(&[0x43, 1, 0, 0, 1][..]));
}

/// The AAA server has the slice authenticated again: NSSAA runs anew, and
/// failing it rejects the slice.
#[tokio::test]
async fn a_slice_is_authenticated_again() {
    let nssaaf = FakeNssaaf::start().await;
    let core = core_with(&nssaaf, &["1:000001"]).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    authenticate(&mut gnb, &mut ue, amf_id, AUTHENTICATED, SECRET).await;
    ue.read(&gnb.downlink().await.nas);

    let uri = nssaaf.created()[0]["reauthNotifUri"].as_str().unwrap().to_string();
    let client = corus_sbi::client::SbiClient::new().unwrap();
    let notification = json!({
        "notifType": "SLICE_RE_AUTH",
        "gpsi": format!("msisdn-{MSISDN}"),
        "snssai": { "sst": 1, "sd": "000001" },
    });
    let response = client.post::<_, Value>(&uri, &notification).await.unwrap();
    assert_eq!(response.status, http::StatusCode::NO_CONTENT);

    assert_eq!(authenticate(&mut gnb, &mut ue, amf_id, AUTHENTICATED, 0).await, 4);
    assert_eq!(nssaaf.created().len(), 2);
    let command = ue.read(&gnb.downlink().await.nas);
    assert_eq!(nssai(&command, iei::ALLOWED_NSSAI), Some(vec![SLICE]));
    assert_eq!(command.ies.get(iei::REJECTED_NSSAI), Some(&[0x43, 1, 0, 0, 1][..]));
}

/// A revoked slice's PDU sessions are released (TS 23.502 §4.2.9.4).
#[tokio::test]
async fn a_revoked_slice_loses_its_sessions() {
    let nssaaf = FakeNssaaf::start().await;
    let core = core_with(&nssaaf, &["1"]).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    authenticate(&mut gnb, &mut ue, amf_id, SLICE, SECRET).await;
    ue.read(&gnb.downlink().await.nas);

    let mut sm = gsm::GsmMessage::new(
        1,
        1,
        gsm::GsmBody::EstablishmentRequest {
            integrity_protection_max_data_rate: [0xff, 0xff],
        },
    );
    sm.ies.set(gsm::iei::PDU_SESSION_TYPE, vec![1]).unwrap();
    let mut ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: 1,
        payload_container: sm.encode().unwrap(),
    });
    ul.ies.set(iei::PDU_SESSION_ID, vec![1]).unwrap();
    ul.ies.set(iei::REQUEST_TYPE, vec![1]).unwrap();
    ul.ies.set(iei::S_NSSAI, SLICE.encode()).unwrap();
    ul.ies.set(iei::DNN, b"\x08internet".to_vec()).unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ul);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let smf = core.smf.as_ref().unwrap();
    until("the session", || smf.session_count() == 1).await;

    let uri = nssaaf.created()[0]["revocNotifUri"].as_str().unwrap().to_string();
    let notification = json!({
        "notifType": "SLICE_REVOCATION",
        "gpsi": format!("msisdn-{MSISDN}"),
        "snssai": { "sst": 1 },
    });
    corus_sbi::client::SbiClient::new()
        .unwrap()
        .post::<_, Value>(&uri, &notification)
        .await
        .unwrap();
    until("the session released", || smf.session_count() == 0).await;
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..250 {
        if done() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}
