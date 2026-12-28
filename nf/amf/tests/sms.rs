//! SMS over NAS, in process (UERANSIM sends no SMS): the UE asks for SMS at
//! registration and gets it, the AMF passes its SMS to the SMSF, and the
//! SMSF delivers it, here to the UE itself, with the CP and RP
//! acknowledgements on both sides (TS 24.011).

mod common;

use std::time::Duration;

use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, iei, payload_container_type};
use corus_nas::security::header_type;
use corus_nas::sms::{Address, Cp, CpBody, Deliver, Rp, Submit, pack_gsm7, unpack_gsm7};
use corus_nas::types::{MobileIdentity, Ngksi};

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..300 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

/// The next CP message to the UE.
async fn cp(gnb: &mut Gnb, ue: &mut Ue) -> Cp {
    let dl = gnb.downlink().await;
    let GmmBody::DlNasTransport {
        payload_container_type: kind,
        payload_container,
    } = ue.read(&dl.nas).body
    else {
        panic!("expected DL NAS TRANSPORT")
    };
    assert_eq!(kind, payload_container_type::SMS);
    Cp::decode(&payload_container).unwrap()
}

/// A CP message from the UE.
async fn send(gnb: &Gnb, ue: &mut Ue, amf_id: u64, cp: &Cp) {
    let ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: payload_container_type::SMS,
        payload_container: cp.encode().unwrap(),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ul);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
}

/// CP-DATA with RP-DATA with SMS-SUBMIT of `text` to `to`.
fn submit(to: &str, text: &str) -> Cp {
    let (udl, ud) = pack_gsm7(text);
    let tpdu = Submit {
        flags: 0,
        mr: 1,
        destination: Address::international(to),
        pid: 0,
        dcs: 0,
        validity: vec![],
        udl,
        ud,
    }
    .encode()
    .unwrap();
    let rp = Rp::DataFromUe {
        mr: 9,
        destination: Address::international("15550000000"),
        tpdu,
    };
    Cp::data(false, 3, rp.encode().unwrap())
}

const SMSF: &str = "sc-address = \"15550000000\"";

/// The SMSF's registration for the UE, as the UDM keeps it.
async fn smsf_registration(core: &Core) -> Option<serde_json::Value> {
    core.store
        .get(&corus_udr::store::Key::new(SUPI, "context-smsf-3gpp-access"))
        .await
        .unwrap()
}

/// A UE that deregisters loses its SMS context, and the SMSF its
/// registration at the UDM; but not one that has replaced it.
#[tokio::test]
async fn deregistration_ends_the_smsfs_registration() {
    for replaced in [false, true] {
        let core = Core::start_with_smsf(SMSF).await;
        let smsf = core.smsf.as_ref().unwrap();
        let mut gnb = core.connect().await;
        assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
        let mut ue = Ue::new(0);
        ue.sms = true;
        let (amf_id, accept) = register(&mut gnb, &mut ue).await;
        let mut other = smsf_registration(&core).await.expect("registered");
        if replaced {
            other["smsfInstanceId"] = serde_json::json!("5f8e7c1a-0000-4000-8000-000000000009");
            let key = corus_udr::store::Key::new(SUPI, "context-smsf-3gpp-access");
            core.store.put(&key, other.clone()).await.unwrap();
        }
        let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
            panic!("no 5G-GUTI")
        };
        let request = GmmMessage::new(GmmBody::DeregistrationRequestUeOriginating {
            deregistration_type: 0x01,
            ngksi: Ngksi { mapped: false, ksi: 0 },
            mobile_identity: MobileIdentity::Guti(guti),
        });
        let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &request);
        gnb.uplink_nas(amf_id, RAN_ID, nas).await;
        gnb.downlink().await;
        gnb.expect_release().await;
        gnb.ue_context_release_complete(amf_id, RAN_ID).await;
        until("the SMS context gone", || smsf.ue_count() == 0).await;
        if replaced {
            // Time for a deregistration that should not remove it.
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(smsf_registration(&core).await, Some(other), "another SMSF's stays");
            continue;
        }
        for _ in 0..100 {
            if smsf_registration(&core).await.is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(smsf_registration(&core).await, None);
    }
}

#[tokio::test]
async fn sms_to_itself() {
    let core = Core::start_with_smsf(SMSF).await;
    let smsf = core.smsf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    ue.sms = true;
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let GmmBody::RegistrationAccept { result } = &accept.body else {
        panic!()
    };
    assert_eq!(result, &[0x09], "3GPP access, SMS over NAS allowed");
    assert_eq!(smsf.ue_count(), 1);
    let at_udm = smsf_registration(&core).await.expect("the SMSF registered at the UDM");
    assert_eq!(at_udm["smsfInstanceId"], smsf.nf_instance_id.to_string());
    assert_eq!(at_udm["plmnId"], serde_json::json!({ "mcc": "001", "mnc": "01" }));

    send(&gnb, &mut ue, amf_id, &submit(MSISDN, "hello corus")).await;
    // The SMSF's CP-ACK, its delivery to the UE (a transaction of its own,
    // TI flag 0) and the RP-ACK of the submit (the UE's transaction, TI 3).
    let mut got = vec![cp(&mut gnb, &mut ue).await];
    got.push(cp(&mut gnb, &mut ue).await);
    got.push(cp(&mut gnb, &mut ue).await);
    assert_eq!(got[0], Cp::ack(true, 3));
    let delivery = got.iter().find(|c| !c.ti_flag).expect("a delivery").clone();
    let CpBody::Data(rpdu) = &delivery.body else { panic!() };
    let Rp::DataToUe { mr, originator, tpdu } = Rp::decode(rpdu).unwrap() else {
        panic!("expected RP-DATA")
    };
    assert_eq!(originator.digits, "15550000000", "the service centre");
    let deliver = Deliver::decode(&tpdu).unwrap();
    assert_eq!(deliver.originator.digits, MSISDN);
    assert_eq!(unpack_gsm7(deliver.udl, &deliver.ud), "hello corus");
    let ack = got
        .iter()
        .find(|c| c.ti_flag && c.ti == 3 && c.body != CpBody::Ack)
        .unwrap();
    let CpBody::Data(rpdu) = &ack.body else { panic!() };
    assert_eq!(Rp::decode(rpdu).unwrap(), Rp::AckToUe { mr: 9 });

    // The UE: CP-ACK for both, and RP-ACK for the delivery.
    send(&gnb, &mut ue, amf_id, &Cp::ack(false, 3)).await;
    send(&gnb, &mut ue, amf_id, &Cp::ack(true, delivery.ti)).await;
    let rp_ack = Rp::AckFromUe { mr }.encode().unwrap();
    send(&gnb, &mut ue, amf_id, &Cp::data(true, delivery.ti, rp_ack)).await;
    assert_eq!(cp(&mut gnb, &mut ue).await, Cp::ack(false, delivery.ti));
    until("the delivery recorded", || !smsf.delivered().is_empty()).await;
    assert_eq!(smsf.delivered(), [(MSISDN.to_string(), MSISDN.to_string())]);
}

#[tokio::test]
async fn sms_to_another_number_is_kept() {
    let core = Core::start_with_smsf(SMSF).await;
    let smsf = core.smsf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    ue.sms = true;
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    send(&gnb, &mut ue, amf_id, &submit("15559990000", "later")).await;
    assert_eq!(cp(&mut gnb, &mut ue).await, Cp::ack(true, 3));
    let CpBody::Data(rpdu) = cp(&mut gnb, &mut ue).await.body else {
        panic!()
    };
    assert_eq!(Rp::decode(&rpdu).unwrap(), Rp::AckToUe { mr: 9 });
    assert_eq!(smsf.stored_count(), 1);
}

#[tokio::test]
async fn no_sms_unless_asked_for() {
    let core = Core::start_with_smsf(SMSF).await;
    let smsf = core.smsf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let GmmBody::RegistrationAccept { result } = &accept.body else {
        panic!()
    };
    assert_eq!(result, &[0x01]);
    assert_eq!(smsf.ue_count(), 0);
    // SMS anyway: returned, payload not forwarded (#90).
    send(&gnb, &mut ue, amf_id, &submit(MSISDN, "x")).await;
    let dl = gnb.downlink().await;
    let back = ue.read(&dl.nas);
    assert_eq!(back.ies.get(iei::CAUSE), Some(&[90][..]));
}
