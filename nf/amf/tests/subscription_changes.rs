//! Changes of the UE's subscription data at the UDM, notified to the AMF
//! through its SDM subscription (TS 29.503 §5.2.2.3, TS 23.502 §4.5.2).

mod common;

use std::time::Duration;

use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::security::header_type;
use corus_nas::types::{Guti, MobileIdentity, Ngksi, Nssai, SNssai, STmsi};
use corus_ngap::*;
use corus_udr::provision::{self, Profile};

async fn change_profile(core: &Core, change: impl FnOnce(&mut Profile)) {
    let mut profile = default_profile();
    change(&mut profile);
    provision::set_profile(&core.store, SUPI, &profile).await.unwrap();
}

/// The next CONFIGURATION UPDATE COMMAND: its AMF UE NGAP ID and Allowed
/// NSSAI.
async fn configuration_update(gnb: &mut Gnb, ue: &mut Ue) -> (u64, Vec<SNssai>) {
    let dl = gnb.downlink().await;
    let command = ue.read(&dl.nas);
    assert_eq!(command.body, GmmBody::ConfigurationUpdateCommand, "{command:?}");
    let allowed = Nssai::decode(command.ies.get(iei::ALLOWED_NSSAI).expect("Allowed NSSAI")).unwrap();
    assert!(command.ies.get(iei::CONFIGURED_NSSAI).is_some());
    (dl.amf_ue_ngap_id, allowed.0)
}

/// A new UE-AMBR goes to the gNB in UE CONTEXT MODIFICATION REQUEST.
#[tokio::test]
async fn a_new_ue_ambr_goes_to_the_gnb() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    register(&mut gnb, &mut ue).await;

    change_profile(&core, |p| p.ue_ambr = "500 Mbps".into()).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_UEContextModification(m),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected UE CONTEXT MODIFICATION REQUEST")
    };
    use UEContextModificationRequestProtocolIEs_EntryValue as V;
    let ambr = find_ie!(m.protocol_i_es, V::Id_UEAggregateMaximumBitRate).expect("UE-AMBR");
    assert_eq!(ambr.ue_aggregate_maximum_bit_rate_dl.0, 500_000_000);
}

/// A slice taken away: the UE gets its new Allowed NSSAI by CONFIGURATION
/// UPDATE COMMAND.
#[tokio::test]
async fn new_slices_are_configured_in_the_ue() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (_, accept) = register(&mut gnb, &mut ue).await;
    let before = Nssai::decode(accept.ies.get(iei::ALLOWED_NSSAI).unwrap()).unwrap();
    assert!(before.0.contains(&SNssai::new(1, Some([0, 0, 1]))));

    change_profile(&core, |p| p.slices = vec!["1".into()]).await;
    let (id, allowed) = configuration_update(&mut gnb, &mut ue).await;
    assert_eq!(allowed, vec![SNssai::new(1, None)]);
    send_protected(&gnb, &mut ue, id, RAN_ID, GmmBody::ConfigurationUpdateComplete).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(500), gnb.from_amf.recv())
            .await
            .is_err(),
        "completed, and nothing else changed"
    );
}

/// The slices change while the UE is in CM-IDLE: it gets them once it is
/// back.
#[tokio::test]
async fn slices_changed_in_cm_idle_are_sent_once_connected() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    for _ in 0..200 {
        if core.amf.ue_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    change_profile(&core, |p| p.slices = vec!["1".into()]).await;
    // Not paged for it.
    assert!(
        tokio::time::timeout(Duration::from_millis(500), gnb.from_amf.recv())
            .await
            .is_err()
    );
    service_request(&mut gnb, &mut ue, &guti, RAN_ID + 1).await;
    let (_, allowed) = configuration_update(&mut gnb, &mut ue).await;
    assert_eq!(allowed, vec![SNssai::new(1, None)]);
}

async fn service_request(gnb: &mut Gnb, ue: &mut Ue, guti: &Guti, ran_id: u32) {
    let request = GmmMessage::new(GmmBody::ServiceRequest {
        ngksi: Ngksi { mapped: false, ksi: 0 },
        service_type: 0,
        s_tmsi: MobileIdentity::STmsi(STmsi {
            amf_set_id: guti.amf_set_id,
            amf_pointer: guti.amf_pointer,
            tmsi: guti.tmsi,
        }),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED, &request);
    gnb.initial_ue_message(ran_id, nas).await;
    let ics = gnb.downlink().await;
    assert_eq!(ue.read(&ics.nas).body, GmmBody::ServiceAccept);
    gnb.initial_context_setup_response(ics.amf_ue_ngap_id, ran_id).await;
}
