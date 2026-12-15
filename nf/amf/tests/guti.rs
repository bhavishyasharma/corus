//! 5G-GUTI reallocation (TS 33.501 §6.12.3) and the generic UE
//! configuration update (TS 24.501 §5.4.4).

mod common;

use std::time::Duration;

use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::security::header_type;
use corus_nas::types::{Guti, MobileIdentity, Ngksi, STmsi};
use corus_ngap::*;

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..200 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

fn guti_of(accept: &GmmMessage) -> Guti {
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!("no 5G-GUTI")
    };
    guti
}

async fn to_idle(gnb: &mut Gnb, core: &Core, amf_id: u64, ran_id: u32) {
    gnb.ue_context_release_request(amf_id, ran_id).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, ran_id).await;
    until("the UE in CM-IDLE", || core.amf.ue_count() == 0).await;
}

/// Page the UE: the 5G-TMSI it is paged with.
async fn paged_tmsi(gnb: &mut Gnb, core: &Core) -> u32 {
    assert_eq!(
        reach_ue(core, serde_json::json!({ "pduSessionId": 5 })).await,
        http::StatusCode::ACCEPTED
    );
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_Paging(paging),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected paging")
    };
    use PagingProtocolIEs_EntryValue as P;
    let Some(UEPagingIdentity::FiveG_S_TMSI(s)) = find_ie!(paging.protocol_i_es, P::Id_UEPagingIdentity) else {
        panic!()
    };
    u32::from_be_bytes(s.five_g_tmsi.0.clone().try_into().unwrap())
}

/// A SERVICE REQUEST answering paging, with the 5G-S-TMSI of `guti`; the
/// INITIAL CONTEXT SETUP REQUEST answered. The AMF UE NGAP ID.
async fn answer_paging(gnb: &mut Gnb, ue: &mut Ue, guti: &Guti, ran_id: u32) -> u64 {
    let request = GmmMessage::new(GmmBody::ServiceRequest {
        ngksi: Ngksi { mapped: false, ksi: 0 },
        service_type: 2,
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
    ics.amf_ue_ngap_id
}

/// After paging, the UE gets a new 5G-GUTI by CONFIGURATION UPDATE COMMAND,
/// sent again on T3555 expiry until the UE completes it; it is then paged
/// with the new one.
#[tokio::test]
async fn a_paged_ue_gets_a_new_guti() {
    let core = Core::start_with_amf_tweak(Box::new(|c| c.timers.t3555 = 1)).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let first = guti_of(&accept);
    to_idle(&mut gnb, &core, amf_id, RAN_ID).await;
    assert_eq!(paged_tmsi(&mut gnb, &core).await, first.tmsi);

    let id = answer_paging(&mut gnb, &mut ue, &first, RAN_ID + 1).await;
    let (_, second) = new_guti_command(&mut gnb, &mut ue).await;
    assert_ne!(second.tmsi, first.tmsi);
    // No answer: T3555 (1 s here) expires and the command comes again.
    let (_, again) = new_guti_command(&mut gnb, &mut ue).await;
    assert_eq!(again, second);
    send_protected(&gnb, &mut ue, id, RAN_ID + 1, GmmBody::ConfigurationUpdateComplete).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(1500), gnb.from_amf.recv())
            .await
            .is_err(),
        "completed: not sent again"
    );

    to_idle(&mut gnb, &core, id, RAN_ID + 1).await;
    assert_eq!(paged_tmsi(&mut gnb, &core).await, second.tmsi);
}

/// A new 5G-GUTI the UE has not confirmed: the UE is paged with the old one,
/// and coming back with the new one confirms it.
#[tokio::test]
async fn the_old_guti_stays_until_the_new_is_confirmed() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let first = guti_of(&accept);
    to_idle(&mut gnb, &core, amf_id, RAN_ID).await;
    paged_tmsi(&mut gnb, &core).await;
    let id = answer_paging(&mut gnb, &mut ue, &first, RAN_ID + 1).await;
    let (_, second) = new_guti_command(&mut gnb, &mut ue).await;

    // Lost before CONFIGURATION UPDATE COMPLETE.
    to_idle(&mut gnb, &core, id, RAN_ID + 1).await;
    assert_eq!(paged_tmsi(&mut gnb, &core).await, first.tmsi, "the old one");

    // The UE answers with the new one, which it did get.
    let id = answer_paging(&mut gnb, &mut ue, &second, RAN_ID + 2).await;
    let (_, third) = new_guti_command(&mut gnb, &mut ue).await;
    send_protected(&gnb, &mut ue, id, RAN_ID + 2, GmmBody::ConfigurationUpdateComplete).await;
    to_idle(&mut gnb, &core, id, RAN_ID + 2).await;
    assert_eq!(paged_tmsi(&mut gnb, &core).await, third.tmsi);

    // The first is no longer the UE's: a service request with it is
    // refused (#9).
    let request = GmmMessage::new(GmmBody::ServiceRequest {
        ngksi: Ngksi { mapped: false, ksi: 0 },
        service_type: 2,
        s_tmsi: MobileIdentity::STmsi(STmsi {
            amf_set_id: first.amf_set_id,
            amf_pointer: first.amf_pointer,
            tmsi: first.tmsi,
        }),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED, &request);
    gnb.initial_ue_message(RAN_ID + 3, nas).await;
    let reject = gnb.downlink().await;
    assert_eq!(
        GmmMessage::decode(&reject.nas).unwrap().body,
        GmmBody::ServiceReject { cause: 9 }
    );
}
