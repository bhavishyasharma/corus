//! NGAP procedures between the gNB and the AMF beyond registration and
//! sessions (TS 38.413 §8.7): NG Reset.

mod common;

use std::time::Duration;

use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::security::header_type;
use corus_nas::types::{MobileIdentity, Ngksi, STmsi};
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

fn ng_reset(kind: ResetType) -> NGAP_PDU {
    use NGResetProtocolIEs_EntryValue as V;
    let ies = NGResetProtocolIEs(vec![
        NGResetProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_CAUSE),
            criticality: Criticality(Criticality::IGNORE),
            value: V::Id_Cause(Cause::Misc(CauseMisc(CauseMisc::OM_INTERVENTION))),
        },
        NGResetProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_RESET_TYPE),
            criticality: Criticality(Criticality::REJECT),
            value: V::Id_ResetType(kind),
        },
    ]);
    initiating(
        ID_NG_RESET,
        InitiatingMessageValue::Id_NGReset(NGReset { protocol_i_es: ies }),
    )
}

/// The NG RESET ACKNOWLEDGE's connection list, if it has one.
async fn reset_acknowledge(gnb: &mut Gnb) -> Option<UE_associatedLogicalNG_connectionList> {
    let NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
        value: SuccessfulOutcomeValue::Id_NGReset(ack),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected NG RESET ACKNOWLEDGE")
    };
    use NGResetAcknowledgeProtocolIEs_EntryValue as A;
    find_ie!(ack.protocol_i_es, A::Id_UE_associatedLogicalNG_connectionList).cloned()
}

fn guti(accept: &GmmMessage) -> corus_nas::types::Guti {
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!("no 5G-GUTI")
    };
    guti
}

/// A reset of the whole NG interface: the UE goes to CM-IDLE, still
/// registered, and comes back with a Service Request.
#[tokio::test]
async fn ng_reset_of_the_whole_interface() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (_, accept) = register(&mut gnb, &mut ue).await;
    let guti = guti(&accept);

    gnb.send(ng_reset(ResetType::NG_Interface(ResetAll(ResetAll::RESET_ALL))))
        .await;
    assert_eq!(reset_acknowledge(&mut gnb).await, None, "no list for a whole reset");
    until("the UE in CM-IDLE", || core.amf.ue_count() == 0).await;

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
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_InitialContextSetup(ics),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected an initial context setup request")
    };
    use InitialContextSetupRequestProtocolIEs_EntryValue as C;
    let accept = ue.read(&find_ie!(ics.protocol_i_es, C::Id_NAS_PDU).unwrap().0);
    assert_eq!(accept.body, GmmBody::ServiceAccept);
}

/// A reset of part of the interface, naming the connection by its RAN UE
/// NGAP ID alone: acknowledged with the same list, and the old AMF UE NGAP
/// ID is unknown afterwards.
#[tokio::test]
async fn ng_reset_of_one_connection() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;

    let list = UE_associatedLogicalNG_connectionList(vec![UE_associatedLogicalNG_connectionItem {
        amf_ue_ngap_id: None,
        ran_ue_ngap_id: Some(RAN_UE_NGAP_ID(RAN_ID)),
        ie_extensions: None,
    }]);
    gnb.send(ng_reset(ResetType::PartOfNG_Interface(list.clone()))).await;
    assert_eq!(reset_acknowledge(&mut gnb).await, Some(list));
    until("the UE in CM-IDLE", || core.amf.ue_count() == 0).await;

    let status = GmmMessage::new(GmmBody::Status { cause: 111 });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &status);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_ErrorIndication(error),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected ERROR INDICATION")
    };
    use ErrorIndicationProtocolIEs_EntryValue as E;
    assert_eq!(
        find_ie!(error.protocol_i_es, E::Id_Cause),
        Some(&Cause::RadioNetwork(CauseRadioNetwork(
            CauseRadioNetwork::UNKNOWN_LOCAL_UE_NGAP_ID
        )))
    );
}

/// Two workers of one AMF: the gNB resets the whole interface on its
/// association with the first, which answers and passes the reset to the
/// second, whose UE goes to CM-IDLE.
#[tokio::test]
async fn ng_reset_reaches_every_worker() {
    let mut core = Core::start("000000000000", 6).await;
    let store = corus_mns::Store::memory();
    let (n2_a, n2_b): (std::net::IpAddr, std::net::IpAddr) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
    core.join_workers(&store, n2_a).await;
    let b = core.another_worker(&store, n2_b).await;
    let mut gnb_a = core.connect_gnb("192.0.2.1:40000", GNB_ID).await;
    assert!(is_ng_setup_response(&gnb_a.ng_setup("001", "01").await));
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_AMFConfigurationUpdate(_),
        ..
    }) = gnb_a.recv().await
    else {
        panic!("expected an AMF configuration update")
    };
    let mut gnb_b = b.connect_gnb("192.0.2.1:40001", GNB_ID).await;

    // A UE through the second worker.
    let mut ue = Ue::new(0);
    register(&mut gnb_b, &mut ue).await;
    assert_eq!(b.amf.ue_count(), 1);

    gnb_a
        .send(ng_reset(ResetType::NG_Interface(ResetAll(ResetAll::RESET_ALL))))
        .await;
    assert_eq!(reset_acknowledge(&mut gnb_a).await, None);
    until("the second worker's UE in CM-IDLE", || b.amf.ue_count() == 0).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(200), gnb_b.from_amf.recv())
            .await
            .is_err(),
        "the second worker does not answer the reset"
    );
}
