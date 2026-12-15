//! NGAP procedures between the gNB and the AMF beyond registration and
//! sessions (TS 38.413 §8.7): RAN Configuration Update, NG Reset, Error
//! Indication, procedures the AMF does not implement (§10.3), and the UE's
//! radio capability (§8.14.1).

mod common;

use std::time::Duration;

use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::security::header_type;
use corus_nas::types::{MobileIdentity, Ngksi, PlmnId, STmsi};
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

/// RAN CONFIGURATION UPDATE with a Supported TA List of one TAC in a PLMN.
fn ran_configuration_update(mcc: &str, mnc: &str, tac: u32) -> NGAP_PDU {
    use RANConfigurationUpdateProtocolIEs_EntryValue as V;
    let tas = SupportedTAList(vec![SupportedTAItem {
        tac: TAC(tac.to_be_bytes()[1..].to_vec()),
        broadcast_plmn_list: BroadcastPLMNList(vec![BroadcastPLMNItem {
            plmn_identity: PLMNIdentity(PlmnId::new(mcc, mnc).encode().unwrap().to_vec()),
            tai_slice_support_list: SliceSupportList(vec![SliceSupportItem {
                s_nssai: S_NSSAI {
                    sst: SST(vec![1]),
                    sd: None,
                    ie_extensions: None,
                },
                ie_extensions: None,
            }]),
            ie_extensions: None,
        }]),
        ie_extensions: None,
    }]);
    let ies = RANConfigurationUpdateProtocolIEs(vec![
        RANConfigurationUpdateProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_RAN_NODE_NAME),
            criticality: Criticality(Criticality::IGNORE),
            value: V::Id_RANNodeName(RANNodeName("renamed-gnb".into())),
        },
        RANConfigurationUpdateProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_SUPPORTED_TA_LIST),
            criticality: Criticality(Criticality::REJECT),
            value: V::Id_SupportedTAList(tas),
        },
    ]);
    initiating(
        ID_RAN_CONFIGURATION_UPDATE,
        InitiatingMessageValue::Id_RANConfigurationUpdate(RANConfigurationUpdate { protocol_i_es: ies }),
    )
}

/// A RAN configuration update is acknowledged while the gNB still serves
/// one of the AMF's TAs, and refused when it no longer does.
#[tokio::test]
async fn ran_configuration_update_is_checked() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));

    gnb.send(ran_configuration_update("001", "01", 1)).await;
    assert!(
        matches!(
            gnb.recv().await,
            NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
                value: SuccessfulOutcomeValue::Id_RANConfigurationUpdate(_),
                ..
            })
        ),
        "acknowledged"
    );

    gnb.send(ran_configuration_update("999", "99", 1)).await;
    let NGAP_PDU::UnsuccessfulOutcome(UnsuccessfulOutcome {
        value: UnsuccessfulOutcomeValue::Id_RANConfigurationUpdate(failure),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected RAN CONFIGURATION UPDATE FAILURE")
    };
    use RANConfigurationUpdateFailureProtocolIEs_EntryValue as F;
    assert_eq!(
        find_ie!(failure.protocol_i_es, F::Id_Cause),
        Some(&Cause::Misc(CauseMisc(CauseMisc::UNKNOWN_PLMN_OR_SNPN)))
    );
}

/// Nothing from the AMF for a while.
async fn silence(gnb: &mut Gnb) {
    if let Ok(Some(out)) = tokio::time::timeout(Duration::from_millis(200), gnb.from_amf.recv()).await {
        panic!("unexpected {:?}", corus_ngap::decode(&out.pdu));
    }
}

/// CELL TRAFFIC TRACE, a procedure the AMF does not implement, with the
/// given procedure criticality.
fn cell_traffic_trace(criticality: u8) -> NGAP_PDU {
    NGAP_PDU::InitiatingMessage(InitiatingMessage {
        procedure_code: ProcedureCode(ID_CELL_TRAFFIC_TRACE),
        criticality: Criticality(criticality),
        value: InitiatingMessageValue::Id_CellTrafficTrace(CellTrafficTrace {
            protocol_i_es: CellTrafficTraceProtocolIEs(Vec::new()),
        }),
    })
}

/// A procedure the AMF does not implement gets ERROR INDICATION if its
/// criticality is reject or ignore-and-notify, and nothing if it is ignore.
#[tokio::test]
async fn unimplemented_procedures_follow_their_criticality() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));

    for (criticality, cause) in [
        (Criticality::REJECT, CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT),
        (
            Criticality::NOTIFY,
            CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
        ),
    ] {
        gnb.send(cell_traffic_trace(criticality)).await;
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
            Some(&Cause::Protocol(CauseProtocol(cause)))
        );
        let diagnostics = find_ie!(error.protocol_i_es, E::Id_CriticalityDiagnostics).unwrap();
        assert_eq!(diagnostics.procedure_code, Some(ProcedureCode(ID_CELL_TRAFFIC_TRACE)));
        assert_eq!(diagnostics.procedure_criticality, Some(Criticality(criticality)));
    }

    gnb.send(cell_traffic_trace(Criticality::IGNORE)).await;
    silence(&mut gnb).await;
}

fn error_indication_pdu(amf_ue_ngap_id: Option<u64>, cause: Cause) -> NGAP_PDU {
    use ErrorIndicationProtocolIEs_EntryValue as V;
    let mut ies = Vec::new();
    if let Some(id) = amf_ue_ngap_id {
        ies.push(ErrorIndicationProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_AMF_UE_NGAP_ID),
            criticality: Criticality(Criticality::IGNORE),
            value: V::Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(id)),
        });
    }
    ies.push(ErrorIndicationProtocolIEs_Entry {
        id: ProtocolIE_ID(ID_CAUSE),
        criticality: Criticality(Criticality::IGNORE),
        value: V::Id_Cause(cause),
    });
    initiating(
        ID_ERROR_INDICATION,
        InitiatingMessageValue::Id_ErrorIndication(ErrorIndication {
            protocol_i_es: ErrorIndicationProtocolIEs(ies),
        }),
    )
}

/// An ERROR INDICATION is never answered, even before NG Setup; one saying
/// the gNB does not know the UE's connection sends the UE to CM-IDLE.
#[tokio::test]
async fn error_indications_from_the_gnb() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    let protocol = Cause::Protocol(CauseProtocol(CauseProtocol::UNSPECIFIED));
    gnb.send(error_indication_pdu(None, protocol.clone())).await;
    silence(&mut gnb).await;

    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;

    // Another cause leaves the UE as it is.
    gnb.send(error_indication_pdu(Some(amf_id), protocol)).await;
    silence(&mut gnb).await;
    assert_eq!(core.amf.ue_count(), 1);

    let unknown = Cause::RadioNetwork(CauseRadioNetwork(CauseRadioNetwork::UNKNOWN_LOCAL_UE_NGAP_ID));
    gnb.send(error_indication_pdu(Some(amf_id), unknown)).await;
    until("the UE in CM-IDLE", || core.amf.ue_count() == 0).await;
    silence(&mut gnb).await;
}

/// From CM-IDLE, a signalling SERVICE REQUEST on a new connection: the
/// INITIAL CONTEXT SETUP REQUEST, answered.
async fn reconnect(
    gnb: &mut Gnb,
    ue: &mut Ue,
    guti: &corus_nas::types::Guti,
    ran_id: u32,
) -> InitialContextSetupRequest {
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
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_InitialContextSetup(ics),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected an initial context setup request")
    };
    use InitialContextSetupRequestProtocolIEs_EntryValue as C;
    let id = find_ie!(ics.protocol_i_es, C::Id_AMF_UE_NGAP_ID).unwrap().0;
    assert_eq!(
        ue.read(&find_ie!(ics.protocol_i_es, C::Id_NAS_PDU).unwrap().0).body,
        GmmBody::ServiceAccept
    );
    gnb.initial_context_setup_response(id, ran_id).await;
    ics
}

async fn to_idle(gnb: &mut Gnb, core: &Core, amf_id: u64, ran_id: u32) {
    gnb.ue_context_release_request(amf_id, ran_id).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, ran_id).await;
    until("the UE in CM-IDLE", || core.amf.ue_count() == 0).await;
}

/// The radio capability the gNB indicates goes to the gNB of the UE's next
/// connection, until the UE says it changed (NG-RAN-RCU in a registration
/// update, TS 24.501 §9.11.3.9A), when the AMF forgets it.
#[tokio::test]
async fn radio_capability_until_the_ue_updates_it() {
    use InitialContextSetupRequestProtocolIEs_EntryValue as C;
    use corus_nas::gmm::RegistrationType;
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let guti = guti(&accept);
    gnb.send(radio_capability_info_indication(amf_id, RAN_ID)).await;
    to_idle(&mut gnb, &core, amf_id, RAN_ID).await;

    let ics = reconnect(&mut gnb, &mut ue, &guti, RAN_ID + 1).await;
    assert_eq!(
        find_ie!(ics.protocol_i_es, C::Id_UERadioCapability),
        Some(&UERadioCapability(vec![1, 2, 3]))
    );
    let id = find_ie!(ics.protocol_i_es, C::Id_AMF_UE_NGAP_ID).unwrap().0;

    // A mobility registration update with NG-RAN-RCU.
    let mut update = GmmMessage::new(GmmBody::RegistrationRequest {
        registration_type: RegistrationType {
            follow_on_request: false,
            kind: RegistrationType::MOBILITY_UPDATING,
        },
        ngksi: Ngksi { mapped: false, ksi: 0 },
        mobile_identity: MobileIdentity::Guti(guti.clone()),
    });
    update.ies.set(iei::UPDATE_TYPE_5GS, vec![0x02]).unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &update);
    gnb.uplink_nas(id, RAN_ID + 1, nas).await;
    let dl = gnb.downlink().await;
    assert!(matches!(ue.read(&dl.nas).body, GmmBody::RegistrationAccept { .. }));
    to_idle(&mut gnb, &core, id, RAN_ID + 1).await;

    let ics = reconnect(&mut gnb, &mut ue, &guti, RAN_ID + 2).await;
    assert_eq!(find_ie!(ics.protocol_i_es, C::Id_UERadioCapability), None);
    assert_eq!(find_ie!(ics.protocol_i_es, C::Id_UERadioCapabilityForPaging), None);
}

/// Paging goes only to the gNBs that serve a TA of the UE's registration
/// area, as their NG Setup and RAN configuration updates said (TS 23.502
/// §4.2.3.3), with that area's TAIs, and with Paging Priority for an ARP
/// level configured for it.
#[tokio::test]
async fn paging_in_the_registration_area() {
    let core = Core::start_with_amf_tweak(Box::new(|c| {
        c.tacs = vec![1, 2];
        c.registration_area = corus_amf::config::RegistrationArea::Current;
        c.paging_priority_arp = 5;
    }))
    .await;
    let mut gnb_a = core.connect_gnb("gnb-a", 1).await;
    assert!(is_ng_setup_response(&gnb_a.ng_setup("001", "01").await));
    let mut gnb_b = core.connect_gnb("gnb-b", 2).await;
    assert!(is_ng_setup_response(&gnb_b.ng_setup("001", "01").await));
    // The second gNB now serves TAC 2 only.
    gnb_b.send(ran_configuration_update("001", "01", 2)).await;
    assert!(matches!(gnb_b.recv().await, NGAP_PDU::SuccessfulOutcome(_)));

    // A UE in TAC 1, whose registration area is that TA alone.
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb_a, &mut ue).await;
    to_idle(&mut gnb_a, &core, amf_id, RAN_ID).await;

    // Downlink for it, at ARP priority level 2.
    let body = serde_json::json!({
        "pduSessionId": 5,
        "arp": { "priorityLevel": 2, "preemptCap": "NOT_PREEMPT", "preemptVuln": "NOT_PREEMPTABLE" },
    });
    let (status, _, _) = corus_sbi::client::SbiClient::new()
        .unwrap()
        .send_raw(
            http::Method::POST,
            &format!(
                "{}/namf-comm/v1/ue-contexts/{SUPI}/n1-n2-messages",
                core.amf.sbi_api_root()
            ),
            Some(("application/json", serde_json::to_vec(&body).unwrap())),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(status, http::StatusCode::ACCEPTED, "attempting to reach the UE");

    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_Paging(paging),
        ..
    }) = gnb_a.recv().await
    else {
        panic!("expected paging through the first gNB")
    };
    use PagingProtocolIEs_EntryValue as P;
    let tais = find_ie!(paging.protocol_i_es, P::Id_TAIListForPaging).unwrap();
    let tacs: Vec<_> = tais.0.iter().map(|t| t.tai.tac.0.clone()).collect();
    assert_eq!(tacs, [vec![0, 0, 1]], "the registration area only");
    assert_eq!(
        find_ie!(paging.protocol_i_es, P::Id_PagingPriority),
        Some(&PagingPriority(PagingPriority::PRIOLEVEL2))
    );
    silence(&mut gnb_b).await;
}
