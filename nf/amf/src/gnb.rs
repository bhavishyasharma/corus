//! One task per N2 association: NG Setup (TS 38.413 §8.7.1), RAN
//! Configuration Update (§8.7.2), NG Reset (§8.7.4), and routing UE-associated messages to UE tasks by AMF UE NGAP
//! ID.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

use corus_ngap::*;
use tokio::sync::mpsc;

use crate::ngap::{self, cause, read_plmn, read_tac};
use crate::udsf::Located;
use crate::ue::{Admitted, PathSwitch, Reconnect, Required, Ue, UeEvent};
use crate::{Amf, Association, GnbInfo, N2Out, workers};

pub(crate) async fn run(amf: Arc<Amf>, mut association: Association) {
    let peer = association.peer.clone();
    let mut set_up = false;
    // The UE-associated connections made on this association: AMF UE NGAP
    // ID to RAN UE NGAP ID.
    let mut ues: HashMap<u64, u32> = HashMap::new();
    // PDUs other workers forward from this gNB ([`crate::workers`]).
    let (inject, mut injected) = mpsc::channel::<Vec<u8>>(64);
    let mut members = amf.members();
    // The other workers' N2 addresses this gNB has been told of.
    let mut announced: BTreeSet<IpAddr> = BTreeSet::new();
    tracing::info!(%peer, "N2 association up");

    // A gNB that made NG Setup with another worker connects to this one as
    // that worker told it: it is set up already, and knows the workers.
    if let Some(info) = amf.recorded_gnb(&peer).await {
        tracing::info!(%peer, "N2 association with a gNB set up through another worker");
        set_up = true;
        amf.add_gnb(&peer, info, association.tx.clone(), inject.clone());
        announced = others(&amf);
    }

    loop {
        let (octets, forwarded) = tokio::select! {
            octets = association.rx.recv() => match octets {
                Some(octets) => (octets, false),
                None => break,
            },
            Some(octets) = injected.recv() => (octets, true),
            _ = workers::changed(&mut members) => {
                if set_up {
                    announce(&amf, &association, &mut announced).await;
                }
                continue;
            }
        };
        let link = Link {
            association: &association,
            octets: &octets,
            forwarded,
        };
        let pdu = match corus_ngap::decode(&octets) {
            Ok(pdu) => pdu,
            Err(e) => {
                tracing::warn!(%peer, error = %e, "undecodable NGAP PDU");
                let cause = Cause::Protocol(CauseProtocol(CauseProtocol::TRANSFER_SYNTAX_ERROR));
                send(
                    &association.tx,
                    N2Out::non_ue(&ngap::error_indication(None, None, cause)),
                )
                .await;
                continue;
            }
        };
        match pdu {
            NGAP_PDU::InitiatingMessage(m) => match m.value {
                // Never answered with another, not even before NG Setup.
                InitiatingMessageValue::Id_ErrorIndication(error) => error_indication(&amf, &link, &error).await,
                InitiatingMessageValue::Id_NGSetup(request) => {
                    let response = ng_setup(&amf, &request, &peer);
                    set_up = matches!(response, NGAP_PDU::SuccessfulOutcome(_));
                    if set_up {
                        use NGSetupRequestProtocolIEs_EntryValue as Ie;
                        let ies = &request.protocol_i_es;
                        let info = GnbInfo {
                            key: find_ie!(ies, Ie::Id_GlobalRANNodeID).and_then(ngap::ran_node_key),
                            tacs: find_ie!(ies, Ie::Id_SupportedTAList).map(|l| gnb_tacs(&amf, l)),
                            paging_drx: find_ie!(ies, Ie::Id_DefaultPagingDRX).map(|d| d.0),
                        };
                        amf.add_gnb(&peer, info.clone(), association.tx.clone(), inject.clone());
                        send(&association.tx, N2Out::non_ue(&response)).await;
                        if amf.overloaded() {
                            send(&association.tx, N2Out::non_ue(&amf.overload_start())).await;
                        }
                        // The other workers learn of the gNB before it of them.
                        amf.record_gnb(&peer, &info).await;
                        announced.clear();
                        announce(&amf, &association, &mut announced).await;
                    } else {
                        send(&association.tx, N2Out::non_ue(&response)).await;
                    }
                }
                _ if !set_up => {
                    tracing::warn!(%peer, "message before NG Setup");
                    let pdu = ngap::error_indication(None, None, cause::message_not_compatible());
                    send(&association.tx, N2Out::non_ue(&pdu)).await;
                }
                InitiatingMessageValue::Id_InitialUEMessage(message) => {
                    if let Some((id, ran)) = initial_ue_message(&amf, &link, message).await {
                        ues.insert(id, ran);
                    }
                }
                InitiatingMessageValue::Id_UplinkNASTransport(message) => {
                    use UplinkNASTransportProtocolIEs_EntryValue as Ie;
                    let ies = &message.protocol_i_es;
                    let id = find_ie!(ies, Ie::Id_AMF_UE_NGAP_ID).map(|i| i.0);
                    let nas = find_ie!(ies, Ie::Id_NAS_PDU).map(|n| n.0.clone());
                    if let (Some(id), Some(nas)) = (id, nas) {
                        route(&amf, &link, id, UeEvent::Uplink(nas)).await;
                    }
                }
                InitiatingMessageValue::Id_PathSwitchRequest(message) => {
                    if let Some((id, ran)) = path_switch_request(&amf, &link, message).await {
                        ues.insert(id, ran);
                    }
                }
                InitiatingMessageValue::Id_HandoverPreparation(message) => {
                    use HandoverRequiredProtocolIEs_EntryValue as Ie;
                    let ies = &message.protocol_i_es;
                    if let Some(id) = find_ie!(ies, Ie::Id_AMF_UE_NGAP_ID) {
                        let (target, target_id) = match find_ie!(ies, Ie::Id_TargetID) {
                            Some(TargetID::TargetRANNodeID(t)) => {
                                (ngap::ran_node_key(&t.global_ran_node_id), ngap::target_id(t))
                            }
                            _ => (None, None),
                        };
                        let sessions = find_ie!(ies, Ie::Id_PDUSessionResourceListHORqd)
                            .map(|l| {
                                l.0.iter()
                                    .map(|i| (i.pdu_session_id.0, i.handover_required_transfer.0.clone()))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let required = Required {
                            target,
                            target_id,
                            cause: find_ie!(ies, Ie::Id_Cause).cloned().unwrap_or_else(cause::unspecified),
                            sessions,
                            container: find_ie!(ies, Ie::Id_SourceToTarget_TransparentContainer)
                                .map(|c| c.0.clone())
                                .unwrap_or_default(),
                        };
                        route(&amf, &link, id.0, UeEvent::HandoverRequired(required)).await;
                    }
                }
                // The gNB's notice about sessions' QoS flows, or sessions it
                // released (TS 38.413 §8.2.4): to their SMFs.
                InitiatingMessageValue::Id_PDUSessionResourceNotify(message) => {
                    use PDUSessionResourceNotifyProtocolIEs_EntryValue as Ie;
                    let ies = &message.protocol_i_es;
                    if let Some(id) = find_ie!(ies, Ie::Id_AMF_UE_NGAP_ID) {
                        let mut n2: Vec<(u8, &'static str, Vec<u8>)> = Vec::new();
                        for i in find_ie!(ies, Ie::Id_PDUSessionResourceNotifyList)
                            .map(|l| l.0.as_slice())
                            .unwrap_or_default()
                        {
                            n2.push((
                                i.pdu_session_id.0,
                                "PDU_RES_NTY",
                                i.pdu_session_resource_notify_transfer.0.clone(),
                            ));
                        }
                        for i in find_ie!(ies, Ie::Id_PDUSessionResourceReleasedListNot)
                            .map(|l| l.0.as_slice())
                            .unwrap_or_default()
                        {
                            n2.push((
                                i.pdu_session_id.0,
                                "PDU_RES_NTY_REL",
                                i.pdu_session_resource_notify_released_transfer.0.clone(),
                            ));
                        }
                        route(&amf, &link, id.0, UeEvent::SessionN2(n2)).await;
                    }
                }
                // NRPPa for an LMF (TS 38.413 §8.13).
                InitiatingMessageValue::Id_UplinkUEAssociatedNRPPaTransport(message) => {
                    use UplinkUEAssociatedNRPPaTransportProtocolIEs_EntryValue as Ie;
                    let ies = &message.protocol_i_es;
                    if let (Some(id), Some(routing), Some(pdu)) = (
                        find_ie!(ies, Ie::Id_AMF_UE_NGAP_ID),
                        find_ie!(ies, Ie::Id_RoutingID),
                        find_ie!(ies, Ie::Id_NRPPa_PDU),
                    ) {
                        let event = UeEvent::Nrppa {
                            routing: routing.0.clone(),
                            pdu: pdu.0.clone(),
                        };
                        route(&amf, &link, id.0, event).await;
                    }
                }
                InitiatingMessageValue::Id_UplinkNonUEAssociatedNRPPaTransport(message) => {
                    use UplinkNonUEAssociatedNRPPaTransportProtocolIEs_EntryValue as Ie;
                    let ies = &message.protocol_i_es;
                    if let (Some(routing), Some(pdu)) =
                        (find_ie!(ies, Ie::Id_RoutingID), find_ie!(ies, Ie::Id_NRPPa_PDU))
                    {
                        tokio::spawn(crate::positioning::nrppa_from_gnb(
                            amf.clone(),
                            peer.clone(),
                            routing.0.clone(),
                            pdu.0.clone(),
                        ));
                    }
                }
                // Where the UE is now (TS 38.413 §8.12.2).
                InitiatingMessageValue::Id_LocationReport(message) => {
                    use LocationReportProtocolIEs_EntryValue as Ie;
                    let ies = &message.protocol_i_es;
                    if let Some(id) = find_ie!(ies, Ie::Id_AMF_UE_NGAP_ID)
                        && let Some(location) = find_ie!(ies, Ie::Id_UserLocationInformation).and_then(uli_location)
                    {
                        route(&amf, &link, id.0, UeEvent::Located(location)).await;
                    }
                }
                // Data volumes on a secondary RAT (TS 38.413 §8.17.1): to
                // the sessions' SMFs, for charging (TS 23.502 §4.21).
                InitiatingMessageValue::Id_SecondaryRATDataUsageReport(message) => {
                    use SecondaryRATDataUsageReportProtocolIEs_EntryValue as Ie;
                    let ies = &message.protocol_i_es;
                    if let Some(id) = find_ie!(ies, Ie::Id_AMF_UE_NGAP_ID) {
                        let reports = find_ie!(ies, Ie::Id_PDUSessionResourceSecondaryRATUsageList)
                            .map(|l| {
                                l.0.iter()
                                    .map(|i| (i.pdu_session_id.0, i.secondary_rat_data_usage_report_transfer.0.clone()))
                                    .collect()
                            })
                            .unwrap_or_default();
                        route(&amf, &link, id.0, UeEvent::SecondaryRatUsage(reports)).await;
                    }
                }
                // gNB-initiated modification (TS 38.413 §8.2.5).
                InitiatingMessageValue::Id_PDUSessionResourceModifyIndication(message) => {
                    use PDUSessionResourceModifyIndicationProtocolIEs_EntryValue as Ie;
                    let ies = &message.protocol_i_es;
                    if let Some(id) = find_ie!(ies, Ie::Id_AMF_UE_NGAP_ID) {
                        let sessions = find_ie!(ies, Ie::Id_PDUSessionResourceModifyListModInd)
                            .map(|l| {
                                l.0.iter()
                                    .map(|i| {
                                        (
                                            i.pdu_session_id.0,
                                            i.pdu_session_resource_modify_indication_transfer.0.clone(),
                                        )
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        route(&amf, &link, id.0, UeEvent::ModifyIndication(sessions)).await;
                    }
                }
                InitiatingMessageValue::Id_HandoverNotification(message) => {
                    use HandoverNotifyProtocolIEs_EntryValue as Ie;
                    let ies = &message.protocol_i_es;
                    if let Some(id) = find_ie!(ies, Ie::Id_AMF_UE_NGAP_ID) {
                        let tai = find_ie!(ies, Ie::Id_UserLocationInformation).and_then(uli_location);
                        route(&amf, &link, id.0, UeEvent::HandoverNotify(tai)).await;
                    }
                }
                InitiatingMessageValue::Id_HandoverCancel(message) => {
                    use HandoverCancelProtocolIEs_EntryValue as Ie;
                    if let Some(id) = find_ie!(message.protocol_i_es, Ie::Id_AMF_UE_NGAP_ID) {
                        route(&amf, &link, id.0, UeEvent::HandoverCancel).await;
                    }
                }
                InitiatingMessageValue::Id_UplinkRANStatusTransfer(message) => {
                    use UplinkRANStatusTransferProtocolIEs_EntryValue as Ie;
                    let ies = &message.protocol_i_es;
                    if let (Some(id), Some(container)) = (
                        find_ie!(ies, Ie::Id_AMF_UE_NGAP_ID),
                        find_ie!(ies, Ie::Id_RANStatusTransfer_TransparentContainer),
                    ) {
                        route(&amf, &link, id.0, UeEvent::RanStatus(container.clone())).await;
                    }
                }
                InitiatingMessageValue::Id_RANConfigurationUpdate(update) => {
                    ran_configuration_update(&amf, &link, &update, &inject).await;
                }
                InitiatingMessageValue::Id_UERadioCapabilityInfoIndication(message) => {
                    use UERadioCapabilityInfoIndicationProtocolIEs_EntryValue as Ie;
                    let ies = &message.protocol_i_es;
                    if let (Some(id), Some(capability)) = (
                        find_ie!(ies, Ie::Id_AMF_UE_NGAP_ID),
                        find_ie!(ies, Ie::Id_UERadioCapability),
                    ) {
                        let radio =
                            ngap::RadioCapability::new(capability, find_ie!(ies, Ie::Id_UERadioCapabilityForPaging));
                        route(&amf, &link, id.0, UeEvent::RadioCapability(radio)).await;
                    }
                }
                InitiatingMessageValue::Id_NASNonDeliveryIndication(message) => {
                    use NASNonDeliveryIndicationProtocolIEs_EntryValue as Ie;
                    let ies = &message.protocol_i_es;
                    if let (Some(id), Some(nas)) = (find_ie!(ies, Ie::Id_AMF_UE_NGAP_ID), find_ie!(ies, Ie::Id_NAS_PDU))
                    {
                        let handover = matches!(
                            find_ie!(ies, Ie::Id_Cause),
                            Some(Cause::RadioNetwork(CauseRadioNetwork(
                                CauseRadioNetwork::XN_HANDOVER_TRIGGERED
                                    | CauseRadioNetwork::NG_INTRA_SYSTEM_HANDOVER_TRIGGERED
                                    | CauseRadioNetwork::NG_INTER_SYSTEM_HANDOVER_TRIGGERED
                            )))
                        );
                        let event = UeEvent::NasNotDelivered {
                            nas: nas.0.clone(),
                            handover,
                        };
                        route(&amf, &link, id.0, event).await;
                    }
                }
                InitiatingMessageValue::Id_NGReset(reset) => ng_reset(&amf, &link, &mut ues, reset).await,
                InitiatingMessageValue::Id_UEContextReleaseRequest(message) => {
                    use UEContextReleaseRequestProtocolIEs_EntryValue as Ie;
                    if let Some(id) = find_ie!(message.protocol_i_es, Ie::Id_AMF_UE_NGAP_ID) {
                        let ran_cause = find_ie!(message.protocol_i_es, Ie::Id_Cause).cloned();
                        route(&amf, &link, id.0, UeEvent::ReleaseRequest(ran_cause)).await;
                    }
                }
                _ => {
                    let (code, criticality) = (m.procedure_code.0, m.criticality.0);
                    tracing::info!(%peer, procedure_code = code, criticality, "procedure not implemented");
                    if !link.forwarded
                        && let Some(pdu) = ngap::error_indication_for_procedure(code, criticality)
                    {
                        send(&association.tx, N2Out::non_ue(&pdu)).await;
                    }
                }
            },
            NGAP_PDU::SuccessfulOutcome(m) => match m.value {
                SuccessfulOutcomeValue::Id_InitialContextSetup(response) => {
                    use InitialContextSetupResponseProtocolIEs_EntryValue as Ie;
                    let ies = &response.protocol_i_es;
                    if let Some(id) = find_ie!(ies, Ie::Id_AMF_UE_NGAP_ID) {
                        let setup = find_ie!(ies, Ie::Id_PDUSessionResourceSetupListCxtRes)
                            .map(|l| {
                                l.0.iter()
                                    .map(|i| {
                                        (
                                            i.pdu_session_id.0,
                                            i.pdu_session_resource_setup_response_transfer.0.clone(),
                                        )
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        let failed = find_ie!(ies, Ie::Id_PDUSessionResourceFailedToSetupListCxtRes)
                            .map(|l| {
                                l.0.iter()
                                    .map(|i| {
                                        (
                                            i.pdu_session_id.0,
                                            i.pdu_session_resource_setup_unsuccessful_transfer.0.clone(),
                                        )
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        route(
                            &amf,
                            &link,
                            id.0,
                            UeEvent::InitialContextSetupResponse { setup, failed },
                        )
                        .await;
                    }
                }
                SuccessfulOutcomeValue::Id_PDUSessionResourceSetup(response) => {
                    use PDUSessionResourceSetupResponseProtocolIEs_EntryValue as Ie;
                    let ies = &response.protocol_i_es;
                    if let Some(id) = find_ie!(ies, Ie::Id_AMF_UE_NGAP_ID) {
                        let setup = find_ie!(ies, Ie::Id_PDUSessionResourceSetupListSURes)
                            .map(|l| {
                                l.0.iter()
                                    .map(|i| {
                                        (
                                            i.pdu_session_id.0,
                                            i.pdu_session_resource_setup_response_transfer.0.clone(),
                                        )
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        let failed = find_ie!(ies, Ie::Id_PDUSessionResourceFailedToSetupListSURes)
                            .map(|l| {
                                l.0.iter()
                                    .map(|i| {
                                        (
                                            i.pdu_session_id.0,
                                            i.pdu_session_resource_setup_unsuccessful_transfer.0.clone(),
                                        )
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        route(&amf, &link, id.0, UeEvent::SessionSetupResponse { setup, failed }).await;
                    }
                }
                SuccessfulOutcomeValue::Id_PDUSessionResourceRelease(response) => {
                    use PDUSessionResourceReleaseResponseProtocolIEs_EntryValue as Ie;
                    let ies = &response.protocol_i_es;
                    if let Some(id) = find_ie!(ies, Ie::Id_AMF_UE_NGAP_ID) {
                        let released = find_ie!(ies, Ie::Id_PDUSessionResourceReleasedListRelRes)
                            .map(|l| {
                                l.0.iter()
                                    .map(|i| {
                                        (
                                            i.pdu_session_id.0,
                                            i.pdu_session_resource_release_response_transfer.0.clone(),
                                        )
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        route(&amf, &link, id.0, UeEvent::SessionReleaseResponse(released)).await;
                    }
                }
                SuccessfulOutcomeValue::Id_PDUSessionResourceModify(response) => {
                    use PDUSessionResourceModifyResponseProtocolIEs_EntryValue as Ie;
                    let ies = &response.protocol_i_es;
                    if let Some(id) = find_ie!(ies, Ie::Id_AMF_UE_NGAP_ID) {
                        let modified = find_ie!(ies, Ie::Id_PDUSessionResourceModifyListModRes)
                            .map(|l| {
                                l.0.iter()
                                    .map(|i| {
                                        (
                                            i.pdu_session_id.0,
                                            i.pdu_session_resource_modify_response_transfer.0.clone(),
                                        )
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        route(&amf, &link, id.0, UeEvent::SessionModifyResponse(modified)).await;
                        // Sessions the gNB could not modify, to their SMFs.
                        let failed: Vec<(u8, &'static str, Vec<u8>)> =
                            find_ie!(ies, Ie::Id_PDUSessionResourceFailedToModifyListModRes)
                                .map(|l| {
                                    l.0.iter()
                                        .map(|i| {
                                            (
                                                i.pdu_session_id.0,
                                                "PDU_RES_MOD_FAIL",
                                                i.pdu_session_resource_modify_unsuccessful_transfer.0.clone(),
                                            )
                                        })
                                        .collect()
                                })
                                .unwrap_or_default();
                        if !failed.is_empty() {
                            route(&amf, &link, id.0, UeEvent::SessionN2(failed)).await;
                        }
                    }
                }
                SuccessfulOutcomeValue::Id_HandoverResourceAllocation(ack) => {
                    use HandoverRequestAcknowledgeProtocolIEs_EntryValue as Ie;
                    let ies = &ack.protocol_i_es;
                    if let (Some(id), Some(ran)) = (
                        find_ie!(ies, Ie::Id_AMF_UE_NGAP_ID),
                        find_ie!(ies, Ie::Id_RAN_UE_NGAP_ID),
                    ) {
                        let sessions = find_ie!(ies, Ie::Id_PDUSessionResourceAdmittedList)
                            .map(|l| {
                                l.0.iter()
                                    .map(|i| (i.pdu_session_id.0, i.handover_request_acknowledge_transfer.0.clone()))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let failed = find_ie!(ies, Ie::Id_PDUSessionResourceFailedToSetupListHOAck)
                            .map(|l| {
                                l.0.iter()
                                    .map(|i| {
                                        (
                                            i.pdu_session_id.0,
                                            i.handover_resource_allocation_unsuccessful_transfer.0.clone(),
                                        )
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        let admitted = Admitted {
                            ran_ue_ngap_id: ran.0,
                            sessions,
                            failed,
                            container: find_ie!(ies, Ie::Id_TargetToSource_TransparentContainer)
                                .map(|c| c.0.clone())
                                .unwrap_or_default(),
                        };
                        // The UE's connection at this (target) gNB.
                        ues.insert(id.0, ran.0);
                        route(&amf, &link, id.0, UeEvent::HandoverRequestAcknowledge(admitted)).await;
                    }
                }
                SuccessfulOutcomeValue::Id_UEContextRelease(complete) => {
                    use UEContextReleaseCompleteProtocolIEs_EntryValue as Ie;
                    if let Some(id) = find_ie!(complete.protocol_i_es, Ie::Id_AMF_UE_NGAP_ID) {
                        route(&amf, &link, id.0, UeEvent::ReleaseComplete).await;
                    }
                }
                SuccessfulOutcomeValue::Id_UEContextModification(_) => {
                    tracing::info!(%peer, "UE context modified");
                }
                SuccessfulOutcomeValue::Id_AMFConfigurationUpdate(ack) => {
                    use AMFConfigurationUpdateAcknowledgeProtocolIEs_EntryValue as Ie;
                    let ies = &ack.protocol_i_es;
                    let failed = find_ie!(ies, Ie::Id_AMF_TNLAssociationFailedToSetupList).map_or(0, |l| l.0.len());
                    if failed > 0 {
                        tracing::warn!(%peer, failed, "the gNB set up TNL associations with some workers only");
                    } else {
                        tracing::info!(%peer, "AMF configuration update acknowledged");
                    }
                }
                _ => tracing::debug!(%peer, "successful outcome not handled"),
            },
            NGAP_PDU::UnsuccessfulOutcome(m) => match m.value {
                UnsuccessfulOutcomeValue::Id_InitialContextSetup(failure) => {
                    use InitialContextSetupFailureProtocolIEs_EntryValue as Ie;
                    if let Some(id) = find_ie!(failure.protocol_i_es, Ie::Id_AMF_UE_NGAP_ID) {
                        route(&amf, &link, id.0, UeEvent::InitialContextSetupFailure).await;
                    }
                }
                UnsuccessfulOutcomeValue::Id_HandoverResourceAllocation(failure) => {
                    use HandoverFailureProtocolIEs_EntryValue as Ie;
                    if let Some(id) = find_ie!(failure.protocol_i_es, Ie::Id_AMF_UE_NGAP_ID) {
                        route(&amf, &link, id.0, UeEvent::HandoverFailure).await;
                    }
                }
                UnsuccessfulOutcomeValue::Id_UEContextModification(_) => {
                    tracing::warn!(%peer, "UE context modification failed");
                }
                UnsuccessfulOutcomeValue::Id_AMFConfigurationUpdate(failure) => {
                    use AMFConfigurationUpdateFailureProtocolIEs_EntryValue as Ie;
                    let cause = find_ie!(failure.protocol_i_es, Ie::Id_Cause);
                    tracing::warn!(%peer, ?cause, "the gNB refused the AMF's workers' TNL associations");
                }
                _ => tracing::debug!(%peer, "unsuccessful outcome not handled"),
            },
        }
    }

    tracing::info!(%peer, "N2 association down");
    amf.remove_gnb(&peer);
    for id in ues.into_keys() {
        if let Some(ue) = amf.ue(id) {
            let _ = ue.send(UeEvent::N2Lost(association.tx.clone())).await;
        }
    }
}

/// Accept the gNB if it broadcasts this AMF's PLMN in a TAC this AMF serves.
fn ng_setup(amf: &Amf, request: &NGSetupRequest, peer: &str) -> NGAP_PDU {
    use NGSetupRequestProtocolIEs_EntryValue as Ie;
    let ies = &request.protocol_i_es;
    let name = find_ie!(ies, Ie::Id_RANNodeName)
        .map(|n| n.0.clone())
        .unwrap_or_default();
    let served = find_ie!(ies, Ie::Id_SupportedTAList).is_some_and(|list| serves(amf, list));
    if served {
        tracing::info!(%peer, ran_node_name = %name, "NG Setup accepted");
        ngap::ng_setup_response(&amf.config, &amf.slices)
    } else {
        tracing::warn!(%peer, ran_node_name = %name, "NG Setup rejected: no served PLMN and TAC");
        ngap::ng_setup_failure(cause::unknown_plmn())
    }
}

/// The TACs a Supported TA List has in this AMF's PLMN.
fn gnb_tacs(amf: &Amf, list: &SupportedTAList) -> Vec<u32> {
    let plmn = amf.config.guami.plmn();
    list.0
        .iter()
        .filter(|ta| {
            ta.broadcast_plmn_list
                .0
                .iter()
                .any(|b| read_plmn(&b.plmn_identity).as_ref() == Some(&plmn))
        })
        .filter_map(|ta| read_tac(&ta.tac))
        .collect()
}

/// Whether the gNB broadcasts this AMF's PLMN in a TAC the AMF serves.
fn serves(amf: &Amf, list: &SupportedTAList) -> bool {
    gnb_tacs(amf, list).iter().any(|t| amf.config.tacs.contains(t))
}

/// RAN CONFIGURATION UPDATE (TS 38.413 §8.7.2): a new Supported TA List
/// must still have a TA this AMF serves, as at NG Setup, or the update
/// fails (unknown PLMN or SNPN). The new TA list, Default Paging DRX and
/// Global RAN Node ID are taken. The worker the gNB sends it to answers
/// it, records the gNB anew and passes the update to the other workers,
/// which take it without answering.
async fn ran_configuration_update(
    amf: &Amf,
    link: &Link<'_>,
    update: &RANConfigurationUpdate,
    inject: &workers::Injector,
) {
    use RANConfigurationUpdateProtocolIEs_EntryValue as Ie;
    let association = link.association;
    let ies = &update.protocol_i_es;
    let peer = &association.peer;
    if let Some(list) = find_ie!(ies, Ie::Id_SupportedTAList)
        && !serves(amf, list)
    {
        tracing::warn!(%peer, "RAN configuration update refused: no served PLMN and TAC");
        if !link.forwarded {
            let failure = ngap::ran_configuration_update_failure(cause::unknown_plmn());
            send(&association.tx, N2Out::non_ue(&failure)).await;
        }
        return;
    }
    let mut info = amf.gnb_info(peer).unwrap_or_default();
    if let Some(list) = find_ie!(ies, Ie::Id_SupportedTAList) {
        info.tacs = Some(gnb_tacs(amf, list));
    }
    if let Some(drx) = find_ie!(ies, Ie::Id_DefaultPagingDRX) {
        info.paging_drx = Some(drx.0);
    }
    if let Some(id) = find_ie!(ies, Ie::Id_GlobalRANNodeID).and_then(ngap::ran_node_key) {
        info.key = Some(id);
    }
    amf.add_gnb(peer, info.clone(), association.tx.clone(), inject.clone());
    tracing::info!(%peer, tacs = ?info.tacs, forwarded = link.forwarded, "RAN configuration updated");
    if !link.forwarded {
        amf.record_gnb(peer, &info).await;
        for slot in amf.other_slots() {
            amf.forward_n2(slot, peer, link.octets).await;
        }
        send(
            &association.tx,
            N2Out::non_ue(&ngap::ran_configuration_update_acknowledge()),
        )
        .await;
    }
}

/// A 5G-S-TMSI: the AMF Pointer and 5G-TMSI, and whether its AMF Set is
/// this AMF's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct STmsi {
    in_set: bool,
    pointer: u8,
    tmsi: u32,
}

/// What an initial NAS message from a UE this AMF may know is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Returning {
    /// A SERVICE REQUEST from a UE in CM-IDLE (TS 24.501 §5.6.1).
    Service(STmsi),
    /// A REGISTRATION REQUEST for mobility or periodic updating, or a
    /// DEREGISTRATION REQUEST, with a 5G-GUTI of this AMF's set (TS 24.501
    /// §5.5.1.3, §5.5.2.2).
    Registered(STmsi),
}

/// A bit string's value.
fn bits_value(bits: &bitvec::slice::BitSlice<u8, bitvec::order::Msb0>) -> u64 {
    bits.iter().fold(0u64, |acc, bit| (acc << 1) | u64::from(*bit))
}

/// The 5G-S-TMSI an initial NAS message identifies its UE by, if it comes
/// from a UE that may be registered here: a SERVICE REQUEST (from the
/// INITIAL UE MESSAGE's 5G-S-TMSI, or from the message), or a registration
/// update or deregistration with a 5G-GUTI of this AMF's set, which any AMF
/// of the set may serve (TS 23.501 §5.21.2.1).
fn returning(amf: &Amf, nas: &[u8], s_tmsi: Option<&FiveG_S_TMSI>) -> Option<Returning> {
    use corus_nas::gmm::{GmmBody, GmmMessage, RegistrationType};
    use corus_nas::types::{Guti, MobileIdentity};
    let guami = &amf.config.guami;
    let in_set = |guti: &Guti| {
        (guti.plmn == guami.plmn() && guti.amf_region_id == guami.region_id && guti.amf_set_id == guami.set_id)
            .then_some(STmsi {
                in_set: true,
                pointer: guti.amf_pointer,
                tmsi: guti.tmsi,
            })
    };
    let message = match corus_nas::decode(nas).ok()? {
        corus_nas::NasMessage::Gmm(m) => m,
        corus_nas::NasMessage::Protected(p) if !p.is_ciphered() => GmmMessage::decode(&p.message).ok()?,
        _ => return None,
    };
    match message.body {
        GmmBody::ServiceRequest { s_tmsi: identity, .. } => {
            if let Some(s) = s_tmsi {
                return Some(Returning::Service(STmsi {
                    in_set: bits_value(&s.amf_set_id.0) == u64::from(guami.set_id),
                    pointer: u8::try_from(bits_value(&s.amf_pointer.0)).ok()?,
                    tmsi: u32::from_be_bytes(s.five_g_tmsi.0.clone().try_into().ok()?),
                }));
            }
            match identity {
                MobileIdentity::STmsi(s) => Some(Returning::Service(STmsi {
                    in_set: s.amf_set_id == guami.set_id,
                    pointer: s.amf_pointer,
                    tmsi: s.tmsi,
                })),
                _ => None,
            }
        }
        GmmBody::RegistrationRequest {
            registration_type,
            mobile_identity: MobileIdentity::Guti(guti),
            ..
        } if matches!(
            registration_type.kind,
            RegistrationType::MOBILITY_UPDATING | RegistrationType::PERIODIC_UPDATING
        ) =>
        {
            in_set(&guti).map(Returning::Registered)
        }
        GmmBody::DeregistrationRequestUeOriginating {
            mobile_identity: MobileIdentity::Guti(guti),
            ..
        } => in_set(&guti).map(Returning::Registered),
        _ => None,
    }
}

/// The UE with a 5G-S-TMSI: one of this AMF's, or one another AMF of the
/// set assigned, which this AMF takes over.
async fn locate(amf: &Arc<Amf>, s: STmsi, here_only: bool) -> Located {
    if !s.in_set {
        Located::Nowhere
    } else if s.pointer == amf.config.guami.pointer {
        amf.ue_by_tmsi_or_kept(s.tmsi, here_only).await
    } else {
        amf.ue_from_set(s.pointer, s.tmsi, here_only).await
    }
}

/// Start a UE task for an INITIAL UE MESSAGE, or hand a SERVICE REQUEST,
/// registration update or deregistration to the task of the UE it comes
/// from: this worker's, or one restored from the UE's context in the UDSF.
/// Returns the AMF UE NGAP ID and the RAN UE NGAP ID.
async fn initial_ue_message(amf: &Arc<Amf>, link: &Link<'_>, message: InitialUEMessage) -> Option<(u64, u32)> {
    use InitialUEMessageProtocolIEs_EntryValue as Ie;
    let association = link.association;
    let ies = &message.protocol_i_es;
    let ran_ue_ngap_id = find_ie!(ies, Ie::Id_RAN_UE_NGAP_ID)?.0;
    let nas = find_ie!(ies, Ie::Id_NAS_PDU)?.0.clone();
    let tai = find_ie!(ies, Ie::Id_UserLocationInformation).and_then(uli_location);
    let returning = returning(amf, &nas, find_ie!(ies, Ie::Id_FiveG_S_TMSI));
    let known = match returning {
        Some(Returning::Service(s) | Returning::Registered(s)) => match locate(amf, s, link.forwarded).await {
            Located::Here(e) => Some((s.tmsi, e)),
            Located::Elsewhere(slot) => {
                if amf.forward_n2(slot, &association.peer, link.octets).await {
                    return None;
                }
                locate(amf, s, true).await.here().map(|e| (s.tmsi, e))
            }
            Located::Nowhere => None,
        },
        None => None,
    };
    if let (Some(Returning::Service(STmsi { tmsi, .. })), None) = (returning, &known) {
        // Not a UE this AMF knows: it registers again (TS 24.501 §5.6.1.5,
        // cause #9).
        tracing::info!(peer = %association.peer, tmsi = format!("{tmsi:08x}"), "service request from an unknown UE");
        reject_service(amf, association, ran_ue_ngap_id);
        return None;
    }
    // Otherwise a UE this AMF has no context for: a registration update is
    // handled as a new registration, which asks for its identity.
    if let Some((tmsi, events)) = known {
        let id = amf.add_ue(events.clone());
        tracing::debug!(peer = %association.peer, amf_ue_ngap_id = id, ran_ue_ngap_id, tmsi = format!("{tmsi:08x}"), "returning UE");
        let reconnect = Reconnect {
            amf_ue_ngap_id: id,
            ran_ue_ngap_id,
            gnb: association.tx.clone(),
            nas,
            tai,
        };
        if events.try_send(UeEvent::Reconnect(reconnect)).is_err() {
            amf.remove_ue(id);
            return None;
        }
        return Some((id, ran_ue_ngap_id));
    }
    let (events_tx, events_rx) = mpsc::channel(16);
    let id = amf.add_ue(events_tx.clone());
    tracing::debug!(peer = %association.peer, amf_ue_ngap_id = id, ran_ue_ngap_id, "initial UE message");
    let ue = Ue::new(
        amf.clone(),
        id,
        ran_ue_ngap_id,
        association.tx.clone(),
        (events_tx.clone(), events_rx),
        tai,
    );
    tokio::spawn(ue.run(nas));
    Some((id, ran_ue_ngap_id))
}

/// The TAI and cell of an NR user location.
fn uli_location(uli: &UserLocationInformation) -> Option<crate::ue::Location> {
    match uli {
        UserLocationInformation::UserLocationInformationNR(nr) => {
            let cell = nr
                .nr_cgi
                .nr_cell_identity
                .0
                .iter()
                .fold(0u64, |acc, bit| (acc << 1) | u64::from(*bit));
            Some(crate::ue::Location {
                tai: (read_plmn(&nr.tai.plmn_identity)?, read_tac(&nr.tai.tac)?),
                ncgi: (read_plmn(&nr.nr_cgi.plmn_identity)?, cell),
            })
        }
        _ => None,
    }
}

/// Hand a PATH SWITCH REQUEST to the UE it names (by its AMF UE NGAP ID at
/// the source), which takes this association as its own. A UE this AMF does
/// not know gets PATH SWITCH REQUEST FAILURE. Returns the AMF UE NGAP ID.
async fn path_switch_request(amf: &Arc<Amf>, link: &Link<'_>, message: PathSwitchRequest) -> Option<(u64, u32)> {
    use PathSwitchRequestProtocolIEs_EntryValue as Ie;
    let association = link.association;
    let ies = &message.protocol_i_es;
    let ran_ue_ngap_id = find_ie!(ies, Ie::Id_RAN_UE_NGAP_ID)?.0;
    let id = find_ie!(ies, Ie::Id_SourceAMF_UE_NGAP_ID)?.0;
    let sessions: Vec<(u8, Vec<u8>)> = find_ie!(ies, Ie::Id_PDUSessionResourceToBeSwitchedDLList)
        .map(|l| {
            l.0.iter()
                .map(|i| (i.pdu_session_id.0, i.path_switch_request_transfer.0.clone()))
                .collect()
        })
        .unwrap_or_default();
    let Some(ue) = amf.ue(id) else {
        if forward(amf, link, id).await {
            return None;
        }
        tracing::info!(peer = %association.peer, amf_ue_ngap_id = id, "path switch for an unknown UE");
        let psis: Vec<u8> = sessions.iter().map(|(p, _)| *p).collect();
        let pdu = ngap::path_switch_request_failure(id, ran_ue_ngap_id, &psis, cause::unknown_local_ue_ngap_id());
        send(&association.tx, corus_ngap::encode(&pdu).ok().map(N2Out::ue)).await;
        return None;
    };
    let failed = find_ie!(ies, Ie::Id_PDUSessionResourceFailedToSetupListPSReq)
        .map(|l| {
            l.0.iter()
                .map(|i| {
                    (
                        i.pdu_session_id.0,
                        i.path_switch_request_setup_failed_transfer.0.clone(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let request = PathSwitch {
        ran_ue_ngap_id,
        gnb: association.tx.clone(),
        tai: find_ie!(ies, Ie::Id_UserLocationInformation).and_then(uli_location),
        sessions,
        failed,
    };
    ue.send(UeEvent::PathSwitch(request)).await.ok()?;
    Some((id, ran_ue_ngap_id))
}

/// ERROR INDICATION from the gNB (TS 38.413 §8.7.5): logged. One that
/// says the gNB does not know the UE's connection (unknown local or
/// inconsistent remote UE NGAP ID) ends it at the AMF too: the UE goes to
/// CM-IDLE, as when its connection is lost. It is never answered.
async fn error_indication(amf: &Amf, link: &Link<'_>, error: &ErrorIndication) {
    use ErrorIndicationProtocolIEs_EntryValue as Ie;
    let ies = &error.protocol_i_es;
    let id = find_ie!(ies, Ie::Id_AMF_UE_NGAP_ID).map(|i| i.0);
    let cause = find_ie!(ies, Ie::Id_Cause);
    tracing::warn!(peer = %link.association.peer, amf_ue_ngap_id = ?id, ?cause, "error indication from the gNB");
    let unknown = matches!(
        cause,
        Some(Cause::RadioNetwork(CauseRadioNetwork(
            CauseRadioNetwork::UNKNOWN_LOCAL_UE_NGAP_ID | CauseRadioNetwork::INCONSISTENT_REMOTE_UE_NGAP_ID
        )))
    );
    let Some(id) = id.filter(|_| unknown) else {
        return;
    };
    match amf.ue(id) {
        Some(ue) => {
            let _ = ue.send(UeEvent::N2Lost(link.association.tx.clone())).await;
        }
        None => {
            forward(amf, link, id).await;
        }
    }
}

/// NG RESET from the gNB (TS 38.413 §8.7.4.2.2): the UE-associated logical
/// NG-connections it names, or all of its, are gone. Each UE goes to
/// CM-IDLE as when its connection is lost (its sessions' user plane
/// deactivated), and the gNB gets NG RESET ACKNOWLEDGE, with the list it
/// gave for a partial reset.
///
/// The gNB has an association with each of the AMF's workers, and resets
/// the whole NG interface on one of them: the worker it comes to passes it
/// to the others, which reset the connections they serve without
/// answering.
async fn ng_reset(amf: &Amf, link: &Link<'_>, ues: &mut HashMap<u64, u32>, reset: NGReset) {
    use NGResetProtocolIEs_EntryValue as Ie;
    let association = link.association;
    let Some(kind) = find_ie!(reset.protocol_i_es, Ie::Id_ResetType) else {
        tracing::warn!(peer = %association.peer, "NG RESET without a Reset Type");
        if !link.forwarded {
            let cause = Cause::Protocol(CauseProtocol(CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT));
            send(
                &association.tx,
                N2Out::non_ue(&ngap::error_indication(None, None, cause)),
            )
            .await;
        }
        return;
    };
    if !link.forwarded {
        for slot in amf.other_slots() {
            amf.forward_n2(slot, &association.peer, link.octets).await;
        }
    }
    let (gone, partial): (Vec<u64>, _) = match kind {
        ResetType::NG_Interface(_) => (ues.keys().copied().collect(), None),
        ResetType::PartOfNG_Interface(list) => {
            let gone = list
                .0
                .iter()
                .filter_map(|item| match (&item.amf_ue_ngap_id, &item.ran_ue_ngap_id) {
                    (Some(id), _) => Some(id.0),
                    (None, Some(ran)) => ues.iter().find(|(_, r)| **r == ran.0).map(|(id, _)| *id),
                    (None, None) => None,
                })
                .collect();
            (gone, Some(list.clone()))
        }
        ResetType::Choice_Extensions(_) => (Vec::new(), None),
    };
    tracing::info!(
        peer = %association.peer,
        whole = partial.is_none(),
        connections = gone.len(),
        forwarded = link.forwarded,
        "NG reset"
    );
    for id in gone {
        ues.remove(&id);
        if let Some(ue) = amf.ue(id) {
            let _ = ue.send(UeEvent::N2Lost(association.tx.clone())).await;
        }
    }
    if !link.forwarded {
        send(&association.tx, N2Out::non_ue(&ngap::ng_reset_acknowledge(partial))).await;
    }
}

/// SERVICE REJECT with #9 (UE identity cannot be derived by the network),
/// unprotected, and release.
fn reject_service(amf: &Amf, association: &Association, ran_ue_ngap_id: u32) {
    use corus_nas::gmm::{GmmBody, GmmMessage};
    let id = amf.next_id();
    let reject = GmmMessage::new(GmmBody::ServiceReject { cause: 9 })
        .encode()
        .expect("encodes");
    let tx = association.tx.clone();
    let ue_associated = |pdu: NGAP_PDU| corus_ngap::encode(&pdu).ok().map(N2Out::ue);
    let reject = ue_associated(ngap::downlink_nas_transport(id, ran_ue_ngap_id, reject));
    let release = ue_associated(ngap::ue_context_release_command(
        id,
        ran_ue_ngap_id,
        cause::normal_release(),
    ));
    tokio::spawn(async move {
        send(&tx, reject).await;
        send(&tx, release).await;
    });
}

/// A PDU as an association's task handles it.
struct Link<'a> {
    association: &'a Association,
    octets: &'a [u8],
    /// Another worker forwarded it: it is not forwarded again.
    forwarded: bool,
}

/// Forward the PDU to the worker that serves the UE with this AMF UE NGAP
/// ID, if another; whether it was.
async fn forward(amf: &Amf, link: &Link<'_>, amf_ue_ngap_id: u64) -> bool {
    if link.forwarded {
        return false;
    }
    match amf.serves_id_elsewhere(amf_ue_ngap_id) {
        Some(slot) => amf.forward_n2(slot, &link.association.peer, link.octets).await,
        None => false,
    }
}

/// The other workers' N2 addresses.
fn others(amf: &Amf) -> BTreeSet<IpAddr> {
    amf.members()
        .map(|m| Amf::other_n2s(&m.borrow(), amf.slot()))
        .unwrap_or_default()
}

/// Tell the gNB of the workers that came and went since it was last told
/// (AMF CONFIGURATION UPDATE, TS 38.413 §8.7.3).
async fn announce(amf: &Amf, association: &Association, announced: &mut BTreeSet<IpAddr>) {
    let now = others(amf);
    let add: Vec<IpAddr> = now.difference(announced).copied().collect();
    let remove: Vec<IpAddr> = announced.difference(&now).copied().collect();
    if add.is_empty() && remove.is_empty() {
        return;
    }
    tracing::info!(peer = %association.peer, ?add, ?remove, "telling the gNB of the AMF's workers");
    send(
        &association.tx,
        N2Out::non_ue(&ngap::amf_configuration_update(&add, &remove)),
    )
    .await;
    *announced = now;
}

async fn route(amf: &Amf, link: &Link<'_>, amf_ue_ngap_id: u64, event: UeEvent) {
    let association = link.association;
    match amf.ue(amf_ue_ngap_id) {
        Some(ue) => {
            let _ = ue.send(event).await;
        }
        None if forward(amf, link, amf_ue_ngap_id).await => {}
        None => {
            tracing::debug!(amf_ue_ngap_id, "message for an unknown UE");
            if !matches!(event, UeEvent::ReleaseComplete) {
                let pdu = ngap::error_indication(Some(amf_ue_ngap_id), None, cause::unknown_local_ue_ngap_id());
                send(&association.tx, N2Out::non_ue(&pdu)).await;
            }
        }
    }
}

async fn send(tx: &mpsc::Sender<N2Out>, out: Option<N2Out>) {
    if let Some(out) = out {
        let _ = tx.send(out).await;
    }
}
