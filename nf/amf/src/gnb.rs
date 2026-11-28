//! One task per N2 association: NG Setup (TS 38.413 §8.7.1), and routing
//! UE-associated messages to UE tasks by AMF UE NGAP ID.

use std::sync::Arc;

use corus_ngap::*;
use tokio::sync::mpsc;

use crate::ngap::{self, cause, read_plmn, read_tac};
use crate::ue::{Reconnect, Ue, UeEvent};
use crate::{Amf, Association, N2Out};

pub(crate) async fn run(amf: Arc<Amf>, mut association: Association) {
    let peer = association.peer.clone();
    let mut set_up = false;
    let mut ues: Vec<u64> = Vec::new();
    tracing::info!(%peer, "N2 association up");

    while let Some(octets) = association.rx.recv().await {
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
                InitiatingMessageValue::Id_NGSetup(request) => {
                    let response = ng_setup(&amf, &request, &peer);
                    set_up = matches!(response, NGAP_PDU::SuccessfulOutcome(_));
                    if set_up {
                        amf.add_gnb(&peer, association.tx.clone());
                    }
                    send(&association.tx, N2Out::non_ue(&response)).await;
                }
                _ if !set_up => {
                    tracing::warn!(%peer, "message before NG Setup");
                    let pdu = ngap::error_indication(None, None, cause::message_not_compatible());
                    send(&association.tx, N2Out::non_ue(&pdu)).await;
                }
                InitiatingMessageValue::Id_InitialUEMessage(message) => {
                    if let Some(id) = initial_ue_message(&amf, &association, message) {
                        ues.push(id);
                    }
                }
                InitiatingMessageValue::Id_UplinkNASTransport(message) => {
                    use UplinkNASTransportProtocolIEs_EntryValue as Ie;
                    let ies = &message.protocol_i_es;
                    let id = find_ie!(ies, Ie::Id_AMF_UE_NGAP_ID).map(|i| i.0);
                    let nas = find_ie!(ies, Ie::Id_NAS_PDU).map(|n| n.0.clone());
                    if let (Some(id), Some(nas)) = (id, nas) {
                        route(&amf, &association, id, UeEvent::Uplink(nas)).await;
                    }
                }
                InitiatingMessageValue::Id_UEContextReleaseRequest(message) => {
                    use UEContextReleaseRequestProtocolIEs_EntryValue as Ie;
                    if let Some(id) = find_ie!(message.protocol_i_es, Ie::Id_AMF_UE_NGAP_ID) {
                        route(&amf, &association, id.0, UeEvent::ReleaseRequest).await;
                    }
                }
                other => {
                    tracing::debug!(%peer, procedure = ?std::mem::discriminant(&other), "initiating message not handled")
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
                            &association,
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
                        route(
                            &amf,
                            &association,
                            id.0,
                            UeEvent::SessionSetupResponse { setup, failed },
                        )
                        .await;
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
                        route(&amf, &association, id.0, UeEvent::SessionReleaseResponse(released)).await;
                    }
                }
                SuccessfulOutcomeValue::Id_UEContextRelease(complete) => {
                    use UEContextReleaseCompleteProtocolIEs_EntryValue as Ie;
                    if let Some(id) = find_ie!(complete.protocol_i_es, Ie::Id_AMF_UE_NGAP_ID) {
                        route(&amf, &association, id.0, UeEvent::ReleaseComplete).await;
                    }
                }
                _ => tracing::debug!(%peer, "successful outcome not handled"),
            },
            NGAP_PDU::UnsuccessfulOutcome(m) => match m.value {
                UnsuccessfulOutcomeValue::Id_InitialContextSetup(failure) => {
                    use InitialContextSetupFailureProtocolIEs_EntryValue as Ie;
                    if let Some(id) = find_ie!(failure.protocol_i_es, Ie::Id_AMF_UE_NGAP_ID) {
                        route(&amf, &association, id.0, UeEvent::InitialContextSetupFailure).await;
                    }
                }
                _ => tracing::debug!(%peer, "unsuccessful outcome not handled"),
            },
        }
    }

    tracing::info!(%peer, "N2 association down");
    amf.remove_gnb(&peer);
    for id in ues {
        if let Some(ue) = amf.ue(id) {
            let _ = ue.send(UeEvent::N2Lost).await;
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
    let plmn = amf.config.guami.plmn();
    let served = find_ie!(ies, Ie::Id_SupportedTAList).is_some_and(|list| {
        list.0.iter().any(|ta| {
            read_tac(&ta.tac).is_some_and(|t| amf.config.tacs.contains(&t))
                && ta
                    .broadcast_plmn_list
                    .0
                    .iter()
                    .any(|b| read_plmn(&b.plmn_identity).as_ref() == Some(&plmn))
        })
    });
    if served {
        tracing::info!(%peer, ran_node_name = %name, "NG Setup accepted");
        ngap::ng_setup_response(&amf.config, &amf.slices)
    } else {
        tracing::warn!(%peer, ran_node_name = %name, "NG Setup rejected: no served PLMN and TAC");
        ngap::ng_setup_failure(cause::unknown_plmn())
    }
}

/// What an initial NAS message from a UE this AMF may know is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Returning {
    /// A SERVICE REQUEST from a UE in CM-IDLE (TS 24.501 §5.6.1).
    Service(u32),
    /// A REGISTRATION REQUEST for mobility or periodic updating, or a
    /// DEREGISTRATION REQUEST, with one of this AMF's 5G-GUTIs (TS 24.501
    /// §5.5.1.3, §5.5.2.2).
    Registered(u32),
}

/// The 5G-TMSI an initial NAS message identifies its UE by, if it comes
/// from a UE that may be registered here: a SERVICE REQUEST (its 5G-TMSI
/// from the INITIAL UE MESSAGE's 5G-S-TMSI, or from the message), or a
/// registration update or deregistration with a 5G-GUTI of this AMF's
/// GUAMI.
fn returning(amf: &Amf, nas: &[u8], s_tmsi: Option<&FiveG_S_TMSI>) -> Option<Returning> {
    use corus_nas::gmm::{GmmBody, GmmMessage, RegistrationType};
    use corus_nas::types::{Guti, MobileIdentity};
    let guami = &amf.config.guami;
    let ours = |guti: &Guti| {
        guti.plmn == guami.plmn()
            && guti.amf_region_id == guami.region_id
            && guti.amf_set_id == guami.set_id
            && guti.amf_pointer == guami.pointer
    };
    let message = match corus_nas::decode(nas).ok()? {
        corus_nas::NasMessage::Gmm(m) => m,
        corus_nas::NasMessage::Protected(p) if !p.is_ciphered() => GmmMessage::decode(&p.message).ok()?,
        _ => return None,
    };
    match message.body {
        GmmBody::ServiceRequest { s_tmsi: identity, .. } => {
            if let Some(s) = s_tmsi {
                return Some(Returning::Service(u32::from_be_bytes(
                    s.five_g_tmsi.0.clone().try_into().ok()?,
                )));
            }
            match identity {
                MobileIdentity::STmsi(s) => Some(Returning::Service(s.tmsi)),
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
            ours(&guti).then_some(Returning::Registered(guti.tmsi))
        }
        GmmBody::DeregistrationRequestUeOriginating {
            mobile_identity: MobileIdentity::Guti(guti),
            ..
        } => ours(&guti).then_some(Returning::Registered(guti.tmsi)),
        _ => None,
    }
}

/// Start a UE task for an INITIAL UE MESSAGE, or hand a SERVICE REQUEST,
/// registration update or deregistration to the task of the UE it comes
/// from. Returns the AMF UE NGAP ID.
fn initial_ue_message(amf: &Arc<Amf>, association: &Association, message: InitialUEMessage) -> Option<u64> {
    use InitialUEMessageProtocolIEs_EntryValue as Ie;
    let ies = &message.protocol_i_es;
    let ran_ue_ngap_id = find_ie!(ies, Ie::Id_RAN_UE_NGAP_ID)?.0;
    let nas = find_ie!(ies, Ie::Id_NAS_PDU)?.0.clone();
    let tai = find_ie!(ies, Ie::Id_UserLocationInformation).and_then(|uli| match uli {
        UserLocationInformation::UserLocationInformationNR(nr) => {
            Some((read_plmn(&nr.tai.plmn_identity)?, read_tac(&nr.tai.tac)?))
        }
        _ => None,
    });
    let returning = returning(amf, &nas, find_ie!(ies, Ie::Id_FiveG_S_TMSI));
    let known = match returning {
        Some(Returning::Service(tmsi) | Returning::Registered(tmsi)) => amf.ue_by_tmsi(tmsi).map(|e| (tmsi, e)),
        None => None,
    };
    if let (Some(Returning::Service(tmsi)), None) = (returning, &known) {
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
        return Some(id);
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
    Some(id)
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

async fn route(amf: &Amf, association: &Association, amf_ue_ngap_id: u64, event: UeEvent) {
    match amf.ue(amf_ue_ngap_id) {
        Some(ue) => {
            let _ = ue.send(event).await;
        }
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
