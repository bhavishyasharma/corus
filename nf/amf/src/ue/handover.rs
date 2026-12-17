//! Handover of a UE in CM-CONNECTED, without a change of AMF or UPF.
//!
//! Xn handover (TS 23.502 §4.9.1.2.2): the gNBs move the UE between them,
//! and the target sends PATH SWITCH REQUEST with its tunnel for each PDU
//! session. The AMF has the SMFs switch the downlink to the target
//! (PATH_SWITCH_REQ), takes the UE's N2 connection over to the target, and
//! answers with a fresh {NH, NCC} for the target's next handover (TS 33.501
//! §6.9.2.3.3).
//!
//! N2 handover (TS 23.502 §4.9.1.3): the source gNB sends HANDOVER
//! REQUIRED naming the target. The AMF gets the sessions' setup
//! information from the SMFs (hoState PREPARING), sends HANDOVER REQUEST to
//! the target with a new AMF UE NGAP ID and a fresh {NH, NCC}, gives the
//! target's tunnels to the SMFs (PREPARED) and sends their commands to the
//! source in HANDOVER COMMAND. When the target reports the UE arrived
//! (HANDOVER NOTIFY), the SMFs switch the downlink (COMPLETED) and the
//! source's UE context is released. A failure, a cancel by the source or
//! the timers end the handover with the UE where it was (CANCELLED).
//!
//! A target that another AMF serves: [`super::relocation`].

use std::time::Duration;

use corus_sbi::multipart::{Multipart, NGAP, Part};
use http::Method;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::{Abort, Step, Ue, UeEvent};
use crate::N2Out;
use crate::ngap::{self, cause};

/// How long the target has to answer HANDOVER REQUEST (TNGRELOCprep).
const TNGRELOCPREP: Duration = Duration::from_secs(10);
/// How long the UE has to arrive at the target after HANDOVER COMMAND
/// (TNGRELOCoverall).
const TNGRELOCOVERALL: Duration = Duration::from_secs(10);

/// A PATH SWITCH REQUEST, from the target gNB's association.
#[derive(Debug)]
pub struct PathSwitch {
    pub ran_ue_ngap_id: u32,
    pub gnb: mpsc::Sender<N2Out>,
    pub tai: Option<super::Location>,
    /// The sessions to switch, with their Path Switch Request Transfers.
    pub sessions: Vec<(u8, Vec<u8>)>,
    /// The sessions the target could not set up, with their Path Switch
    /// Request Setup Failed Transfers.
    pub failed: Vec<(u8, Vec<u8>)>,
}

/// A HANDOVER REQUIRED.
#[derive(Debug)]
pub struct Required {
    /// The target's Global RAN Node ID ([`ngap::ran_node_key`]), if it is
    /// an NG-RAN node.
    pub target: Option<Vec<u8>>,
    /// The target as an `NgRanTargetId` (TS 29.518), with the TAI it
    /// selected, for the SMFs.
    pub target_id: Option<serde_json::Value>,
    pub cause: corus_ngap::Cause,
    /// The sessions to hand over, with their Handover Required Transfers.
    pub sessions: Vec<(u8, Vec<u8>)>,
    /// The Source to Target Transparent Container.
    pub container: Vec<u8>,
}

/// A HANDOVER REQUEST ACKNOWLEDGE.
#[derive(Debug)]
pub struct Admitted {
    pub ran_ue_ngap_id: u32,
    /// The sessions the target set up, with their Handover Request
    /// Acknowledge Transfers.
    pub sessions: Vec<(u8, Vec<u8>)>,
    /// The sessions it could not, with their Handover Resource Allocation
    /// Unsuccessful Transfers.
    pub failed: Vec<(u8, Vec<u8>)>,
    /// The Target to Source Transparent Container.
    pub container: Vec<u8>,
}

/// How a handover's preparation or execution ended.
enum Outcome<T> {
    Done(T),
    /// Failed, cancelled or timed out: the UE stays at the source.
    Cancelled,
}

impl Ue {
    /// Xn handover: `Ok(true)` with the UE on the target's connection,
    /// `Ok(false)` if no session could be switched (the target then
    /// releases the UE, which goes to CM-IDLE).
    pub(super) async fn path_switch(&mut self, request: PathSwitch) -> Step<bool> {
        tracing::info!(
            amf_ue_ngap_id = self.amf_ue_ngap_id,
            supi = ?self.supi,
            sessions = request.sessions.len(),
            "path switch request"
        );
        let mut switched = Vec::new();
        let mut failed: Vec<u8> = request.failed.iter().map(|(psi, _)| *psi).collect();
        for (psi, transfer) in request.sessions {
            let mut data = json!({ "toBeSwitched": true });
            // Where the UE is now, as the SMF may change UPFs by it (TS
            // 29.502 SmContextUpdateData).
            if let Some(location) = &request.tai {
                data["ueLocation"] = crate::events::user_location(location);
            }
            if let Some(zone) = &self.amf.config.time_zone {
                data["ueTimeZone"] = json!(zone);
            }
            match self.session_n2(psi, data, "PATH_SWITCH_REQ", transfer).await {
                Some((_, Some(ack))) => switched.push((psi, ack)),
                _ => failed.push(psi),
            }
        }
        // Sessions the target could not take: their SMFs decide (TS 23.502
        // §4.9.1.2.2).
        for (psi, transfer) in request.failed {
            self.session_n2(psi, json!({}), "PATH_SWITCH_SETUP_FAIL", transfer)
                .await;
        }

        let amf_ue_ngap_id = self.amf_ue_ngap_id;
        if switched.is_empty() {
            tracing::warn!(amf_ue_ngap_id, supi = ?self.supi, "no session switched; path switch failed");
            let pdu = ngap::path_switch_request_failure(
                amf_ue_ngap_id,
                request.ran_ue_ngap_id,
                &failed,
                cause::handover_failure_in_target(),
            );
            send_to(&request.gnb, &pdu).await?;
            return Ok(false);
        }

        // The UE's connection is now the target's.
        self.ran_ue_ngap_id = request.ran_ue_ngap_id;
        self.gnb = request.gnb;
        if request.tai.is_some() {
            self.tai = request.tai;
            self.located_now();
        }
        self.location_asked = false;
        self.report_status(true);
        let next_hop = self
            .security
            .as_mut()
            .ok_or(Abort::Release(cause::unspecified()))?
            .next_hop();
        let pdu = ngap::path_switch_request_acknowledge(
            amf_ue_ngap_id,
            self.ran_ue_ngap_id,
            next_hop,
            switched,
            &self.allowed_nssai(),
            self.ue_security_capability.as_ref().expect("registered"),
        );
        self.send_ngap(&pdu).await?;
        tracing::info!(amf_ue_ngap_id, supi = ?self.supi, ncc = next_hop.1, "path switched");
        Ok(true)
    }

    /// N2 handover, from HANDOVER REQUIRED to the release of the source's
    /// UE context. The UE stays CM-CONNECTED, at the target or (if the
    /// handover does not happen) at the source.
    pub(super) async fn handover(&mut self, required: Required) -> Step<()> {
        let (source_id, source_ran) = (self.amf_ue_ngap_id, self.ran_ue_ngap_id);
        tracing::info!(amf_ue_ngap_id = source_id, supi = ?self.supi, "handover required");
        let target = required.target.as_deref().and_then(|t| self.amf.gnb_by_id(t));
        let Some(target) = target else {
            // Another AMF's gNB, if any (ADR 0020 §3).
            return self.handover_to_another_amf(required).await;
        };

        // The sessions' setup information for the target.
        let mut setup = Vec::new();
        for (psi, transfer) in required.sessions {
            let Some(s_nssai) = self.sessions.get(&psi).map(|s| s.s_nssai) else {
                continue;
            };
            let mut data = json!({ "hoState": "PREPARING" });
            if let Some(id) = &required.target_id {
                data["targetId"] = id.clone();
            }
            if let Some((_, Some(n2))) = self.session_n2(psi, data, "HANDOVER_REQUIRED", transfer).await {
                setup.push((psi, s_nssai, n2));
            }
        }
        let prepared: Vec<u8> = setup.iter().map(|(psi, _, _)| *psi).collect();
        if setup.is_empty() {
            tracing::warn!(amf_ue_ngap_id = source_id, "no session to hand over");
            let pdu = ngap::handover_preparation_failure(source_id, source_ran, cause::handover_failure_in_target());
            return self.send_ngap(&pdu).await;
        }

        // Resource allocation at the target, under a new AMF UE NGAP ID.
        let target_id = self.amf.add_ue(self.events_tx.clone());
        let next_hop = self
            .security
            .as_mut()
            .ok_or(Abort::Release(cause::unspecified()))?
            .next_hop();
        let request = ngap::handover_request(
            &self.amf.config,
            ngap::HandoverResources {
                amf_ue_ngap_id: target_id,
                cause: required.cause,
                ue_ambr: self.ue_ambr(),
                ue_security_capability: self.ue_security_capability.as_ref().expect("registered"),
                next_hop,
                sessions: setup,
                allowed_nssai: &self.allowed_nssai(),
                container: required.container,
                mobility_restrictions: self.mobility_restriction_list(),
            },
        );
        send_to(&target, &request).await?;
        let mut admitted = match self.await_admission(source_id, target_id).await? {
            Outcome::Done(admitted) => admitted,
            Outcome::Cancelled => {
                self.cancel_handover(&prepared, target_id, None, &target).await;
                return Ok(());
            }
        };

        // The target's tunnels to the SMFs, and their commands to the source.
        let not_admitted = std::mem::take(&mut admitted.failed);
        let mut commands = Vec::new();
        for (psi, transfer) in admitted.sessions {
            let data = json!({ "hoState": "PREPARED" });
            if let Some((_, Some(command))) = self.session_n2(psi, data, "HANDOVER_REQ_ACK", transfer).await {
                commands.push((psi, command));
            }
        }
        let handed: Vec<u8> = commands.iter().map(|(psi, _)| *psi).collect();
        let command = ngap::handover_command(source_id, source_ran, commands, admitted.container);
        self.send_ngap(&command).await?;

        // Execution: the UE moves to the target.
        let tai = match self.await_arrival(target_id, admitted.ran_ue_ngap_id, &target).await? {
            Outcome::Done(tai) => tai,
            Outcome::Cancelled => {
                self.cancel_handover(&prepared, target_id, Some(admitted.ran_ue_ngap_id), &target)
                    .await;
                return Ok(());
            }
        };
        self.amf_ue_ngap_id = target_id;
        self.ran_ue_ngap_id = admitted.ran_ue_ngap_id;
        let source = std::mem::replace(&mut self.gnb, target);
        if tai.is_some() {
            self.tai = tai;
            self.located_now();
        }
        // The target gNB is asked afresh for location reports.
        self.location_reporting = false;
        self.location_asked = false;
        self.reported_location = None;
        self.report_status(true);
        for psi in &prepared {
            if handed.contains(psi) {
                self.session_state(*psi, json!({ "hoState": "COMPLETED" })).await;
            } else if let Some((_, transfer)) = not_admitted.iter().find(|(p, _)| p == psi) {
                // Not admitted by the target: its SMF decides (TS 23.502
                // §4.9.1.3.2).
                self.session_n2(*psi, json!({}), "HANDOVER_RES_ALLOC_FAIL", transfer.clone())
                    .await;
            } else {
                // Not handed over (its SMF did not prepare it): no user
                // plane at the target.
                self.session_state(*psi, json!({ "hoState": "CANCELLED" })).await;
                self.set_up_state(*psi, "DEACTIVATED").await;
            }
        }
        let release = ngap::ue_context_release_command(source_id, source_ran, cause::successful_handover());
        let _ = send_to(&source, &release).await;
        self.amf.remove_ue(source_id);
        tracing::info!(
            amf_ue_ngap_id = target_id,
            supi = ?self.supi,
            sessions = handed.len(),
            ncc = next_hop.1,
            "handover completed"
        );
        Ok(())
    }

    /// Wait for the target's answer to HANDOVER REQUEST. A failure, a cancel
    /// from the source or TNGRELOCprep expiry ends the preparation; the
    /// source gets HANDOVER PREPARATION FAILURE or CANCEL ACKNOWLEDGE.
    async fn await_admission(&mut self, source_id: u64, target_id: u64) -> Step<Outcome<Admitted>> {
        let source_ran = self.ran_ue_ngap_id;
        let deadline = tokio::time::Instant::now() + TNGRELOCPREP;
        loop {
            let event = match tokio::time::timeout_at(deadline, self.recv()).await {
                Err(_) => {
                    tracing::warn!(amf_ue_ngap_id = source_id, "no answer from the handover target");
                    let pdu =
                        ngap::handover_preparation_failure(source_id, source_ran, cause::handover_failure_in_target());
                    self.send_ngap(&pdu).await?;
                    return Ok(Outcome::Cancelled);
                }
                Ok(None) | Ok(Some(UeEvent::Superseded)) => {
                    self.amf.remove_ue(target_id);
                    return Err(Abort::Gone);
                }
                Ok(Some(event)) => event,
            };
            match event {
                UeEvent::HandoverRequestAcknowledge(admitted) => return Ok(Outcome::Done(admitted)),
                UeEvent::HandoverFailure => {
                    tracing::warn!(amf_ue_ngap_id = source_id, "the target could not take the UE");
                    let pdu =
                        ngap::handover_preparation_failure(source_id, source_ran, cause::handover_failure_in_target());
                    self.send_ngap(&pdu).await?;
                    return Ok(Outcome::Cancelled);
                }
                UeEvent::HandoverCancel => {
                    self.send_ngap(&ngap::handover_cancel_acknowledge(source_id, source_ran))
                        .await?;
                    return Ok(Outcome::Cancelled);
                }
                UeEvent::N2Lost(_) | UeEvent::ReleaseComplete => {
                    self.amf.remove_ue(target_id);
                    return Err(Abort::Gone);
                }
                UeEvent::ReleaseRequest(_) => {
                    self.amf.remove_ue(target_id);
                    return Err(Abort::Release(cause::normal_release()));
                }
                other => {
                    tracing::debug!(event = ?std::mem::discriminant(&other), "ignored during handover preparation")
                }
            }
        }
    }

    /// Wait for HANDOVER NOTIFY from the target, passing the source's PDCP
    /// status on. A cancel from the source or TNGRELOCoverall expiry ends the
    /// handover. Returns the UE's TAI at the target.
    async fn await_arrival(
        &mut self,
        target_id: u64,
        target_ran: u32,
        target: &mpsc::Sender<N2Out>,
    ) -> Step<Outcome<Option<super::Location>>> {
        let deadline = tokio::time::Instant::now() + TNGRELOCOVERALL;
        loop {
            let event = match tokio::time::timeout_at(deadline, self.recv()).await {
                Err(_) => {
                    tracing::warn!(
                        amf_ue_ngap_id = self.amf_ue_ngap_id,
                        "the UE did not arrive at the target"
                    );
                    return Ok(Outcome::Cancelled);
                }
                Ok(None) | Ok(Some(UeEvent::Superseded)) => {
                    self.amf.remove_ue(target_id);
                    return Err(Abort::Gone);
                }
                Ok(Some(event)) => event,
            };
            match event {
                UeEvent::HandoverNotify(tai) => return Ok(Outcome::Done(tai)),
                UeEvent::RanStatus(container) => {
                    let pdu = ngap::downlink_ran_status_transfer(target_id, target_ran, container);
                    let _ = send_to(target, &pdu).await;
                }
                UeEvent::HandoverCancel => {
                    let pdu = ngap::handover_cancel_acknowledge(self.amf_ue_ngap_id, self.ran_ue_ngap_id);
                    self.send_ngap(&pdu).await?;
                    return Ok(Outcome::Cancelled);
                }
                // The source's connection may go once the UE has left it.
                UeEvent::N2Lost(_) | UeEvent::ReleaseRequest(_) | UeEvent::ReleaseComplete => {}
                other => tracing::debug!(event = ?std::mem::discriminant(&other), "ignored during handover execution"),
            }
        }
    }

    /// End a handover that did not happen: the SMFs drop the target's
    /// tunnels, and the target its UE context.
    async fn cancel_handover(
        &mut self,
        prepared: &[u8],
        target_id: u64,
        target_ran: Option<u32>,
        target: &mpsc::Sender<N2Out>,
    ) {
        tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, supi = ?self.supi, "handover cancelled");
        for psi in prepared {
            self.session_state(*psi, json!({ "hoState": "CANCELLED" })).await;
        }
        if let Some(ran) = target_ran {
            let pdu = ngap::ue_context_release_command(target_id, ran, cause::handover_cancelled());
            let _ = send_to(target, &pdu).await;
        }
        self.amf.remove_ue(target_id);
    }

    /// UpdateSMContext with N2 SM information: the SMF's answer and the N2
    /// SM information in it, if it accepted.
    pub(super) async fn session_n2(
        &mut self,
        psi: u8,
        mut data: Value,
        kind: &str,
        n2: Vec<u8>,
    ) -> Option<(Value, Option<Vec<u8>>)> {
        data["n2SmInfo"] = json!({ "contentId": "n2SmInfo" });
        data["n2SmInfoType"] = json!(kind);
        self.smf_update(psi, data, vec![Part::new("n2SmInfo", NGAP, n2)]).await
    }

    /// gNB-initiated modification (TS 23.502 §4.3.3.2): each session's
    /// indication to its SMF, and their answers to the gNB in PDU SESSION
    /// RESOURCE MODIFY CONFIRM.
    pub(super) async fn modify_indication(&mut self, sessions: Vec<(u8, Vec<u8>)>) -> Step<()> {
        let (mut confirmed, mut failed) = (Vec::new(), Vec::new());
        for (psi, transfer) in sessions {
            match self.session_n2(psi, json!({}), "PDU_RES_MOD_IND", transfer).await {
                Some((json, Some(n2))) if json["n2SmInfoType"] == "PDU_RES_MOD_CFM" => confirmed.push((psi, n2)),
                Some((_, Some(n2))) => failed.push((psi, n2)),
                _ => failed.push((psi, ngap::modify_indication_unsuccessful_transfer())),
            }
        }
        let pdu =
            ngap::pdu_session_resource_modify_confirm(self.amf_ue_ngap_id, self.ran_ue_ngap_id, confirmed, failed);
        self.send_ngap(&pdu).await
    }

    /// N2 SM information from the gNB to each session's SMF, as a
    /// notification (TS 38.413 §8.2.4) or a failure to modify.
    pub(super) async fn session_n2_info(&mut self, n2: Vec<(u8, &'static str, Vec<u8>)>) {
        for (psi, kind, transfer) in n2 {
            self.session_n2(psi, json!({}), kind, transfer).await;
        }
    }

    pub(super) async fn session_state(&mut self, psi: u8, data: Value) {
        self.smf_update(psi, data, vec![]).await;
    }

    pub(super) async fn set_up_state(&mut self, psi: u8, state: &str) {
        self.smf_update(psi, json!({ "upCnxState": state }), vec![]).await;
    }

    async fn smf_update(&mut self, psi: u8, data: Value, parts: Vec<Part>) -> Option<(Value, Option<Vec<u8>>)> {
        let session = self.sessions.get(&psi)?.clone();
        let url = format!("{}/modify", session.context);
        let response = match self
            .amf
            .client
            .send_multipart::<_, Value>(Method::POST, &url, &data, &parts)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, psi, error = %e, "UpdateSMContext failed");
                return None;
            }
        };
        let Some(Multipart { json, parts }) = response.body else {
            return Some((Value::Null, None));
        };
        let n2 = json["n2SmInfo"]["contentId"]
            .as_str()
            .and_then(|id| parts.into_iter().find(|p| p.content_id == id))
            .map(|p| p.body);
        Some((json, n2))
    }
}

/// Send a UE-associated NGAP message on an association other than the
/// UE's current one.
pub(super) async fn send_to(gnb: &mpsc::Sender<N2Out>, pdu: &corus_ngap::NGAP_PDU) -> Step<()> {
    let octets = corus_ngap::encode(pdu).map_err(|e| {
        tracing::error!(error = %e, "encoding NGAP failed");
        Abort::Gone
    })?;
    gnb.send(N2Out::ue(octets)).await.map_err(|_| Abort::Gone)
}
