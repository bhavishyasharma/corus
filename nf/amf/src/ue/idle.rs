//! CM-IDLE and the Service Request (TS 23.502 §4.2.6, §4.2.3.2; TS 24.501
//! §5.6.1).
//!
//! When the gNB releases a registered UE's N2 connection (AN release), the
//! AMF tells the SMF to deactivate each PDU session's user plane and keeps
//! the UE's context: its 5G-GUTI, NAS security context and sessions. The UE
//! comes back with a SERVICE REQUEST in a new INITIAL UE MESSAGE, which the
//! gNB task routes here by its 5G-TMSI. The AMF checks it with the NAS
//! security context, asks the SMF to activate the sessions the UE has data
//! for, and sends SERVICE ACCEPT inside INITIAL CONTEXT SETUP REQUEST with
//! the new K_gNB and the sessions' N2 information.
//!
//! A UE that stays in CM-IDLE past its mobile reachable timer (T3512 plus
//! four minutes, TS 24.501 §5.3.7) without a periodic registration update
//! is implicitly deregistered.

use std::time::Duration;

use corus_nas::NasMessage;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::security::header_type;
use corus_nas::types::SNssai;
use corus_sbi::multipart::Multipart;
use http::Method;
use serde_json::{Value, json};

use super::deregistration::Successor;
use super::{Abort, Deregistration, Reconnect, Step, Ue, UeEvent, gmm_cause};
use crate::ngap::{self, InitialContextSetup, cause};

/// The mobile reachable timer beyond T3512 (TS 24.501 §5.3.7: by default
/// four minutes more).
pub(super) const MOBILE_REACHABLE_MARGIN: Duration = Duration::from_secs(240);

/// Paging (TS 24.501 §5.6.2): attempts, each T3513 apart.
pub(super) const PAGING_ATTEMPTS: u8 = 3;

/// How long a new AMF that was given the UE's context has to say whether it
/// took the UE, once the UDM has said that the UE is registered there: a
/// registration's T3550 with its retransmissions (TS 24.501 §10.2).
const TRANSFER_WAIT: Duration = Duration::from_secs(30);

/// How long the gNB has to answer INITIAL CONTEXT SETUP REQUEST.
const CONTEXT_SETUP_WAIT: Duration = Duration::from_secs(10);

/// Service types (TS 24.501 §9.11.3.50).
const SERVICE_TYPE_SIGNALLING: u8 = 0;
/// Mobile terminated services, emergency services (and fallback), high
/// priority access and elevated signalling (TS 24.501 §9.11.3.50).
const SERVICE_TYPE_MOBILE_TERMINATED: u8 = 2;
const SERVICE_TYPE_ELEVATED_SIGNALLING: u8 = 6;

/// A bitmap of PDU session IDs 0 to 15 (TS 24.501 §9.11.3.44, §9.11.3.57):
/// the first octet has PSI 0 in bit 1 to PSI 7 in bit 8, the second PSI 8
/// to 15.
pub(super) fn psi_bitmap(v: &[u8]) -> Vec<u8> {
    (1u8..16)
        .filter(|psi| {
            let (octet, bit) = (usize::from(psi / 8), psi % 8);
            v.get(octet).is_some_and(|o| o & (1 << bit) != 0)
        })
        .collect()
}

pub(super) fn to_psi_bitmap(psis: impl IntoIterator<Item = u8>) -> Vec<u8> {
    let mut out = vec![0u8; 2];
    for psi in psis.into_iter().filter(|p| *p < 16) {
        out[usize::from(psi / 8)] |= 1 << (psi % 8);
    }
    out
}

/// How a new connection from a UE in CM-IDLE ends.
pub(super) enum Resumed {
    /// The UE is in CM-CONNECTED.
    Connected,
    /// Back in CM-IDLE: the request was rejected, or the connection lost.
    Idle,
    /// Back in CM-IDLE after a registration update: reachable afresh.
    Updated,
    /// The UE's registration was rejected: it is deregistered.
    Deregistered,
}

impl Ue {
    /// Handle the initial NAS message of a new connection: a SERVICE
    /// REQUEST, a REGISTRATION REQUEST for an update ([`super::update`]), or
    /// a DEREGISTRATION REQUEST. `paged`: the AMF is paging the UE.
    pub(super) async fn resume(&mut self, paged: bool) -> Resumed {
        let nas = std::mem::take(&mut self.pending_nas);
        self.identified_by(&nas);
        let outcome = match super::update::cleartext(&nas).map(|m| m.body) {
            Some(GmmBody::RegistrationRequest { .. }) => self.registration_update(&nas, paged).await,
            Some(GmmBody::DeregistrationRequestUeOriginating { .. }) => self.idle_deregistration(&nas).await,
            _ => self.service_request(&nas).await.map(|connected| {
                // In answer to paging: a new 5G-GUTI once connected (TS
                // 33.501 §6.12.3); and one of this AMF's for a UE taken
                // over from another AMF of the set.
                self.new_guti_due = connected && (paged || self.foreign_guti());
                if connected { Resumed::Connected } else { Resumed::Idle }
            }),
        };
        let resumed = match outcome {
            Ok(resumed) => resumed,
            Err(Abort::Gone) => Resumed::Idle,
            Err(Abort::Release(cause)) => {
                let _ = self.release(cause).await;
                Resumed::Idle
            }
        };
        if !matches!(resumed, Resumed::Connected) {
            self.amf.remove_ue(self.amf_ue_ngap_id);
            self.drop_held("the UE is not connected");
        }
        resumed
    }

    /// The sessions the SMFs asked to reach the UE for: those whose N2 setup
    /// information is held (TS 23.502 §4.2.3.3), which the UE's answer sets
    /// up (with those it has uplink data for) by activating them at their
    /// SMFs. That information is taken: the activation renews it.
    pub(super) fn take_requested_sessions(&mut self) -> Vec<u8> {
        let mut psis = Vec::new();
        for transfer in &mut self.held {
            if transfer
                .n2
                .as_ref()
                .is_some_and(|(kind, _)| kind == "PDU_RES_SETUP_REQ")
                && self.sessions.contains_key(&transfer.pdu_session_id)
            {
                transfer.n2 = None;
                psis.push(transfer.pdu_session_id);
            }
        }
        psis
    }

    /// Deliver what was held for the UE, now connected: its N1 messages and
    /// N2 information.
    pub(super) async fn deliver_held(&mut self) -> Step<()> {
        for transfer in std::mem::take(&mut self.held) {
            if transfer.n1.is_some() || transfer.n2.is_some() {
                tracing::info!(supi = ?self.supi, psi = transfer.pdu_session_id, "held N1N2 transfer delivered");
                self.n1n2(transfer).await?;
            }
        }
        Ok(())
    }

    fn drop_held(&mut self, why: &str) {
        for transfer in self.held.drain(..) {
            if transfer.n1.is_some() {
                tracing::warn!(supi = ?self.supi, psi = transfer.pdu_session_id, why, "held N1 message dropped");
            }
        }
    }

    /// UE-initiated deregistration from CM-IDLE (TS 24.501 §5.5.2.2): the
    /// UE's sessions are released and its context removed.
    async fn idle_deregistration(&mut self, nas: &[u8]) -> Step<Resumed> {
        let Some(GmmMessage {
            body: GmmBody::DeregistrationRequestUeOriginating {
                deregistration_type, ..
            },
            ..
        }) = self.uplink(nas)
        else {
            tracing::warn!(supi = ?self.supi, "deregistration request not verified; ignored");
            self.release(cause::normal_release()).await?;
            return Ok(Resumed::Idle);
        };
        match self.deregister(deregistration_type).await {
            Ok(()) => {}
            Err(Abort::Release(cause)) => self.release(cause).await?,
            Err(Abort::Gone) => {}
        }
        Ok(Resumed::Deregistered)
    }

    /// Take on a new N2 connection.
    pub(super) fn connect(&mut self, r: Reconnect) {
        self.amf_ue_ngap_id = r.amf_ue_ngap_id;
        self.ran_ue_ngap_id = r.ran_ue_ngap_id;
        self.gnb = r.gnb;
        // A new N1 connection: secure exchange is established afresh.
        self.secure = false;
        self.status_due = None;
        // The new gNB has no location reporting for the UE, and an earlier
        // report is out of date.
        self.location_reporting = false;
        self.location_asked = false;
        self.reported_location = None;
        if r.tai.is_some() {
            self.tai = r.tai;
            self.located_now();
        }
        self.pending_nas = r.nas;
    }

    /// Wait in CM-IDLE for the UE to come back. `Ok` once it is connected
    /// again; `Abort::Gone` when it is implicitly deregistered or registers
    /// afresh elsewhere.
    pub(super) async fn idle(&mut self) -> Step<()> {
        self.amf.remove_ue(self.amf_ue_ngap_id);
        self.idle_since = Some(chrono::Utc::now());
        // Held for a handover that did not bring the UE back.
        self.undelivered.clear();
        tracing::info!(supi = ?self.supi, sessions = self.sessions.len(), "CM-IDLE");
        // Registered for emergency services: the mobile reachable timer is
        // T3512, and at its expiry the UE is deregistered locally (TS 24.501
        // §5.3.7).
        let margin = if self.emergency {
            Duration::ZERO
        } else {
            MOBILE_REACHABLE_MARGIN
        };
        let reachable = Duration::from_secs(self.amf.config.timers.t3512) + margin;
        // A restored UE has what is left of its timer.
        let left = match self.reachable_until.take() {
            Some(until) => (until - chrono::Utc::now()).to_std().unwrap_or_default(),
            None => reachable,
        };
        let mut deadline = tokio::time::Instant::now() + left;
        self.keep(false, true);
        // While paging: when to page again, and how many more times.
        let mut paging: Option<(tokio::time::Instant, u8)> = None;
        let t3513 = Duration::from_secs(self.amf.config.timers.t3513.max(1));
        // The transfers to report as failed if paging gets no answer.
        let mut unreached: Vec<(String, String)> = Vec::new();
        // The Paging Priority of what the UE is paged for, if any.
        let mut priority: Option<u8> = None;
        loop {
            // For a UE whose context a new AMF was given, that AMF's word
            // on it comes first: it says that the sessions moved.
            let awaited = self
                .transfer_pending
                .filter(|until| *until > tokio::time::Instant::now())
                .filter(|_| matches!(self.deregistration, Some(Deregistration::ToAmf { .. })));
            if awaited.is_none()
                && let Some(deregistration) = self.deregistration.take()
            {
                self.idle_deregistration_by_network(deregistration);
                return Err(Abort::Gone);
            }
            if std::mem::take(&mut self.subscription_stale) {
                // What changes for the UE is sent once it is back.
                self.subscription_changed(false).await?;
                continue;
            }
            let wake = paging.map_or(deadline, |(next, _)| next.min(deadline));
            let wake = awaited.map_or(wake, |until| until.min(wake));
            let event = match self.stashed.take() {
                Some(r) => UeEvent::Reconnect(r),
                None => match tokio::time::timeout_at(wake, self.recv()).await {
                    // Acted on at the top of the loop.
                    Err(_) if awaited.is_some_and(|until| until <= tokio::time::Instant::now()) => continue,
                    Err(_) if tokio::time::Instant::now() < deadline => {
                        paging = match paging {
                            Some((_, left)) if left > 0 => {
                                self.page(priority);
                                Some((tokio::time::Instant::now() + t3513, left - 1))
                            }
                            _ => {
                                tracing::info!(supi = ?self.supi, "no answer to paging");
                                self.not_reached(std::mem::take(&mut unreached));
                                self.drop_held("no answer to paging");
                                self.unreachable();
                                None
                            }
                        };
                        continue;
                    }
                    Err(_) if self.moved_elsewhere_in_set().await => {
                        tracing::info!(supi = ?self.supi, "another AMF of the set took the UE over");
                        self.successor = Some(Successor::SameSet { took_over: true });
                        self.sessions_moved = true;
                        return Err(Abort::Gone);
                    }
                    Err(_) => {
                        tracing::info!(supi = ?self.supi, "mobile reachable timer expired; implicitly deregistered");
                        self.implicitly_deregistered = true;
                        return Err(Abort::Gone);
                    }
                    Ok(None) | Ok(Some(UeEvent::Superseded)) => return Err(Abort::Gone),
                    Ok(Some(event)) => event,
                },
            };
            match event {
                UeEvent::Reconnect(r) => {
                    self.connect(r);
                    unreached.clear();
                    match self.resume(paging.is_some()).await {
                        Resumed::Connected => {
                            self.idle_since = None;
                            return Ok(());
                        }
                        Resumed::Idle => self.keep(false, false),
                        Resumed::Updated => {
                            deadline = tokio::time::Instant::now() + reachable;
                            paging = None;
                            self.keep(false, true);
                            // Back in CM-IDLE with someone still waiting
                            // to reach it: paged again.
                            if !self.waiting.is_empty() {
                                self.page(priority);
                                paging = Some((tokio::time::Instant::now() + t3513, PAGING_ATTEMPTS - 1));
                            }
                        }
                        Resumed::Deregistered => return Err(Abort::Gone),
                    }
                }
                UeEvent::N1N2(mut transfer) => {
                    // Network-triggered service request (TS 23.502
                    // §4.2.3.3): page the UE. Its Service Request then sets
                    // up the user plane of its sessions with the SMF.
                    // With the skip indicator, an N1 SM message (as a
                    // release command) is not sent, and the UE not paged
                    // (TS 23.502 §4.3.4.2 step 3b).
                    if transfer.skip_ind && transfer.n1.is_some() {
                        if let Some(reply) = transfer.reply.take() {
                            let _ = reply.send(super::Reached::NotTransferred);
                        }
                        continue;
                    }
                    if let Some(reply) = transfer.reply.take() {
                        let _ = reply.send(super::Reached::Paging);
                    }
                    unreached.extend(transfer.failure.take());
                    let threshold = self.amf.config.paging_priority_arp;
                    if let Some(level) = transfer.arp.filter(|l| (1..=threshold).contains(l)) {
                        // priolevel1 is 0.
                        let p = level.min(8) - 1;
                        priority = Some(priority.map_or(p, |q| q.min(p)));
                    }
                    // Held until the UE answers (TS 23.502 §4.2.3.3 step
                    // 3a): its N2 setup information names a session to
                    // set up, its N1 message goes to the UE once connected.
                    self.held.push(transfer);
                    if paging.is_none() {
                        self.page(priority);
                        paging = Some((tokio::time::Instant::now() + t3513, PAGING_ATTEMPTS - 1));
                    }
                }
                // UE policy for the UE: page it; it gets the policy once
                // it is back. Or another NF wants to reach it.
                UeEvent::N1Pending | UeEvent::ReachWanted => {
                    if paging.is_none() {
                        self.page(priority);
                        paging = Some((tokio::time::Instant::now() + t3513, PAGING_ATTEMPTS - 1));
                    }
                }
                UeEvent::ContextTransfer { request, reply } => {
                    let context = self.context_for_transfer(&request);
                    self.transfer_pending = context.is_some().then(|| tokio::time::Instant::now() + TRANSFER_WAIT);
                    let _ = reply.send(context);
                }
                UeEvent::TransferStatus { transferred, reply } => {
                    let pending = self.transfer_pending.take().is_some();
                    let _ = reply.send(pending);
                    if pending && transferred {
                        tracing::info!(supi = ?self.supi, "UE context transferred to a new AMF");
                        self.successor = Some(Successor::OtherSet);
                        self.sessions_moved = true;
                        return Err(Abort::Gone);
                    }
                }
                // Acted on at the top of the loop.
                UeEvent::Deregister(_) | UeEvent::SubscriptionChanged | UeEvent::Nssaa { .. } => {}
                // Left over from the released connection.
                other => tracing::debug!(event = ?std::mem::discriminant(&other), "ignored in CM-IDLE"),
            }
        }
    }

    /// Tell the NFs whose N1N2 transfers paging did not deliver
    /// (N1N2MessageTransfer failure notification, TS 29.518):
    /// `UE_NOT_RESPONDING`.
    fn not_reached(&self, transfers: Vec<(String, String)>) {
        for (notify, transfer) in transfers {
            let client = self.amf.client.clone();
            let supi = self.supi.clone();
            tokio::spawn(async move {
                let body = json!({ "cause": "UE_NOT_RESPONDING", "n1n2MsgDataUri": transfer });
                if let Err(e) = client.post::<_, Value>(&notify, &body).await {
                    tracing::warn!(?supi, error = %e, "N1N2 transfer failure notification failed");
                }
            });
        }
    }

    /// Page the UE in its registration area, with `priority` (TS 38.413
    /// Paging Priority) if one is due.
    fn page(&self, priority: Option<u8>) {
        let Some(tmsi) = self.paging_tmsi() else { return };
        let area = self.registration_area();
        let gnbs = self.amf.page(ngap::PagingRequest {
            tmsi,
            radio: self.radio_capability.as_ref(),
            area: &area,
            priority,
            drx: self.drx,
        });
        tracing::info!(supi = ?self.supi, tmsi = format!("{tmsi:08x}"), gnbs, "paging");
    }

    /// Tell the SMF that each session's user plane is down
    /// (Nsmf_PDUSession_UpdateSMContext, upCnxState DEACTIVATED).
    pub(super) async fn deactivate_sessions(&mut self) {
        self.deactivate_sessions_with(None).await;
    }

    /// [`Ue::deactivate_sessions`], with the gNB's cause for the release
    /// (`ngApCause`: group and value), if it gave one.
    pub(super) async fn deactivate_sessions_with(&mut self, ran_cause: Option<(u8, u8)>) {
        for (psi, session) in self.sessions.clone() {
            let url = format!("{}/modify", session.context);
            let mut data = json!({ "upCnxState": "DEACTIVATED" });
            if let Some((group, value)) = ran_cause {
                data["ngApCause"] = json!({ "group": group, "value": value });
            }
            if let Err(e) = self
                .amf
                .client
                .send_multipart::<_, Value>(Method::POST, &url, &data, &[])
                .await
            {
                tracing::warn!(supi = ?self.supi, psi, error = %e, "deactivating the user plane failed");
            }
        }
    }

    /// Ask the SMF to set the session's user plane up again: its N2
    /// information for the gNB (PDU Session Resource Setup Request
    /// Transfer).
    async fn activate_session(&mut self, psi: u8) -> Option<Vec<u8>> {
        let session = self.sessions.get(&psi)?.clone();
        let url = format!("{}/modify", session.context);
        let mut data = json!({ "upCnxState": "ACTIVATING" });
        // Where the UE is now (TS 23.502 §4.2.3.2 step 4).
        self.add_location(&mut data);
        if let Some(presence) = self.ladn_presence(session.dnn.as_deref()) {
            data["presenceInLadn"] = json!(presence);
        }
        let response = match self
            .amf
            .client
            .send_multipart::<_, Value>(Method::POST, &url, &data, &[])
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(supi = ?self.supi, psi, error = %e, "activating the user plane failed");
                return None;
            }
        };
        let Multipart { json, parts } = response.body?;
        if json["n2SmInfoType"] != "PDU_RES_SETUP_REQ" {
            return None;
        }
        let id = json["n2SmInfo"]["contentId"].as_str()?;
        parts.into_iter().find(|p| p.content_id == id).map(|p| p.body)
    }

    /// Handle the initial NAS message of a new connection: a SERVICE REQUEST.
    /// `Ok(true)` once the UE is in CM-CONNECTED; `Ok(false)` if the request
    /// was rejected.
    pub(super) async fn service_request(&mut self, nas: &[u8]) -> Step<bool> {
        // Integrity protected with the current context (TS 24.501 §4.4.4.3);
        // `uplink` checks it and advances the uplink COUNT, which K_gNB
        // follows.
        if !matches!(corus_nas::decode(nas), Ok(NasMessage::Protected(_))) {
            return self.reject_service(gmm_cause::UE_IDENTITY_CANNOT_BE_DERIVED).await;
        }
        let Some(request) = self.uplink(nas) else {
            return self.reject_service(gmm_cause::UE_IDENTITY_CANNOT_BE_DERIVED).await;
        };
        let GmmBody::ServiceRequest { service_type, .. } = request.body else {
            tracing::warn!(supi = ?self.supi, "expected a service request");
            return self.reject_service(gmm_cause::PROTOCOL_ERROR).await;
        };
        // IEs other than the cleartext ones come ciphered in a NAS message
        // container (TS 24.501 §4.4.6).
        let mut ies = request.ies.clone();
        if let Some(container) = request.ies.get(iei::NAS_MESSAGE_CONTAINER) {
            let plain = self.security.as_ref().and_then(|c| c.decipher(container).ok());
            match plain.as_deref().map(GmmMessage::decode) {
                Some(Ok(full)) if matches!(full.body, GmmBody::ServiceRequest { .. }) => ies = full.ies,
                _ => {
                    tracing::warn!(supi = ?self.supi, "service request container not understood");
                    return self.reject_service(gmm_cause::PROTOCOL_ERROR).await;
                }
            }
        }
        tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, supi = ?self.supi, service_type, "service request");
        // Outside its allowed area the UE may only answer paging, or ask
        // for emergency or high priority services (TS 24.501 §5.6.1.5).
        if !(SERVICE_TYPE_MOBILE_TERMINATED..=SERVICE_TYPE_ELEVATED_SIGNALLING).contains(&service_type)
            && self.service_restricted()
        {
            return self.reject_service(gmm_cause::RESTRICTED_SERVICE_AREA).await;
        }
        // Overloaded: so is a request the UE makes of its own accord (TS
        // 24.501 §5.6.1.5, #22 with T3346).
        if !(SERVICE_TYPE_MOBILE_TERMINATED..=SERVICE_TYPE_ELEVATED_SIGNALLING).contains(&service_type)
            && self.amf.overloaded()
        {
            return self.reject_service(gmm_cause::CONGESTION).await;
        }

        self.sync_sessions(ies.get(iei::PDU_SESSION_STATUS)).await;
        // The sessions with uplink data (or all of them, for data service
        // without the UE saying which), and those the SMFs asked to reach
        // the UE for (TS 23.502 §4.2.3.2 step 4): not every session because
        // the UE answers paging.
        let mut wanted: Vec<u8> = match ies.get(iei::UPLINK_DATA_STATUS) {
            Some(status) => psi_bitmap(status),
            None if matches!(service_type, SERVICE_TYPE_SIGNALLING | SERVICE_TYPE_MOBILE_TERMINATED) => Vec::new(),
            None => self.sessions.keys().copied().collect(),
        };
        wanted.extend(self.take_requested_sessions());
        wanted.sort_unstable();
        wanted.dedup();
        wanted.retain(|psi| self.sessions.contains_key(psi));
        let (setup, failed) = self.activate_sessions(wanted).await;
        let nas = self.service_accept(ies.get(iei::UPLINK_DATA_STATUS).is_some(), &failed)?;
        self.context_setup(nas, setup).await?;
        Ok(true)
    }

    /// A SERVICE REQUEST in CM-CONNECTED (TS 24.501 §5.6.1.1), for the user
    /// plane of sessions the UE has uplink data for: their setup goes to
    /// the gNB in PDU SESSION RESOURCE SETUP REQUEST with the SERVICE
    /// ACCEPT (TS 23.502 §4.2.3.2 step 12).
    pub(super) async fn connected_service_request(&mut self, request: GmmMessage) -> Step<()> {
        let GmmBody::ServiceRequest { service_type, .. } = request.body else {
            return Ok(());
        };
        tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, supi = ?self.supi, service_type, "service request in CM-CONNECTED");
        self.sync_sessions(request.ies.get(iei::PDU_SESSION_STATUS)).await;
        let uplink_data = request.ies.get(iei::UPLINK_DATA_STATUS).map(psi_bitmap);
        let wanted: Vec<u8> = uplink_data
            .iter()
            .flatten()
            .copied()
            .filter(|p| self.sessions.contains_key(p))
            .collect();
        let (setup, failed) = self.activate_sessions(wanted).await;
        let nas = self.service_accept(uplink_data.is_some(), &failed)?;
        if setup.is_empty() {
            return self.send_nas(nas).await;
        }
        let sessions = setup
            .into_iter()
            .map(|(pdu_session_id, s_nssai, transfer)| ngap::SessionSetup {
                pdu_session_id,
                s_nssai,
                nas: None,
                transfer,
            })
            .collect();
        let pdu = ngap::pdu_session_resource_setup_request(
            self.amf_ue_ngap_id,
            self.ran_ue_ngap_id,
            sessions,
            Some(nas),
            self.ue_ambr(),
        );
        self.send_ngap(&pdu).await
    }

    /// SERVICE ACCEPT, protected: the UE's PDU sessions and, if it asked
    /// for user plane (`uplink_data`), those that could not be set up.
    fn service_accept(&mut self, uplink_data: bool, failed: &[u8]) -> Step<Vec<u8>> {
        let mut accept = GmmMessage::new(GmmBody::ServiceAccept);
        accept
            .ies
            .set(iei::PDU_SESSION_STATUS, to_psi_bitmap(self.sessions.keys().copied()))
            .expect("defined");
        if uplink_data && !failed.is_empty() {
            accept
                .ies
                .set(
                    iei::PDU_SESSION_REACTIVATION_RESULT,
                    to_psi_bitmap(failed.iter().copied()),
                )
                .expect("defined");
        }
        let accept = accept.encode().expect("encodes");
        self.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &accept)
    }

    /// Release the sessions the UE no longer has: those missing from its
    /// PDU session status (TS 24.501 §5.6.1.4, §5.5.1.3.4).
    pub(super) async fn sync_sessions(&mut self, status: Option<&[u8]>) {
        let Some(status) = status else { return };
        let ue_has = psi_bitmap(status);
        let gone: Vec<u8> = self.sessions.keys().copied().filter(|p| !ue_has.contains(p)).collect();
        for psi in gone {
            if let Some(session) = self.sessions.remove(&psi) {
                tracing::info!(supi = ?self.supi, psi, "session the UE no longer has; released");
                let url = format!("{}/release", session.context);
                if let Err(e) = self.amf.client.post::<_, Value>(&url, &json!({})).await {
                    tracing::warn!(supi = ?self.supi, psi, error = %e, "ReleaseSMContext failed");
                }
            }
        }
    }

    /// Ask the SMF to set these sessions' user plane up: the N2 setup
    /// information of those it could, and the IDs of those it could not.
    pub(super) async fn activate_sessions(&mut self, psis: Vec<u8>) -> (Vec<(u8, SNssai, Vec<u8>)>, Vec<u8>) {
        let mut setup = Vec::new();
        let mut failed = Vec::new();
        for psi in psis {
            match self.activate_session(psi).await {
                Some(transfer) => setup.push((psi, self.sessions[&psi].s_nssai, transfer)),
                None => failed.push(psi),
            }
        }
        (setup, failed)
    }

    /// INITIAL CONTEXT SETUP REQUEST with a NAS message (the accept) and the
    /// sessions' user plane, then wait for the gNB's answer: the UE is in
    /// CM-CONNECTED.
    pub(super) async fn context_setup(&mut self, nas: Vec<u8>, setup: Vec<(u8, SNssai, Vec<u8>)>) -> Step<()> {
        if self.allowed_nssai().is_empty() && setup.is_empty() {
            // Only S-NSSAIs pending NSSAA: no UE context in the gNB until
            // one is allowed ([`super::nssaa`]).
            self.context_due = true;
            self.send_nas(nas).await?;
            tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, supi = ?self.supi, "CM-CONNECTED, no UE context");
            return Ok(());
        }
        let kgnb = self
            .security
            .as_mut()
            .ok_or(Abort::Release(cause::unspecified()))?
            .start_as();
        let allowed = self.allowed_nssai();
        let ue_ambr = self.ue_ambr();
        let pdu = ngap::initial_context_setup_request(
            &self.amf.config,
            InitialContextSetup {
                amf_ue_ngap_id: self.amf_ue_ngap_id,
                ran_ue_ngap_id: self.ran_ue_ngap_id,
                allowed_nssai: &allowed,
                ue_security_capability: self.ue_security_capability.as_ref().expect("registered"),
                kgnb,
                nas,
                sessions: setup,
                ue_ambr,
                rfsp: self.rfsp(),
                radio_capability: self.radio_capability.as_ref(),
                mobility_restrictions: self.mobility_restriction_list(),
            },
        );
        self.send_ngap(&pdu).await?;

        let deadline = tokio::time::Instant::now() + CONTEXT_SETUP_WAIT;
        loop {
            match tokio::time::timeout_at(deadline, self.recv()).await {
                Err(_) => {
                    tracing::warn!(
                        amf_ue_ngap_id = self.amf_ue_ngap_id,
                        "no answer to the initial context setup"
                    );
                    return Err(Abort::Release(cause::unspecified()));
                }
                Ok(None) | Ok(Some(UeEvent::N2Lost(_))) | Ok(Some(UeEvent::Superseded)) => return Err(Abort::Gone),
                Ok(Some(UeEvent::ReleaseRequest(_))) => return Err(Abort::Release(cause::normal_release())),
                Ok(Some(UeEvent::InitialContextSetupFailure)) => {
                    tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, "initial context setup failed");
                    return Err(Abort::Release(cause::unspecified()));
                }
                Ok(Some(UeEvent::InitialContextSetupResponse { setup, failed })) => {
                    tracing::info!(
                        amf_ue_ngap_id = self.amf_ue_ngap_id,
                        supi = ?self.supi,
                        sessions = setup.len(),
                        "CM-CONNECTED"
                    );
                    return self.session_setup_response(setup, failed).await;
                }
                // Delivered once the UE is connected.
                Ok(Some(UeEvent::N1N2(transfer))) => self.held.push(transfer),
                Ok(Some(other)) => {
                    tracing::debug!(event = ?std::mem::discriminant(&other), "ignored during context setup")
                }
            }
        }
    }

    /// SERVICE REJECT, then release the connection; the UE stays in CM-IDLE.
    async fn reject_service(&mut self, cause_value: u8) -> Step<bool> {
        tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, supi = ?self.supi, cause = cause_value, "service rejected");
        let mut reject = GmmMessage::new(GmmBody::ServiceReject { cause: cause_value });
        if cause_value == gmm_cause::CONGESTION {
            reject.ies.set(iei::T3346, self.t3346()).expect("defined");
        }
        let reject = reject.encode().expect("encodes");
        // Without a verified message the reject goes unprotected (TS 24.501
        // §4.4.4.2).
        let reject = if self.secure {
            self.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &reject)?
        } else {
            reject
        };
        self.send_nas(reject).await?;
        self.release(cause::normal_release()).await?;
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psi_bitmaps() {
        assert_eq!(psi_bitmap(&[0b0000_0110, 0b1000_0000]), vec![1, 2, 15]);
        assert_eq!(to_psi_bitmap([1, 2, 15]), vec![0b0000_0110, 0b1000_0000]);
        assert_eq!(psi_bitmap(&[0x01]), Vec::<u8>::new(), "PSI 0 is not a session");
    }
}
