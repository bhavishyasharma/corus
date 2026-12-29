//! N2 handover to a gNB that another AMF serves (TS 23.502 §4.9.1.3.2,
//! §4.9.1.3.3; ADR 0022 §3).
//!
//! **The source AMF.** HANDOVER REQUIRED names a target this AMF does not
//! serve: the AMF finds an AMF serving the target's TAI through the NRF
//! and hands it the UE (Namf_Communication CreateUEContext, TS 29.518
//! §5.2.2.2.3): the UE's context, the target, the Source to Target
//! Transparent Container and each session's Handover Required Transfer.
//! The target AMF's answer carries the Target to Source container and
//! each admitted session's Handover Command Transfer, which go to the
//! source gNB in HANDOVER COMMAND. When the target AMF notifies that the
//! UE arrived (N2InfoNotify `HANDOVER_COMPLETED`, at `n2NotifyUri`), the
//! source gNB's UE context is released and the UE dropped here as after a
//! context transfer. A cancel by the source gNB, or TNGRELOCoverall
//! expiry, cancels the relocation at the target AMF
//! (CancelRelocateUEContext, §5.2.2.2.4).
//!
//! **The target AMF.** It takes the UE's context and runs the target's
//! side of the handover with the SMFs (hoState PREPARING, then PREPARED)
//! and the target gNB (HANDOVER REQUEST), and answers the source AMF with
//! what the target admitted. On HANDOVER NOTIFY it tells the source AMF,
//! completes the handover with the SMFs, makes itself the UE's serving AMF
//! (SMFs, UDM, SDM subscription, policy associations), and gives the UE a
//! 5G-GUTI of its own.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use corus_sbi::multipart::{Multipart, NGAP, Part};
use http::Method;
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

use super::handover::{Admitted, Required, send_to};
use super::sessions::snssai_json;
use super::slices::Selection;
use super::{Abort, Step, Ue, UeEvent, context};
use crate::Amf;
use crate::ngap::{self, cause};

/// How long the target gNB has to admit the UE (TNGRELOCprep).
const TNGRELOCPREP: Duration = Duration::from_secs(10);
/// How long the UE has to arrive at the target (TNGRELOCoverall).
const TNGRELOCOVERALL: Duration = Duration::from_secs(10);

/// What the target AMF answers CreateUEContext with: the
/// `UeContextCreatedData` and its binary parts, or why it could not.
type Created = Result<(Value, Vec<Part>), String>;

/// The source AMF's handover, as the target AMF runs it.
pub(crate) struct Incoming {
    target_id: Value,
    cause: corus_ngap::Cause,
    container: Vec<u8>,
    /// The sessions with their Handover Required Transfers.
    sessions: Vec<(u8, Vec<u8>)>,
    n2_notify_uri: Option<String>,
}

/// A binary part by the content ID a `RefToBinaryData` names.
fn part(parts: &[Part], reference: &Value) -> Option<Vec<u8>> {
    let id = reference["contentId"].as_str()?;
    parts.iter().find(|p| p.content_id == id).map(|p| p.body.clone())
}

impl Ue {
    // ---- The source AMF -------------------------------------------------

    /// HANDOVER REQUIRED for a target another AMF serves.
    pub(super) async fn handover_to_another_amf(&mut self, required: Required) -> Step<()> {
        let (source_id, source_ran) = (self.amf_ue_ngap_id, self.ran_ue_ngap_id);
        let target = match &required.target_id {
            Some(target) => self.target_amf(&target["tai"]).await.map(|root| (root, target.clone())),
            None => None,
        };
        let (Some(supi), Some((root, target_id))) = (self.supi.clone(), target) else {
            tracing::warn!(amf_ue_ngap_id = source_id, "no AMF serves the handover target");
            let pdu = ngap::handover_preparation_failure(source_id, source_ran, cause::unknown_target_id());
            return self.send_ngap(&pdu).await;
        };
        let Some(kept) = self.kept(true, Utc::now()) else {
            let pdu = ngap::handover_preparation_failure(source_id, source_ran, cause::unspecified());
            return self.send_ngap(&pdu).await;
        };
        tracing::info!(amf_ue_ngap_id = source_id, %supi, target_amf = %root, "handover to another AMF");

        let mut parts = vec![Part::new("s2t", NGAP, required.container)];
        let mut sessions = Vec::new();
        for (psi, transfer) in required.sessions {
            let Some(session) = self.sessions.get(&psi) else {
                continue;
            };
            let id = format!("ho-{psi}");
            sessions.push(json!({
                "pduSessionId": psi,
                "sNssai": snssai_json(&session.s_nssai),
                "n2InfoContent": { "ngapIeType": "HANDOVER_REQUIRED", "ngapData": { "contentId": id } },
            }));
            parts.push(Part::new(&id, NGAP, transfer));
        }
        let mut data = json!({
            "ueContext": kept.ue_context,
            "targetId": target_id,
            "sourceToTargetData": { "ngapIeType": "SRC_TO_TAR_CONTAINER", "ngapData": { "contentId": "s2t" } },
            "pduSessionList": sessions,
            "n2NotifyUri": format!("{}/namf-callback/v1/n2-notify/{supi}", self.amf.sbi_api_root()),
        });
        if let Some((group, value)) = corus_ngap::cause_indices(&required.cause) {
            data["ngapCause"] = json!({ "group": group, "value": value });
        }
        let url = format!("{root}/namf-comm/v1/ue-contexts/{supi}");
        let created = match self
            .amf
            .client
            .send_multipart::<_, Value>(Method::PUT, &url, &data, &parts)
            .await
        {
            Ok(response) => response.body,
            Err(e) => {
                tracing::warn!(amf_ue_ngap_id = source_id, error = %e, "the target AMF could not take the UE");
                None
            }
        };
        let commands: Vec<(u8, Vec<u8>)> = created
            .as_ref()
            .map(|Multipart { json, parts }| {
                json["pduSessionList"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|s| {
                        let psi = u8::try_from(s["pduSessionId"].as_u64()?).ok()?;
                        Some((psi, part(parts, &s["n2InfoContent"]["ngapData"])?))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let container = created
            .as_ref()
            .and_then(|Multipart { json, parts }| part(parts, &json["targetToSourceData"]["ngapData"]));
        let Some(container) = container.filter(|_| !commands.is_empty()) else {
            let pdu = ngap::handover_preparation_failure(source_id, source_ran, cause::handover_failure_in_target());
            return self.send_ngap(&pdu).await;
        };
        let command = ngap::handover_command(source_id, source_ran, commands, container);
        self.send_ngap(&command).await?;

        // Execution: the UE moves to the target, which its AMF tells.
        let cancel_url = format!("{root}/namf-comm/v1/ue-contexts/{supi}/cancel-relocate");
        let deadline = tokio::time::Instant::now() + TNGRELOCOVERALL;
        loop {
            let event = match tokio::time::timeout_at(deadline, self.recv()).await {
                Err(_) => {
                    tracing::warn!(amf_ue_ngap_id = source_id, "the UE did not arrive at the target");
                    self.cancel_relocation(&cancel_url, &supi).await;
                    return Ok(());
                }
                Ok(None) | Ok(Some(UeEvent::Superseded)) => return Err(Abort::Gone),
                Ok(Some(event)) => event,
            };
            match event {
                UeEvent::HandedOver => break,
                UeEvent::HandoverCancel => {
                    self.cancel_relocation(&cancel_url, &supi).await;
                    let pdu = ngap::handover_cancel_acknowledge(source_id, source_ran);
                    return self.send_ngap(&pdu).await;
                }
                // The source's connection may go once the UE has left it.
                UeEvent::N2Lost(_) | UeEvent::ReleaseRequest(_) | UeEvent::ReleaseComplete => {}
                other => {
                    tracing::debug!(event = ?std::mem::discriminant(&other), "ignored during handover to another AMF")
                }
            }
        }
        let release = ngap::ue_context_release_command(source_id, source_ran, cause::successful_handover());
        let _ = self.send_ngap(&release).await;
        tracing::info!(amf_ue_ngap_id = source_id, %supi, "UE handed over to another AMF");
        // Its sessions and registration are the target AMF's now.
        self.successor = Some(super::deregistration::Successor::OtherSet);
        self.sessions_moved = true;
        Err(Abort::Gone)
    }

    /// An AMF other than this one that serves `tai`, through the NRF: its
    /// `namf-comm` apiRoot.
    async fn target_amf(&self, tai: &Value) -> Option<String> {
        let nrf = self.amf.nrf.as_ref()?;
        let result = match nrf
            .discover_with("AMF", "AMF", &["namf-comm"], &[("tai", tai.to_string())])
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "discovering the target AMF failed");
                return None;
            }
        };
        let me = self.amf.nf_instance_id.to_string();
        result.nf_instances.iter().find_map(|profile| {
            let profile = serde_json::to_value(profile).ok()?;
            if profile["nfInstanceId"].as_str() == Some(me.as_str()) {
                return None;
            }
            corus_sbi::nrf::service_api_root(&profile, "namf-comm").map(|r| r.trim_end_matches('/').to_string())
        })
    }

    async fn cancel_relocation(&self, url: &str, supi: &str) {
        tracing::info!(%supi, "relocation to the target AMF cancelled");
        let data = json!({ "relocationCancelRequest": { "supi": supi } });
        if let Err(e) = self.amf.client.post::<_, Value>(url, &data).await {
            tracing::warn!(%supi, error = %e, "CancelRelocateUEContext failed");
        }
    }

    // ---- The target AMF -------------------------------------------------

    /// The target AMF's side of the handover, from the UE's context to its
    /// arrival, then serving the UE.
    pub(crate) async fn relocate_in(mut self, incoming: Incoming, reply: oneshot::Sender<Created>) {
        let Some(supi) = self.supi.clone() else { return };
        self.amf.add_supi(&supi, self.events_tx.clone());
        match self.prepare_relocation(&incoming).await {
            Ok((created, handed)) => {
                let _ = reply.send(Ok(created));
                if self.await_relocation(&supi, &incoming, &handed).await {
                    self.serve_relocated(&supi).await;
                    return;
                }
            }
            Err(why) => {
                tracing::warn!(%supi, %why, "handover from another AMF failed");
                let _ = reply.send(Err(why));
            }
        }
        // Not here after all: what the UE has stays with the source AMF.
        self.amf.remove_supi(&supi, &self.events_tx);
        self.amf.remove_ue(self.amf_ue_ngap_id);
    }

    /// The SMFs' setup information, HANDOVER REQUEST to the target gNB,
    /// and its tunnels to the SMFs: the answer for the source AMF, and the
    /// sessions handed over.
    async fn prepare_relocation(&mut self, incoming: &Incoming) -> Result<((Value, Vec<Part>), Vec<u8>), String> {
        let mut setup = Vec::new();
        for (psi, transfer) in &incoming.sessions {
            let Some(s_nssai) = self.sessions.get(psi).map(|s| s.s_nssai) else {
                continue;
            };
            let data = json!({ "hoState": "PREPARING", "targetId": incoming.target_id });
            if let Some((_, Some(n2))) = self.session_n2(*psi, data, "HANDOVER_REQUIRED", transfer.clone()).await {
                setup.push((*psi, s_nssai, n2));
            }
        }
        if setup.is_empty() {
            return Err("no session to hand over".into());
        }
        let next_hop = self.security.as_mut().ok_or("no NAS security context")?.next_hop();
        let request = ngap::handover_request(
            &self.amf.config,
            ngap::HandoverResources {
                amf_ue_ngap_id: self.amf_ue_ngap_id,
                cause: incoming.cause.clone(),
                ue_ambr: self.ue_ambr(),
                ue_security_capability: self
                    .ue_security_capability
                    .as_ref()
                    .ok_or("no UE security capability")?,
                next_hop,
                sessions: setup,
                allowed_nssai: &self.allowed_nssai(),
                container: incoming.container.clone(),
                mobility_restrictions: self.mobility_restriction_list(),
            },
        );
        send_to(&self.gnb, &request)
            .await
            .map_err(|_| "the target gNB is gone")?;
        let admitted = self.await_target_admission().await?;
        self.ran_ue_ngap_id = admitted.ran_ue_ngap_id;
        let mut parts = vec![Part::new("t2s", NGAP, admitted.container)];
        let mut sessions = Vec::new();
        let mut handed = Vec::new();
        for (psi, transfer) in admitted.sessions {
            let data = json!({ "hoState": "PREPARED" });
            if let Some((_, Some(command))) = self.session_n2(psi, data, "HANDOVER_REQ_ACK", transfer).await {
                let id = format!("cmd-{psi}");
                sessions.push(json!({
                    "pduSessionId": psi,
                    "n2InfoContent": { "ngapIeType": "HANDOVER_CMD", "ngapData": { "contentId": id } },
                }));
                parts.push(Part::new(&id, NGAP, command));
                handed.push(psi);
            }
        }
        if handed.is_empty() {
            return Err("the target admitted no session".into());
        }
        let failed: Vec<Value> = admitted
            .failed
            .iter()
            .map(|(psi, _)| json!({ "pduSessionId": psi }))
            .collect();
        let mut created = json!({
            "ueContext": { "supi": self.supi },
            "targetToSourceData": { "ngapIeType": "TAR_TO_SRC_CONTAINER", "ngapData": { "contentId": "t2s" } },
            "pduSessionList": sessions,
        });
        if !failed.is_empty() {
            created["failedSessionList"] = json!(failed);
        }
        Ok(((created, parts), handed))
    }

    async fn await_target_admission(&mut self) -> Result<Admitted, String> {
        let deadline = tokio::time::Instant::now() + TNGRELOCPREP;
        loop {
            match tokio::time::timeout_at(deadline, self.recv()).await {
                Err(_) => return Err("no answer from the target gNB".into()),
                Ok(None) | Ok(Some(UeEvent::Superseded)) => return Err("the UE is gone".into()),
                Ok(Some(UeEvent::HandoverRequestAcknowledge(admitted))) => return Ok(admitted),
                Ok(Some(UeEvent::HandoverFailure)) => return Err("the target gNB could not take the UE".into()),
                Ok(Some(other)) => {
                    tracing::debug!(event = ?std::mem::discriminant(&other), "ignored during handover preparation")
                }
            }
        }
    }

    /// Wait for HANDOVER NOTIFY; then tell the source AMF and complete the
    /// handover with the SMFs. `false` if it was cancelled or timed out.
    async fn await_relocation(&mut self, supi: &str, incoming: &Incoming, handed: &[u8]) -> bool {
        let deadline = tokio::time::Instant::now() + TNGRELOCOVERALL;
        let tai = loop {
            match tokio::time::timeout_at(deadline, self.recv()).await {
                Ok(Some(UeEvent::HandoverNotify(tai))) => break tai,
                Ok(Some(UeEvent::RelocationCancelled)) | Err(_) | Ok(None) | Ok(Some(UeEvent::Superseded)) => {
                    tracing::info!(%supi, "handover from another AMF cancelled");
                    for psi in handed {
                        self.session_state(*psi, json!({ "hoState": "CANCELLED" })).await;
                    }
                    let pdu = ngap::ue_context_release_command(
                        self.amf_ue_ngap_id,
                        self.ran_ue_ngap_id,
                        cause::handover_cancelled(),
                    );
                    let _ = send_to(&self.gnb, &pdu).await;
                    return false;
                }
                Ok(Some(other)) => {
                    tracing::debug!(event = ?std::mem::discriminant(&other), "ignored during handover execution")
                }
            }
        };
        if tai.is_some() {
            self.tai = tai;
            self.located_now();
        }
        if let Some(uri) = &incoming.n2_notify_uri {
            let data = json!({ "n2NotifySubscriptionId": "handover", "notifyReason": "HANDOVER_COMPLETED" });
            if let Err(e) = self.amf.client.post::<_, Value>(uri, &data).await {
                tracing::warn!(%supi, error = %e, "N2InfoNotify to the source AMF failed");
            }
        }
        for psi in self.sessions.keys().copied().collect::<Vec<_>>() {
            if handed.contains(&psi) {
                self.session_state(psi, json!({ "hoState": "COMPLETED" })).await;
            } else {
                self.session_state(psi, json!({ "hoState": "CANCELLED" })).await;
                self.set_up_state(psi, "DEACTIVATED").await;
            }
        }
        tracing::info!(%supi, sessions = handed.len(), "UE handed over from another AMF");
        true
    }

    /// Serve the UE that arrived: this AMF is its serving AMF now, and
    /// gives it a 5G-GUTI of its own.
    async fn serve_relocated(mut self, supi: &str) {
        self.serve_sessions_here(supi).await;
        match self.amf.register_at_udm(supi, self.pei.as_deref(), false).await {
            Ok(()) => self.udm_registered = true,
            Err(e) => tracing::warn!(%supi, error = ?e, "registering at the UDM after the handover failed"),
        }
        match self.amf.subscription(supi).await {
            Ok(Some(s)) => self.subscription = Some(s),
            Ok(None) => {}
            Err(e) => tracing::warn!(%supi, error = %e, "the subscription could not be fetched"),
        }
        self.subscribe_to_changes().await;
        self.create_am_policy().await;
        self.create_ue_policy().await;
        self.location_reporting = false;
        self.reported_location = None;
        self.new_guti_due = true;
        self.serve(Ok(())).await;
    }
}

/// CreateUEContext at the target AMF: a task for the UE with the target
/// gNB's association, which runs the handover and answers.
pub(crate) async fn create_ue_context(amf: Arc<Amf>, data: &Value, parts: &[Part]) -> Created {
    let context = &data["ueContext"];
    let target_id = data["targetId"].clone();
    let gnb = ngap::ran_node_key_from_json(&target_id["ranNodeId"])
        .and_then(|key| amf.gnb_by_id(&key))
        .ok_or("the target gNB is not connected to this AMF")?;
    let security = context::security_from(context).map_err(|e| format!("the UE context: {e}"))?;
    let supi = context["supi"].as_str().ok_or("no supi")?.to_string();
    let incoming = Incoming {
        target_id,
        cause: data["ngapCause"]["group"]
            .as_u64()
            .zip(data["ngapCause"]["value"].as_u64())
            .and_then(|(g, v)| corus_ngap::cause_from_indices(u8::try_from(g).ok()?, u8::try_from(v).ok()?))
            .unwrap_or_else(cause::unspecified),
        container: part(parts, &data["sourceToTargetData"]["ngapData"]).ok_or("no Source to Target container")?,
        sessions: data["pduSessionList"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| {
                let psi = u8::try_from(s["pduSessionId"].as_u64()?).ok()?;
                Some((psi, part(parts, &s["n2InfoContent"]["ngapData"])?))
            })
            .collect(),
        n2_notify_uri: data["n2NotifyUri"].as_str().map(str::to_string),
    };

    let (events_tx, events_rx) = mpsc::channel(16);
    let id = amf.add_ue(events_tx.clone());
    let mut ue = Ue::new(amf.clone(), id, 0, gnb, (events_tx, events_rx), None);
    ue.supi = Some(supi);
    ue.pei = context["pei"].as_str().map(str::to_string);
    ue.security = Some(security);
    ue.secure = true;
    ue.ue_security_capability = context::security_capability_from(context);
    ue.sessions = context::sessions_from(context);
    let allowed: Vec<_> = context["mmContextList"][0]["allowedNssai"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(context::snssai)
        .collect();
    ue.slice_selection = Some(Selection {
        allowed,
        rejected: Vec::new(),
    });
    let (reply, created) = oneshot::channel();
    tokio::spawn(ue.relocate_in(incoming, reply));
    tokio::time::timeout(TNGRELOCPREP + Duration::from_secs(5), created)
        .await
        .map_err(|_| "the target gNB did not answer in time".to_string())?
        .map_err(|_| "the handover ended".to_string())?
}
