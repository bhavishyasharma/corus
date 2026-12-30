//! PDU sessions as the AMF sees them (TS 23.502 §4.3.2.2.1, §4.3.4.2): 5GSM
//! messages relayed between the UE and the SMF, and N2 SM information
//! relayed between the SMF and the gNB.

use corus_nas::gmm::{GmmBody, GmmMessage, iei, payload_container_type};
use corus_nas::ies::Ies;
use corus_nas::security::header_type;
use corus_nas::types::SNssai;
use corus_sbi::client::ClientError;
use corus_sbi::multipart::{Multipart, NAS, NGAP, Part};
use http::Method;
use serde_json::{Value, json};

use super::{Step, Ue, gmm_cause};
use crate::ngap;

/// A PDU session with an SM context at an SMF.
#[derive(Debug, Clone)]
pub struct PduSession {
    /// The SM context's URI (`.../sm-contexts/{smContextRef}`).
    pub context: String,
    pub s_nssai: SNssai,
    /// The DNN asked for, or the subscription's default; `None` if the SMF
    /// chose.
    pub dnn: Option<String>,
}

/// An N1N2 message transfer from an SMF.
#[derive(Debug)]
pub struct N1N2 {
    pub pdu_session_id: u8,
    pub n1: Option<Vec<u8>>,
    /// The NGAP IE type (such as `PDU_RES_SETUP_REQ`) and its octets.
    pub n2: Option<(String, Vec<u8>)>,
    pub s_nssai: Option<SNssai>,
    /// For an N1 message for no PDU session (UE policy, SMS, LPP): the
    /// payload container type it goes in.
    pub container: Option<u8>,
    /// For LPP: the routing information naming its LMF (TS 24.501
    /// §9.11.2.1), which the UE's answer carries back.
    pub lpp_routing: Option<Vec<u8>>,
    /// An NRPPa PDU for the UE's gNB: the Routing ID naming its LMF, and
    /// the PDU (TS 38.413 §8.13.1).
    pub nrppa: Option<(Vec<u8>, Vec<u8>)>,
    /// The LCS correlation ID of the positioning it is for.
    pub lcs_correlation: Option<String>,
    /// For a UE in CM-IDLE, drop the N1 message rather than page (the
    /// skip indicator, TS 29.518 §5.2.2.3.1, TS 23.502 §4.3.4.2).
    pub skip_ind: bool,
    /// Told what became of the transfer.
    pub reply: Option<tokio::sync::oneshot::Sender<Reached>>,
    /// The ARP priority level of the QoS flow it is for (`arp`), which
    /// may set the Paging Priority.
    pub arp: Option<u8>,
    /// Where to notify if the UE cannot be reached for it
    /// (`n1n2FailureTxfNotifURI`), and the transfer's own URI
    /// (`n1n2MsgDataUri`).
    pub failure: Option<(String, String)>,
}

/// What became of an N1N2 message transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reached {
    /// Sent to the UE.
    Now,
    /// The UE is in CM-IDLE and being paged.
    Paging,
    /// The UE is in CM-IDLE and the SMF asked not to page it (skip
    /// indicator): the N1 message was not sent.
    NotTransferred,
}

/// Request types (TS 24.501 §9.11.3.47).
const INITIAL_REQUEST: u8 = 1;
const EXISTING_PDU_SESSION: u8 = 2;
const INITIAL_EMERGENCY_REQUEST: u8 = 3;
/// An MA PDU session (ATSSS, TS 24.501 §9.11.2.14).
const MA_PDU_REQUEST: u8 = 6;

impl Ue {
    /// UL NAS TRANSPORT (TS 24.501 §5.4.5.2): 5GSM to the SMF.
    pub(super) async fn ul_nas_transport(&mut self, ies: Ies, kind: u8, payload: Vec<u8>) -> Step<()> {
        if kind == payload_container_type::UE_POLICY {
            return self.ue_policy_from_ue(payload).await;
        }
        if kind == payload_container_type::SMS {
            return self.sms_from_ue(payload).await;
        }
        if kind == payload_container_type::LPP {
            return self.lpp_from_ue(&ies, payload).await;
        }
        if kind == payload_container_type::SOR || kind == payload_container_type::UE_PARAMETERS_UPDATE {
            self.ue_update_from_ue(kind, &payload);
            return Ok(());
        }
        if kind != payload_container_type::N1_SM {
            return self.not_forwarded(kind, payload).await;
        }
        let Some(psi) = ies.get(iei::PDU_SESSION_ID).and_then(|v| v.first().copied()) else {
            return self.not_forwarded(kind, payload).await;
        };
        let existing = self.sessions.get(&psi).cloned();
        let request_type = ies.half(iei::REQUEST_TYPE);
        // Outside its allowed area the UE may not establish (or move here)
        // a PDU session other than for emergency (TS 24.501 §5.4.5.2.5).
        if matches!(request_type, Some(INITIAL_REQUEST | EXISTING_PDU_SESSION)) && self.service_restricted() {
            return self
                .not_forwarded_for(kind, payload, gmm_cause::RESTRICTED_SERVICE_AREA)
                .await;
        }
        match existing {
            Some(session) if !matches!(request_type, Some(INITIAL_REQUEST | INITIAL_EMERGENCY_REQUEST)) => {
                self.update_sm_context(psi, &session, payload).await
            }
            Some(session) => {
                // A new session with the ID of one the UE has: the old one
                // goes first, at its own SMF (TS 24.501 §5.4.5.2.5, TS
                // 23.502 §4.3.2.2.1 step 1).
                self.release_duplicate(psi, &session).await;
                self.create_sm_context(psi, &ies, payload).await
            }
            None => self.create_sm_context(psi, &ies, payload).await,
        }
    }

    /// The UE's location and time zone, as an SmContextCreateData or
    /// SmContextUpdateData carries them (`ueLocation`, `ueTimeZone`, TS
    /// 29.502 §6.1.6.2).
    pub(super) fn add_location(&self, data: &mut Value) {
        if let Some(location) = &self.tai {
            data["ueLocation"] = crate::events::user_location(location);
        }
        if let Some(zone) = &self.amf.config.time_zone {
            data["ueTimeZone"] = json!(zone);
        }
    }

    /// Tell the SMF of each session but `skip` where the UE is now
    /// (Nsmf_PDUSession_UpdateSMContext with `ueLocation`, TS 29.502
    /// §5.2.2.3.1), as after a mobility registration update.
    pub(super) async fn report_location(&mut self, skip: &[u8]) {
        let mut data = json!({});
        self.add_location(&mut data);
        if data.as_object().is_none_or(|o| o.is_empty()) {
            return;
        }
        for (psi, session) in self.sessions.clone() {
            if skip.contains(&psi) {
                continue;
            }
            let url = format!("{}/modify", session.context);
            if let Err(e) = self
                .amf
                .client
                .send_multipart::<_, Value>(Method::POST, &url, &data, &[])
                .await
            {
                tracing::warn!(supi = ?self.supi, psi, error = %e, "reporting the UE's location failed");
            }
        }
    }

    /// The gNB's Secondary RAT data usage to each session's SMF, as N2 SM
    /// information `SECONDARY_RAT_USAGE` in UpdateSMContext (TS 23.502
    /// §4.21, TS 29.502 §5.2.2.3.1), in the background: it comes in the
    /// midst of a release or a handover, which goes on. A report for a
    /// session the AMF does not have is dropped.
    pub(super) fn forward_rat_usage(&self, reports: Vec<(u8, Vec<u8>)>) {
        for (psi, transfer) in reports {
            let Some(session) = self.sessions.get(&psi) else {
                tracing::debug!(
                    amf_ue_ngap_id = self.amf_ue_ngap_id,
                    psi,
                    "secondary RAT usage for no session"
                );
                continue;
            };
            let (client, url) = (self.amf.client.clone(), format!("{}/modify", session.context));
            let id = self.amf_ue_ngap_id;
            tokio::spawn(async move {
                let data = json!({
                    "n2SmInfo": { "contentId": "n2SmInfo" },
                    "n2SmInfoType": "SECONDARY_RAT_USAGE",
                });
                let parts = [Part::new("n2SmInfo", NGAP, transfer)];
                if let Err(e) = client
                    .send_multipart::<_, Value>(Method::POST, &url, &data, &parts)
                    .await
                {
                    tracing::warn!(amf_ue_ngap_id = id, psi, error = %e, "secondary RAT usage not delivered");
                }
            });
        }
    }

    /// Release the SM context of a session whose ID the UE uses again for a
    /// new one (ReleaseSMContext, cause `REL_DUE_TO_DUPLICATE_SESSION_ID`,
    /// TS 29.502 §5.2.2.4). A failure is logged: the new session goes ahead.
    async fn release_duplicate(&mut self, psi: u8, session: &PduSession) {
        self.sessions.remove(&psi);
        let url = format!("{}/release", session.context);
        let data = json!({ "cause": "REL_DUE_TO_DUPLICATE_SESSION_ID" });
        match self.amf.client.post::<_, Value>(&url, &data).await {
            Ok(_) => {
                tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, psi, context = %session.context, "SM context of a duplicate PDU session ID released")
            }
            Err(e) => {
                tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, psi, error = %e, "releasing the duplicate PDU session's SM context failed")
            }
        }
    }

    /// Nsmf_PDUSession CreateSMContext (TS 29.502 §5.2.2.2).
    async fn create_sm_context(&mut self, psi: u8, ies: &Ies, n1: Vec<u8>) -> Step<()> {
        let amf = self.amf.clone();
        // The UE's SUPI, or for one registered for emergency services
        // without authentication, its PEI (TS 29.502 SmContextCreateData).
        let Some(supi) = self
            .supi
            .clone()
            .or_else(|| self.pei.clone().filter(|_| self.unauthenticated))
        else {
            return self.not_forwarded(payload_container_type::N1_SM, n1).await;
        };
        // An emergency session: the SMF uses its emergency DNN.
        let emergency = ies.half(iei::REQUEST_TYPE) == Some(INITIAL_EMERGENCY_REQUEST);
        // A UE registered for emergency services has only emergency
        // sessions (TS 24.501 §5.4.5.2.5); none where emergency services
        // are not supported.
        if (self.emergency && !emergency) || (emergency && !amf.config.emergency.supported) {
            tracing::info!(
                amf_ue_ngap_id = self.amf_ue_ngap_id,
                psi,
                emergency,
                "PDU session not for this UE's services"
            );
            return self.not_forwarded(payload_container_type::N1_SM, n1).await;
        }
        let allowed = self.allowed_nssai();
        let requested = ies.get(iei::S_NSSAI).and_then(|v| SNssai::decode(v).ok());
        // An S-NSSAI outside the Allowed NSSAI is not forwarded: #90 (TS
        // 24.501 §5.4.5.2.5).
        if let Some(s) = &requested
            && !emergency
            && !allowed.contains(&SNssai::new(s.sst, s.sd))
        {
            tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, psi, s_nssai = ?s, "S-NSSAI not in the Allowed NSSAI");
            return self.not_forwarded(payload_container_type::N1_SM, n1).await;
        }
        // None from the UE: the subscription's default S-NSSAI among the
        // allowed ones (TS 23.502 §4.3.2.2.1).
        // An emergency session in the emergency S-NSSAI (Emergency
        // Configuration Data, TS 23.501 §5.16.4).
        let s_nssai = if emergency {
            Some(self.emergency_slice())
        } else {
            requested
        };
        let s_nssai = s_nssai
            .or_else(|| match &self.subscription {
                Some(s) => s.default_slice(&allowed),
                None => allowed.first().copied(),
            })
            .unwrap_or_else(|| amf.slices[0]);
        // The UE's DNN, or the slice's default one (TS 23.502 §4.3.2.2.1).
        let dnn = ies
            .get(iei::DNN)
            .map(dnn_from_labels)
            .filter(|_| !emergency)
            .or_else(|| {
                if emergency {
                    return None;
                }
                self.subscription
                    .as_ref()
                    .and_then(|s| s.default_dnn(&s_nssai))
                    .map(str::to_string)
            });
        // A DNN the subscription has not in the slice, and no wildcard:
        // #91 (TS 24.501 §5.4.5.2.5).
        if let Some(d) = &dnn
            && !emergency
            && let Some(subscription) = &self.subscription
            && !subscription.dnn_subscribed(&SNssai::new(s_nssai.sst, s_nssai.sd), d)
        {
            tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, psi, dnn = %d, "DNN not subscribed in the slice");
            return self
                .not_forwarded_for(payload_container_type::N1_SM, n1, gmm_cause::DNN_NOT_SUPPORTED_IN_SLICE)
                .await;
        }
        // A home-routed session (TS 23.502 §4.3.2.2.2; ADR 0019): the UE is
        // another PLMN's, and its subscription does not allow the DNN local
        // breakout. Without an H-SMF there is no session: it may not break
        // out here.
        let breaks_out = |d: &str| {
            self.subscription
                .as_ref()
                .is_some_and(|s| s.local_breakout(&SNssai::new(s_nssai.sst, s_nssai.sd), d))
        };
        let home = match &dnn {
            _ if emergency => Ok(None),
            Some(d) if breaks_out(d) => Ok(None),
            d => amf.home_smf(&supi, &s_nssai, d.as_deref()).await,
        };
        let home = match home {
            Ok(home) => home,
            Err(e) => {
                tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, psi, error = %e, "no H-SMF");
                return self.not_forwarded(payload_container_type::N1_SM, n1).await;
            }
        };
        // A new session for an SSC mode 3 one moving to another anchor
        // (TS 23.502 §4.3.5.2): the old session's ID, which the same SMF
        // serves.
        let old = ies
            .get(iei::OLD_PDU_SESSION_ID)
            .and_then(|v| v.first().copied())
            .and_then(|old| Some((old, self.sessions.get(&old)?.context.clone())));
        let same_smf = old.as_ref().and_then(|(_, context)| {
            context
                .split_once("/nsmf-pdusession/")
                .map(|(root, _)| root.to_string())
        });
        let ecd = &amf.config.emergency;
        let selected = match (same_smf, emergency) {
            (Some(root), _) => Ok(root),
            // The emergency SMF, or one serving the emergency DNN.
            (None, true) => match &ecd.smf {
                Some(root) => Ok(root.trim_end_matches('/').to_string()),
                None => amf.smf_api_root(&s_nssai, ecd.dnn.as_deref(), self.tai.as_ref()).await,
            },
            // The DNN is the H-SMF's to serve, not the V-SMF's (TS 23.501
            // §6.3.2).
            (None, false) => {
                let dnn = dnn.as_deref().filter(|_| home.is_none());
                amf.smf_api_root(&s_nssai, dnn, self.tai.as_ref()).await
            }
        };
        let smf = match selected {
            Ok(root) => root,
            Err(e) => {
                tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, error = %e, "no SMF");
                // An SMF serves the slice, but none the DNN in it: #91;
                // otherwise #90 (TS 24.501 §5.4.5.2.5).
                let in_slice = match &dnn {
                    Some(_) if home.is_none() => amf.smf_api_root(&s_nssai, None, self.tai.as_ref()).await.is_ok(),
                    _ => false,
                };
                let cause = if in_slice {
                    gmm_cause::DNN_NOT_SUPPORTED_IN_SLICE
                } else {
                    gmm_cause::PAYLOAD_NOT_FORWARDED
                };
                return self.not_forwarded_for(payload_container_type::N1_SM, n1, cause).await;
            }
        };
        let g = &amf.config.guami;
        let mut data = json!({
            "pduSessionId": psi,
            "sNssai": snssai_json(&s_nssai),
            "servingNfId": amf.nf_instance_id,
            "guami": {
                "plmnId": { "mcc": g.mcc, "mnc": g.mnc },
                "amfId": format!("{:02x}{:04x}", g.region_id, (g.set_id << 6) | u16::from(g.pointer)),
            },
            "servingNetwork": { "mcc": g.mcc, "mnc": g.mnc },
            "requestType": if emergency { "INITIAL_EMERGENCY_REQUEST" } else { "INITIAL_REQUEST" },
            "n1SmMsg": { "contentId": "n1SmMsg" },
            "anType": "3GPP_ACCESS",
            "ratType": "NR",
            "smContextStatusUri": format!("{}/namf-callback/v1/sm-context-status/{supi}/{psi}", amf.sbi_api_root()),
        });
        if !self.unauthenticated {
            data["supi"] = json!(supi);
        }
        if let Some(dnn) = &dnn {
            data["dnn"] = json!(dnn);
        }
        if let Some(pei) = &self.pei {
            data["pei"] = json!(pei);
        }
        if let Some(home) = &home {
            data["hSmfUri"] = json!(format!("{}/nsmf-pdusession/v1", home.api_root));
            if let Some(id) = &home.nf_instance_id {
                data["hSmfId"] = json!(id);
            }
            data["hplmnSnssai"] = snssai_json(&s_nssai);
        }
        // Where the UE is, as the SMF selects a UPF by it (TS 29.502).
        self.add_location(&mut data);
        // Whether the UE is in an LADN's service area (TS 23.502
        // §4.3.2.2.1 step 3).
        if let Some(presence) = self.ladn_presence(dnn.as_deref()) {
            data["presenceInLadn"] = json!(presence);
        }
        if let Some((old, _)) = old {
            data["oldPduSessionId"] = json!(old);
        }
        // The UE asks for an MA PDU session (TS 23.502 §4.22.2.1).
        if ies.half(iei::REQUEST_TYPE) == Some(MA_PDU_REQUEST) {
            data["maRequestInd"] = json!(true);
        }
        let url = format!("{smf}/nsmf-pdusession/v1/sm-contexts");
        let parts = [Part::new("n1SmMsg", NAS, n1.clone())];
        // The SMF's N1N2 transfers, event subscriptions and SM context
        // status notifications to the set (TS 29.500 §6.12.3, §6.12.5).
        match amf
            .bound(&[corus_sbi::binding::OTHER_SERVICE, corus_sbi::binding::CALLBACK])
            .send_multipart::<_, Value>(Method::POST, &url, &data, &parts)
            .await
        {
            Ok(response) => {
                let context = response
                    .headers
                    .get(http::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                match context {
                    Some(context) => {
                        tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, psi, %context, "SM context created");
                        self.sessions.insert(psi, PduSession { context, s_nssai, dnn });
                        Ok(())
                    }
                    None => self.not_forwarded(payload_container_type::N1_SM, n1).await,
                }
            }
            // The SMF's reject goes to the UE (TS 29.502 §5.2.2.2.1).
            Err(ClientError::ProblemWithParts { problem, parts }) => {
                tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, psi, status = %problem.status, cause = ?problem.cause(), "SM context not created");
                match parts.into_iter().find(|p| p.content_type == NAS) {
                    Some(reject) => {
                        let nas = self.dl_nas_transport(psi, reject.body)?;
                        self.send_nas(nas).await
                    }
                    None => self.not_forwarded(payload_container_type::N1_SM, n1).await,
                }
            }
            Err(ClientError::Problem(problem)) => {
                tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, psi, status = %problem.status, cause = ?problem.cause(), "SM context not created");
                self.not_forwarded(payload_container_type::N1_SM, n1).await
            }
            Err(e) => {
                tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, error = %e, "SMF request failed");
                self.not_forwarded(payload_container_type::N1_SM, n1).await
            }
        }
    }

    /// Nsmf_PDUSession UpdateSMContext with an N1 SM message (TS 29.502 §5.2.2.3).
    async fn update_sm_context(&mut self, psi: u8, session: &PduSession, n1: Vec<u8>) -> Step<()> {
        let data = json!({ "n1SmMsg": { "contentId": "n1SmMsg" } });
        let parts = vec![Part::new("n1SmMsg", NAS, n1)];
        self.update(psi, session, data, parts).await
    }

    /// Send an update to the SMF and act on what it returns: N1 for the UE,
    /// and N2 for the gNB.
    async fn update(&mut self, psi: u8, session: &PduSession, data: Value, parts: Vec<Part>) -> Step<()> {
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
                return Ok(());
            }
        };
        let Some(Multipart { json, parts }) = response.body else {
            return Ok(());
        };
        let part = |id: &Value| {
            id.as_str()
                .and_then(|id| parts.iter().find(|p| p.content_id == id))
                .map(|p| p.body.clone())
        };
        let n1 = part(&json["n1SmMsg"]["contentId"]);
        let n2 = part(&json["n2SmInfo"]["contentId"])
            .map(|n2| (json["n2SmInfoType"].as_str().unwrap_or_default().to_string(), n2));
        if n1.is_some() || n2.is_some() {
            self.n1n2(N1N2 {
                pdu_session_id: psi,
                n1,
                n2,
                s_nssai: Some(session.s_nssai),
                container: None,
                lpp_routing: None,
                nrppa: None,
                lcs_correlation: None,
                skip_ind: false,
                reply: None,
                arp: None,
                failure: None,
            })
            .await?;
        }
        Ok(())
    }

    /// Deliver an N1N2 message transfer: an N2 setup, modify or release command (with
    /// the N1 message inside it), or N1 alone in DL NAS TRANSPORT.
    pub(super) async fn n1n2(&mut self, mut transfer: N1N2) -> Step<()> {
        if let Some(reply) = transfer.reply.take() {
            let _ = reply.send(Reached::Now);
        }
        let psi = transfer.pdu_session_id;
        let nas = match transfer.n1 {
            Some(n1) => Some(self.dl_nas_transport(psi, n1)?),
            None => None,
        };
        let s_nssai = transfer
            .s_nssai
            .or_else(|| self.sessions.get(&psi).map(|s| s.s_nssai))
            .unwrap_or(self.amf.slices[0]);
        match transfer.n2 {
            Some((kind, n2)) if kind == "PDU_RES_SETUP_REQ" => {
                let session = ngap::SessionSetup {
                    pdu_session_id: psi,
                    s_nssai,
                    nas,
                    transfer: n2,
                };
                let pdu = ngap::pdu_session_resource_setup_request(
                    self.amf_ue_ngap_id,
                    self.ran_ue_ngap_id,
                    vec![session],
                    None,
                    self.ue_ambr(),
                );
                self.send_ngap(&pdu).await
            }
            Some((kind, n2)) if kind == "PDU_RES_MOD_REQ" => {
                let pdu =
                    ngap::pdu_session_resource_modify_request(self.amf_ue_ngap_id, self.ran_ue_ngap_id, psi, nas, n2);
                self.send_ngap(&pdu).await
            }
            Some((kind, n2)) if kind == "PDU_RES_REL_CMD" => {
                let pdu =
                    ngap::pdu_session_resource_release_command(self.amf_ue_ngap_id, self.ran_ue_ngap_id, psi, nas, n2);
                self.send_ngap(&pdu).await
            }
            Some((kind, _)) => {
                tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, %kind, "N2 SM information not handled");
                Ok(())
            }
            None => match nas {
                Some(nas) => self.send_nas(nas).await,
                None => Ok(()),
            },
        }
    }

    /// DL NAS TRANSPORT carrying 5GSM, protected.
    fn dl_nas_transport(&mut self, psi: u8, n1: Vec<u8>) -> Step<Vec<u8>> {
        let mut dl = GmmMessage::new(GmmBody::DlNasTransport {
            payload_container_type: payload_container_type::N1_SM,
            payload_container: n1,
        });
        dl.ies.set(iei::PDU_SESSION_ID, vec![psi]).expect("defined");
        self.protect(
            header_type::INTEGRITY_PROTECTED_AND_CIPHERED,
            &dl.encode().expect("encodes"),
        )
    }

    /// The gNB's answer to PDU SESSION RESOURCE SETUP REQUEST, to the SMF.
    pub(super) async fn session_setup_response(
        &mut self,
        setup: Vec<(u8, Vec<u8>)>,
        failed: Vec<(u8, Vec<u8>)>,
    ) -> Step<()> {
        for (psi, transfer, kind) in setup
            .into_iter()
            .map(|(p, t)| (p, t, "PDU_RES_SETUP_RSP"))
            .chain(failed.into_iter().map(|(p, t)| (p, t, "PDU_RES_SETUP_FAIL")))
        {
            let Some(session) = self.sessions.get(&psi).cloned() else {
                continue;
            };
            let data = json!({ "n2SmInfo": { "contentId": "n2SmInfo" }, "n2SmInfoType": kind });
            // A session that failed stays until the SMF has released it
            // with the UE (its SM context status).
            self.update(psi, &session, data, vec![Part::new("n2SmInfo", NGAP, transfer)])
                .await?;
        }
        Ok(())
    }

    /// The gNB released session resources (PDU SESSION RESOURCE RELEASE RESPONSE).
    pub(super) async fn session_release_response(&mut self, released: Vec<(u8, Vec<u8>)>) -> Step<()> {
        for (psi, transfer) in released {
            let Some(session) = self.sessions.get(&psi).cloned() else {
                continue;
            };
            let data = json!({ "n2SmInfo": { "contentId": "n2SmInfo" }, "n2SmInfoType": "PDU_RES_REL_RSP" });
            self.update(psi, &session, data, vec![Part::new("n2SmInfo", NGAP, transfer)])
                .await?;
        }
        Ok(())
    }

    /// The gNB modified session resources (PDU SESSION RESOURCE MODIFY
    /// RESPONSE), to the SMF.
    pub(super) async fn session_modify_response(&mut self, modified: Vec<(u8, Vec<u8>)>) -> Step<()> {
        for (psi, transfer) in modified {
            let Some(session) = self.sessions.get(&psi).cloned() else {
                continue;
            };
            let data = json!({ "n2SmInfo": { "contentId": "n2SmInfo" }, "n2SmInfoType": "PDU_RES_MOD_RSP" });
            self.update(psi, &session, data, vec![Part::new("n2SmInfo", NGAP, transfer)])
                .await?;
        }
        Ok(())
    }

    /// Release every SM context (Nsmf_PDUSession ReleaseSMContext), as when
    /// the UE deregisters (TS 23.502 §4.2.2.3.2).
    pub(super) async fn release_sessions(&mut self) {
        for (psi, session) in std::mem::take(&mut self.sessions) {
            let url = format!("{}/release", session.context);
            if let Err(e) = self.amf.client.post::<_, Value>(&url, &json!({})).await {
                tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, psi, error = %e, "ReleaseSMContext failed");
            }
        }
    }

    /// Release the PDU sessions in slices outside `allowed`
    /// (Nsmf_PDUSession_ReleaseSMContext): their slice is no longer
    /// subscribed. The UE learns of it from the PDU session status of its
    /// next service request or registration update.
    pub(super) async fn release_sessions_outside(&mut self, allowed: &[SNssai]) {
        let plain = |s: &SNssai| SNssai::new(s.sst, s.sd);
        let gone: Vec<u8> = self
            .sessions
            .iter()
            .filter(|(_, s)| !allowed.contains(&plain(&s.s_nssai)))
            .map(|(psi, _)| *psi)
            .collect();
        for psi in gone {
            let Some(session) = self.sessions.remove(&psi) else {
                continue;
            };
            tracing::info!(supi = ?self.supi, psi, s_nssai = ?session.s_nssai, "slice no longer allowed; PDU session released");
            let url = format!("{}/release", session.context);
            if let Err(e) = self.amf.client.post::<_, Value>(&url, &json!({})).await {
                tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, psi, error = %e, "ReleaseSMContext failed");
            }
        }
    }

    /// Return a payload the AMF cannot route, with cause #90 (TS 24.501
    /// §5.4.5.2.5).
    pub(super) async fn not_forwarded(&mut self, kind: u8, payload: Vec<u8>) -> Step<()> {
        self.not_forwarded_for(kind, payload, gmm_cause::PAYLOAD_NOT_FORWARDED)
            .await
    }

    /// Return a payload to the UE, not forwarded for 5GMM `cause`.
    async fn not_forwarded_for(&mut self, kind: u8, payload: Vec<u8>, cause: u8) -> Step<()> {
        tracing::info!(
            amf_ue_ngap_id = self.amf_ue_ngap_id,
            kind,
            cause,
            "payload not forwarded"
        );
        let mut dl = GmmMessage::new(GmmBody::DlNasTransport {
            payload_container_type: kind,
            payload_container: payload.clone(),
        });
        if kind == payload_container_type::N1_SM
            && let Ok(corus_nas::NasMessage::Gsm(sm)) = corus_nas::decode(&payload)
        {
            dl.ies
                .set(iei::PDU_SESSION_ID, vec![sm.pdu_session_id])
                .expect("defined");
        }
        dl.ies.set(iei::CAUSE, vec![cause]).expect("defined");
        let nas = self.protect(
            header_type::INTEGRITY_PROTECTED_AND_CIPHERED,
            &dl.encode().expect("encodes"),
        )?;
        self.send_nas(nas).await
    }
}

/// A DNN from APN labels (TS 23.003 §9.1).
pub(super) fn dnn_from_labels(v: &[u8]) -> String {
    let mut labels = Vec::new();
    let mut r = v;
    while let Some((&n, rest)) = r.split_first() {
        let n = usize::from(n).min(rest.len());
        labels.push(String::from_utf8_lossy(&rest[..n]).into_owned());
        r = &rest[n..];
    }
    labels.join(".")
}

pub(crate) fn snssai_json(s: &SNssai) -> Value {
    match s.sd {
        Some(sd) => json!({ "sst": s.sst, "sd": hex::encode(sd) }),
        None => json!({ "sst": s.sst }),
    }
}
