//! Secondary authentication by a DN-AAA (TS 23.502 §4.3.2.3, TS 24.501
//! §6.3.1, TS 29.561): for a DNN configured with one, the SMF answers the
//! AMF's create at once and, before setting the session up, relays EAP
//! between the UE (PDU SESSION AUTHENTICATION COMMAND and COMPLETE, through
//! the AMF) and the DN-AAA (RADIUS).
//!
//! The SMF opens with an EAP-Request/Identity; the UE's identity is the
//! RADIUS User-Name. An Access-Challenge goes to the UE; an Access-Accept
//! sets the session up, with the EAP-Success in the accept (and the
//! DN-AAA's Framed-IP-Address as the UE's, if it gives one); an
//! Access-Reject, or no answer, rejects it (#29, or #38), with the
//! EAP-Failure. A rejected session's SM context is then released at the
//! AMF.
//!
//! With an SM PDU DN request container in the UE's request, its
//! DN-specific identity stands for the UE's answer to the identity
//! request, which is then not sent. Each PDU SESSION AUTHENTICATION
//! COMMAND is sent again when T3590 expires, four times at most; then the
//! session is rejected (#29).
//!
//! A DN-AAA with an accounting address gets an Accounting-Request Start
//! when the session is set up and Stop, with its traffic, when it goes
//! (RFC 2866; Acct-Session-Id the SMF's SEID). It can release the session
//! with a Disconnect-Request (RFC 5176) naming its Acct-Session-Id,
//! Framed-IP-Address or User-Name, at the SMF's `radius-disconnect`
//! address: ACK and the session released (#29), or NAK (Error-Cause 503,
//! session context not found).

use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::Duration;

use chrono::{DateTime, Utc};
use corus_pfcp::ies::VolumeMeasurement;
use tokio::net::UdpSocket;

use corus_nas::gsm::{GsmBody, GsmMessage};
use serde_json::{Value, json};

use crate::Smf;
use crate::config::DnAaaConfig;
use crate::gsm::{self, cause};
use crate::pdu_session::{Establishing, UeSession};
use crate::radius;

/// A session waiting on its DN-AAA.
#[derive(Debug)]
pub(crate) struct Authenticating {
    e: Establishing,
    client: Arc<radius::Client>,
    /// The UE's EAP identity, the RADIUS User-Name.
    identity: Option<Vec<u8>>,
    /// The DN-AAA's State, sent back with the next request.
    state: Option<Vec<u8>>,
    /// Which command the UE is to answer (T3590 watches it).
    round: u64,
}

/// A session the DN-AAA authenticated, as it knows it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AaaSession {
    /// The identity it authenticated (User-Name).
    pub user_name: Vec<u8>,
    /// The Acct-Session-Id.
    pub session_id: String,
    pub started: DateTime<Utc>,
}

/// PDU SESSION AUTHENTICATION COMMANDs sent after the first, at most.
const MAX_RETRANSMISSIONS: u32 = 4;

/// Error-Cause "Session Context Not Found" (RFC 5176 §3.5).
const SESSION_CONTEXT_NOT_FOUND: u32 = 503;

/// EAP-Request/Identity (RFC 3748 §5.1), identifier 1.
const EAP_IDENTITY_REQUEST: [u8; 5] = [1, 1, 0, 5, 1];

fn to(e: &Establishing) -> UeSession {
    UeSession {
        supi: e.supi.clone(),
        psi: e.psi,
        amf_instance_id: e.data.serving_nf_id.to_string(),
        amf_set: e.amf_set.clone(),
        s_nssai: e.s_nssai,
        via_vsmf: e.home.is_some(),
    }
}

impl Smf {
    /// Whether the session is being authenticated.
    pub(crate) fn authenticating(&self, reference: &str) -> bool {
        self.authenticating
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(reference)
    }

    /// The number of sessions being authenticated.
    pub fn authenticating_count(&self) -> usize {
        self.authenticating.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Start authenticating the UE for the session `e`: the EAP identity
    /// request to the UE.
    pub(crate) fn authenticate(self: &Arc<Self>, e: Establishing, aaa: &DnAaaConfig) {
        let client = Arc::new(radius::Client::new(
            aaa.server,
            &aaa.secret,
            Duration::from_millis(aaa.timeout_ms.max(1)),
        ));
        let (reference, target) = (e.reference.clone(), to(&e));
        let container = e
            .request
            .ies
            .get(corus_nas::gsm::iei::SM_PDU_DN_REQUEST_CONTAINER)
            .map(<[u8]>::to_vec);
        tracing::info!(supi = %e.supi, psi = e.psi, dnn = %e.dnn, server = %aaa.server, "secondary authentication");
        self.authenticating.lock().unwrap_or_else(|e| e.into_inner()).insert(
            reference.clone(),
            Authenticating {
                e,
                client,
                identity: None,
                state: None,
                round: 0,
            },
        );
        let smf = self.clone();
        // The DN-specific identity in the UE's request answers the identity
        // request (EAP-Response/Identity, identifier 1).
        if let Some(identity) = container.filter(|i| !i.is_empty() && i.len() < 1000) {
            let mut eap = vec![2, 1, 0, 0, 1];
            eap.extend_from_slice(&identity);
            let len = (eap.len() as u16).to_be_bytes();
            eap[2..4].copy_from_slice(&len);
            tokio::spawn(async move { smf.relay(&reference, eap).await });
            return;
        }
        tokio::spawn(async move { smf.command(&reference, &target, EAP_IDENTITY_REQUEST.to_vec()).await });
    }

    /// A PDU SESSION AUTHENTICATION COMMAND with `eap` to the UE, sent again
    /// each time T3590 expires until it answers.
    async fn command(self: &Arc<Self>, reference: &str, target: &UeSession, eap: Vec<u8>) {
        let command = gsm::authentication_command(target.psi, eap);
        let round = {
            let mut all = self.authenticating.lock().unwrap_or_else(|e| e.into_inner());
            let Some(a) = all.get_mut(reference) else { return };
            a.round += 1;
            a.round
        };
        if let Err(e) = self.n1n2_to(target, Some(command.clone()), None).await {
            tracing::warn!(supi = %target.supi, error = %e, "PDU session authentication command: N1N2 transfer failed");
            self.give_up(reference, cause::NETWORK_FAILURE, None).await;
            return;
        }
        let timer = Duration::from_secs(u64::from(self.config.t3590.max(1)));
        let (smf, reference, target) = (self.clone(), reference.to_string(), target.clone());
        tokio::spawn(async move {
            let waiting = |smf: &Smf| {
                smf.authenticating
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&reference)
                    .is_some_and(|a| a.round == round)
            };
            for sent in 1..=MAX_RETRANSMISSIONS + 1 {
                tokio::time::sleep(timer).await;
                if !waiting(&smf) {
                    return;
                }
                if sent > MAX_RETRANSMISSIONS {
                    break;
                }
                tracing::info!(supi = %target.supi, psi = target.psi, sent, "T3590 expired; the authentication command is sent again");
                if let Err(e) = smf.n1n2_to(&target, Some(command.clone()), None).await {
                    tracing::warn!(supi = %target.supi, error = %e, "N1N2 transfer failed");
                }
            }
            tracing::warn!(supi = %target.supi, psi = target.psi, "no answer to the authentication command; session rejected");
            smf.give_up(&reference, cause::USER_AUTHENTICATION_OR_AUTHORIZATION_FAILED, None)
                .await;
        });
    }

    /// The AMF's update for a session being authenticated: the UE's PDU
    /// SESSION AUTHENTICATION COMPLETE goes to the DN-AAA. Anything else
    /// waits for the session.
    pub(crate) fn authentication_update(self: &Arc<Self>, reference: &str, n1: Option<&[u8]>) {
        let message = n1.and_then(|n1| GsmMessage::decode(n1).ok());
        match message.map(|m| m.body) {
            Some(GsmBody::AuthenticationComplete { eap }) => {
                // Answered: T3590 stops.
                if let Some(a) = self
                    .authenticating
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_mut(reference)
                {
                    a.round += 1;
                }
                let (smf, reference) = (self.clone(), reference.to_string());
                tokio::spawn(async move { smf.relay(&reference, eap).await });
            }
            other => tracing::debug!(%reference, ?other, "update for a session being authenticated; ignored"),
        }
    }

    /// The AMF released the session before it was authenticated: it goes.
    pub(crate) fn authentication_released(&self, reference: &str) -> bool {
        let gone = self
            .authenticating
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(reference);
        if let Some(a) = &gone {
            tracing::info!(supi = %a.e.supi, psi = a.e.psi, "PDU session released while being authenticated");
        }
        gone.is_some()
    }

    /// The UE's EAP message to the DN-AAA, and its answer back.
    async fn relay(self: &Arc<Self>, reference: &str, eap: Vec<u8>) {
        let (client, identity, state, target, gpsi) = {
            let mut all = self.authenticating.lock().unwrap_or_else(|e| e.into_inner());
            let Some(a) = all.get_mut(reference) else { return };
            // EAP-Response/Identity: the identity.
            if a.identity.is_none() && eap.first() == Some(&2) && eap.get(4) == Some(&1) {
                a.identity = Some(eap.get(5..).unwrap_or_default().to_vec());
            }
            (
                a.client.clone(),
                a.identity.clone().unwrap_or_default(),
                a.state.clone(),
                to(&a.e),
                a.e.data.gpsi.as_ref().map(|g| g.to_string()),
            )
        };
        let request = radius::Request {
            user_name: &identity,
            eap: &eap,
            state: state.as_deref(),
            calling_station_id: gpsi.as_deref().and_then(|g| g.strip_prefix("msisdn-")),
        };
        match client.access_request(&request).await {
            Ok(radius::Answer::Challenge { eap, state }) => {
                if let Some(a) = self
                    .authenticating
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_mut(reference)
                {
                    a.state = state;
                }
                self.command(reference, &target, eap).await;
            }
            Ok(radius::Answer::Accept { eap, framed_ip }) => {
                let Some(mut a) = self
                    .authenticating
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(reference)
                else {
                    return;
                };
                tracing::info!(supi = %target.supi, psi = target.psi, "authenticated by the DN-AAA");
                a.e.eap = eap;
                a.e.framed_ip = framed_ip;
                a.e.aaa_identity = Some(a.identity.clone().unwrap_or_default());
                let (pti, status_uri) = (a.e.pti, a.e.data.sm_context_status_uri.to_string());
                if let Err((gsm_cause, _)) = crate::pdu_session::establish(self, a.e).await {
                    self.reject(&target, pti, &status_uri, gsm_cause, None).await;
                }
            }
            Ok(radius::Answer::Reject { eap }) => {
                tracing::info!(supi = %target.supi, psi = target.psi, "not authenticated by the DN-AAA");
                self.give_up(reference, cause::USER_AUTHENTICATION_OR_AUTHORIZATION_FAILED, eap)
                    .await;
            }
            Err(e) => {
                tracing::warn!(supi = %target.supi, error = %e, "the DN-AAA did not answer");
                self.give_up(reference, cause::NETWORK_FAILURE, None).await;
            }
        }
    }

    /// The session is not set up: rejected to the UE, with `eap`.
    async fn give_up(&self, reference: &str, gsm_cause: u8, eap: Option<Vec<u8>>) {
        let Some(a) = self
            .authenticating
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(reference)
        else {
            return;
        };
        let status_uri = a.e.data.sm_context_status_uri.to_string();
        self.reject(&to(&a.e), a.e.pti, &status_uri, gsm_cause, eap).await;
    }

    /// PDU SESSION ESTABLISHMENT REJECT to the UE, then the SM context is
    /// released at the AMF (it was created there).
    async fn reject(&self, target: &UeSession, pti: u8, status_uri: &str, gsm_cause: u8, eap: Option<Vec<u8>>) {
        let reject = gsm::establishment_reject_with_eap(target.psi, pti, gsm_cause, eap);
        if let Err(e) = self.n1n2_to(target, Some(reject), None).await {
            tracing::warn!(supi = %target.supi, error = %e, "PDU session establishment reject: N1N2 transfer failed");
        }
        if status_uri.is_empty() {
            return;
        }
        let body = json!({ "statusInfo": { "resourceStatus": "RELEASED" } });
        // Secondary authentication is not done for home-routed sessions.
        let client = self.client.callback(crate::pdu_session::status_callback(false), 1);
        if let Err(e) = client.post::<_, Value>(status_uri, &body).await {
            tracing::warn!(supi = %target.supi, error = %e, "SM context status notification failed");
        }
    }
}

impl Smf {
    /// Accounting for a session the DN-AAA authenticated, if it takes it:
    /// Start, or with the session's traffic, Stop.
    pub(crate) async fn account(&self, c: &crate::session::SmContext, stop: Option<&VolumeMeasurement>) {
        let (Some(session), Some(aaa)) = (
            &c.dn_aaa,
            self.dnn(&c.dnn, &c.s_nssai).and_then(|d| d.config.dn_aaa.clone()),
        ) else {
            return;
        };
        let Some(server) = aaa.accounting else { return };
        let status = if stop.is_some() {
            radius::ACCOUNTING_STOP
        } else {
            radius::ACCOUNTING_START
        };
        let mut attributes = vec![
            (radius::attr::ACCT_STATUS_TYPE, status.to_be_bytes().to_vec()),
            (radius::attr::ACCT_SESSION_ID, session.session_id.as_bytes().to_vec()),
            (radius::attr::USER_NAME, session.user_name.clone()),
        ];
        if let Some(ue_ipv4) = c.ue_ipv4 {
            attributes.push((radius::attr::FRAMED_IP_ADDRESS, ue_ipv4.octets().to_vec()));
        }
        if let Some(msisdn) = c.gpsi.as_deref().and_then(|g| g.strip_prefix("msisdn-")) {
            attributes.push((radius::attr::CALLING_STATION_ID, msisdn.as_bytes().to_vec()));
        }
        if let Some(usage) = stop {
            // Input: from the UE (uplink); each in octets and 2^32 words.
            for (octets, words, n) in [
                (
                    radius::attr::ACCT_INPUT_OCTETS,
                    radius::attr::ACCT_INPUT_GIGAWORDS,
                    usage.uplink_octets,
                ),
                (
                    radius::attr::ACCT_OUTPUT_OCTETS,
                    radius::attr::ACCT_OUTPUT_GIGAWORDS,
                    usage.downlink_octets,
                ),
            ] {
                attributes.push((octets, (n as u32).to_be_bytes().to_vec()));
                attributes.push((words, ((n >> 32) as u32).to_be_bytes().to_vec()));
            }
            let seconds = (Utc::now() - session.started).num_seconds().max(0);
            attributes.push((
                radius::attr::ACCT_SESSION_TIME,
                u32::try_from(seconds).unwrap_or(u32::MAX).to_be_bytes().to_vec(),
            ));
        }
        let client = radius::Client::new(server, &aaa.secret, Duration::from_millis(aaa.timeout_ms.max(1)));
        match client.accounting_request(attributes).await {
            Ok(()) => tracing::debug!(supi = %c.supi, psi = c.pdu_session_id, status, "accounted to the DN-AAA"),
            Err(e) => tracing::warn!(supi = %c.supi, psi = c.pdu_session_id, error = %e, "RADIUS accounting failed"),
        }
    }

    /// Take Disconnect-Requests from the DN-AAAs on `socket` while the SMF
    /// is there.
    pub(crate) async fn serve_disconnect(smf: Weak<Smf>, socket: UdpSocket) {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let Some(smf) = smf.upgrade() else { return };
            let Some(answer) = smf.disconnect(&buf[..n], from) else {
                continue;
            };
            if let Err(e) = socket.send_to(&answer, from).await {
                tracing::warn!(%from, error = %e, "RADIUS Disconnect answer not sent");
            }
        }
    }

    /// A Disconnect-Request from `from`: the answer, if it authenticates as
    /// from one of the DN-AAAs; the sessions it names are released.
    fn disconnect(self: &Arc<Self>, bytes: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
        let request = radius::Packet::decode(bytes)?;
        if request.code != radius::DISCONNECT_REQUEST {
            return None;
        }
        // The DNNs whose DN-AAA this is.
        let dnns: Vec<(String, String)> = self
            .config
            .dnns
            .iter()
            .filter_map(|d| {
                let aaa = d.dn_aaa.as_ref()?;
                (aaa.server.ip() == from.ip() && request.authentic_request(aaa.secret.as_bytes()))
                    .then(|| (d.dnn.to_ascii_lowercase(), aaa.secret.clone()))
            })
            .collect();
        let Some((_, secret)) = dnns.first().cloned() else {
            tracing::warn!(%from, "RADIUS Disconnect-Request that does not authenticate; ignored");
            return None;
        };
        let session_id = request.joined(radius::attr::ACCT_SESSION_ID);
        let framed_ip = request
            .joined(radius::attr::FRAMED_IP_ADDRESS)
            .and_then(|v| <[u8; 4]>::try_from(v).ok())
            .map(std::net::Ipv4Addr::from);
        let user_name = request.joined(radius::attr::USER_NAME);
        let named: Vec<String> = if session_id.is_none() && framed_ip.is_none() && user_name.is_none() {
            Vec::new()
        } else {
            self.contexts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .filter(|(_, c)| {
                    let Some(s) = &c.dn_aaa else { return false };
                    dnns.iter().any(|(d, _)| c.dnn.eq_ignore_ascii_case(d))
                        && session_id.as_ref().is_none_or(|id| *id == s.session_id.as_bytes())
                        && framed_ip.is_none_or(|ip| Some(ip) == c.ue_ipv4)
                        && user_name.as_ref().is_none_or(|u| *u == s.user_name)
                })
                .map(|(r, _)| r.clone())
                .collect()
        };
        let mut answer = radius::Packet {
            code: radius::DISCONNECT_ACK,
            id: request.id,
            authenticator: request.authenticator,
            attributes: Vec::new(),
        };
        if named.is_empty() {
            tracing::info!(%from, "RADIUS Disconnect-Request for no session");
            answer.code = radius::DISCONNECT_NAK;
            answer.attributes.push((
                radius::attr::ERROR_CAUSE,
                SESSION_CONTEXT_NOT_FOUND.to_be_bytes().to_vec(),
            ));
        }
        for reference in named {
            tracing::info!(%from, %reference, "the DN-AAA disconnects the session");
            let smf = self.clone();
            tokio::spawn(async move {
                smf.release_by_network(&reference, cause::USER_AUTHENTICATION_OR_AUTHORIZATION_FAILED)
                    .await
            });
        }
        Some(answer.answer(request.authenticator, secret.as_bytes()))
    }
}
