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

use std::sync::Arc;
use std::time::Duration;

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
}

/// EAP-Request/Identity (RFC 3748 §5.1), identifier 1.
const EAP_IDENTITY_REQUEST: [u8; 5] = [1, 1, 0, 5, 1];

fn to(e: &Establishing) -> UeSession {
    UeSession {
        supi: e.supi.clone(),
        psi: e.psi,
        amf_instance_id: e.data.serving_nf_id.to_string(),
        s_nssai: e.s_nssai,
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
        tracing::info!(supi = %e.supi, psi = e.psi, dnn = %e.dnn, server = %aaa.server, "secondary authentication");
        self.authenticating.lock().unwrap_or_else(|e| e.into_inner()).insert(
            reference.clone(),
            Authenticating {
                e,
                client,
                identity: None,
                state: None,
            },
        );
        let smf = self.clone();
        tokio::spawn(async move {
            let command = gsm::authentication_command(target.psi, EAP_IDENTITY_REQUEST.to_vec());
            if let Err(e) = smf.n1n2_to(&target, Some(command), None).await {
                tracing::warn!(supi = %target.supi, error = %e, "PDU session authentication command: N1N2 transfer failed");
                smf.give_up(&reference, cause::NETWORK_FAILURE, None).await;
            }
        });
    }

    /// The AMF's update for a session being authenticated: the UE's PDU
    /// SESSION AUTHENTICATION COMPLETE goes to the DN-AAA. Anything else
    /// waits for the session.
    pub(crate) fn authentication_update(self: &Arc<Self>, reference: &str, n1: Option<&[u8]>) {
        let message = n1.and_then(|n1| GsmMessage::decode(n1).ok());
        match message.map(|m| m.body) {
            Some(GsmBody::AuthenticationComplete { eap }) => {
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
                let command = gsm::authentication_command(target.psi, eap);
                if let Err(e) = self.n1n2_to(&target, Some(command), None).await {
                    tracing::warn!(supi = %target.supi, error = %e, "PDU session authentication command: N1N2 transfer failed");
                    self.give_up(reference, cause::NETWORK_FAILURE, None).await;
                }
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
        if let Err(e) = self.client.post::<_, Value>(status_uri, &body).await {
            tracing::warn!(supi = %target.supi, error = %e, "SM context status notification failed");
        }
    }
}
