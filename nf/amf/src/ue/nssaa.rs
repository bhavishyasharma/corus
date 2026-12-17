//! Network slice-specific authentication and authorization (NSSAA, TS
//! 23.502 §4.2.9, TS 24.501 §5.4.7), with the NSSAAF (Nnssaaf_NSSAA, TS
//! 29.526).
//!
//! The S-NSSAIs of the UE's subscription marked `requiredAuthnAuthz` are
//! not allowed until NSSAA for them succeeds: REGISTRATION ACCEPT carries
//! them as the Pending NSSAI (with the NSSAA to be performed indicator if
//! none is allowed meanwhile). Once the UE is registered, and on each later
//! connection while any is pending, the registered loop authenticates them
//! one at a time: the AMF asks the UE for its EAP identity for the S-NSSAI
//! (NETWORK SLICE-SPECIFIC AUTHENTICATION COMMAND), then relays EAP between
//! the UE and the NSSAAF, which speaks to the AAA server, until the NSSAAF
//! gives the result, which the UE gets in NETWORK SLICE-SPECIFIC
//! AUTHENTICATION RESULT. When none is left, a CONFIGURATION UPDATE COMMAND
//! gives the UE its new Allowed NSSAI, those that failed rejected with
//! cause #3 (TS 24.501 §9.11.3.46); if nothing is allowed, the UE is
//! deregistered with #62 (TS 24.501 §5.4.7.3).
//!
//! The AAA server may have an S-NSSAI authenticated again, or revoke it,
//! through the NSSAAF's notifications (TS 23.502 §4.2.9.3, §4.2.9.4), at
//! the URIs the AMF gave: re-authentication runs again in CM-CONNECTED; a
//! revoked S-NSSAI is no longer allowed.
//!
//! A UE with neither emergency registration nor a GPSI cannot be
//! authenticated (the NSSAAF names it by its GPSI): its S-NSSAIs subject to
//! NSSAA are rejected; so are they when the NSSAAF cannot be reached.

use std::time::Duration;

use corus_nas::gmm::{GmmBody, GmmMessage};
use corus_nas::security::header_type;
use corus_nas::types::SNssai;
use serde_json::{Value, json};
use tokio::time::Instant;

use super::{MAX_RETRANSMISSIONS, Step, Ue, snssai_json};

/// T3575 (TS 24.501 §10.2): the AMF's wait for NETWORK SLICE-SPECIFIC
/// AUTHENTICATION COMPLETE.
const T3575: Duration = Duration::from_secs(15);

/// Rejected S-NSSAI cause #3 (TS 24.501 §9.11.3.46): not available due to
/// the failed or revoked network slice-specific authentication and
/// authorization.
pub(super) const NSSAA_FAILED: u8 = 3;

/// EAP codes (RFC 3748 §4).
const EAP_REQUEST: u8 = 1;
const EAP_SUCCESS: u8 = 3;
/// EAP type Identity (RFC 3748 §5.1).
const EAP_IDENTITY: u8 = 1;

/// NSSAA for one S-NSSAI, under way.
#[derive(Debug)]
pub(super) struct Run {
    s_nssai: SNssai,
    /// The NSSAAF's slice authentication context, once it has the UE's
    /// EAP identity.
    auth_ctx: Option<String>,
    /// The NSSAA COMMAND, to protect afresh for each send.
    plain: Vec<u8>,
    deadline: Instant,
    sent: usize,
}

/// What the AMF knows of NSSAA for the UE.
#[derive(Debug, Default)]
pub(crate) struct Nssaa {
    /// The outcome for each S-NSSAI authenticated: whether it succeeded.
    pub(super) status: Vec<(SNssai, bool)>,
    /// S-NSSAIs to authenticate again, as the AAA server asked.
    pub(super) again: Vec<SNssai>,
    run: Option<Run>,
    /// An outcome the UE has not been told in its NSSAI.
    pub(super) changed: bool,
}

impl Nssaa {
    pub(super) fn status_of(&self, s: &SNssai) -> Option<bool> {
        self.status.iter().find(|(n, _)| n == s).map(|(_, ok)| *ok)
    }

    fn set(&mut self, s: SNssai, ok: bool) {
        self.status.retain(|(n, _)| *n != s);
        self.status.push((s, ok));
        self.changed = true;
    }

    /// When the UE's answer is due, while a run waits for it.
    pub(super) fn deadline(&self) -> Option<Instant> {
        self.run.as_ref().map(|r| r.deadline)
    }

    /// Forget a run whose connection is gone; the S-NSSAI stays pending.
    pub(super) fn connection_lost(&mut self) {
        if let Some(run) = self.run.take()
            && self.status_of(&run.s_nssai).is_some()
        {
            self.again.push(run.s_nssai);
        }
    }
}

fn plain(s: &SNssai) -> SNssai {
    SNssai::new(s.sst, s.sd)
}

fn b64(v: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(v)
}

fn unb64(v: &Value) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(v.as_str()?).ok()
}

impl Ue {
    /// Whether `s` is subject to NSSAA for the UE.
    pub(super) fn nssaa_required(&self, s: &SNssai) -> bool {
        !self.emergency
            && self
                .subscription
                .as_ref()
                .is_some_and(|sub| sub.nssaa_slices.contains(&plain(s)))
    }

    /// Of `candidates`, those the UE may use: not subject to NSSAA, or
    /// authenticated.
    pub(super) fn nssaa_allowed(&self, candidates: Vec<SNssai>) -> Vec<SNssai> {
        candidates
            .into_iter()
            .filter(|s| !self.nssaa_required(s) || self.nssaa.status_of(&plain(s)) == Some(true))
            .collect()
    }

    /// The Pending NSSAI: S-NSSAIs the UE would be allowed that await
    /// NSSAA.
    pub(super) fn pending_nssai(&self) -> Vec<SNssai> {
        self.candidate_nssai()
            .into_iter()
            .filter(|s| self.nssaa_required(s) && self.nssaa.status_of(s).is_none())
            .collect()
    }

    /// S-NSSAIs rejected for failed or revoked NSSAA.
    pub(super) fn nssaa_rejected(&self) -> Vec<(SNssai, u8)> {
        self.candidate_nssai()
            .into_iter()
            .filter(|s| self.nssaa_required(s) && self.nssaa.status_of(s) == Some(false))
            .map(|s| (s, NSSAA_FAILED))
            .collect()
    }

    /// The registered loop's NSSAA step, in CM-CONNECTED with no run under
    /// way: start the next S-NSSAI's; or, with none left and an outcome the
    /// UE has not learnt, tell it its NSSAI.
    pub(super) async fn advance_nssaa(&mut self) -> Step<()> {
        while self.nssaa.run.is_none() {
            let next = match self.nssaa.again.pop() {
                Some(s) => Some(s),
                None => self.pending_nssai().first().copied(),
            };
            let Some(s_nssai) = next else { break };
            let Some(_) = self.gpsi() else {
                tracing::warn!(supi = ?self.supi, ?s_nssai, "no GPSI for NSSAA; S-NSSAI rejected");
                self.nssaa.set(s_nssai, false);
                continue;
            };
            // EAP-Request/Identity (RFC 3748 §5.1).
            let identity_request = vec![EAP_REQUEST, 1, 0, 5, EAP_IDENTITY];
            self.send_nssaa_command(s_nssai, None, identity_request).await?;
        }
        if self.nssaa.run.is_none() && std::mem::take(&mut self.nssaa.changed) {
            self.nssai_settled().await?;
        }
        Ok(())
    }

    fn gpsi(&self) -> Option<String> {
        self.subscription.as_ref().and_then(|s| s.msisdn.clone())
    }

    async fn send_nssaa_command(
        &mut self,
        s_nssai: SNssai,
        auth_ctx: Option<String>,
        eap_message: Vec<u8>,
    ) -> Step<()> {
        let plain = GmmMessage::new(GmmBody::NssaaCommand { s_nssai, eap_message })
            .encode()
            .expect("encodes");
        tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, ?s_nssai, "NSSAA command");
        let nas = self.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &plain)?;
        self.nssaa.run = Some(Run {
            s_nssai,
            auth_ctx,
            plain,
            deadline: Instant::now() + T3575,
            sent: 1,
        });
        self.send_nas(nas).await
    }

    /// T3575 expired: send the command again, or on the fifth expiry give
    /// the S-NSSAI up as failed.
    pub(super) async fn nssaa_expired(&mut self) -> Step<()> {
        let Some(mut run) = self.nssaa.run.take() else {
            return Ok(());
        };
        if run.deadline > Instant::now() {
            self.nssaa.run = Some(run);
            return Ok(());
        }
        if run.sent > MAX_RETRANSMISSIONS {
            tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, s_nssai = ?run.s_nssai, "no NSSAA COMPLETE; failed");
            self.nssaa.set(run.s_nssai, false);
            return Ok(());
        }
        let nas = self.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &run.plain)?;
        run.sent += 1;
        run.deadline = Instant::now() + T3575;
        self.nssaa.run = Some(run);
        self.send_nas(nas).await
    }

    /// NETWORK SLICE-SPECIFIC AUTHENTICATION COMPLETE: the UE's EAP message
    /// to the NSSAAF, whose answer goes back to the UE.
    pub(super) async fn nssaa_complete(&mut self, s_nssai: SNssai, eap_message: Vec<u8>) -> Step<()> {
        let Some(run) = self.nssaa.run.take_if(|r| r.s_nssai == plain(&s_nssai)) else {
            tracing::debug!(?s_nssai, "NSSAA COMPLETE for no NSSAA under way");
            return Ok(());
        };
        match self.ask_nssaaf(&run, &eap_message).await {
            Some(Answer::Continue { auth_ctx, eap_message }) => {
                self.send_nssaa_command(run.s_nssai, Some(auth_ctx), eap_message).await
            }
            Some(Answer::Result { ok, eap_message }) => {
                tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, s_nssai = ?run.s_nssai, ok, "NSSAA result");
                self.nssaa.set(run.s_nssai, ok);
                let result = GmmMessage::new(GmmBody::NssaaResult {
                    s_nssai: run.s_nssai,
                    eap_message,
                })
                .encode()
                .expect("encodes");
                let nas = self.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &result)?;
                self.send_nas(nas).await
            }
            None => {
                self.nssaa.set(run.s_nssai, false);
                Ok(())
            }
        }
    }

    /// Relay the UE's EAP message: the UE's EAP identity creates the slice
    /// authentication context, later messages confirm it.
    async fn ask_nssaaf(&self, run: &Run, eap_message: &[u8]) -> Option<Answer> {
        let Some(root) = self.amf.nssaaf_api_root().await else {
            tracing::warn!(supi = ?self.supi, "no NSSAAF; NSSAA failed");
            return None;
        };
        let gpsi = self.gpsi()?;
        let snssai = snssai_json(&run.s_nssai);
        let supi = self.supi.as_deref().unwrap_or_default();
        let callbacks = format!("{}/namf-callback/v1/nssaa/{supi}", self.amf.sbi_api_root());
        let response = match &run.auth_ctx {
            None => {
                let info = json!({
                    "gpsi": gpsi,
                    "snssai": snssai,
                    "eapIdRsp": b64(eap_message),
                    "amfInstanceId": self.amf.nf_instance_id.to_string(),
                    "reauthNotifUri": format!("{callbacks}/reauth"),
                    "revocNotifUri": format!("{callbacks}/revocation"),
                });
                let url = format!("{root}/nnssaaf-nssaa/v1/slice-authentications");
                self.amf.client.post::<_, Value>(&url, &info).await
            }
            Some(ctx) => {
                let data = json!({ "gpsi": gpsi, "snssai": snssai, "eapMessage": b64(eap_message) });
                let url = format!("{root}/nnssaaf-nssaa/v1/slice-authentications/{ctx}");
                self.amf.client.put::<_, Value>(&url, &data).await
            }
        };
        let body = match response {
            Ok(r) => r.body.unwrap_or_default(),
            Err(e) => {
                tracing::warn!(supi = ?self.supi, error = %e, "NSSAAF failed; NSSAA failed");
                return None;
            }
        };
        let eap_message = unb64(&body["eapMessage"])?;
        let result = match body["authResult"].as_str() {
            Some("EAP_SUCCESS") => Some(true),
            Some("EAP_FAILURE") => Some(false),
            _ => None,
        };
        // An EAP Success or Failure ends it, authResult or not (RFC 3748
        // §4.2).
        let code = eap_message.first().copied();
        let ended = result.or(match code {
            Some(EAP_SUCCESS) => Some(true),
            Some(4) => Some(false),
            _ => None,
        });
        Some(match ended {
            Some(ok) => Answer::Result { ok, eap_message },
            None => Answer::Continue {
                auth_ctx: body["authCtxId"]
                    .as_str()
                    .map(str::to_string)
                    .or_else(|| run.auth_ctx.clone())?,
                eap_message,
            },
        })
    }

    /// NSSAA is over for now: the UE gets its new Allowed NSSAI, or is
    /// deregistered if none is left (TS 24.501 §5.4.7.3).
    async fn nssai_settled(&mut self) -> Step<()> {
        let allowed = self.allowed_nssai();
        // A revoked S-NSSAI's PDU sessions go (TS 23.502 §4.2.9.4).
        self.release_sessions_outside(&allowed).await;
        if allowed.is_empty() && self.pending_nssai().is_empty() {
            tracing::warn!(supi = ?self.supi, "no S-NSSAI allowed after NSSAA");
            self.deregistration = Some(super::Deregistration::NoSlices);
            return Ok(());
        }
        if std::mem::take(&mut self.context_due) {
            return self.context_with_nssai().await;
        }
        self.configuration_update(false, true).await
    }

    /// An S-NSSAI to authenticate again (TS 23.502 §4.2.9.3), or revoked
    /// (§4.2.9.4), as the NSSAAF notified.
    pub(super) fn nssaa_notified(&mut self, s_nssai: SNssai, revoked: bool) {
        let s_nssai = plain(&s_nssai);
        if !self.nssaa_required(&s_nssai) {
            return;
        }
        tracing::info!(supi = ?self.supi, ?s_nssai, revoked, "NSSAA notification");
        if revoked {
            self.nssaa.set(s_nssai, false);
            self.nssaa.again.retain(|s| *s != s_nssai);
        } else if !self.nssaa.again.contains(&s_nssai) {
            self.nssaa.again.push(s_nssai);
        }
    }
}

/// The NSSAAF's answer.
enum Answer {
    /// Another EAP message for the UE.
    Continue { auth_ctx: String, eap_message: Vec<u8> },
    /// The outcome, with the EAP Success or Failure for the UE.
    Result { ok: bool, eap_message: Vec<u8> },
}
