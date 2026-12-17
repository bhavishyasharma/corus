//! Generic UE configuration update (TS 24.501 §5.4.4) and 5G-GUTI
//! reallocation (TS 33.501 §6.12.3).
//!
//! The AMF gives a registered UE a new 5G-GUTI in the REGISTRATION ACCEPT
//! of each mobility and periodic registration update, and by CONFIGURATION
//! UPDATE COMMAND after a SERVICE REQUEST that answers paging. Until the UE
//! confirms it (REGISTRATION COMPLETE, CONFIGURATION UPDATE COMPLETE, or an
//! initial NAS message with the new 5G-GUTI), both the old and the new
//! 5G-GUTI reach the UE, and the UE is paged with the old one (TS 24.501
//! §5.4.4.5, §5.5.1.3.8).
//!
//! In CM-CONNECTED the command, or an accept with a new 5G-GUTI, is
//! pending while the registered loop serves the UE's other messages: it is
//! sent again on each expiry of its timer (T3555 or T3550), and given up on
//! the fifth, the UE keeping both 5G-GUTIs.

use std::time::Duration;

use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::security::header_type;
use corus_nas::types::{Guti, MobileIdentity, Nssai};
use tokio::time::Instant;

use super::{MAX_RETRANSMISSIONS, Step, Ue};

/// Configuration update indication (TS 24.501 §9.11.3.18): acknowledgement
/// requested.
const ACK: u8 = 0x01;

/// A REGISTRATION ACCEPT or CONFIGURATION UPDATE COMMAND that waits for the
/// UE's COMPLETE.
#[derive(Debug)]
pub(super) struct Pending {
    /// The message, to protect afresh for each send.
    plain: Vec<u8>,
    /// What answers it: REGISTRATION COMPLETE for an accept, CONFIGURATION
    /// UPDATE COMPLETE for a command.
    accept: bool,
    timer: Duration,
    deadline: Instant,
    sent: usize,
}

impl Pending {
    fn completed_by(&self, body: &GmmBody) -> bool {
        if self.accept {
            matches!(body, GmmBody::RegistrationComplete)
        } else {
            matches!(body, GmmBody::ConfigurationUpdateComplete)
        }
    }
}

impl Ue {
    /// A new 5G-GUTI for the UE, routed to this task with the old one,
    /// which stays valid until the UE confirms the new (an unconfirmed
    /// earlier one is dropped).
    pub(super) async fn reallocate_guti(&mut self) -> Guti {
        let amf = self.amf.clone();
        let guti = Guti {
            plmn: amf.config.guami.plmn(),
            amf_region_id: amf.config.guami.region_id,
            amf_set_id: amf.config.guami.set_id,
            amf_pointer: amf.config.guami.pointer,
            tmsi: self.new_tmsi().await,
        };
        match (self.guti.replace(guti.clone()), &self.old_guti) {
            (Some(unconfirmed), Some(_)) => amf.free_guti(&unconfirmed),
            (old, None) => self.old_guti = old,
            (None, Some(_)) => {}
        }
        guti
    }

    /// The UE uses its new 5G-GUTI: the old one is released.
    pub(super) fn guti_confirmed(&mut self) {
        if let Some(old) = self.old_guti.take() {
            tracing::debug!(supi = ?self.supi, tmsi = format!("{:08x}", old.tmsi), "old 5G-GUTI released");
            self.amf.free_guti(&old);
        }
    }

    /// The 5G-TMSI to page the UE with: the old one while the new is not
    /// confirmed.
    pub(super) fn paging_tmsi(&self) -> Option<u32> {
        self.old_guti.as_ref().or(self.guti.as_ref()).map(|g| g.tmsi)
    }

    /// The initial NAS message of a new connection names the UE by its
    /// new 5G-GUTI (or 5G-S-TMSI): it is confirmed.
    pub(super) fn identified_by(&mut self, nas: &[u8]) {
        let (Some(guti), Some(_)) = (&self.guti, &self.old_guti) else {
            return;
        };
        let tmsi = match super::update::cleartext(nas).map(|m| m.body) {
            Some(GmmBody::ServiceRequest {
                s_tmsi: MobileIdentity::STmsi(s),
                ..
            }) => s.tmsi,
            Some(GmmBody::RegistrationRequest {
                mobile_identity: MobileIdentity::Guti(g),
                ..
            }) => g.tmsi,
            _ => return,
        };
        if tmsi == guti.tmsi {
            self.guti_confirmed();
        }
    }

    /// CONFIGURATION UPDATE COMMAND, acknowledgement requested (TS 24.501
    /// §5.4.4.2), left pending for the registered loop: with a new 5G-GUTI
    /// if `new_guti`, and with what the UE's subscription gives it if
    /// `subscribed`: its Allowed and Configured NSSAI, its Service Area
    /// List (M7) and its LADN information. While a new 5G-GUTI is unconfirmed, the command carries it
    /// again, so that its COMPLETE confirms it.
    pub(super) async fn configuration_update(&mut self, new_guti: bool, subscribed: bool) -> Step<()> {
        let plain = self.configuration_command(new_guti, subscribed).await;
        let timer = Duration::from_secs(self.amf.config.timers.t3555);
        self.send_pending(Pending {
            plain,
            accept: false,
            timer,
            deadline: Instant::now(),
            sent: 0,
        })
        .await
    }

    /// The UE, connected without a UE context in the gNB, has an Allowed
    /// NSSAI at last: INITIAL CONTEXT SETUP REQUEST with the CONFIGURATION
    /// UPDATE COMMAND that gives it, left pending.
    pub(super) async fn context_with_nssai(&mut self) -> Step<()> {
        let plain = self.configuration_command(false, true).await;
        let nas = self.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &plain)?;
        self.context_setup(nas, Vec::new()).await?;
        let timer = Duration::from_secs(self.amf.config.timers.t3555);
        self.pending = Some(Pending {
            plain,
            accept: false,
            timer,
            deadline: Instant::now() + timer,
            sent: 1,
        });
        Ok(())
    }

    /// The CONFIGURATION UPDATE COMMAND of [`Ue::configuration_update`].
    async fn configuration_command(&mut self, new_guti: bool, subscribed: bool) -> Vec<u8> {
        let guti = if new_guti {
            Some(self.reallocate_guti().await)
        } else {
            self.old_guti.as_ref().and(self.guti.clone())
        };
        let mut command = GmmMessage::new(GmmBody::ConfigurationUpdateCommand);
        command
            .ies
            .set(iei::CONFIGURATION_UPDATE_INDICATION, vec![ACK])
            .expect("defined");
        if let Some(guti) = guti {
            command
                .ies
                .set(iei::GUTI, MobileIdentity::Guti(guti).encode().expect("encodes"))
                .expect("defined");
        }
        if subscribed {
            let service_area = self.restrictions().cloned().unwrap_or_default();
            command
                .ies
                .set(
                    iei::SERVICE_AREA_LIST,
                    service_area.service_area_list(&self.amf.config.guami.plmn()),
                )
                .expect("defined");
            command
                .ies
                .set(iei::ALLOWED_NSSAI, Nssai(self.allowed_nssai()).encode())
                .expect("defined");
            if let Some(rejected) = self.rejected_nssai() {
                command.ies.set(iei::REJECTED_NSSAI, rejected).expect("defined");
            }
            let pending = self.pending_nssai();
            if !pending.is_empty() {
                command
                    .ies
                    .set(iei::PENDING_NSSAI, Nssai(pending).encode())
                    .expect("defined");
            }
            command
                .ies
                .set(iei::CONFIGURED_NSSAI, Nssai(self.configured_nssai()).encode())
                .expect("defined");
            // The LADNs as the subscription now gives them; empty, the UE
            // deletes those it had (TS 24.501 §5.4.4.3).
            command
                .ies
                .set(iei::LADN_INFORMATION, self.ladn_information())
                .expect("defined");
        }
        tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, supi = ?self.supi, new_guti, subscribed, "configuration update");
        command.encode().expect("encodes")
    }

    /// A REGISTRATION ACCEPT with a new 5G-GUTI, already sent, that waits
    /// for REGISTRATION COMPLETE under T3550.
    pub(super) fn accept_pending(&mut self, plain: Vec<u8>) {
        let timer = self.amf.t3550();
        self.pending = Some(Pending {
            plain,
            accept: true,
            timer,
            deadline: Instant::now() + timer,
            sent: 1,
        });
    }

    /// Send the pending message (again), with its timer started.
    async fn send_pending(&mut self, mut pending: Pending) -> Step<()> {
        let nas = self.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &pending.plain)?;
        pending.sent += 1;
        pending.deadline = Instant::now() + pending.timer;
        self.pending = Some(pending);
        self.send_nas(nas).await
    }

    /// When the pending message's timer expires, if one is pending.
    pub(super) fn pending_deadline(&self) -> Option<Instant> {
        self.pending.as_ref().map(|p| p.deadline)
    }

    /// The pending message's timer expired: send it again, or on the fifth
    /// expiry give up, both 5G-GUTIs staying valid (TS 24.501 §5.4.4.5 c,
    /// §5.5.1.3.8).
    pub(super) async fn pending_expired(&mut self) -> Step<()> {
        let Some(pending) = self.pending.take() else {
            return Ok(());
        };
        if pending.deadline > Instant::now() {
            self.pending = Some(pending);
            return Ok(());
        }
        if pending.sent > MAX_RETRANSMISSIONS {
            tracing::warn!(
                amf_ue_ngap_id = self.amf_ue_ngap_id,
                accept = pending.accept,
                "no COMPLETE from the UE; procedure aborted"
            );
            return Ok(());
        }
        self.send_pending(pending).await
    }

    /// A 5GMM message from the UE in the registered state: whether it
    /// completes the pending procedure, which is then done.
    pub(super) fn completes_pending(&mut self, message: &GmmMessage) -> bool {
        if !self.pending.as_ref().is_some_and(|p| p.completed_by(&message.body)) {
            return false;
        }
        self.pending = None;
        self.guti_confirmed();
        true
    }
}
