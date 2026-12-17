//! Mobility and periodic registration updates (TS 23.502 §4.2.2.2.2, TS
//! 24.501 §5.5.1.3).
//!
//! A registered UE sends a REGISTRATION REQUEST for mobility updating when
//! it enters a tracking area outside its TAI list, and for periodic
//! updating when T3512 expires in CM-IDLE. The request carries the UE's
//! 5G-GUTI, so the gNB task routes it to this UE's task, which keeps its
//! context: the NAS security context, the subscription and the PDU
//! sessions.
//!
//! The request is checked with the current NAS security context; if it
//! does not verify, the UE is authenticated again in place. The AMF then
//! releases the sessions the UE no longer has (its PDU session status),
//! sets up the user plane of those it has uplink data for (or of all of
//! them, if it was being paged), and accepts with a new TAI list and T3512.
//! With a follow-on request or sessions to set up, the accept goes in an
//! INITIAL CONTEXT SETUP REQUEST and the UE stays in CM-CONNECTED;
//! otherwise the connection is released and the UE returns to CM-IDLE with
//! its mobile reachable timer started afresh.

use corus_nas::gmm::{GmmBody, GmmMessage, RegistrationType, iei};
use corus_nas::security::header_type;
use corus_nas::{NasMessage, decode};

use super::idle::{Resumed, psi_bitmap, to_psi_bitmap};
use super::{Abort, Step, Ue, gmm_cause, read_unverified};
use crate::ngap::cause;

/// An initial NAS message, read without checking its integrity.
pub(super) fn cleartext(nas: &[u8]) -> Option<GmmMessage> {
    match decode(nas).ok()? {
        NasMessage::Gmm(m) => Some(m),
        NasMessage::Protected(p) => read_unverified(&p),
        NasMessage::Gsm(_) => None,
    }
}

impl Ue {
    /// A REGISTRATION REQUEST as the initial NAS message of a UE in
    /// CM-IDLE. `paged`: the AMF is paging the UE, and the request is its
    /// answer (TS 23.502 §4.2.3.3), so its sessions are set up.
    pub(super) async fn registration_update(&mut self, nas: &[u8], paged: bool) -> Step<Resumed> {
        let Some(outer) = cleartext(nas) else {
            return self.reject_update(gmm_cause::UE_IDENTITY_CANNOT_BE_DERIVED).await;
        };
        let GmmBody::RegistrationRequest {
            registration_type,
            ngksi,
            ..
        } = outer.body
        else {
            return self.reject_update(gmm_cause::PROTOCOL_ERROR).await;
        };

        // Integrity protected with the key set the UE names, which must be
        // the current one (TS 24.501 §4.4.4.3).
        let current = self.security.as_ref().map(|c| c.ngksi);
        let protected = matches!(decode(nas), Ok(NasMessage::Protected(_)));
        let verified = if protected && !ngksi.mapped && Some(ngksi.ksi) == current {
            self.uplink(nas)
        } else {
            None
        };
        let request = match verified {
            Some(request) => match self.full_request(request) {
                Some(full) => full,
                None => return self.reject_update(gmm_cause::PROTOCOL_ERROR).await,
            },
            None => {
                tracing::info!(
                    amf_ue_ngap_id = self.amf_ue_ngap_id,
                    supi = ?self.supi,
                    "registration request not verified; authenticating again"
                );
                self.take_registration_ies(&outer);
                let supi = self.supi.clone().expect("registered");
                let (ksi, kseaf) = self.authenticate(&supi).await?;
                self.security_mode(ksi, kseaf).await?.unwrap_or(outer)
            }
        };
        self.take_registration_ies(&request);
        self.accept_update(registration_type, &request, paged).await
    }

    /// The full REGISTRATION REQUEST: from the ciphered NAS message
    /// container, if the UE sent its non-cleartext IEs in one (TS 24.501
    /// §4.4.6).
    pub(super) fn full_request(&self, request: GmmMessage) -> Option<GmmMessage> {
        let Some(container) = request.ies.get(iei::NAS_MESSAGE_CONTAINER) else {
            return Some(request);
        };
        let plain = self.security.as_ref()?.decipher(container).ok()?;
        GmmMessage::decode(&plain)
            .ok()
            .filter(|m| matches!(m.body, GmmBody::RegistrationRequest { .. }))
    }

    async fn accept_update(
        &mut self,
        registration_type: RegistrationType,
        request: &GmmMessage,
        paged: bool,
    ) -> Step<Resumed> {
        tracing::info!(
            amf_ue_ngap_id = self.amf_ue_ngap_id,
            supi = ?self.supi,
            registration_type = registration_type.kind,
            follow_on = registration_type.follow_on_request,
            "registration update"
        );
        if let Some(cause) = self.registration_restricted().filter(|_| !self.emergency) {
            tracing::warn!(supi = ?self.supi, cause, "registration restricted here");
            self.reject_registration(cause).await?;
            self.release(cause::normal_release()).await?;
            return Ok(Resumed::Deregistered);
        }
        self.select_slices().await;
        if self.allowed_nssai().is_empty() {
            self.reject_registration(gmm_cause::NO_NETWORK_SLICES_AVAILABLE).await?;
            self.release(cause::normal_release()).await?;
            return Ok(Resumed::Deregistered);
        }
        self.sync_sessions(request.ies.get(iei::PDU_SESSION_STATUS)).await;
        let uplink_data = request.ies.get(iei::UPLINK_DATA_STATUS).map(psi_bitmap);
        // The sessions with uplink data and those the SMFs asked to reach
        // the UE for (TS 23.502 §4.2.3.3), not every session because it was
        // paged.
        let mut wanted: Vec<u8> = uplink_data.iter().flatten().copied().collect();
        wanted.extend(self.take_requested_sessions());
        wanted.sort_unstable();
        wanted.dedup();
        wanted.retain(|p| self.sessions.contains_key(p));
        let (setup, failed) = self.activate_sessions(wanted.clone()).await;
        // A new tracking area: the other sessions' SMFs hear where the UE
        // is (TS 23.502 §4.2.2.2.2, TS 29.502 §5.2.2.3.1).
        if registration_type.kind == RegistrationType::MOBILITY_UPDATING {
            self.report_location(&wanted).await;
        }

        // A new 5G-GUTI with each update (TS 33.501 §6.12.3).
        let guti = self.reallocate_guti().await;
        let mut accept = self.registration_accept(Some(&guti), true);
        if uplink_data.is_some() && !failed.is_empty() {
            accept
                .ies
                .set(iei::PDU_SESSION_REACTIVATION_RESULT, to_psi_bitmap(failed))
                .expect("defined");
        }
        let accept = accept.encode().expect("encodes");
        let nas = self.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &accept)?;

        tracing::info!(supi = ?self.supi, sessions = self.sessions.len(), "registration updated");
        // Paged: the network has something for the UE, so the connection
        // stays (TS 24.501 §5.5.1.3.4).
        if registration_type.follow_on_request || !setup.is_empty() || paged {
            self.context_setup(nas, setup).await?;
            // REGISTRATION COMPLETE comes in CM-CONNECTED.
            self.accept_pending(accept);
            Ok(Resumed::Connected)
        } else {
            // Nothing pending: once the UE confirms its new 5G-GUTI
            // (REGISTRATION COMPLETE, T3550), release the NAS signalling
            // connection (TS 24.501 §5.5.1.3.4).
            let mut first = Some(nas);
            let t3550 = self.amf.t3550();
            let answer = self
                .exchange(
                    |ue| match first.take() {
                        Some(nas) => Ok(nas),
                        None => ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &accept),
                    },
                    t3550,
                )
                .await;
            match answer {
                Ok(m) if matches!(m.body, GmmBody::RegistrationComplete) => self.guti_confirmed(),
                Ok(m) => tracing::debug!(message_type = m.message_type(), "not REGISTRATION COMPLETE"),
                // T3550 expired a fifth time: both 5G-GUTIs stay valid.
                Err(Abort::Release(_)) => tracing::warn!(supi = ?self.supi, "no REGISTRATION COMPLETE"),
                Err(Abort::Gone) => return Err(Abort::Gone),
            }
            self.release(cause::normal_release()).await?;
            Ok(Resumed::Updated)
        }
    }

    /// A REGISTRATION REQUEST in CM-CONNECTED, as after a handover into a
    /// tracking area outside the UE's TAI list.
    pub(super) async fn connected_update(&mut self, request: GmmMessage) -> Step<()> {
        let GmmBody::RegistrationRequest { registration_type, .. } = request.body else {
            return Ok(());
        };
        if registration_type.kind == RegistrationType::INITIAL {
            tracing::warn!(supi = ?self.supi, "initial registration from a registered UE ignored");
            return self.status(gmm_cause::PROTOCOL_ERROR).await;
        }
        self.take_registration_ies(&request);
        tracing::info!(
            amf_ue_ngap_id = self.amf_ue_ngap_id,
            supi = ?self.supi,
            registration_type = registration_type.kind,
            "registration update"
        );
        self.select_slices().await;
        if self.allowed_nssai().is_empty() {
            self.reject_registration(gmm_cause::NO_NETWORK_SLICES_AVAILABLE).await?;
            return Err(Abort::Release(cause::unspecified()));
        }
        self.sync_sessions(request.ies.get(iei::PDU_SESSION_STATUS)).await;
        let guti = self.reallocate_guti().await;
        let accept = self.registration_accept(Some(&guti), true).encode().expect("encodes");
        let nas = self.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &accept)?;
        self.send_nas(nas).await?;
        self.accept_pending(accept);
        Ok(())
    }

    /// REGISTRATION REJECT, unprotected (the UE takes it so, TS 24.501
    /// §4.4.4.2), and release: the UE is deregistered and registers afresh.
    async fn reject_update(&mut self, cause_value: u8) -> Step<Resumed> {
        tracing::info!(supi = ?self.supi, cause = cause_value, "registration update rejected");
        let reject = GmmMessage::new(GmmBody::RegistrationReject { cause: cause_value })
            .encode()
            .expect("encodes");
        self.send_nas(reject).await?;
        self.release(cause::normal_release()).await?;
        Ok(Resumed::Deregistered)
    }
}
