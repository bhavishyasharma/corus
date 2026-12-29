//! Network-initiated deregistration (TS 23.502 §4.2.2.3.3, TS 24.501
//! §5.5.2.3), on the UDM's deregistration notification (TS 29.503
//! §5.3.2.3.2, `DeregistrationData`).
//!
//! A UE in CM-CONNECTED gets a DEREGISTRATION REQUEST (UE terminated), sent
//! again on each expiry of T3522; its DEREGISTRATION ACCEPT, or the fifth
//! expiry, ends the procedure, and the UE's N2 connection, sessions and
//! policy associations are released. A UE in CM-IDLE is deregistered
//! implicitly, without paging (TS 23.502 §4.2.2.3.3): it learns of it when
//! it comes back (Service Request rejected with #9) and registers again.
//!
//! When another AMF, or the MME, has taken over the UE, the UE's context is
//! removed without NAS signalling; the PDU sessions that moved with the UE
//! stay at their SMFs.
//!
//! **Another AMF** (TS 23.502 §4.2.2.2.2 step 14d). The UDM tells the old AMF
//! also when the new one is of its set, and the notification may come to
//! another AMF of the set than it was meant for, the new one included (TS
//! 29.500 §6.12.4). So the AMF asks the UDM which AMF the UE is registered
//! with ([`crate::Amf::ue_registered_elsewhere`]), and lets go of what is its
//! own only ([`Successor`]).

use std::time::Duration;

use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::security::header_type;

use super::{Abort, Leave, MAX_RETRANSMISSIONS, Step, Ue, UeEvent};
use crate::ngap::cause;

/// De-registration type (TS 24.501 §9.11.3.20), network to UE: 3GPP access.
const ACCESS_3GPP: u8 = 0x01;
/// … and re-registration required.
const REREGISTRATION_REQUIRED: u8 = 0x04;
/// Switch off, UE to network.
const SWITCH_OFF: u8 = 0x08;

/// The AMF that serves the UE after this one, which so does not deregister
/// it, but only drops its context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Successor {
    /// Of another AMF Set. The Record in this set's UDSF realm, the SDM
    /// subscription and the policy associations are this AMF's to end.
    OtherSet,
    /// Of this AMF's set, which has the UE's Record now. `took_over`: the
    /// UE came with its context, whose SDM subscription and policy
    /// associations that AMF replaces; else they are this AMF's to end.
    SameSet { took_over: bool },
}

/// What the UE's task does for the UDM's deregistration notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deregistration {
    /// Deregister the UE, telling it whether to register again.
    Signalled { reregister: bool },
    /// The MME serves the UE, its PDU sessions moved there: remove its
    /// context without signalling.
    ToEps,
    /// Another AMF serves the UE: remove its context without signalling.
    /// `initial`: the UE registered afresh there, so nothing moved.
    /// `same_set`: that AMF is of this one's set.
    ToAmf { initial: bool, same_set: bool },
    /// NSSAA left the UE no S-NSSAI: deregister it with #62 and its
    /// Rejected NSSAI (TS 24.501 §5.4.7.3).
    NoSlices,
}

impl Deregistration {
    /// For a `DeregistrationReason` (TS 29.503 §6.2.6.3.3); `None` for
    /// those that do not concern the AMF's registration.
    pub fn for_reason(reason: &str) -> Option<Self> {
        Some(match reason {
            "SUBSCRIPTION_WITHDRAWN" => Deregistration::Signalled { reregister: false },
            "REREGISTRATION_REQUIRED" => Deregistration::Signalled { reregister: true },
            // The UE registered afresh at another AMF: nothing moved
            // (TS 23.502 §4.2.2.2.2 step 14).
            "UE_INITIAL_REGISTRATION" => Deregistration::ToAmf {
                initial: true,
                same_set: false,
            },
            "UE_REGISTRATION_AREA_CHANGE" => Deregistration::ToAmf {
                initial: false,
                same_set: false,
            },
            "5GS_TO_EPS_MOBILITY" | "5GS_TO_EPS_MOBILITY_UE_INITIAL_REGISTRATION" => Deregistration::ToEps,
            _ => return None,
        })
    }
}

impl Ue {
    /// Deregister the UE in CM-CONNECTED: never `Ok`.
    pub(super) async fn network_deregistration(&mut self, deregistration: Deregistration) -> Step<Leave> {
        tracing::info!(
            amf_ue_ngap_id = self.amf_ue_ngap_id,
            supi = ?self.supi,
            ?deregistration,
            "network-initiated deregistration"
        );
        match deregistration {
            Deregistration::ToEps | Deregistration::ToAmf { .. } => {
                self.leave_to_other(deregistration);
                Err(Abort::Release(cause::deregister()))
            }
            Deregistration::Signalled { reregister } => {
                self.pending = None;
                self.deregistration_request(reregister, false).await?;
                Err(Abort::Release(cause::deregister()))
            }
            Deregistration::NoSlices => {
                self.pending = None;
                self.deregistration_request(false, true).await?;
                Err(Abort::Release(cause::deregister()))
            }
        }
    }

    /// Deregister the UE in CM-IDLE: implicitly, without paging.
    pub(super) fn idle_deregistration_by_network(&mut self, deregistration: Deregistration) {
        tracing::info!(supi = ?self.supi, ?deregistration, "deregistered by the network in CM-IDLE");
        self.leave_to_other(deregistration);
    }

    /// Note what of the UE is another AMF's, or the MME's, now.
    pub(super) fn leave_to_other(&mut self, deregistration: Deregistration) {
        match deregistration {
            Deregistration::ToEps => self.sessions_moved = true,
            Deregistration::ToAmf { initial, same_set } => {
                self.sessions_moved = !initial;
                self.successor = Some(match same_set {
                    true => Successor::SameSet { took_over: !initial },
                    false => Successor::OtherSet,
                });
            }
            Deregistration::Signalled { .. } | Deregistration::NoSlices => {}
        }
    }

    /// DEREGISTRATION REQUEST, until the UE accepts it or T3522 expires the
    /// fifth time (TS 24.501 §5.5.2.3.4): either way the UE is
    /// deregistered. `Err(Abort::Gone)` if the UE's connection is lost.
    async fn deregistration_request(&mut self, reregister: bool, no_slices: bool) -> Step<()> {
        let deregistration_type = ACCESS_3GPP | if reregister { REREGISTRATION_REQUIRED } else { 0 };
        let mut request = GmmMessage::new(GmmBody::DeregistrationRequestUeTerminated { deregistration_type });
        // For want of slices (TS 24.501 §5.5.2.3.1).
        if no_slices {
            request
                .ies
                .set(iei::CAUSE, vec![super::gmm_cause::NO_NETWORK_SLICES_AVAILABLE])
                .expect("defined");
            if let Some(rejected) = self.rejected_nssai() {
                request
                    .ies
                    .set(iei::DEREGISTRATION_REJECTED_NSSAI, rejected)
                    .expect("defined");
            }
        }
        let request = request.encode().expect("encodes");
        let t3522 = Duration::from_secs(self.amf.config.timers.t3522.max(1));
        for _ in 0..=MAX_RETRANSMISSIONS {
            let nas = self.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &request)?;
            self.send_nas(nas).await?;
            let deadline = tokio::time::Instant::now() + t3522;
            loop {
                let event = match tokio::time::timeout_at(deadline, self.recv()).await {
                    Err(_) => break,
                    Ok(event) => event,
                };
                match event {
                    None
                    | Some(UeEvent::Superseded)
                    | Some(UeEvent::N2Lost(_))
                    | Some(UeEvent::ReleaseComplete)
                    | Some(UeEvent::ReleaseRequest(_)) => return Err(Abort::Gone),
                    Some(UeEvent::Uplink(octets)) => match self.uplink(&octets).map(|m| m.body) {
                        Some(GmmBody::DeregistrationAcceptUeTerminated) => return Ok(()),
                        // The UE deregisters at the same time (TS 24.501
                        // §5.5.2.3.5): it is answered, unless switching off.
                        Some(GmmBody::DeregistrationRequestUeOriginating {
                            deregistration_type, ..
                        }) => {
                            if deregistration_type & SWITCH_OFF == 0 {
                                let accept = GmmMessage::new(GmmBody::DeregistrationAcceptUeOriginating)
                                    .encode()
                                    .expect("encodes");
                                let nas = self.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &accept)?;
                                self.send_nas(nas).await?;
                            }
                            return Ok(());
                        }
                        // Anything else is ignored while the UE is being
                        // deregistered (TS 24.501 §5.5.2.3.5).
                        _ => {}
                    },
                    // Its sessions are about to be released.
                    Some(_) => {}
                }
            }
        }
        tracing::warn!(
            amf_ue_ngap_id = self.amf_ue_ngap_id,
            "no DEREGISTRATION ACCEPT from the UE; deregistered"
        );
        Ok(())
    }
}
