//! Changes of the UE's subscription data at the UDM (Nudm_SDM Subscribe,
//! Notification and Unsubscribe, TS 29.503 §5.2.2.3–5.2.2.5; TS 23.502
//! §4.2.2.2.2 step 14c, §4.5.2).
//!
//! At registration the AMF subscribes to the UE's access and mobility and
//! SMF selection data, and unsubscribes when the UE's context goes. On a
//! notification it fetches the data again and applies what changed
//! (TS 23.502 §4.5.2, "Insert Subscriber Data"):
//!
//! - a new UE-AMBR goes to the gNB in UE CONTEXT MODIFICATION REQUEST (a
//!   UE in CM-IDLE gets it in its next INITIAL CONTEXT SETUP);
//! - new subscribed slices give a new Allowed NSSAI: the UE's PDU sessions
//!   in slices no longer allowed are released, and the UE gets the new
//!   Allowed and Configured NSSAI by CONFIGURATION UPDATE COMMAND, at once
//!   or once it is back from CM-IDLE. With no slice left, the UE is
//!   deregistered, re-registration required;
//! - new mobility restrictions go to the UE in the same way (Service Area
//!   List), and to the gNB in a Mobility Restriction List with that
//!   command (M7);
//! - new subscribed DNNs that change the UE's LADNs go to it as LADN
//!   information in the same way.

use super::{Deregistration, Step, Ue};

impl Ue {
    /// Subscribe to changes of the UE's data, unless it is subscribed. A
    /// failure is logged: the UE is served with the data it has.
    pub(super) async fn subscribe_to_changes(&mut self) {
        if self.sdm_subscription.is_some() {
            return;
        }
        let Some(supi) = self.supi.clone() else { return };
        match self.amf.sdm_subscribe(&supi).await {
            Ok(uri) => {
                tracing::info!(%supi, %uri, "subscribed to subscription data changes");
                self.sdm_subscription = Some(uri);
            }
            Err(e) => tracing::warn!(%supi, error = %e, "SDM subscription failed"),
        }
    }

    pub(super) async fn unsubscribe_from_changes(&mut self) {
        let Some(uri) = self.sdm_subscription.take() else {
            return;
        };
        if let Err(e) = self.amf.sdm_unsubscribe(&uri).await {
            tracing::warn!(supi = ?self.supi, %uri, error = %e, "SDM unsubscription failed");
        }
    }

    /// The UDM notified a change: fetch the subscription again and apply
    /// it. `connected`: the UE is in CM-CONNECTED, and is told now.
    pub(super) async fn subscription_changed(&mut self, connected: bool) -> Step<()> {
        let Some(supi) = self.supi.clone() else { return Ok(()) };
        let subscription = match self.amf.subscription(&supi).await {
            Ok(Some(s)) => s,
            // Withdrawn: the UDM deregisters the UE.
            Ok(None) => return Ok(()),
            Err(e) => {
                tracing::warn!(%supi, error = %e, "changed subscription could not be fetched");
                return Ok(());
            }
        };
        let (allowed, ue_ambr) = (self.allowed_nssai(), self.ue_ambr());
        let restrictions = self.restrictions().cloned();
        let ladns = self.ladns();
        self.subscription = Some(subscription);
        // The groups it is in now, for event exposure.
        self.report_status(connected);
        self.amf.location_wanted(&supi);
        // Sent once the UE is connected (registered loop).
        self.take_ue_updates();
        self.select_slices().await;
        let now_allowed = self.allowed_nssai();
        let now_ambr = self.ue_ambr();
        tracing::info!(%supi, allowed = ?now_allowed, ue_ambr = ?now_ambr, "subscription changed");

        if now_allowed.is_empty() && self.pending_nssai().is_empty() {
            tracing::warn!(%supi, "no subscribed slice is served any more");
            self.deregistration = Some(Deregistration::Signalled { reregister: true });
            return Ok(());
        }
        let restricted = self.restrictions().cloned() != restrictions;
        let ladns_changed = self.ladns() != ladns;
        if now_allowed != allowed || restricted || ladns_changed {
            if now_allowed != allowed {
                self.release_sessions_outside(&now_allowed).await;
            }
            if connected {
                self.restrictions_due = restricted;
                self.configuration_update(false, true).await?;
            } else {
                self.nssai_due = true;
            }
        }
        if now_ambr != ue_ambr && connected {
            let pdu = crate::ngap::ue_context_modification_request(
                self.amf_ue_ngap_id,
                self.ran_ue_ngap_id,
                None,
                Some(now_ambr),
            );
            self.send_ngap(&pdu).await?;
        }
        self.keep(connected, false);
        Ok(())
    }
}
