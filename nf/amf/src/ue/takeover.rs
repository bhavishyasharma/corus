//! A UE that another AMF of the set served, taken over (TS 23.501
//! §5.21.2.1; ADR 0022 §1). The UE came to this AMF with that AMF's
//! 5G-GUTI or 5G-S-TMSI, and this AMF restored its context from the UDSF.
//! What named the other AMF is moved to this one:
//!
//! - the UDM registration (Nudm_UECM_Registration, TS 29.503 §5.3.2.2.2);
//! - the SDM subscription, and the AM and UE policy associations, made
//!   anew with this AMF's callbacks and the old ones ended;
//! - each PDU session's serving AMF at its SMF (UpdateSMContext with
//!   `servingNfId`, TS 29.502 §5.2.2.3.1);
//! - the 5G-GUTI: one of this AMF's at the UE's next registration update
//!   or service request.
//!
//! The context saved next names this AMF. The other AMF, if it still has a
//! task for the UE, drops it when the UDM notifies it of the registration
//! ([`super::deregistration`]), or else finds the new Record when its
//! mobile reachable timer expires, and leaves the UE be.

use serde_json::{Value, json};

use super::Ue;

impl Ue {
    /// The UE's 5G-GUTI is another AMF's of the set.
    pub(super) fn foreign_guti(&self) -> bool {
        self.guti
            .as_ref()
            .is_some_and(|g| g.amf_pointer != self.amf.config.guami.pointer)
    }

    /// Another AMF of the set saved the UE's context since: it took the UE
    /// over.
    pub(super) async fn moved_elsewhere_in_set(&self) -> bool {
        match &self.supi {
            Some(supi) if self.amf.keeps_ue_contexts() => self.amf.taken_over(supi).await,
            _ => false,
        }
    }

    /// Move to this AMF what named the AMF the UE was taken over from.
    pub(super) async fn take_over(&mut self) {
        let Some(supi) = self.supi.clone() else { return };
        tracing::info!(%supi, sessions = self.sessions.len(), "UE taken over from another AMF of the set");
        if self.udm_registered
            && let Err(e) = self.amf.register_at_udm(&supi, self.pei.as_deref(), false).await
        {
            tracing::warn!(%supi, error = ?e, "registering at the UDM after the takeover failed");
        }
        if let Some(uri) = self.sdm_subscription.take() {
            if let Err(e) = self.amf.sdm_unsubscribe(&uri).await {
                tracing::debug!(%supi, %uri, error = %e, "the old SDM subscription was not ended");
            }
            self.subscribe_to_changes().await;
        }
        if self.am_policy.is_some() {
            self.delete_am_policy().await;
            self.create_am_policy().await;
        }
        if self.ue_policy.is_some() {
            self.delete_ue_policy().await;
            self.create_ue_policy().await;
        }
        self.serve_sessions_here(&supi).await;
    }

    /// Tell each session's SMF that this AMF serves the UE now.
    pub(super) async fn serve_sessions_here(&mut self, supi: &str) {
        let amf = self.amf.clone();
        let g = &amf.config.guami;
        for (psi, session) in self.sessions.clone() {
            let data = json!({
                "servingNfId": amf.nf_instance_id,
                "guami": amf.guami_json(),
                "servingNetwork": { "mcc": g.mcc, "mnc": g.mnc },
                "anType": "3GPP_ACCESS",
                "smContextStatusUri": format!("{}/namf-callback/v1/sm-context-status/{supi}/{psi}", amf.sbi_api_root()),
            });
            let url = format!("{}/modify", session.context);
            match amf
                .client
                .send_multipart::<_, Value>(http::Method::POST, &url, &data, &[])
                .await
            {
                Ok(_) => tracing::debug!(%supi, psi, "the SMF has the new serving AMF"),
                Err(e) => tracing::warn!(%supi, psi, error = %e, "telling the SMF of the new serving AMF failed"),
            }
        }
    }
}
