//! A UE that comes from an AMF of another set (TS 23.502 §4.2.2.2.2 steps
//! 4, 5 and 21; ADR 0022 §2).
//!
//! **The new AMF.** A REGISTRATION REQUEST with another AMF's 5G-GUTI: the
//! AMF finds that AMF through the NRF by the GUTI's GUAMI and asks it for
//! the UE's context (Namf_Communication UEContextTransfer, TS 29.518
//! §5.2.2.2.1), with the request as the UE sent it. With the context, the
//! UE is neither asked for its identity nor authenticated: the AMF takes
//! its NAS security context and PDU sessions and goes on with the
//! registration, telling each SMF it serves the UE now. It makes its own
//! UDM registration, SDM subscription and policy associations. Once the UE
//! is registered or rejected, it tells the old AMF which
//! (RegistrationStatusUpdate, §5.2.2.2.2, the PCF reselected). Without the
//! context (no NRF, no such AMF, the request did not verify there), the UE
//! is registered as before.
//!
//! **The old AMF.** The UE's task, in CM-IDLE, checks the request's
//! integrity with the UE's NAS security context (TS 33.501 §6.9.3) and
//! answers with the `UeContext` it keeps in the UDSF. On `TRANSFERRED` it
//! drops the UE: its Record, SDM subscription and policy associations go,
//! its PDU sessions stay with the new AMF, and the UDM is not told.

use chrono::Utc;
use corus_nas::gmm::{GmmBody, iei};
use corus_nas::types::Guti;
use corus_nas::{NasMessage, decode};
use corus_sbi::multipart::{Multipart, NAS, Part};
use serde_json::{Value, json};

use super::{Ue, context, read_unverified};

/// The old AMF that gave the UE's context: its `namf-comm` apiRoot and
/// the UE context ID it was asked by.
pub(super) struct OldAmf {
    api_root: String,
    ue_context_id: String,
}

/// The AMF ID (Region, Set, Pointer) of a 5G-GUTI, as hexadecimal.
fn amf_id(guti: &Guti) -> String {
    format!(
        "{:02x}{:04x}",
        guti.amf_region_id,
        (guti.amf_set_id << 6) | u16::from(guti.amf_pointer)
    )
}

impl Ue {
    /// The old AMF: the UE's context for a new AMF, if `request`, the
    /// REGISTRATION REQUEST the UE sent there, is integrity protected with
    /// its current NAS security context and verifies.
    pub(super) fn context_for_transfer(&mut self, request: &[u8]) -> Option<Value> {
        let Ok(NasMessage::Protected(p)) = decode(request) else {
            return None;
        };
        let GmmBody::RegistrationRequest { ngksi, .. } = read_unverified(&p)?.body else {
            return None;
        };
        let security = self.security.as_mut()?;
        if ngksi.mapped || ngksi.ksi != security.ngksi {
            return None;
        }
        if security.unprotect(&p).is_err() {
            tracing::warn!(supi = ?self.supi, "UE context transfer refused: the request does not verify");
            return None;
        }
        Some(self.kept(false, Utc::now())?.ue_context)
    }

    /// The new AMF: the UE's context from the AMF whose 5G-GUTI it came
    /// with, taken as this UE's. Returns that AMF, and the REGISTRATION
    /// REQUEST's PDU session status.
    pub(super) async fn transfer_from(
        &mut self,
        guti: &Guti,
        request: &[u8],
        initial: bool,
    ) -> Option<(OldAmf, Option<Vec<u8>>)> {
        let amf = self.amf.clone();
        let g = &amf.config.guami;
        if guti.plmn == g.plmn()
            && guti.amf_region_id == g.region_id
            && guti.amf_set_id == g.set_id
            && guti.amf_pointer == g.pointer
        {
            return None;
        }
        let nrf = amf.nrf.as_ref()?;
        let amf_id = amf_id(guti);
        // The 5G-GUTI has no NID: of this SNPN, as there are no equivalent
        // ones.
        let mut plmn = json!({ "mcc": guti.plmn.mcc, "mnc": guti.plmn.mnc });
        if let Some(nid) = g.nid() {
            plmn["nid"] = json!(nid);
        }
        let guami = json!({ "plmnId": plmn, "amfId": amf_id }).to_string();
        let api_root = match nrf
            .discover_api_root_with("AMF", "AMF", "namf-comm", &[("guami", guami)])
            .await
        {
            Ok(Some(root)) => root.trim_end_matches('/').to_string(),
            Ok(None) => {
                tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, %amf_id, "the UE's old AMF is not found");
                return None;
            }
            Err(e) => {
                tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, error = %e, "discovering the UE's old AMF failed");
                return None;
            }
        };
        let ue_context_id = format!("5g-guti-{}{}{amf_id}{:08x}", guti.plmn.mcc, guti.plmn.mnc, guti.tmsi);
        let data = json!({
            "accessType": "3GPP_ACCESS",
            "reason": if initial { "INIT_REG" } else { "MOBI_REG" },
            "regRequest": { "n1MessageClass": "5GMM", "n1MessageContent": { "contentId": "regRequest" } },
        });
        let parts = [Part::new("regRequest", NAS, request.to_vec())];
        let url = format!("{api_root}/namf-comm/v1/ue-contexts/{ue_context_id}/transfer");
        let context = match amf
            .client
            .send_multipart::<_, Value>(http::Method::POST, &url, &data, &parts)
            .await
        {
            Ok(response) => match response.body {
                Some(Multipart { json, .. }) => json["ueContext"].clone(),
                None => return None,
            },
            Err(e) => {
                tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, error = %e, "no UE context from the old AMF");
                return None;
            }
        };
        let (Some(supi), Ok(security)) = (context["supi"].as_str(), context::security_from(&context)) else {
            tracing::warn!(
                amf_ue_ngap_id = self.amf_ue_ngap_id,
                "the old AMF's UE context is incomplete"
            );
            return None;
        };
        let old = OldAmf {
            api_root,
            ue_context_id,
        };
        tracing::info!(amf_ue_ngap_id = self.amf_ue_ngap_id, %supi, "UE context transferred from the old AMF");
        self.supi = Some(supi.to_string());
        self.pei = context["pei"].as_str().map(str::to_string);
        self.security = Some(security);
        self.secure = true;
        if self.ue_security_capability.is_none() {
            self.ue_security_capability = context::security_capability_from(&context);
        }
        self.sessions = context::sessions_from(&context);
        // The IEs the UE ciphered, now that they can be read.
        let status = match decode(request) {
            Ok(NasMessage::Protected(p)) => read_unverified(&p)
                .and_then(|outer| self.full_request(outer))
                .map(|full| {
                    self.take_registration_ies(&full);
                    full.ies.get(iei::PDU_SESSION_STATUS).map(<[u8]>::to_vec)
                })
                .unwrap_or_default(),
            _ => None,
        };
        // The UE's task, by its SUPI.
        self.amf.add_supi(supi, self.events_tx.clone());
        Some((old, status))
    }

    /// The new AMF: tell the old one whether this one took the UE
    /// (RegistrationStatusUpdate): this AMF made its own policy
    /// associations, so the PCF counts as reselected.
    pub(super) async fn report_transfer(&self, old: &OldAmf, transferred: bool) {
        let data = json!({
            "transferStatus": if transferred { "TRANSFERRED" } else { "NOT_TRANSFERRED" },
            "pcfReselectedInd": true,
        });
        let url = format!(
            "{}/namf-comm/v1/ue-contexts/{}/transfer-update",
            old.api_root, old.ue_context_id
        );
        match self.amf.client.post::<_, Value>(&url, &data).await {
            Ok(_) => tracing::debug!(supi = ?self.supi, transferred, "the old AMF told"),
            Err(e) => tracing::warn!(supi = ?self.supi, error = %e, "RegistrationStatusUpdate failed"),
        }
    }
}
