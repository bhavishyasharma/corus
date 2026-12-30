//! SMS over NAS (TS 23.502 §4.13.3; TS 29.540): at registration, a UE that
//! asks for SMS (5GS update type) and is subscribed to it (the UDM's SMS
//! subscription data) gets an SMS context at an SMSF, and the registration
//! accept says SMS over NAS is allowed. The UE's SMS (UL NAS TRANSPORT,
//! payload container type SMS) goes to the SMSF (UplinkSMS); the SMSF's
//! comes as N1N2 message transfers of class SMS, sent like UE policy.

use corus_nas::gmm::payload_container_type;
use corus_sbi::multipart::{Part, SMS};
use serde_json::{Value, json};

use super::{Step, Ue};

const BASE_PATH: &str = "/nsmsf-sms/v2";

impl Ue {
    /// Whether the UDM has the UE subscribed to SMS (sms-data).
    async fn sms_subscribed(&self, supi: &str) -> bool {
        let Ok(root) = self.amf.udm_api_root(supi).await else {
            return false;
        };
        match self
            .amf
            .client
            .get::<Value>(&format!("{root}/nudm-sdm/v2/{supi}/sms-data"))
            .await
        {
            Ok(r) => r.body.is_some_and(|d| d["smsSubscribed"] == true),
            Err(_) => false,
        }
    }

    /// Activate the UE's SMS context at an SMSF, if it asked for SMS and
    /// may have it (Nsmsf_SMService_Activate, TS 29.540 §5.2.2.2).
    pub(super) async fn activate_sms(&mut self) {
        if !self.sms_requested {
            self.deactivate_sms().await;
            return;
        }
        let Some(supi) = self.supi.clone() else { return };
        let Some(root) = self.amf.smsf_api_root().await else {
            return;
        };
        if !self.sms_subscribed(&supi).await {
            tracing::info!(%supi, "SMS requested but not subscribed");
            return;
        }
        let g = &self.amf.config.guami;
        let mut context = json!({
            "supi": supi,
            "amfId": self.amf.nf_instance_id,
            "accessType": "3GPP_ACCESS",
            "guamis": [{
                "plmnId": { "mcc": g.mcc, "mnc": g.mnc },
                "amfId": format!("{:02x}{:04x}", g.region_id, (g.set_id << 6) | u16::from(g.pointer)),
            }],
        });
        if let Some(msisdn) = self.subscription.as_ref().and_then(|s| s.msisdn.clone()) {
            context["gpsi"] = json!(msisdn);
        }
        let url = format!("{root}{BASE_PATH}/ue-contexts/{supi}");
        // Its N1 transfers to the set (TS 29.500 §6.12.3).
        let bound = self
            .amf
            .bound(&[corus_sbi::binding::OTHER_SERVICE, corus_sbi::binding::CALLBACK]);
        match bound.put::<_, Value>(&url, &context).await {
            Ok(_) => {
                tracing::info!(%supi, "SMS over NAS activated");
                self.smsf = Some(root);
            }
            Err(e) => tracing::warn!(%supi, error = %e, "SMS activation failed"),
        }
    }

    /// Deactivate the UE's SMS context (TS 29.540 §5.2.2.3).
    pub(super) async fn deactivate_sms(&mut self) {
        let (Some(root), Some(supi)) = (self.smsf.take(), self.supi.clone()) else {
            return;
        };
        let url = format!("{root}{BASE_PATH}/ue-contexts/{supi}");
        if let Err(e) = self.amf.client.delete::<Value>(&url).await {
            tracing::warn!(%supi, error = %e, "SMS deactivation failed");
        }
    }

    /// The UE's SMS, to its SMSF (UplinkSMS, TS 29.540 §5.2.2.4); without
    /// an SMS context, it is returned (TS 24.501 §5.4.5.2.5).
    pub(super) async fn sms_from_ue(&mut self, payload: Vec<u8>) -> Step<()> {
        let (Some(root), Some(supi)) = (self.smsf.clone(), self.supi.clone()) else {
            return self.not_forwarded(payload_container_type::SMS, payload).await;
        };
        let data = json!({
            "smsRecordId": uuid::Uuid::new_v4().to_string(),
            "smsPayload": { "contentId": "sms" },
            "accessType": "3GPP_ACCESS",
        });
        let url = format!("{root}{BASE_PATH}/ue-contexts/{supi}/sendsms");
        match self
            .amf
            .client
            .send_multipart::<_, Value>(http::Method::POST, &url, &data, &[Part::new("sms", SMS, payload)])
            .await
        {
            Ok(_) => tracing::info!(%supi, "SMS from the UE to the SMSF"),
            Err(e) => tracing::warn!(%supi, error = %e, "UplinkSMS failed"),
        }
        Ok(())
    }
}
