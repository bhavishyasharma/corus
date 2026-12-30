//! The SMF at the UDM for each PDU session it serves: it registers
//! (Nudm_UECM Registration, TS 23.502 §4.3.2.2.1 step 4) and subscribes to
//! changes of the session's subscription data (Nudm_SDM Subscribe), and
//! undoes both as the session is released.
//!
//! A change of the subscription is the PCF's to act on, if there is one:
//! the SMF reports the new Session-AMBR and default QoS when the PCF armed
//! SE_AMBR_CH or DEF_QOS_CH (TS 29.512). Without a PCF the subscription is
//! the policy, and the SMF applies it as it would a PCF's decision. A
//! session whose DNN is no longer subscribed is released.
//!
//! The UDM may end a registration itself (DeregistrationNotification, TS
//! 29.503 §5.3.2.3.2), as when another SMF registers for the same PDU
//! session: the SMF releases the session.

use std::sync::Arc;

use corus_nas::types::SNssai;
use serde_json::{Value, json};

use crate::Smf;
use crate::gsm::cause;
use crate::session::SmContext;
use crate::subscription::SessionPolicy;

fn snssai_json(s: &SNssai) -> Value {
    match s.sd {
        Some(sd) => json!({ "sst": s.sst, "sd": hex::encode(sd) }),
        None => json!({ "sst": s.sst }),
    }
}

/// The sessRule of a decision that applies `policy`, for a session without
/// a PCF.
fn as_decision(policy: &SessionPolicy) -> Value {
    json!({ "sessRules": { "subscription": {
        "sessRuleId": "subscription",
        "authSessAmbr": crate::policy::subs_sess_ambr(policy),
        "authDefQos": crate::policy::subs_def_qos(policy),
    }}})
}

impl Smf {
    /// Register for the session at the UDM and subscribe to its subscription
    /// data; `callback_root` is where this SMF is reached. Only for a
    /// session whose subscription came from the UDM. A failure is logged:
    /// the session goes on.
    pub(crate) async fn join_udm(self: &Arc<Self>, reference: &str, callback_root: &str, plmn: Value) {
        let Ok(c) = self.context(reference) else { return };
        if c.subscribed.is_none() && !c.emergency {
            return;
        }
        let (supi, psi) = (&c.supi, c.pdu_session_id);
        // An emergency session is of the serving network alone: a roaming
        // UE's home UDM does not hear of it (TS 23.502 §4.3.2.2.1 step 4).
        if c.emergency && self.client.home_plmn(supi).await.is_some() {
            return;
        }
        match self.udm_api_root(supi, "nudm-uecm").await {
            Ok(root) => {
                let url = format!("{root}/nudm-uecm/v1/{supi}/registrations/smf-registrations/{psi}");
                let body = json!({
                    "smfInstanceId": self.nf_instance_id,
                    "pduSessionId": psi,
                    "singleNssai": snssai_json(&c.s_nssai),
                    "dnn": c.dnn,
                    "plmnId": plmn,
                    "registrationTime": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    "deregCallbackUri": format!("{callback_root}/nsmf-callback/v1/udm-dereg-notify/{reference}"),
                });
                let mut body = body;
                if c.emergency {
                    body["emergencyServices"] = json!(true);
                }
                // An IMS session: the UDM may ask for P-CSCF restoration
                // (TS 23.380 §5.8.4.2 step 0).
                if c.p_cscf_asked != (false, false) {
                    body["pcscfRestorationCallbackUri"] = json!(format!(
                        "{callback_root}/nsmf-callback/v1/pcscf-restoration/{reference}"
                    ));
                }
                match self.client.put::<_, Value>(&url, &body).await {
                    Ok(_) => {
                        tracing::info!(%supi, psi, "registered at the UDM");
                        self.with_context(reference, |c| c.udm_registered = true);
                    }
                    Err(e) => tracing::warn!(%supi, psi, error = %e, "registration at the UDM failed"),
                }
            }
            Err(e) => tracing::warn!(%supi, psi, error = %e, "no UDM to register at"),
        }
        // An emergency session's data is not the subscription's.
        if c.emergency {
            return;
        }
        let root = match self.udm_sdm_api_root(supi).await {
            Ok(root) => root,
            Err(e) => {
                tracing::warn!(%supi, psi, error = %e, "no UDM to subscribe at");
                return;
            }
        };
        let body = json!({
            "nfInstanceId": self.nf_instance_id,
            "callbackReference": format!("{callback_root}/nsmf-callback/v1/sdm-notify/{reference}"),
            "monitoredResourceUris": [format!("{root}/nudm-sdm/v2/{supi}/sm-data")],
            "singleNssai": snssai_json(&c.s_nssai),
            "dnn": c.dnn,
            "plmnId": plmn,
        });
        let url = format!("{root}/nudm-sdm/v2/{supi}/sdm-subscriptions");
        match self.client.post::<_, Value>(&url, &body).await {
            Ok(r) => {
                let location = r
                    .headers
                    .get(http::header::LOCATION)
                    .and_then(|l| l.to_str().ok())
                    .map(str::to_string);
                if location.is_none() {
                    tracing::warn!(%supi, psi, "SDM subscription without a Location");
                }
                self.with_context(reference, |c| c.sdm_subscription = location);
            }
            Err(e) => tracing::warn!(%supi, psi, error = %e, "subscribing to the subscription data failed"),
        }
    }

    /// Unsubscribe and deregister, as the session is released.
    pub(crate) async fn leave_udm(&self, context: &SmContext) {
        let (supi, psi) = (&context.supi, context.pdu_session_id);
        if let Some(uri) = &context.sdm_subscription
            && let Err(e) = self.client.delete::<Value>(uri).await
        {
            tracing::warn!(%supi, psi, error = %e, "unsubscribing from the subscription data failed");
        }
        if !context.udm_registered {
            return;
        }
        let url = match self.udm_api_root(supi, "nudm-uecm").await {
            Ok(root) => format!("{root}/nudm-uecm/v1/{supi}/registrations/smf-registrations/{psi}"),
            Err(e) => {
                tracing::warn!(%supi, psi, error = %e, "no UDM to deregister at");
                return;
            }
        };
        match self.client.delete::<Value>(&url).await {
            Ok(_) => tracing::info!(%supi, psi, "deregistered at the UDM"),
            Err(e) => tracing::warn!(%supi, psi, error = %e, "deregistration at the UDM failed"),
        }
    }

    /// The UDM ended the session's registration, for `data`'s reason: the
    /// session is released (TS 29.503 §5.3.2.3.2).
    ///
    /// Another SMF has the PDU session now (its context transferred, or a
    /// duplicate): released here alone. The AMF is not notified, as its
    /// context for the PDU session is the other SMF's, and the registration
    /// at the UDM is the other SMF's too, so it is not deleted. Otherwise
    /// the network releases it at the UE, which is asked to establish it
    /// again if the UDM wants it reactivated (#39).
    pub(crate) async fn deregistered_by_udm(
        self: &Arc<Self>,
        reference: &str,
        data: corus_sbi_models::NudmUecmDeregistrationData,
    ) {
        use corus_sbi_models::NudmUecmDeregistrationReason as Reason;
        use corus_sbi_models::NudmUecmDeregistrationReasonKnown as Known;
        let Ok(c) = self.context(reference) else { return };
        let (supi, psi, reason) = (&c.supi, c.pdu_session_id, &data.dereg_reason);
        tracing::info!(%supi, psi, %reason, new_smf = ?data.new_smf_instance_id, "deregistered by the UDM; PDU session released");
        let gsm_cause = match reason {
            Reason::Known(Known::SmfContextTransferred | Known::DuplicatePduSession) => {
                self.with_context(reference, |c| c.udm_registered = false);
                self.remove(reference, false).await;
                return;
            }
            Reason::Known(Known::PduSessionReactivationRequired) => cause::REACTIVATION_REQUESTED,
            _ => cause::REGULAR_DEACTIVATION,
        };
        self.release_by_network(reference, gsm_cause).await;
    }

    /// A change of the session's subscription data (a Nudm_SDM
    /// `ModificationNotification`).
    pub(crate) async fn subscription_changed(self: &Arc<Self>, reference: &str, notification: Value) {
        let Ok(c) = self.context(reference) else { return };
        let (supi, psi) = (c.supi.clone(), c.pdu_session_id);
        let Some(item) = notification["notifyItems"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|i| i["resourceId"].as_str().is_some_and(|r| r.ends_with("/sm-data")))
        else {
            return;
        };
        // The whole data, as the UDM gives it; for changes within it, read
        // it again.
        let whole = item["changes"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|ch| matches!(ch["path"].as_str(), Some("" | "/")));
        let sm_data = match whole {
            Some(ch) if ch["op"] == "REMOVE" => Value::Null,
            Some(ch) if !ch["newValue"].is_null() => ch["newValue"].clone(),
            _ => match self.sm_data(&supi, &c.s_nssai, Some(&c.dnn)).await {
                Ok(data) => data,
                Err(e) => {
                    tracing::warn!(%supi, psi, error = %e, "reading the changed subscription data failed");
                    return;
                }
            },
        };
        let Some(new) = self.subscription_in(&sm_data, &c.s_nssai, &c.dnn) else {
            tracing::info!(%supi, psi, dnn = %c.dnn, "DNN no longer subscribed; PDU session released");
            self.release_by_network(reference, cause::REGULAR_DEACTIVATION).await;
            return;
        };
        let new = SessionPolicy {
            up_security: c.subscribed.and_then(|s| s.up_security),
            ..new.policy
        };
        let Some(old) = c.subscribed.filter(|old| *old != new) else {
            return;
        };
        self.with_context(reference, |c| c.subscribed = Some(new));
        tracing::info!(
            %supi,
            psi,
            ambr_uplink_kbps = new.ambr_uplink_kbps,
            ambr_downlink_kbps = new.ambr_downlink_kbps,
            five_qi = new.five_qi,
            "subscription changed"
        );
        if c.sm_policy.is_none() {
            self.enforce(reference, &as_decision(&new)).await;
            return;
        }
        let mut triggers = Vec::new();
        let mut data = json!({});
        if (old.ambr_uplink_kbps, old.ambr_downlink_kbps) != (new.ambr_uplink_kbps, new.ambr_downlink_kbps)
            && c.control.armed("SE_AMBR_CH")
        {
            triggers.push("SE_AMBR_CH");
            data["subsSessAmbr"] = crate::policy::subs_sess_ambr(&new);
        }
        if (old.five_qi, old.arp) != (new.five_qi, new.arp) && c.control.armed("DEF_QOS_CH") {
            triggers.push("DEF_QOS_CH");
            data["subsDefQos"] = crate::policy::subs_def_qos(&new);
        }
        if !triggers.is_empty() {
            data["repPolicyCtrlReqTriggers"] = json!(triggers);
            self.update_sm_policy(reference, data, true).await;
        }
    }
}
