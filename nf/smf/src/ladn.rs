//! Local area data networks (TS 23.501 §5.6.5): a session to an LADN is
//! set up only in the LADN's service area, which the AMF holds and reports
//! on (`presenceInLadn`). The SMF subscribes at the AMF to the UE moving
//! in or out of the area (Namf_EventExposure `PRESENCE_IN_AOI_REPORT`,
//! with the LADN as the area of interest), and releases the session when
//! the UE leaves it (5GSM cause #46).

use std::sync::Arc;

use axum::extract::{Path, State};
use corus_sbi::{Json, SbiError};
use http::StatusCode;
use serde_json::{Value, json};

use crate::Smf;
use crate::gsm::cause;

impl Smf {
    /// Subscribe at the AMF to the UE entering and leaving the service area
    /// of the session's LADN.
    pub(crate) async fn watch_ladn(self: &Arc<Self>, reference: &str, api_root: &str) {
        let Ok(context) = self.context(reference) else { return };
        let amf = match self.amf_api_root(&context.amf_instance_id, "namf-evts").await {
            Ok(root) => root,
            Err(e) => {
                tracing::warn!(supi = %context.supi, error = %e, "no AMF to watch the LADN area at");
                return;
            }
        };
        let body = json!({
            "subscription": {
                "eventList": [{
                    "type": "PRESENCE_IN_AOI_REPORT",
                    "areaList": [{ "ladnInfo": { "ladn": context.dnn } }],
                }],
                "eventNotifyUri": format!("{api_root}/nsmf-callback/v1/ladn-notify/{reference}"),
                "notifyCorrelationId": reference,
                "nfId": self.nf_instance_id.to_string(),
                "supi": context.supi,
            }
        });
        let url = format!("{amf}/namf-evts/v1/subscriptions");
        let created = match self.client.post::<_, Value>(&url, &body).await {
            Ok(r) => r.body.unwrap_or_default(),
            Err(e) => {
                tracing::warn!(supi = %context.supi, error = %e, "subscribing to the LADN area failed");
                return;
            }
        };
        let Some(subscription) = created["subscriptionId"].as_str().map(str::to_string) else {
            return;
        };
        let known = match self
            .contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(reference)
        {
            Some(c) => {
                c.ladn_subscription = Some(subscription.clone());
                true
            }
            None => false,
        };
        if !known {
            // Released meanwhile.
            self.unwatch_ladn(&subscription).await;
            return;
        }
        self.keep(reference);
        tracing::debug!(supi = %context.supi, psi = context.pdu_session_id, "watching the LADN area");
        // Already out of the area, as the immediate report would say.
        let out = created["reportList"]
            .as_array()
            .is_some_and(|reports| reports.iter().any(left));
        if out {
            self.left_ladn(reference).await;
        }
    }

    /// End the subscription at the AMF.
    pub(crate) async fn unwatch_ladn(&self, subscription: &str) {
        if let Err(e) = self.client.delete::<Value>(subscription).await {
            tracing::debug!(%subscription, error = %e, "ending the LADN area subscription failed");
        }
    }

    /// The UE left the LADN's service area: the session goes.
    async fn left_ladn(self: &Arc<Self>, reference: &str) {
        let Ok(context) = self.context(reference) else { return };
        tracing::info!(supi = %context.supi, psi = context.pdu_session_id, dnn = %context.dnn, "the UE left the LADN area; PDU session released");
        self.release_by_network(reference, cause::OUT_OF_LADN_SERVICE_AREA)
            .await;
    }
}

/// Whether an `AmfEventReport` says the UE is out of the area.
fn left(report: &Value) -> bool {
    report["type"] == "PRESENCE_IN_AOI_REPORT"
        && report["areaList"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|a| a["ladnInfo"]["presence"] == "OUT_OF_AREA")
}

/// The AMF's `AmfEventNotification` for a session's LADN area.
pub(crate) async fn notify(
    State(smf): State<Arc<Smf>>,
    Path(reference): Path<String>,
    Json(notification): Json<Value>,
) -> Result<StatusCode, SbiError> {
    smf.context(&reference)?;
    let out = notification["reportList"]
        .as_array()
        .is_some_and(|reports| reports.iter().any(left));
    if out {
        tokio::spawn(async move { smf.left_ladn(&reference).await });
    }
    Ok(StatusCode::NO_CONTENT)
}
