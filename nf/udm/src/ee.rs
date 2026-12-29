//! The `Nudm_EventExposure` service (TS 29.503 §5.5; TS 23.502
//! §4.15.3.2.2): an NF, such as the NEF, subscribes to events of a UE,
//! named by SUPI or GPSI.
//!
//! The UDM keeps the subscription in the UDR and takes the events the AMF
//! detects to the AMF serving the UE (Namf_EventExposure, TS 29.518), with
//! the subscriber's callback as the AMF's notification URI: the AMF reports
//! to the subscriber directly. Reports the AMF has at once come back in the
//! response to a subscriber that supports that (`IERSR`), and are notified
//! to any other. When the UE registers with an AMF afterwards, the UDM moves the
//! subscription there ([`follow_ue`]) and notifies the subscriber of that
//! AMF's immediate reports (`MonitoringReport`s at the callback).
//!
//! Events: `LOCATION_REPORTING`, `UE_REACHABILITY_FOR_DATA`,
//! `CONNECTIVITY_STATE_REPORT` and `LOSS_OF_CONNECTIVITY`. Subscriptions for other events fail with
//! `UNSUPPORTED_MONITORING_EVENT_TYPE`.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, post};
use corus_sbi::features::Features;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::NudmEeEeSubscription;
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::Udm;
use crate::features::ee as feature;

pub const BASE_PATH: &str = "/nudm-ee/v1";

pub fn router(udm: Arc<Udm>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/{{ueIdentity}}/ee-subscriptions"), post(create))
        .route(
            &format!("{BASE_PATH}/{{ueIdentity}}/ee-subscriptions/{{subscriptionId}}"),
            delete(remove),
        )
        .with_state(udm)
}

/// The AMF event type for a UDM event type, for those the UDM takes to
/// the AMF.
fn amf_event(event_type: &str) -> Option<&'static str> {
    Some(match event_type {
        "LOCATION_REPORTING" => "LOCATION_REPORT",
        "UE_REACHABILITY_FOR_DATA" => "REACHABILITY_REPORT",
        "CONNECTIVITY_STATE_REPORT" => "CONNECTIVITY_STATE_REPORT",
        "LOSS_OF_CONNECTIVITY" => "LOSS_OF_CONNECTIVITY",
        _ => return None,
    })
}

fn not_found(cause: &str, detail: String) -> SbiError {
    SbiError::new(Cause::Other(StatusCode::NOT_FOUND, cause.into()), detail)
}

/// The SUPI of a UE identity: a SUPI, or a GPSI the UDR knows.
pub(crate) async fn supi_of(udm: &Udm, ue_identity: &str) -> Result<String, SbiError> {
    let data = udm
        .udr
        .get(&format!("{ue_identity}/identity-data"))
        .await?
        .ok_or_else(|| not_found("USER_NOT_FOUND", format!("no subscription for {ue_identity}")))?;
    if ue_identity.starts_with("imsi-") || ue_identity.starts_with("nai-") {
        return Ok(ue_identity.to_string());
    }
    data["supiList"][0]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| not_found("USER_NOT_FOUND", format!("no SUPI for {ue_identity}")))
}

/// `CreateEeSubscription` (§5.5.2.2): 201 `CreatedEeSubscription`.
async fn create(
    State(udm): State<Arc<Udm>>,
    Path(ue_identity): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    Json(mut body): Json<Value>,
) -> Result<Response, SbiError> {
    serde_json::from_value::<NudmEeEeSubscription>(body.clone()).map_err(|e| {
        let cause = if e.to_string().starts_with("missing field") {
            Cause::MandatoryIeMissing
        } else {
            Cause::MandatoryIeIncorrect
        };
        SbiError::new(cause, format!("EeSubscription: {e}"))
    })?;
    if !(ue_identity.starts_with("imsi-")
        || ue_identity.starts_with("nai-")
        || ue_identity.starts_with("msisdn-")
        || ue_identity.starts_with("extid-"))
    {
        return Err(SbiError::new(
            Cause::Other(StatusCode::NOT_IMPLEMENTED, "UNSUPPORTED_UE_IDENTITY".into()),
            format!("events of {ue_identity} (a group or any UE) are not supported"),
        ));
    }
    let supi = supi_of(&udm, &ue_identity).await?;
    let used = Features::negotiate(&mut body, feature::SUPPORTED);

    // Keep the configurations the UDM can serve; the rest fail.
    let mut failed = serde_json::Map::new();
    if let Some(configs) = body["monitoringConfigurations"].as_object_mut() {
        configs.retain(|reference, config| {
            let event = config["eventType"].as_str().unwrap_or_default();
            let supported = amf_event(event).is_some();
            if !supported {
                failed.insert(
                    reference.clone(),
                    json!({ "eventType": event, "failedCause": "UNSUPPORTED_MONITORING_EVENT_TYPE" }),
                );
            }
            supported
        });
    }
    if body["monitoringConfigurations"]
        .as_object()
        .is_none_or(serde_json::Map::is_empty)
    {
        return Err(SbiError::new(
            Cause::Other(StatusCode::FORBIDDEN, "UNSUPPORTED_MONITORING_EVENT_TYPE".into()),
            "none of the monitoring configurations is supported",
        ));
    }
    if ue_identity.starts_with("msisdn-") || ue_identity.starts_with("extid-") {
        body["gpsi"] = json!(ue_identity);
    }

    // One at a time for the UE, with the UE registering at an AMF
    // ([`follow_ue`]): the subscription is taken to its AMF once.
    let _ue = udm.ue_lock(&supi).lock().await;
    let id = udm
        .udr
        .create(&format!("{supi}/context-data/ee-subscriptions"), &body)
        .await?;
    body["subscriptionId"] = json!(id);
    tracing::info!(%supi, subscription = %id, configs = ?body["monitoringConfigurations"].as_object().map(|c| c.len()), "EE subscription created");

    // To the serving AMF, if there is one.
    let mut reports = Vec::new();
    if let Some(amf) = serving_amf(&udm, &supi).await? {
        match subscribe_at_amf(&udm, &supi, &id, &body, &amf).await {
            Ok((info, amf_reports)) => {
                udm.udr
                    .put(
                        &format!("{supi}/context-data/ee-subscriptions/{id}/amf-subscriptions"),
                        &json!([info]),
                    )
                    .await?;
                reports = monitoring_reports(&body, &amf_reports, &amf);
            }
            Err(e) => tracing::warn!(%supi, %amf, error = %e, "subscribing at the AMF failed"),
        }
    }

    if !used.has(feature::IERSR) && !reports.is_empty() {
        let (udm, supi, ee, reports) = (udm.clone(), supi.clone(), body.clone(), std::mem::take(&mut reports));
        tokio::spawn(async move { notify(&udm, &supi, &ee, &reports).await });
    }
    let mut created = json!({ "eeSubscription": body });
    if !reports.is_empty() {
        created["eventReports"] = Value::Array(reports);
    }
    if !failed.is_empty() {
        created["failedMonitoringConfigs"] = Value::Object(failed);
    }
    let authority = uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default();
    let location = format!(
        "{}://{authority}{BASE_PATH}/{ue_identity}/ee-subscriptions/{id}",
        corus_sbi::tls::scheme()
    );
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(created)).into_response())
}

/// `DeleteEeSubscription` (§5.5.2.3), with its subscriptions at AMFs.
async fn remove(
    State(udm): State<Arc<Udm>>,
    Path((ue_identity, id)): Path<(String, String)>,
) -> Result<StatusCode, SbiError> {
    let supi = supi_of(&udm, &ue_identity).await?;
    let path = format!("{supi}/context-data/ee-subscriptions/{id}");
    if udm.udr.get(&path).await?.is_none() {
        return Err(not_found("SUBSCRIPTION_NOT_FOUND", format!("no EE subscription {id}")));
    }
    unsubscribe_at_amfs(&udm, &supi, &id).await;
    udm.udr.delete(&path).await?;
    tracing::info!(%supi, subscription = %id, "EE subscription deleted");
    Ok(StatusCode::NO_CONTENT)
}

/// The NF instance ID of the AMF registered for the UE, if one is and has
/// not purged the UE's context.
async fn serving_amf(udm: &Udm, supi: &str) -> Result<Option<String>, SbiError> {
    Ok(udm
        .udr
        .get(&format!("{supi}/context-data/amf-3gpp-access"))
        .await?
        .filter(|r| r["purgeFlag"] != true)
        .and_then(|r| r["amfInstanceId"].as_str().map(str::to_string)))
}

/// Subscribe to the EE subscription's events at an AMF (TS 29.518
/// §5.3.2.2.2): the `AmfSubscriptionInfo` to keep, and the AMF's immediate
/// reports.
async fn subscribe_at_amf(
    udm: &Udm,
    supi: &str,
    id: &str,
    ee: &Value,
    amf: &str,
) -> anyhow::Result<(Value, Vec<Value>)> {
    let nrf = udm
        .nrf
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("no NRF to find the AMF through"))?;
    let root = nrf
        .instance_api_root(amf, "namf-evts")
        .await?
        .ok_or_else(|| anyhow::anyhow!("the AMF offers no namf-evts"))?;
    let events: Vec<Value> = ee["monitoringConfigurations"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(_, config)| {
            let kind = amf_event(config["eventType"].as_str()?)?;
            let mut event = json!({ "type": kind });
            if config["immediateFlag"] == true || config["locationReportingConfiguration"]["currentLocation"] == true {
                event["immediateFlag"] = json!(true);
            }
            Some(event)
        })
        .collect();
    let options = &ee["reportingOptions"];
    let max_reports = options["maxNumOfReports"].as_i64();
    let mut mode = json!({
        "trigger": if max_reports == Some(1) { "ONE_TIME" } else { "CONTINUOUS" },
    });
    if let Some(max) = max_reports {
        mode["maxReports"] = json!(max);
    }
    if let Some(expiry) = options["expiry"].as_str() {
        mode["expiry"] = json!(expiry);
    }
    let subscription = json!({
        "subscription": {
            "eventList": events,
            "eventNotifyUri": ee["callbackReference"],
            "notifyCorrelationId": ee["notifyCorrelationId"].as_str().unwrap_or(id),
            "nfId": udm.nf_instance_id.to_string(),
            "supi": supi,
            "options": mode,
            "sourceNfType": "UDM",
        }
    });
    let response = udm
        .client
        .post::<_, Value>(&format!("{root}/namf-evts/v1/subscriptions"), &subscription)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let location = response
        .headers
        .get(header::LOCATION)
        .and_then(|l| l.to_str().ok())
        .ok_or_else(|| anyhow::anyhow!("no Location from the AMF"))?
        .to_string();
    let reports = response
        .body
        .and_then(|b| b["reportList"].as_array().cloned())
        .unwrap_or_default();
    tracing::info!(%supi, subscription = %id, %amf, "EE subscription taken to the AMF");
    Ok((json!({ "amfInstanceId": amf, "subscriptionId": location }), reports))
}

/// End the EE subscription's subscriptions at AMFs, wherever they are.
async fn unsubscribe_at_amfs(udm: &Udm, supi: &str, id: &str) {
    let path = format!("{supi}/context-data/ee-subscriptions/{id}/amf-subscriptions");
    let Ok(Some(infos)) = udm.udr.get(&path).await else {
        return;
    };
    for info in infos.as_array().into_iter().flatten() {
        if let Some(uri) = info["subscriptionId"].as_str()
            && let Err(e) = udm.client.delete::<Value>(uri).await
        {
            tracing::debug!(%supi, error = %e, "ending an AMF subscription failed");
        }
    }
    let _ = udm.udr.delete(&path).await;
}

/// The UE registered with `amf`: take each of its EE subscriptions there,
/// from the AMF that had it, and notify the subscriber of the new AMF's
/// immediate reports. A subscription already at `amf` stays as it is. Of
/// a UE the AMF says is not reachable (`reachable` false: `ueReachableInd`
/// `NOT_REACHABLE`), no reachability is reported at once.
pub(crate) async fn follow_ue(udm: Arc<Udm>, supi: String, amf: String, reachable: bool) {
    let _ue = udm.ue_lock(&supi).lock().await;
    let subscriptions = match udm.udr.get(&format!("{supi}/context-data/ee-subscriptions")).await {
        Ok(Some(Value::Array(list))) => list,
        Ok(_) => return,
        Err(e) => {
            tracing::warn!(%supi, error = %e, "reading EE subscriptions failed");
            return;
        }
    };
    for ee in subscriptions {
        let Some(id) = ee["subscriptionId"].as_str().map(str::to_string) else {
            continue;
        };
        // Already at this AMF, which keeps it across the UE's registrations
        // and reports the changes itself.
        if ee["amfSubscriptionInfoList"]
            .as_array()
            .is_some_and(|infos| infos.iter().any(|i| i["amfInstanceId"] == amf.as_str()))
        {
            continue;
        }
        unsubscribe_at_amfs(&udm, &supi, &id).await;
        let mut immediate = ee.clone();
        if let Some(configs) = immediate["monitoringConfigurations"].as_object_mut() {
            for config in configs.values_mut() {
                let reachability = config["eventType"] == "UE_REACHABILITY_FOR_DATA";
                config["immediateFlag"] = json!(reachable || !reachability);
            }
        }
        match subscribe_at_amf(&udm, &supi, &id, &immediate, &amf).await {
            Ok((info, reports)) => {
                let path = format!("{supi}/context-data/ee-subscriptions/{id}/amf-subscriptions");
                if let Err(e) = udm.udr.put(&path, &json!([info])).await {
                    tracing::warn!(%supi, error = %e, "keeping the AMF subscription failed");
                }
                let reports: Vec<Value> = reports
                    .into_iter()
                    .filter(|r| reachable || r["type"] != "REACHABILITY_REPORT")
                    .collect();
                notify(&udm, &supi, &ee, &monitoring_reports(&ee, &reports, &amf)).await;
            }
            Err(e) => tracing::warn!(%supi, %amf, error = %e, "subscribing at the AMF failed"),
        }
    }
}

/// Notify the subscriber of `reports` (`MonitoringReport`s), if any. A
/// failure is logged.
async fn notify(udm: &Udm, supi: &str, ee: &Value, reports: &[Value]) {
    if !reports.is_empty()
        && let Some(callback) = ee["callbackReference"].as_str()
        && let Err(e) = udm.client.post::<_, Value>(callback, &reports).await
    {
        tracing::warn!(%supi, error = %e, "notifying the EE subscriber failed");
    }
}

/// AMF event reports as `MonitoringReport`s of the EE subscription: each
/// with the reference ID of the configuration it answers.
fn monitoring_reports(ee: &Value, reports: &[Value], amf: &str) -> Vec<Value> {
    let references: BTreeMap<&str, &str> = ee["monitoringConfigurations"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(reference, config)| Some((config["eventType"].as_str()?, reference.as_str())))
        .collect();
    reports
        .iter()
        .filter_map(|r| {
            let (event, extra) = match r["type"].as_str()? {
                "LOCATION_REPORT" => ("LOCATION_REPORTING", json!({ "report": { "location": r["location"] } })),
                "REACHABILITY_REPORT" => (
                    "UE_REACHABILITY_FOR_DATA",
                    json!({ "reachabilityReport": {
                        "amfInstanceId": amf,
                        "accessTypeList": ["3GPP_ACCESS"],
                        "reachability": r["reachability"],
                    } }),
                ),
                "CONNECTIVITY_STATE_REPORT" => (
                    "CONNECTIVITY_STATE_REPORT",
                    json!({ "report": { "newCmInfoList": r["cmInfoList"] } }),
                ),
                "LOSS_OF_CONNECTIVITY" => (
                    "LOSS_OF_CONNECTIVITY",
                    json!({ "report": { "lossOfConnectReason": r["lossOfConnectReason"] } }),
                ),
                _ => return None,
            };
            let reference: i64 = references.get(event)?.parse().ok()?;
            let mut report = json!({
                "referenceId": reference,
                "eventType": event,
                "timeStamp": r["timeStamp"],
            });
            if let Some(gpsi) = ee["gpsi"].as_str() {
                report["gpsi"] = json!(gpsi);
            }
            for (k, v) in extra.as_object()? {
                if !v.is_null() {
                    report[k] = v.clone();
                }
            }
            Some(report)
        })
        .collect()
}
