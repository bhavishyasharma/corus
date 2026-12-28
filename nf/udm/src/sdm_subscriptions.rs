//! Subscriptions to changes of subscription data (`Nudm_SDM` Subscribe and
//! Unsubscribe, TS 29.503), such as an SMF's to the
//! session management data of a PDU session's slice and DNN, or an AMF's
//! to the UE context in SMF or SMSF data (the UE's SMF registrations, its
//! SMSF's).
//!
//! The UDM subscribes in turn at the UDR (TS 29.505
//! `subscription-data/subs-to-notify`), with the SDM subscription in it:
//! the UDR's subscription ID is the SDM subscription's, and its change
//! notification carries the SDM subscription back. The UDM turns it into
//! a `ModificationNotification` for the subscriber, holding no state of its
//! own.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, post};
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::NudmSdmSdmSubscription;
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::Udm;
use crate::sdm::{BASE_PATH, filter_sm_data, serving_plmn};
use crate::ue_update::{self, Purpose};

/// The SDM resource of the UE context in SMF data, made of the UE's SMF
/// registrations at the UDR (`context-data/smf-registrations`).
const SMF_CONTEXT: &str = "ue-context-in-smf-data";

/// That of the UE context in SMSF data, made of its SMSF's registration
/// (`context-data/smsf-3gpp-access`).
const SMSF_CONTEXT: &str = "ue-context-in-smsf-data";

/// Where the UDR notifies this UDM of data changes.
const DATA_CHANGE_PATH: &str = "/nudm-sdm-callback/v2/data-change";

pub fn router(udm: Arc<Udm>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/{{supi}}/sdm-subscriptions"), post(subscribe))
        .route(
            &format!("{BASE_PATH}/{{supi}}/sdm-subscriptions/{{subscriptionId}}"),
            delete(unsubscribe),
        )
        .route(DATA_CHANGE_PATH, post(data_changed))
        .with_state(udm)
}

/// The UDR's name for the data an SDM resource serves; `None` for those
/// whose changes are not notified.
fn udr_resource(sdm: &str) -> Option<&'static str> {
    Some(match sdm {
        "am-data" => "am-data",
        "smf-select-data" => "smf-selection-subscription-data",
        "sm-data" => "sm-data",
        "sms-data" => "sms-data",
        "sms-mng-data" => "sms-mng-data",
        _ => return None,
    })
}

/// The SDM resource that serves a UDR resource.
fn sdm_resource(udr: &str) -> Option<&'static str> {
    ["am-data", "smf-select-data", "sm-data", "sms-data", "sms-mng-data"]
        .into_iter()
        .find(|sdm| udr_resource(sdm) == Some(udr))
}

/// `http(s)://{authority}` of a request.
fn origin(headers: &HeaderMap, uri: &Uri) -> String {
    let authority = uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default();
    format!("{}://{authority}", corus_sbi::tls::scheme())
}

/// `Subscribe`: 201 with the subscription and its ID.
async fn subscribe(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    Json(mut body): Json<Value>,
) -> Result<Response, SbiError> {
    let subscription: NudmSdmSdmSubscription = serde_json::from_value(body.clone()).map_err(|e| {
        let cause = if e.to_string().starts_with("missing field") {
            Cause::MandatoryIeMissing
        } else {
            Cause::MandatoryIeIncorrect
        };
        SbiError::new(cause, format!("SdmSubscription: {e}"))
    })?;
    let plmn = serving_plmn(body.get("plmnId"), &supi);
    let mut monitored = Vec::new();
    for (i, resource) in subscription.monitored_resource_uris.iter().enumerate() {
        let resource = resource.to_string();
        let name = resource.trim_end_matches('/').rsplit('/').next().unwrap_or_default();
        let at_udr = if name == SMF_CONTEXT {
            format!("{supi}/context-data/smf-registrations")
        } else if name == SMSF_CONTEXT {
            crate::smsf_registration::resource(&supi)
        } else if let Some(data) = udr_resource(name) {
            format!("{supi}/{plmn}/provisioned-data/{data}")
        } else {
            return Err(
                SbiError::new(Cause::MandatoryIeIncorrect, format!("{resource} cannot be monitored"))
                    .with_invalid_param(format!("/monitoredResourceUris/{i}"), "not supported"),
            );
        };
        monitored.push(udm.udr.uri(&at_udr).await?);
    }
    if udm.udr.get(&format!("{supi}/identity-data")).await?.is_none() {
        return Err(SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "USER_NOT_FOUND".into()),
            format!("no subscription for {supi}"),
        ));
    }
    let at_udr = json!({
        "ueId": supi,
        "callbackReference": format!("{}{DATA_CHANGE_PATH}", origin(&headers, &uri)),
        "originalCallbackReference": body["callbackReference"],
        "monitoredResourceUris": monitored,
        "sdmSubscription": body,
    });
    let id = udm.udr.create("subs-to-notify", &at_udr).await?;
    body["subscriptionId"] = json!(id);
    tracing::info!(%supi, subscription = %id, resources = ?body["monitoredResourceUris"], "SDM subscription created");
    let location = format!("{}{BASE_PATH}/{supi}/sdm-subscriptions/{id}", origin(&headers, &uri));
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
}

/// `Unsubscribe`.
async fn unsubscribe(
    State(udm): State<Arc<Udm>>,
    Path((supi, id)): Path<(String, String)>,
) -> Result<StatusCode, SbiError> {
    if udm.udr.delete(&format!("subs-to-notify/{id}")).await? {
        tracing::info!(%supi, subscription = %id, "SDM subscription deleted");
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "SUBSCRIPTION_NOT_FOUND".into()),
            format!("no SDM subscription {id}"),
        ))
    }
}

/// A change notification from the UDR (`DataChangeNotify`), for the SDM
/// subscription it carries: a `ModificationNotification` to the
/// subscriber's callback, with the changed data as the subscriber sees it
/// (session management data only for its slice and DNN).
async fn data_changed(State(udm): State<Arc<Udm>>, Json(body): Json<Value>) -> StatusCode {
    let sdm = &body["sdmSubscription"];
    let Some(callback) = sdm["callbackReference"].as_str().map(str::to_string) else {
        tracing::warn!("data change notification without an SDM subscription");
        return StatusCode::NO_CONTENT;
    };
    let supi = body["ueId"].as_str().unwrap_or_default();
    let mut items = Vec::new();
    for item in body["notifyItems"].as_array().into_iter().flatten() {
        let resource_id = item["resourceId"].as_str().unwrap_or_default();
        let name = if resource_id.contains("/context-data/smf-registrations/") {
            SMF_CONTEXT
        } else if resource_id.ends_with("/context-data/smsf-3gpp-access") {
            SMSF_CONTEXT
        } else if let Some(name) = resource_id.rsplit('/').next().and_then(sdm_resource) {
            name
        } else {
            continue;
        };
        let resource = sdm["monitoredResourceUris"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .find(|u| u.trim_end_matches('/').ends_with(&format!("/{name}")))
            .map_or_else(|| format!("{BASE_PATH}/{supi}/{name}"), str::to_string);
        let mut changes = Vec::new();
        if name == SMF_CONTEXT || name == SMSF_CONTEXT {
            // A registration changed: the UE context as a whole, as it is
            // now.
            let doc = if name == SMF_CONTEXT {
                crate::sdm::smf_context(&udm, supi, sdm.get("ueConSmfDataSubFilter")).await
            } else {
                crate::smsf_registration::smsf_context(&udm, supi).await
            };
            match doc {
                Ok(doc) => items.push(json!({
                    "resourceId": resource,
                    "changes": [{ "op": "REPLACE", "path": "", "newValue": doc }],
                })),
                Err(e) => tracing::warn!(%supi, error = %e, resource = name, "reading the UE context failed"),
            }
            continue;
        }
        for change in item["changes"].as_array().into_iter().flatten() {
            if change["newValue"].is_null() {
                changes.push(change.clone());
                continue;
            }
            changes.push(match name {
                "sm-data" => {
                    let entries = filter_sm_data(&change["newValue"], sdm.get("singleNssai"), sdm["dnn"].as_str());
                    if entries.is_empty() {
                        json!({ "op": "REMOVE", "path": change["path"] })
                    } else {
                        json!({ "op": change["op"], "path": change["path"], "newValue": entries })
                    }
                }
                // Steering of roaming information and a UE parameters
                // update, protected, when they are new.
                "am-data" => {
                    let doc = ue_update::am_data(
                        &udm,
                        supi,
                        sdm.get("plmnId"),
                        change["newValue"].clone(),
                        Purpose::Notify,
                    )
                    .await;
                    json!({ "op": change["op"], "path": change["path"], "newValue": doc })
                }
                _ => change.clone(),
            });
        }
        if !changes.is_empty() {
            items.push(json!({ "resourceId": resource, "changes": changes }));
        }
    }
    if items.is_empty() {
        return StatusCode::NO_CONTENT;
    }
    let mut notification = json!({ "notifyItems": items });
    if let Some(id) = body["subscriptionDataSubscriptions"][0]["subscriptionId"].as_str() {
        notification["subscriptionId"] = json!(id);
    }
    let supi = supi.to_string();
    let subscriber = sdm["nfInstanceId"].as_str().map(str::to_string);
    tokio::spawn(async move {
        // To another AMF of the subscriber's set, should it be gone (ADR
        // 0024): its set from the GUAMI it registered with.
        let bound = match (&udm.nrf, subscriber) {
            (Some(_), Some(nf)) => amf_set(&udm, &supi, &nf).await.map(|set| (nf, set)),
            _ => None,
        };
        let binding = bound
            .as_ref()
            .and_then(|(nf, set)| corus_sbi::binding::bound(nf, Some(set)));
        let client = udm.client.routed(binding.as_ref());
        let send = |uri: String| {
            let (client, notification) = (&client, &notification);
            async move { client.post::<_, Value>(&uri, notification).await }
        };
        let sent = match (&udm.nrf, &bound) {
            (Some(nrf), Some((nf, set))) => nrf.send_callback(&callback, Some((nf, set)), "UDM", send).await,
            _ => send(callback.clone()).await,
        };
        match sent {
            Ok(_) => tracing::info!(%supi, %callback, "subscription data change notified"),
            Err(e) => tracing::warn!(%supi, %callback, error = %e, "subscription data change notification failed"),
        }
    });
    StatusCode::NO_CONTENT
}

/// The AMF Set (an NF Set ID) of the AMF `nf` the UE is registered with,
/// from the GUAMI of its registration (TS 23.003 §2.10.1, §28.12).
async fn amf_set(udm: &Udm, supi: &str, nf: &str) -> Option<String> {
    let registration = udm
        .udr
        .get(&format!("{supi}/context-data/amf-3gpp-access"))
        .await
        .ok()??;
    if registration["amfInstanceId"].as_str() != Some(nf) {
        return None;
    }
    guami_set(&registration["guami"])
}

/// The NF Set ID of a GUAMI's AMF Set: its AMF ID (6 hex digits) is the
/// AMF Region ID (8 bits), AMF Set ID (10 bits) and AMF Pointer (6 bits).
pub(crate) fn guami_set(guami: &Value) -> Option<String> {
    let amf_id = u32::from_str_radix(guami["amfId"].as_str()?, 16).ok()?;
    let plmn = &guami["plmnId"];
    Some(corus_sbi::sets::amf_set_id(
        (amf_id >> 16) as u8,
        ((amf_id >> 6) & 0x3ff) as u16,
        plmn["mcc"].as_str()?,
        plmn["mnc"].as_str()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_amf_set_of_a_guami() {
        let guami = json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "010041" });
        assert_eq!(
            guami_set(&guami).as_deref(),
            Some("set001-region01.amfset.5gc.mnc001.mcc001")
        );
        assert_eq!(guami_set(&json!({ "amfId": "zz" })), None);
    }

    #[test]
    fn resource_names() {
        assert_eq!(udr_resource("smf-select-data"), Some("smf-selection-subscription-data"));
        assert_eq!(sdm_resource("smf-selection-subscription-data"), Some("smf-select-data"));
        assert_eq!(sdm_resource("sm-data"), Some("sm-data"));
        assert_eq!(udr_resource("lcs-privacy-data"), None);
    }
}
