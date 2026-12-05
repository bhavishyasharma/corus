//! AS sessions with QoS (TS 23.502 §4.15.6.6; T8 `AsSessionWithQoS`, TS
//! 29.122 §5.14, `/3gpp-as-session-with-qos/v1/{scsAsId}/subscriptions`):
//! an AF asks for the QoS of a QoS reference for its flows with a UE, named
//! by the UE's IPv4 address.
//!
//! The NEF finds the PCF of the UE's PDU session at the BSF (Nbsf_Management
//! discovery by address) and creates an application session context there
//! (Npcf_PolicyAuthorization, TS 29.514) with one media component: the QoS
//! reference, and a media subcomponent per flow. The PCF makes PCC rules of
//! it for the SMF. When the PDU session ends, the PCF tells the NEF, which
//! tells the AF (`SESSION_TERMINATION`) and drops the subscription.
//!
//! The AF changes its flows or QoS reference with PUT, or with a JSON Merge
//! Patch (PATCH); the NEF patches the application session at the PCF.
//!
//! Not yet: IPv6 and MAC addresses, alternative QoS, usage thresholds, QoS
//! monitoring, and events other than `SESSION_TERMINATION`.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use corus_sbi::client::ClientError;
use corus_sbi::{Cause, Json, SbiError, apply_merge_patch, without_nulls};
use corus_sbi_models::{AsSessionWithQoSSubscription, AsSessionWithQoSSubscriptionPatch};
use http::{StatusCode, header};
use serde_json::{Value, json};

use crate::Nef;

pub const BASE_PATH: &str = "/3gpp-as-session-with-qos/v1";
const CALLBACK_PATH: &str = "/nnef-callback/v1/app-sessions";

/// An AS session with QoS subscription of an AF.
#[derive(Debug, Clone)]
pub(crate) struct Session {
    scs_as_id: String,
    /// As created, with its `self` link.
    body: Value,
    /// The application session context at the PCF (its URI).
    app_session: String,
}

pub fn router(nef: Arc<Nef>) -> Router {
    Router::new()
        .route(
            &format!("{BASE_PATH}/{{scsAsId}}/subscriptions"),
            get(list).post(create),
        )
        .route(
            &format!("{BASE_PATH}/{{scsAsId}}/subscriptions/{{subscriptionId}}"),
            get(read).put(replace).patch(modify).delete(remove),
        )
        .route(
            &format!("{CALLBACK_PATH}/{{subscriptionId}}/terminate"),
            post(terminate),
        )
        .with_state(nef)
}

fn not_found(id: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "RESOURCE_NOT_FOUND".into()),
        format!("no subscription {id}"),
    )
}

fn invalid(param: &str, detail: impl Into<String>) -> SbiError {
    let detail = detail.into();
    SbiError::new(
        Cause::Other(StatusCode::BAD_REQUEST, "PARAMETER_OUT_OF_RANGE".into()),
        detail.clone(),
    )
    .with_invalid_param(param, &detail)
}

fn no_session(ipv4: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::INTERNAL_SERVER_ERROR, "PDU_SESSION_NOT_AVAILABLE".into()),
        format!("no PDU session for {ipv4}"),
    )
}

fn system_failure(what: &str, e: impl std::fmt::Display) -> SbiError {
    tracing::warn!(error = %e, "{what} failed");
    SbiError::new(Cause::SystemFailure, format!("{what} failed"))
}

/// The apiRoot of the PCF of the UE's PDU session, from its binding at the
/// BSF; `None` if it has none.
async fn pcf_for(nef: &Nef, ipv4: &str, dnn: Option<&str>) -> Result<Option<String>, SbiError> {
    let bsf = match &nef.config.bsf.api_root {
        Some(root) => root.trim_end_matches('/').to_string(),
        None => {
            let nrf = nef
                .nrf
                .as_ref()
                .ok_or_else(|| SbiError::new(Cause::SystemFailure, "no BSF configured and no NRF"))?;
            nrf.discover_api_root("BSF", "NEF", "nbsf-management")
                .await
                .map_err(|e| system_failure("BSF discovery", e))?
                .ok_or_else(|| SbiError::new(Cause::SystemFailure, "no BSF found through the NRF"))?
        }
    };
    let mut url = format!("{bsf}/nbsf-management/v1/pcfBindings?ipv4Addr={ipv4}");
    if let Some(dnn) = dnn {
        url.push_str(&format!("&dnn={dnn}"));
    }
    let binding = match nef.client.get::<Value>(&url).await {
        Ok(r) => match r.body {
            Some(b) => b,
            None => return Ok(None),
        },
        Err(ClientError::Problem(p)) if p.status == StatusCode::NOT_FOUND => return Ok(None),
        Err(e) => return Err(system_failure("the BSF query", e)),
    };
    // Over "https" by its FQDN, connected to at its address (TS 33.310
    // §6.1.3c.3 NOTE 2); else at its address.
    let scheme = corus_sbi::tls::scheme();
    let end = binding["pcfIpEndPoints"].as_array().and_then(|e| e.first());
    let ip = end.and_then(|e| e["ipv4Address"].as_str());
    let port = end
        .and_then(|e| e["port"].as_u64())
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    match (binding["pcfFqdn"].as_str(), ip) {
        (Some(fqdn), ip) if scheme == "https" || ip.is_none() => {
            if let Some(ip) = ip.and_then(|ip| ip.parse().ok()) {
                corus_sbi::client::learn(fqdn, ip);
            }
            return Ok(Some(format!("{scheme}://{fqdn}:{port}")));
        }
        (_, Some(ip)) => return Ok(Some(format!("{scheme}://{ip}:{port}"))),
        _ => {}
    }
    match (binding["pcfId"].as_str(), &nef.nrf) {
        (Some(id), Some(nrf)) => nrf
            .instance_api_root(id, "npcf-policyauthorization")
            .await
            .map_err(|e| system_failure("finding the PCF", e)),
        _ => Ok(None),
    }
}

/// `FetchAllASSessionWithQoSSubscriptions`.
async fn list(State(nef): State<Arc<Nef>>, Path(scs_as_id): Path<String>) -> Json<Value> {
    let list: Vec<Value> = nef
        .as_sessions()
        .values()
        .filter(|s| s.scs_as_id == scs_as_id)
        .map(|s| s.body.clone())
        .collect();
    Json(Value::Array(list))
}

/// `FetchIndASSessionWithQoSSubscription`.
async fn read(
    State(nef): State<Arc<Nef>>,
    Path((scs_as_id, id)): Path<(String, String)>,
) -> Result<Json<Value>, SbiError> {
    nef.as_sessions()
        .get(&id)
        .filter(|s| s.scs_as_id == scs_as_id)
        .map(|s| Json(s.body.clone()))
        .ok_or_else(|| not_found(&id))
}

/// `DeleteIndASSessionWithQoSSubscription`: and the context at the PCF.
async fn remove(
    State(nef): State<Arc<Nef>>,
    Path((scs_as_id, id)): Path<(String, String)>,
) -> Result<StatusCode, SbiError> {
    let session = {
        let mut sessions = nef.as_sessions();
        if !sessions.get(&id).is_some_and(|s| s.scs_as_id == scs_as_id) {
            return Err(not_found(&id));
        }
        sessions.remove(&id)
    };
    if let Some(s) = session
        && let Err(e) = nef
            .client
            .post::<_, Value>(&format!("{}/delete", s.app_session), &json!({}))
            .await
    {
        tracing::warn!(subscription = %id, error = %e, "deleting the application session failed");
    }
    tracing::info!(subscription = %id, %scs_as_id, "AS session with QoS deleted");
    Ok(StatusCode::NO_CONTENT)
}

/// What a subscription asks for, checked.
struct Checked {
    ipv4: String,
    qos_reference: String,
    /// The flows as media subcomponents, by flow ID.
    subcomponents: serde_json::Map<String, Value>,
}

/// Check an `AsSessionWithQoSSubscription`: what corus can do, for whom.
fn check(body: &Value) -> Result<Checked, SbiError> {
    serde_json::from_value::<AsSessionWithQoSSubscription>(body.clone()).map_err(|e| {
        let cause = if e.to_string().starts_with("missing field") {
            Cause::MandatoryIeMissing
        } else {
            Cause::MandatoryIeIncorrect
        };
        SbiError::new(cause, format!("AsSessionWithQoSSubscription: {e}"))
    })?;
    let ipv4 = body["ueIpv4Addr"]
        .as_str()
        .ok_or_else(|| {
            invalid(
                "/ueIpv4Addr",
                "the UE's IPv4 address is needed (IPv6 and MAC are not supported)",
            )
        })?
        .to_string();
    let qos_reference = body["qosReference"]
        .as_str()
        .ok_or_else(|| invalid("/qosReference", "a QoS reference is needed"))?
        .to_string();
    let flows = body["flowInfo"].as_array().cloned().unwrap_or_default();
    if flows.is_empty() {
        return Err(invalid("/flowInfo", "the flows are needed"));
    }
    let mut subcomponents = serde_json::Map::new();
    for (i, flow) in flows.iter().enumerate() {
        let n = flow["flowId"]
            .as_u64()
            .ok_or_else(|| invalid(&format!("/flowInfo/{i}/flowId"), "missing"))?;
        let descriptions = flow["flowDescriptions"].as_array().cloned().unwrap_or_default();
        if descriptions.is_empty() {
            return Err(invalid(&format!("/flowInfo/{i}/flowDescriptions"), "missing"));
        }
        subcomponents.insert(n.to_string(), json!({ "fNum": n, "fDescs": descriptions }));
    }
    Ok(Checked {
        ipv4,
        qos_reference,
        subcomponents,
    })
}

/// `CreateASSessionWithQoSSubscription` (TS 29.122 §5.14.3.1).
async fn create(
    State(nef): State<Arc<Nef>>,
    Path(scs_as_id): Path<String>,
    Json(mut body): Json<Value>,
) -> Result<Response, SbiError> {
    let Checked {
        ipv4,
        qos_reference,
        subcomponents,
    } = check(&body)?;
    let dnn = body["dnn"].as_str().map(str::to_string);
    let pcf = pcf_for(&nef, &ipv4, dnn.as_deref())
        .await?
        .ok_or_else(|| no_session(&ipv4))?;

    let id = uuid::Uuid::new_v4().to_string();
    let self_link = format!("{}{BASE_PATH}/{scs_as_id}/subscriptions/{id}", nef.api_root);
    body["self"] = json!(self_link);
    let mut req = json!({
        "ueIpv4": ipv4,
        "notifUri": format!("{}{CALLBACK_PATH}/{id}", nef.api_root),
        "suppFeat": "0",
        "afAppId": scs_as_id,
        "medComponents": {
            "1": { "medCompN": 1, "qosReference": qos_reference, "medSubComps": subcomponents },
        },
    });
    if let Some(dnn) = dnn {
        req["dnn"] = json!(dnn);
    }
    if body["snssai"].is_object() {
        req["sliceInfo"] = body["snssai"].clone();
    }
    let created = match nef
        .client
        .post::<_, Value>(
            &format!("{pcf}/npcf-policyauthorization/v1/app-sessions"),
            &json!({ "ascReqData": req }),
        )
        .await
    {
        Ok(r) => r,
        // The PCF's refusal, as it is: no such session, a QoS reference it
        // does not know, a flow it cannot apply.
        Err(ClientError::Problem(p)) if p.status.is_client_error() || p.status == StatusCode::INTERNAL_SERVER_ERROR => {
            return Err(p);
        }
        Err(e) => return Err(system_failure("the PCF request", e)),
    };
    let app_session = created
        .headers
        .get(header::LOCATION)
        .and_then(|l| l.to_str().ok())
        .ok_or_else(|| system_failure("the PCF request", "no Location"))?
        .to_string();
    tracing::info!(subscription = %id, %scs_as_id, %ipv4, %qos_reference, "AS session with QoS created");
    nef.as_sessions().insert(
        id,
        Session {
            scs_as_id,
            body: body.clone(),
            app_session,
        },
    );
    Ok((StatusCode::CREATED, [(header::LOCATION, self_link)], Json(body)).into_response())
}

/// Change a subscription to `body`: the same UE, other flows or another QoS
/// reference. The application session at the PCF follows (a JSON Merge
/// Patch of its media component, the flows it no longer has set to `null`).
async fn change(nef: &Nef, scs_as_id: &str, id: &str, mut body: Value) -> Result<Json<Value>, SbiError> {
    let current = nef
        .as_sessions()
        .get(id)
        .filter(|s| s.scs_as_id == scs_as_id)
        .cloned()
        .ok_or_else(|| not_found(id))?;
    let checked = check(&body)?;
    if Some(checked.ipv4.as_str()) != current.body["ueIpv4Addr"].as_str() {
        return Err(invalid(
            "/ueIpv4Addr",
            "the UE cannot change; make another subscription",
        ));
    }
    let mut subcomponents = checked.subcomponents;
    for (old, _) in current.body["flowInfo"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| Some((f["flowId"].as_u64()?.to_string(), ())))
    {
        subcomponents.entry(old).or_insert(Value::Null);
    }
    let patch = json!({
        "ascReqData": {
            "medComponents": {
                "1": { "medCompN": 1, "qosReference": checked.qos_reference, "medSubComps": subcomponents },
            },
        },
    });
    match nef.client.merge_patch::<_, Value>(&current.app_session, &patch).await {
        Ok(_) => {}
        Err(ClientError::Problem(p)) if p.status.is_client_error() || p.status == StatusCode::INTERNAL_SERVER_ERROR => {
            return Err(p);
        }
        Err(e) => return Err(system_failure("the PCF request", e)),
    }
    body["self"] = current.body["self"].clone();
    match nef.as_sessions().get_mut(id) {
        Some(s) => s.body = body.clone(),
        None => return Err(not_found(id)),
    }
    tracing::info!(subscription = %id, %scs_as_id, qos_reference = %checked.qos_reference, "AS session with QoS changed");
    Ok(Json(body))
}

/// `UpdateIndASSessionWithQoSSubscription` (PUT).
async fn replace(
    State(nef): State<Arc<Nef>>,
    Path((scs_as_id, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, SbiError> {
    change(&nef, &scs_as_id, &id, body).await
}

/// `ModifyIndASSessionWithQoSSubscription` (PATCH, an
/// `AsSessionWithQoSSubscriptionPatch` merge patch).
async fn modify(
    State(nef): State<Arc<Nef>>,
    Path((scs_as_id, id)): Path<(String, String)>,
    Json(patch): Json<Value>,
) -> Result<Json<Value>, SbiError> {
    serde_json::from_value::<AsSessionWithQoSSubscriptionPatch>(without_nulls(&patch)).map_err(|e| {
        SbiError::new(
            Cause::MandatoryIeIncorrect,
            format!("AsSessionWithQoSSubscriptionPatch: {e}"),
        )
    })?;
    let current = nef
        .as_sessions()
        .get(&id)
        .filter(|s| s.scs_as_id == scs_as_id)
        .map(|s| s.body.clone())
        .ok_or_else(|| not_found(&id))?;
    let body: Value = apply_merge_patch(&current, &patch)?;
    change(&nef, &scs_as_id, &id, body).await
}

/// The PCF ended the application session (`TerminationInfo`): the PDU
/// session is gone. Tell the AF, and drop the subscription.
async fn terminate(
    State(nef): State<Arc<Nef>>,
    Path(id): Path<String>,
    Json(info): Json<Value>,
) -> Result<StatusCode, SbiError> {
    if info["termCause"].as_str().is_none() {
        return Err(
            SbiError::new(Cause::MandatoryIeMissing, "TerminationInfo: no termCause")
                .with_invalid_param("/termCause", "missing"),
        );
    }
    let session = nef.as_sessions().remove(&id).ok_or_else(|| not_found(&id))?;
    let notification = json!({
        "transaction": session.body["self"],
        "eventReports": [{ "event": "SESSION_TERMINATION" }],
    });
    let destination = session.body["notificationDestination"].as_str().unwrap_or_default();
    match nef.notify_af(destination, &notification).await {
        Ok(_) => tracing::info!(subscription = %id, cause = %info["termCause"], "AS session with QoS terminated"),
        Err(e) => tracing::warn!(subscription = %id, error = %e, "notifying the AF failed"),
    }
    Ok(StatusCode::NO_CONTENT)
}
