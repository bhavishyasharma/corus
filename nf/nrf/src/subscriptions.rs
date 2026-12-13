//! Subscriptions to NF status (TS 29.510 §5.2.2.5–§5.2.2.7):
//! NFStatusSubscribe (`POST /subscriptions`), its update (`PATCH`, the
//! validity time) and NFStatusUnSubscribe (`DELETE`); and NFStatusNotify,
//! the NRF's `POST` of `NotificationData` to the subscriber's
//! `nfStatusNotificationUri`.
//!
//! - **Conditions** (`subscrCond`): an NF instance, a list of them, an NF
//!   type, a service name or list, an AMF set or region, an NF set. Without
//!   one, every NF. Others are refused (400), as is shared data.
//! - **Events**: `NF_REGISTERED`, `NF_DEREGISTERED`, `NF_PROFILE_CHANGED`
//!   (`reqNotifEvents`, all by default). An NF that starts or stops matching
//!   a condition while registered is notified as a profile change with
//!   `conditionEvent` `NF_ADDED` or `NF_REMOVED` (§5.2.2.6.2), as is one
//!   that starts or stops being authorized for the subscriber.
//!   Notifications name their subscription (`subscriptionContext`) and
//!   carry the whole profile, not changes.
//! - **Which changes**: the profile as the subscriber may see it, top-level
//!   attributes compared. `notifCondition`'s `monitoredAttributes` (or
//!   `unmonitoredAttributes`), JSON pointers, select by their first
//!   segment. Without them, a change of only `load` and `loadTimeStamp`,
//!   which heartbeats carry, is not notified.
//! - **Authorization** (§5.2.2.5.2): the requester's NF type (`reqNfType`,
//!   else its certificate's) must be allowed by an NF's `allowedNfTypes`
//!   for its changes to be notified, and services it may not use are left
//!   out; a `reqNfType` or `reqNfInstanceId` its certificate does not name
//!   is refused (400 `INVALID_CLIENT`). Notifications carry no
//!   authorization attributes, unless an authorized SCP subscribed to the
//!   complete profiles (`completeProfileSubscription`: by its token's
//!   `nnrf-nfm:subscriptions:subs-complete-profile`, or else by local
//!   policy, an SCP's certificate, or in cleartext): they get the profile
//!   as `completeNfProfile`, and are not restricted by the authorization.
//! - **Validity**: the NRF's `max-subscription-validity` at most; an expired
//!   subscription is removed. Only the subscriber may update or remove it.
//! - **Delivery**: in the order the registry changed, one at a time. A
//!   subscriber that answers 404 does not know the subscription (§5.2.2.6.2):
//!   it is removed.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Router};
use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::oauth::Claims;
use corus_sbi::server::ClientIdentity;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{NnrfNfManagementSubscriptionData as SubscriptionData, PatchItem};
use http::{HeaderMap, StatusCode, header};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::Nrf;
use crate::nfm::BASE_PATH;
use crate::registry::Change;

pub fn router(nrf: Arc<Nrf>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/subscriptions"), post(subscribe))
        .route(
            &format!("{BASE_PATH}/subscriptions/{{subscriptionID}}"),
            axum::routing::patch(update).delete(unsubscribe),
        )
        .with_state(nrf)
}

/// Which NFs a subscription is to (`SubscrCond`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Condition {
    All,
    Instances(Vec<String>),
    NfType(String),
    /// Any of these services.
    Services(Vec<String>),
    Amf {
        set: Option<String>,
        region: Option<String>,
    },
    NfSet(String),
}

impl Condition {
    fn parse(cond: Option<&Value>) -> Result<Self, String> {
        let Some(cond) = cond else {
            return Ok(Condition::All);
        };
        let strings = |v: &Value| -> Option<Vec<String>> {
            v.as_array()?.iter().map(|x| x.as_str().map(str::to_string)).collect()
        };
        if let Some(id) = cond["nfInstanceId"].as_str() {
            return Ok(Condition::Instances(vec![id.to_string()]));
        }
        if let Some(ids) = strings(&cond["nfInstanceIdList"]) {
            return Ok(Condition::Instances(ids));
        }
        if let Some(name) = cond["serviceName"].as_str() {
            return Ok(Condition::Services(vec![name.to_string()]));
        }
        if let Some(names) = strings(&cond["serviceNameList"]) {
            return Ok(Condition::Services(names));
        }
        if cond.get("nfGroupId").is_some() || cond.get("nfGroupIdList").is_some() {
            return Err("NF group conditions are not supported".into());
        }
        if let Some(set) = cond["nfSetId"].as_str() {
            return Ok(Condition::NfSet(set.to_string()));
        }
        if cond.get("amfSetId").is_some() || cond.get("amfRegionId").is_some() {
            return Ok(Condition::Amf {
                set: cond["amfSetId"].as_str().map(str::to_string),
                region: cond["amfRegionId"].as_str().map(str::to_string),
            });
        }
        if let Some(t) = cond["nfType"].as_str()
            && cond.as_object().is_some_and(|o| o.len() == 1)
        {
            return Ok(Condition::NfType(t.to_string()));
        }
        Err("this condition is not supported".into())
    }

    fn matches(&self, profile: &Value) -> bool {
        match self {
            Condition::All => true,
            Condition::Instances(ids) => ids.iter().any(|i| profile["nfInstanceId"] == i.as_str()),
            Condition::NfType(t) => profile["nfType"] == t.as_str(),
            Condition::Services(names) => {
                services(profile).any(|s| s["serviceName"].as_str().is_some_and(|n| names.iter().any(|x| x == n)))
            }
            Condition::Amf { set, region } => {
                let infos = std::iter::once(&profile["amfInfo"])
                    .chain(profile["amfInfoList"].as_object().into_iter().flat_map(|m| m.values()));
                profile["nfType"] == "AMF"
                    && infos.filter(|i| i.is_object()).any(|i| {
                        set.as_ref().is_none_or(|s| i["amfSetId"] == s.as_str())
                            && region.as_ref().is_none_or(|r| i["amfRegionId"] == r.as_str())
                    })
            }
            Condition::NfSet(set) => profile["nfSetIdList"]
                .as_array()
                .is_some_and(|l| l.iter().any(|s| s == set.as_str())),
        }
    }
}

fn services(profile: &Value) -> impl Iterator<Item = &Value> {
    profile["nfServices"].as_array().into_iter().flatten().chain(
        profile["nfServiceList"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.values()),
    )
}

/// Which changes of the matching NFs are notified (`notifCondition`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Attributes {
    Default,
    Monitored(Vec<String>),
    Unmonitored(Vec<String>),
}

impl Attributes {
    fn parse(cond: Option<&Value>) -> Self {
        let first = |v: &Value| -> Vec<String> {
            v.as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter_map(|p| p.trim_start_matches('/').split('/').next().map(str::to_string))
                .collect()
        };
        match cond {
            Some(c) if c.get("monitoredAttributes").is_some() => {
                Attributes::Monitored(first(&c["monitoredAttributes"]))
            }
            Some(c) if c.get("unmonitoredAttributes").is_some() => {
                Attributes::Unmonitored(first(&c["unmonitoredAttributes"]))
            }
            _ => Attributes::Default,
        }
    }

    /// Whether changing these top-level attributes is notified.
    fn notify(&self, changed: &[String]) -> bool {
        match self {
            Attributes::Default => changed.iter().any(|a| a != "load" && a != "loadTimeStamp"),
            Attributes::Monitored(m) => changed.iter().any(|a| m.contains(a)),
            Attributes::Unmonitored(u) => changed.iter().any(|a| !u.contains(a)),
        }
    }
}

#[derive(Debug, Clone)]
struct Subscription {
    /// As created, with `subscriptionId` and `validityTime`.
    data: Value,
    callback: String,
    condition: Condition,
    events: Option<Vec<String>>,
    attributes: Attributes,
    /// The requester's NF type, for the NFs' authorization attributes; None:
    /// unknown (cleartext), no restriction.
    requester_type: Option<String>,
    /// A subscription to the complete profiles.
    complete: bool,
    /// The client certificate's NF Instance ID: who may change it.
    owner: Option<Uuid>,
    expires: SystemTime,
    /// The NRF's API root, for `nfInstanceUri`.
    api_root: String,
}

impl Subscription {
    /// The profile as this subscriber sees it, if it may see the NF.
    fn view(&self, profile: &NfProfileJson) -> Option<Value> {
        let profile = profile.as_ref()?;
        if !self.condition.matches(profile) {
            return None;
        }
        if self.complete {
            return Some(profile.clone());
        }
        let requester = self.requester_type.as_deref();
        let allows = |doc: &Value| match (requester, doc["allowedNfTypes"].as_array()) {
            (Some(t), Some(allowed)) if !allowed.is_empty() => allowed.iter().any(|x| x == t),
            _ => true,
        };
        if !allows(profile) {
            return None;
        }
        let mut view = profile.clone();
        if let Some(list) = view.get_mut("nfServices").and_then(Value::as_array_mut) {
            list.retain(allows);
        }
        if let Some(map) = view.get_mut("nfServiceList").and_then(Value::as_object_mut) {
            map.retain(|_, s| allows(s));
        }
        without_authorization_attributes(&mut view);
        Some(view)
    }

    /// The notification of a change, if any (§5.2.2.6.2).
    fn notification(&self, change: &(NfProfileJson, NfProfileJson)) -> Option<Value> {
        let (before, after) = change;
        let id = after
            .as_ref()
            .or(before.as_ref())
            .and_then(|p| p["nfInstanceId"].as_str())?
            .to_string();
        let (was, is) = (self.view(before), self.view(after));
        let (event, condition_event, profile) = match (was, is) {
            (None, None) => return None,
            (None, Some(p)) if before.is_none() => ("NF_REGISTERED", None, Some(p)),
            (None, Some(p)) => ("NF_PROFILE_CHANGED", Some("NF_ADDED"), Some(p)),
            (Some(_), None) if after.is_none() => ("NF_DEREGISTERED", None, None),
            // Left the set, or no longer authorized: its profile, without
            // its authorization attributes (NOTE 3).
            (Some(_), None) => {
                let mut p = after.clone()?;
                if !self.complete {
                    without_authorization_attributes(&mut p);
                }
                ("NF_PROFILE_CHANGED", Some("NF_REMOVED"), Some(p))
            }
            (Some(was), Some(is)) => {
                let changed = changed_attributes(&was, &is);
                if !self.attributes.notify(&changed) {
                    return None;
                }
                ("NF_PROFILE_CHANGED", None, Some(is))
            }
        };
        if self.events.as_ref().is_some_and(|e| !e.iter().any(|x| x == event)) {
            return None;
        }
        let mut context = json!({ "subscriptionId": self.data["subscriptionId"] });
        if let Some(cond) = self.data.get("subscrCond") {
            context["subscrCond"] = cond.clone();
        }
        let mut data = json!({
            "event": event,
            "nfInstanceUri": format!("{}/nf-instances/{id}", self.api_root),
            "subscriptionContext": context,
        });
        if let Some(p) = profile {
            // The complete profile has its own attribute (Complete-Profile-
            // Subscription); `nfProfile` has no authorization attributes.
            let key = if self.complete {
                "completeNfProfile"
            } else {
                "nfProfile"
            };
            data[key] = p;
        }
        if let Some(c) = condition_event {
            data["conditionEvent"] = json!(c);
        }
        Some(data)
    }
}

type NfProfileJson = Option<Value>;

fn changed_attributes(a: &Value, b: &Value) -> Vec<String> {
    let empty = Map::new();
    let (a, b) = (a.as_object().unwrap_or(&empty), b.as_object().unwrap_or(&empty));
    let mut keys: Vec<String> = a.keys().chain(b.keys()).cloned().collect();
    keys.sort();
    keys.dedup();
    keys.retain(|k| a.get(k) != b.get(k));
    keys
}

/// Drop the authorization attributes (`allowedXXX`) of a profile and its
/// services.
pub(crate) fn without_authorization_attributes(doc: &mut Value) {
    fn strip(object: &mut Value) {
        if let Some(o) = object.as_object_mut() {
            o.retain(|k, _| !k.starts_with("allowed"));
        }
    }
    strip(doc);
    for service in doc
        .get_mut("nfServices")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        strip(service);
    }
    for service in doc
        .get_mut("nfServiceList")
        .and_then(Value::as_object_mut)
        .into_iter()
        .flat_map(|m| m.values_mut())
    {
        strip(service);
    }
}

/// The NRF's subscriptions, by ID.
#[derive(Debug, Default)]
pub struct Subscriptions {
    by_id: Mutex<BTreeMap<String, Subscription>>,
}

impl Subscriptions {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Subscription>> {
        self.by_id.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Remove the expired ones; returns their IDs.
    pub fn expire(&self, now: SystemTime) -> Vec<String> {
        let mut by_id = self.lock();
        let expired: Vec<String> = by_id
            .iter()
            .filter(|(_, s)| s.expires <= now)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &expired {
            by_id.remove(id);
        }
        expired
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn bad(param: &str, reason: impl Into<String>) -> SbiError {
    let reason = reason.into();
    SbiError::new(Cause::MandatoryIeIncorrect, format!("{param}: {reason}")).with_invalid_param(param, reason)
}

fn invalid_client(detail: String) -> SbiError {
    SbiError::new(Cause::Other(StatusCode::BAD_REQUEST, "INVALID_CLIENT".into()), detail)
}

fn rfc3339(t: SystemTime) -> String {
    chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// The validity the NRF gives for a suggested `validityTime`, at `now`.
fn validity(nrf: &Nrf, suggested: Option<&Value>, now: SystemTime) -> Result<SystemTime, SbiError> {
    let max = now + Duration::from_secs(nrf.config.nf_management.max_subscription_validity.get());
    let Some(suggested) = suggested else {
        return Ok(max);
    };
    let t: SystemTime = suggested
        .as_str()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|t| t.with_timezone(&chrono::Utc).into())
        .ok_or_else(|| bad("validityTime", "not a date-time"))?;
    if t <= now {
        return Err(bad("validityTime", "in the past"));
    }
    Ok(t.min(max))
}

/// `POST /subscriptions` (NFStatusSubscribe, §5.2.2.5.2).
async fn subscribe(
    State(nrf): State<Arc<Nrf>>,
    client: ClientIdentity,
    claims: Option<Extension<Claims>>,
    headers: HeaderMap,
    uri: http::Uri,
    Json(data): Json<Value>,
) -> Result<Response, SbiError> {
    serde_json::from_value::<SubscriptionData>(data.clone())
        .map_err(|e| SbiError::new(Cause::InvalidMsgFormat, format!("not a SubscriptionData: {e}")))?;
    let callback = data["nfStatusNotificationUri"]
        .as_str()
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
        .ok_or_else(|| bad("nfStatusNotificationUri", "not an http(s) URI"))?
        .to_string();
    if data.get("sharedDataIds").is_some() {
        return Err(bad("sharedDataIds", "shared data is not supported"));
    }
    if data.get("hnrfUri").is_some() || data.get("plmnId").is_some() {
        return Err(bad("plmnId", "subscriptions to other PLMNs are not supported"));
    }
    let condition = Condition::parse(data.get("subscrCond")).map_err(|e| bad("subscrCond", e))?;
    // The requester is who its certificate says.
    let identity = match &client {
        ClientIdentity::Anonymous => return Err(crate::nfm::forbidden("the client has no certificate".into())),
        ClientIdentity::Certificate(identity) => Some(identity),
        ClientIdentity::Cleartext => None,
    };
    let req_type = data["reqNfType"].as_str().map(str::to_string);
    if let Some(identity) = identity.filter(|i| !i.is_scp()) {
        if let Some(t) = &req_type
            && !identity.has_type(t)
        {
            return Err(invalid_client(format!("reqNfType {t} is not the client certificate's")));
        }
        if let Some(id) = data["reqNfInstanceId"].as_str()
            && id.parse::<Uuid>().ok() != identity.nf_instance_id
        {
            return Err(invalid_client("reqNfInstanceId is not the client certificate's".into()));
        }
    }
    let requester_type = req_type.or_else(|| {
        identity
            .filter(|i| !i.is_scp())
            .and_then(|i| i.nf_types.first().cloned())
    });
    let complete = data["completeProfileSubscription"] == true
        && match (claims.as_ref(), identity) {
            (Some(claims), _) => claims.0.has_scope(corus_sbi::scopes::SUBS_COMPLETE_PROFILE),
            (None, None) => true,
            (None, Some(identity)) => identity.is_scp(),
        };
    // An SCP subscribing for others names their NF type; else it sees all.
    let requester_type = if identity.is_some_and(|i| i.is_scp()) && data["reqNfType"].is_null() {
        None
    } else {
        requester_type
    };
    let now = SystemTime::now();
    let expires = validity(&nrf, data.get("validityTime"), now)?;
    let id = Uuid::new_v4().simple().to_string();
    let mut created = data.clone();
    if let Some(o) = created.as_object_mut() {
        o.remove("completeProfileSubscription");
        o.remove("requesterFeatures");
    }
    created["subscriptionId"] = json!(id);
    created["validityTime"] = json!(rfc3339(expires));
    let api_root = nrf.api_root(&headers, &uri);
    let location = format!("{api_root}/subscriptions/{id}");
    let subscription = Subscription {
        data: created.clone(),
        callback,
        condition,
        events: data["reqNotifEvents"]
            .as_array()
            .map(|e| e.iter().filter_map(Value::as_str).map(str::to_string).collect()),
        attributes: Attributes::parse(data.get("notifCondition")),
        requester_type,
        complete,
        owner: identity.and_then(|i| i.nf_instance_id),
        expires,
        api_root,
    };
    tracing::info!(
        subscription = %id,
        callback = %subscription.callback,
        condition = ?subscription.condition,
        complete,
        "NF status subscription created"
    );
    nrf.subscriptions.lock().insert(id, subscription);
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(created)).into_response())
}

/// The subscription `id`, if the client may change it.
fn owned(nrf: &Nrf, client: &ClientIdentity, id: &str) -> Result<Subscription, SbiError> {
    let subscription = nrf
        .subscriptions
        .lock()
        .get(id)
        .cloned()
        .ok_or_else(|| SbiError::without_cause(StatusCode::NOT_FOUND, format!("no subscription {id}")))?;
    match client {
        ClientIdentity::Cleartext => {}
        ClientIdentity::Anonymous => return Err(crate::nfm::forbidden("the client has no certificate".into())),
        ClientIdentity::Certificate(identity) if identity.is_scp() => {}
        ClientIdentity::Certificate(identity) => {
            if subscription.owner != identity.nf_instance_id {
                return Err(crate::nfm::forbidden("the subscription is another NF's".into()));
            }
        }
    }
    Ok(subscription)
}

/// `PATCH /subscriptions/{subscriptionID}` (§5.2.2.5.6): a new validity
/// time, and nothing else.
async fn update(
    State(nrf): State<Arc<Nrf>>,
    client: ClientIdentity,
    Path(id): Path<String>,
    Json(ops): Json<Vec<PatchItem>>,
) -> Result<Response, SbiError> {
    let subscription = owned(&nrf, &client, &id)?;
    let [op] = ops.as_slice() else {
        return Err(bad("validityTime", "the update replaces validityTime only"));
    };
    let op_json = serde_json::to_value(op).unwrap_or_default();
    if op_json["op"] != "replace" || op_json["path"] != "/validityTime" {
        return Err(bad("validityTime", "the update replaces validityTime only"));
    }
    let suggested = op_json["value"].clone();
    let expires = validity(&nrf, Some(&suggested), SystemTime::now())?;
    let granted = rfc3339(expires);
    let mut data = subscription.data.clone();
    data["validityTime"] = json!(granted);
    if let Some(s) = nrf.subscriptions.lock().get_mut(&id) {
        s.expires = expires;
        s.data = data.clone();
    }
    tracing::info!(subscription = %id, validity = %granted, "NF status subscription updated");
    // As suggested: 204; else the subscription with the NRF's (§5.2.2.5.6).
    let as_suggested = suggested
        .as_str()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .is_some_and(|t| SystemTime::from(t.with_timezone(&chrono::Utc)) == expires);
    Ok(if as_suggested {
        StatusCode::NO_CONTENT.into_response()
    } else {
        Json(data).into_response()
    })
}

/// `DELETE /subscriptions/{subscriptionID}` (NFStatusUnSubscribe, §5.2.2.7).
async fn unsubscribe(
    State(nrf): State<Arc<Nrf>>,
    client: ClientIdentity,
    Path(id): Path<String>,
) -> Result<StatusCode, SbiError> {
    owned(&nrf, &client, &id)?;
    nrf.subscriptions.lock().remove(&id);
    tracing::info!(subscription = %id, "NF status subscription removed");
    Ok(StatusCode::NO_CONTENT)
}

/// Notify the subscribers of each change, in order (NFStatusNotify,
/// §5.2.2.6).
pub async fn notify(nrf: Arc<Nrf>, mut changes: tokio::sync::mpsc::UnboundedReceiver<Change>) {
    let client = match SbiClient::new() {
        Ok(c) => c.direct(),
        Err(e) => {
            tracing::error!(error = %e, "no client for NF status notifications");
            return;
        }
    };
    while let Some(change) = changes.recv().await {
        let json =
            |p: Option<corus_sbi_models::NnrfNfManagementNfProfile>| p.and_then(|p| serde_json::to_value(p).ok());
        let change = (json(change.before), json(change.after));
        let now = SystemTime::now();
        let due: Vec<(String, String, Value)> = nrf
            .subscriptions
            .lock()
            .iter()
            .filter(|(_, s)| s.expires > now)
            .filter_map(|(id, s)| Some((id.clone(), s.callback.clone(), s.notification(&change)?)))
            .collect();
        for (id, callback, data) in due {
            match client.post::<_, Value>(&callback, &data).await {
                Ok(_) => tracing::info!(subscription = %id, %callback, event = %data["event"], "NF status notified"),
                Err(ClientError::Problem(p)) if p.status == StatusCode::NOT_FOUND => {
                    tracing::info!(subscription = %id, "the subscriber does not know the subscription; removed");
                    nrf.subscriptions.lock().remove(&id);
                }
                Err(e) => tracing::warn!(subscription = %id, %callback, error = %e, "NF status notification failed"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subscription(condition: Condition) -> Subscription {
        Subscription {
            data: json!({}),
            callback: "http://x".into(),
            condition,
            events: None,
            attributes: Attributes::Default,
            requester_type: Some("AMF".into()),
            complete: false,
            owner: None,
            expires: SystemTime::now() + Duration::from_secs(60),
            api_root: "https://nrf/nnrf-nfm/v1".into(),
        }
    }

    fn smf(extra: Value) -> Option<Value> {
        let mut p = json!({
            "nfInstanceId": "11111111-1111-4111-8111-111111111111",
            "nfType": "SMF",
            "nfStatus": "REGISTERED",
            "nfServices": [{ "serviceInstanceId": "1", "serviceName": "nsmf-pdusession" }],
        });
        for (k, v) in extra.as_object().unwrap() {
            p[k] = v.clone();
        }
        Some(p)
    }

    #[test]
    fn events_follow_the_change() {
        let s = subscription(Condition::NfType("SMF".into()));
        let n = s.notification(&(None, smf(json!({})))).unwrap();
        assert_eq!(n["event"], "NF_REGISTERED");
        assert_eq!(
            n["nfInstanceUri"],
            "https://nrf/nnrf-nfm/v1/nf-instances/11111111-1111-4111-8111-111111111111"
        );
        let n = s.notification(&(smf(json!({})), None)).unwrap();
        assert_eq!(n["event"], "NF_DEREGISTERED");
        assert!(n.get("nfProfile").is_none());
        let n = s
            .notification(&(smf(json!({})), smf(json!({ "nfStatus": "SUSPENDED" }))))
            .unwrap();
        assert_eq!(
            (n["event"].as_str(), n["nfProfile"]["nfStatus"].as_str()),
            (Some("NF_PROFILE_CHANGED"), Some("SUSPENDED"))
        );
        // Heartbeats' load is not a change worth notifying, unless monitored.
        let load = (smf(json!({ "load": 1 })), smf(json!({ "load": 2 })));
        assert!(s.notification(&load).is_none());
        let monitored = Subscription {
            attributes: Attributes::parse(Some(&json!({ "monitoredAttributes": ["/load"] }))),
            ..s.clone()
        };
        assert!(monitored.notification(&load).is_some());
        assert!(
            monitored
                .notification(&(smf(json!({})), smf(json!({ "nfStatus": "SUSPENDED" }))))
                .is_none()
        );
        // Not of the type: nothing.
        let other = subscription(Condition::NfType("UDM".into()));
        assert!(other.notification(&(None, smf(json!({})))).is_none());
        // Only the events asked for.
        let only = Subscription {
            events: Some(vec!["NF_DEREGISTERED".into()]),
            ..s
        };
        assert!(only.notification(&(None, smf(json!({})))).is_none());
    }

    #[test]
    fn sets_are_joined_and_left() {
        let s = subscription(Condition::Services(vec!["nsmf-event-exposure".into()]));
        let joined = s
            .notification(&(
                smf(json!({})),
                smf(json!({ "nfServices": [{ "serviceInstanceId": "2", "serviceName": "nsmf-event-exposure" }] })),
            ))
            .unwrap();
        assert_eq!(
            (joined["event"].as_str(), joined["conditionEvent"].as_str()),
            (Some("NF_PROFILE_CHANGED"), Some("NF_ADDED"))
        );
        let left = s
            .notification(&(
                smf(json!({ "nfServices": [{ "serviceInstanceId": "2", "serviceName": "nsmf-event-exposure" }] })),
                smf(json!({})),
            ))
            .unwrap();
        assert_eq!(left["conditionEvent"], "NF_REMOVED");
        assert_eq!(left["nfProfile"]["nfType"], "SMF");
    }

    #[test]
    fn authorization_attributes_decide_and_are_not_told() {
        let s = subscription(Condition::NfType("SMF".into()));
        // Allowed to NEFs only: not the AMF's to know about.
        assert!(
            s.notification(&(None, smf(json!({ "allowedNfTypes": ["NEF"] }))))
                .is_none()
        );
        // Becoming allowed: it joins.
        let n = s
            .notification(&(
                smf(json!({ "allowedNfTypes": ["NEF"] })),
                smf(json!({ "allowedNfTypes": ["NEF", "AMF"] })),
            ))
            .unwrap();
        assert_eq!(n["conditionEvent"], "NF_ADDED");
        assert!(n["nfProfile"].get("allowedNfTypes").is_none());
        // A service it may not use is left out; a change to it only is not
        // notified.
        let hidden = json!({ "nfServices": [
            { "serviceInstanceId": "1", "serviceName": "nsmf-pdusession" },
            { "serviceInstanceId": "2", "serviceName": "nsmf-event-exposure", "allowedNfTypes": ["NEF"] },
        ] });
        let n = s.notification(&(None, smf(hidden.clone()))).unwrap();
        assert_eq!(n["nfProfile"]["nfServices"].as_array().unwrap().len(), 1);
        let mut changed = hidden.clone();
        changed["nfServices"][1]["priority"] = json!(5);
        assert!(s.notification(&(smf(hidden.clone()), smf(changed))).is_none());
        // Complete profiles: everything, as it is.
        let complete = Subscription { complete: true, ..s };
        let n = complete.notification(&(None, smf(hidden))).unwrap();
        assert_eq!(
            n["completeNfProfile"]["nfServices"][1]["allowedNfTypes"],
            json!(["NEF"])
        );
        assert!(n.get("nfProfile").is_none());
    }

    #[test]
    fn conditions_parse() {
        let parse = |v: Value| Condition::parse(Some(&v));
        assert_eq!(parse(json!({ "nfType": "AMF" })), Ok(Condition::NfType("AMF".into())));
        assert_eq!(
            parse(json!({ "nfInstanceId": "x" })),
            Ok(Condition::Instances(vec!["x".into()]))
        );
        assert_eq!(
            parse(json!({ "conditionType": "SERVICE_NAME_LIST_COND", "serviceNameList": ["a", "b"] })),
            Ok(Condition::Services(vec!["a".into(), "b".into()]))
        );
        assert!(parse(json!({ "nfType": "UDM", "nfGroupId": "g" })).is_err());
        assert!(parse(json!({ "snssaiList": [] })).is_err());
        assert_eq!(Condition::parse(None), Ok(Condition::All));
        let amf = parse(json!({ "amfSetId": "001", "amfRegionId": "01" })).unwrap();
        assert!(amf.matches(&json!({ "nfType": "AMF", "amfInfo": { "amfSetId": "001", "amfRegionId": "01" } })));
        assert!(!amf.matches(&json!({ "nfType": "AMF", "amfInfo": { "amfSetId": "002", "amfRegionId": "01" } })));
    }
}
