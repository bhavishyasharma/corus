//! The `Nudm_ParameterProvision` service (TS 29.503 §5.6, §6.5): what an AF
//! knows of how a UE will behave and communicate, through the NEF
//! (TS 23.502 §4.15.6), for one UE.
//!
//! The parameters are kept at the UDR apart from the operator's
//! subscription data: the UE's (`pp-data`), and those of each AF
//! (`pp-data-store/{afInstanceId}`). They become part of the data that the
//! AMF and SMF get when that is read ([`Provided`]), and their subscriptions
//! to that data cover them ([`crate::sdm_subscriptions`]).
//!
//! - Expected UE behaviour is in the access and mobility data, and for each
//!   DNN in the session management data, but for the UE's movement, which
//!   is for the AMF only.
//! - The subscribed periodic registration timer is the lowest maximum
//!   latency of all AFs, the subscribed active time the highest maximum
//!   response time, and the suggested number of downlink packets the
//!   highest (TS 23.502 §4.15.6.3a). They take the place of the operator's.
//!
//! Parameters past their `validityTime` no longer count, and are deleted
//! then by the UDM that took them, for which the subscribers are notified;
//! if it has been restarted since, with the next change.
//!
//! Who may provision what is in the UE's `pp-profile-data`, if it has any.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use chrono::{DateTime, Utc};
use corus_sbi::features::Features;
use corus_sbi::nrf::percent;
use corus_sbi::{Cause, Json, SbiError, apply_merge_patch, without_nulls};
use corus_sbi_models::{NudmPpPpData, PpDataEntry};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Map, Value, json};

use crate::Udm;
use crate::features::pp as feature;
use crate::sdm::{not_found, same_snssai};
use crate::uecm::{context_not_found, modifiable, origin, parse};

pub const BASE_PATH: &str = "/nudm-pp/v1";

pub fn router(udm: Arc<Udm>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/{{ueId}}/pp-data"), get(read).patch(update))
        .route(
            &format!("{BASE_PATH}/{{ueId}}/pp-data-store/{{afInstanceId}}"),
            get(read_entry).put(put_entry).delete(delete_entry),
        )
        .with_state(udm)
}

type Params = Query<HashMap<String, String>>;

/// The parts of `PpData` that this UDM takes, each with its `PpDataType`.
const PARTS: [(&str, &str); 3] = [
    (COMMUNICATION, "COMMUNICATION_CHARACTERISTICS"),
    (BEHAVIOUR, "EXPECTED_UE_BEHAVIOUR"),
    (BEHAVIOUR_MAP, "EXPECTED_UE_BEHAVIOUR"),
];
const COMMUNICATION: &str = "communicationCharacteristics";
const BEHAVIOUR: &str = "expectedUeBehaviourParameters";
const BEHAVIOUR_MAP: &str = "expectedUeBehaviourExtension";

/// The UE's SUPI. Data for a group of UEs, or for any UE, is not supported.
async fn supi_of(udm: &Udm, ue_id: &str) -> Result<String, SbiError> {
    let group = ue_id.starts_with("extgroupid-");
    if group && crate::ee_groups::identifiers(udm, ue_id, true, false).await?.is_none() {
        return Err(SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "GROUP_IDENTIFIER_NOT_FOUND".into()),
            format!("no group {ue_id}"),
        ));
    }
    if group || ue_id == "anyUE" {
        return Err(SbiError::without_cause(
            StatusCode::NOT_IMPLEMENTED,
            "parameters for a group or any UE are not supported",
        ));
    }
    crate::ee::supi_of(udm, ue_id).await
}

fn forbidden(cause: &str, detail: String) -> SbiError {
    SbiError::new(Cause::Other(StatusCode::FORBIDDEN, cause.into()), detail)
}

/// Who asks: an AF, and the MTC provider it does so for.
#[derive(Clone, Copy, Default)]
struct Asking<'a> {
    af: Option<&'a str>,
    provider: Option<&'a str>,
}

impl<'a> Asking<'a> {
    fn of_query(q: &'a HashMap<String, String>) -> Self {
        Asking {
            af: q.get("af-instance-id").map(String::as_str),
            provider: q.get("mtc-provider-information").map(String::as_str),
        }
    }

    /// As one of the parameters says, unless the request as a whole does.
    fn or_of(self, parameter: &'a Value) -> Self {
        Asking {
            af: self.af.or(parameter["afInstanceId"].as_str()),
            provider: self.provider.or(parameter["mtcProviderInformation"].as_str()),
        }
    }

    /// 403 if the UE's parameter provision profile (`PpProfileData`) lists
    /// who may provision data of the type `of`, and not who asks. What an
    /// entry of it leaves out can be any.
    fn authorize(self, profile: &Value, of: &str) -> Result<(), SbiError> {
        let Some(allowed) = profile["allowedMtcProviders"].as_object() else {
            return Ok(());
        };
        let fits = |entry: &Value, attribute: &str, given: Option<&str>| {
            given.is_none() || entry[attribute].is_null() || entry[attribute].as_str() == given
        };
        let of_provider: Vec<&Value> = ["ALL", of]
            .iter()
            .filter_map(|key| allowed.get(*key)?.as_array())
            .flatten()
            .filter(|entry| fits(entry, "mtcProviderInformation", self.provider))
            .collect();
        if self.provider.is_some() && of_provider.is_empty() {
            return Err(forbidden(
                "MTC_PROVIDER_NOT_ALLOWED",
                format!("the MTC provider may not provision {of} for the UE"),
            ));
        }
        if self.af.is_some() && !of_provider.iter().any(|entry| fits(entry, "afId", self.af)) {
            return Err(forbidden(
                "AF_NOT_ALLOWED",
                format!("the AF may not provision {of} for the UE"),
            ));
        }
        Ok(())
    }
}

/// Whether what asks may have to do with the `parts` of `PpData`. In
/// communication characteristics, each parameter says who provisions it.
fn authorize(asking: Asking<'_>, profile: &Value, parts: &Value) -> Result<(), SbiError> {
    for (part, of) in PARTS {
        let Some(value) = parts.get(part) else { continue };
        asking.or_of(value).authorize(profile, of)?;
        if part == COMMUNICATION {
            for parameter in value.as_object().into_iter().flat_map(Map::values) {
                asking.or_of(parameter).authorize(profile, of)?;
            }
        }
    }
    Ok(())
}

async fn profile(udm: &Udm, supi: &str) -> Result<Value, SbiError> {
    let profile = udm.udr.get(&format!("{supi}/pp-profile-data")).await?;
    Ok(profile.unwrap_or_default())
}

fn time(at: &Value) -> Option<DateTime<Utc>> {
    let at = DateTime::parse_from_rfc3339(at.as_str()?).ok()?;
    Some(at.with_timezone(&Utc))
}

/// Whether something with a `validityTime` still holds.
fn valid(parameter: &Value, now: DateTime<Utc>) -> bool {
    time(&parameter["validityTime"]).is_none_or(|t| t > now)
}

/// `PpData` without the parameters that have expired.
fn unexpired(mut data: Value, now: DateTime<Utc>) -> Value {
    let Some(parts) = data.as_object_mut() else {
        return json!({});
    };
    if let Some(all) = parts.get_mut(COMMUNICATION).and_then(Value::as_object_mut) {
        // The packet count's validity is that of its extension.
        if all.get("ppDlPacketCountExt").is_some_and(|e| !valid(e, now)) {
            all.remove("ppDlPacketCount");
        }
        all.retain(|_, parameter| valid(parameter, now));
        if all.is_empty() {
            parts.remove(COMMUNICATION);
        }
    }
    if parts.get(BEHAVIOUR).is_some_and(|b| !valid(b, now)) {
        parts.remove(BEHAVIOUR);
    }
    if let Some(map) = parts
        .get_mut(BEHAVIOUR_MAP)
        .and_then(|e| e.get_mut("expectedUeBehaviourData"))
        .and_then(Value::as_object_mut)
    {
        map.retain(|_, behaviour| valid(behaviour, now));
        if map.is_empty() {
            parts.remove(BEHAVIOUR_MAP);
        }
    }
    data
}

/// The JSON Patch that makes the supported parts of `PpData` `new`.
fn difference(old: &Value, new: &Value) -> Vec<Value> {
    PARTS
        .iter()
        .filter_map(|(part, _)| match (old.get(*part), new.get(*part)) {
            (old, Some(new)) if old != Some(new) => {
                Some(json!({ "op": "add", "path": format!("/{part}"), "value": new }))
            }
            (Some(_), None) => Some(json!({ "op": "remove", "path": format!("/{part}") })),
            _ => None,
        })
        .collect()
}

/// The times at which parameters in `value` expire, once each.
fn expiries(value: &Value, found: &mut Vec<DateTime<Utc>>) {
    match value {
        Value::Object(map) => {
            for (name, value) in map {
                match time(value).filter(|_| name == "validityTime") {
                    Some(at) if !found.contains(&at) => found.push(at),
                    Some(_) => {}
                    None => expiries(value, found),
                }
            }
        }
        Value::Array(list) => list.iter().for_each(|v| expiries(v, found)),
        _ => {}
    }
}

/// Do `then` when the parameters in `data` expire.
fn at_expiry<F, Fut>(data: &Value, then: F)
where
    F: Fn() -> Fut + Clone + Send + 'static,
    Fut: Future<Output = Result<(), SbiError>> + Send + 'static,
{
    let mut times = Vec::new();
    expiries(data, &mut times);
    for at in times {
        // Those that have already are not kept.
        let Ok(left) = (at - Utc::now()).to_std() else { continue };
        let then = then.clone();
        tokio::spawn(async move {
            // The timer is of whole milliseconds, and must not be early.
            tokio::time::sleep(left + std::time::Duration::from_millis(2)).await;
            if let Err(e) = then().await {
                tracing::warn!(error = %e, "deleting expired provisioned parameters failed");
            }
        });
    }
}

/// Delete the UE's parameters that have expired.
async fn delete_expired(udm: Arc<Udm>, supi: String) -> Result<(), SbiError> {
    let _guard = udm.ue_lock(&supi).lock().await;
    let path = format!("{supi}/pp-data");
    let Some(old) = udm.udr.get(&path).await? else {
        return Ok(());
    };
    let ops = difference(&old, &unexpired(old.clone(), Utc::now()));
    if !ops.is_empty() {
        udm.udr.patch(&path, &ops.into()).await?;
        tracing::info!(%supi, "provisioned parameters expired");
    }
    Ok(())
}

/// Delete the parameters of an AF for the UE if they have expired.
async fn delete_expired_entry(udm: Arc<Udm>, supi: String, af: String) -> Result<(), SbiError> {
    let _guard = udm.ue_lock(&supi).lock().await;
    let path = entry_path(&supi, &af);
    if let Some(entry) = udm.udr.get(&path).await?
        && !valid(&entry, Utc::now())
    {
        udm.udr.delete(&path).await?;
        tracing::info!(%supi, %af, "provisioned parameters of an AF expired");
    }
    Ok(())
}

/// `Get` of the UE's parameters (§5.6.2.5.5).
async fn read(
    State(udm): State<Arc<Udm>>,
    Path(ue_id): Path<String>,
    Query(q): Params,
) -> Result<Json<NudmPpPpData>, SbiError> {
    let supi = supi_of(&udm, &ue_id).await?;
    let data = udm.udr.get(&format!("{supi}/pp-data")).await?.unwrap_or_default();
    let mut data = unexpired(data, Utc::now());
    if data.as_object().is_none_or(Map::is_empty) {
        return Err(not_found(&ue_id, "provisioned parameters"));
    }
    // For who asks, not for who provisioned them.
    let profile = profile(&udm, &supi).await?;
    for (part, of) in PARTS {
        if data.get(part).is_some() {
            Asking::of_query(&q).authorize(&profile, of)?;
        }
    }
    if let Some(used) = Features::of_query(&q, feature::SUPPORTED) {
        data["supportedFeatures"] = json!(used);
    }
    crate::sdm::typed(data).map(Json)
}

fn incorrect(at: &str, reason: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::BAD_REQUEST, "OPTIONAL_IE_INCORRECT".into()),
        format!("{at}: {reason}"),
    )
    .with_invalid_param(at, reason)
}

/// 400 for communication characteristics that could not be put in the
/// subscription data: of `PpData`, where most have their value in an object
/// of their own, or of `PpDataEntry`.
fn check_communication(all: &Value) -> Result<(), SbiError> {
    for (attribute, value, least) in [
        // A periodic registration timer of zero would be none at all.
        ("ppSubsRegTimer", &all["ppSubsRegTimer"]["subsRegTimer"], 1),
        ("ppMaximumLatency", &all["ppMaximumLatency"]["maximumLatency"], 1),
        ("maximumLatency", &all["maximumLatency"], 1),
        ("ppActiveTime", &all["ppActiveTime"]["activeTime"], 0),
        (
            "ppMaximumResponseTime",
            &all["ppMaximumResponseTime"]["maximumResponseTime"],
            0,
        ),
        ("maximumResponseTime", &all["maximumResponseTime"], 0),
        ("ppDlPacketCount", &all["ppDlPacketCount"], 1),
    ] {
        if value.as_i64().is_some_and(|n| n < least) {
            return Err(incorrect(&format!("/{COMMUNICATION}/{attribute}"), "too low"));
        }
    }
    if all.get("ppDlPacketCountExt").is_some() && all.get("ppDlPacketCount").is_none() {
        return Err(incorrect(
            &format!("/{COMMUNICATION}/ppDlPacketCountExt"),
            "without ppDlPacketCount",
        ));
    }
    Ok(())
}

/// 400 for a confidence or accuracy level that is not from 0.00 to 1.00.
fn check_levels(patch: &Value) -> Result<(), SbiError> {
    let level = |level: &str| match level.as_bytes() {
        [b'0', b'.', a, b] => a.is_ascii_digit() && b.is_ascii_digit(),
        other => other == b"1.00",
    };
    let behaviours = patch[BEHAVIOUR_MAP]["expectedUeBehaviourData"].as_object();
    for (key, behaviour) in behaviours.into_iter().flatten() {
        for (attribute, cause) in [
            ("confidenceLevel", "CONFIDENCE_LEVEL_OUT_OF_RANGE"),
            ("accuracyLevel", "ACCURACY_LEVEL_OUT_OF_RANGE"),
        ] {
            if behaviour[attribute].as_str().is_some_and(|l| !level(l)) {
                return Err(SbiError::new(
                    Cause::Other(StatusCode::BAD_REQUEST, cause.into()),
                    format!("the {attribute} of {key} is not from 0.00 to 1.00"),
                ));
            }
        }
    }
    Ok(())
}

/// `Update` of the UE's parameters (§5.6.2.2.2): a merge patch of `PpData`.
/// 204; or 200 with what of it was discarded (`PatchResult`) for a consumer
/// that supports `PatchReport`.
async fn update(
    State(udm): State<Arc<Udm>>,
    Path(ue_id): Path<String>,
    Query(q): Params,
    Json(mut patch): Json<Value>,
) -> Result<Response, SbiError> {
    if let Some(patch) = patch.as_object_mut() {
        patch.remove("supportedFeatures");
    }
    check_levels(&patch)?;
    let given = without_nulls(&patch);
    let _: NudmPpPpData = parse(&given, "PpData")?;
    if let Some(all) = patch.get_mut(COMMUNICATION).and_then(Value::as_object_mut) {
        check_communication(&given[COMMUNICATION])?;
        // §6.5.6.2.3 NOTE 1.
        if all.contains_key("ppDlPacketCount") && !all.contains_key("ppDlPacketCountExt") {
            all.insert("ppDlPacketCountExt".into(), Value::Null);
        }
    }
    let (patch, discarded) = modifiable(&patch, &PARTS.map(|(part, _)| part));
    let supi = supi_of(&udm, &ue_id).await?;
    authorize(Asking::of_query(&q), &profile(&udm, &supi).await?, &patch)?;
    if patch[COMMUNICATION]["ppMpsMsgIndication"] == true {
        let am = crate::sdm::whole(&udm, &supi, None, "am-data")
            .await?
            .unwrap_or_default();
        if am["mpsPriority"] != true {
            return Err(forbidden(
                "MODIFICATION_NOT_ALLOWED",
                "the UE has no subscription to multimedia priority service".into(),
            ));
        }
    }
    {
        // One at a time: each is of what the one before made.
        let _guard = udm.ue_lock(&supi).lock().await;
        let path = format!("{supi}/pp-data");
        let old = udm.udr.get(&path).await?.unwrap_or_else(|| json!({}));
        let new: Value = apply_merge_patch(&unexpired(old.clone(), Utc::now()), &patch)?;
        let _: NudmPpPpData = parse(&new, "PpData")?;
        // What has expired before it came is not kept either.
        let ops = difference(&old, &unexpired(new, Utc::now()));
        if !ops.is_empty() {
            udm.udr.patch(&path, &ops.into()).await?;
            tracing::info!(%supi, "provisioned parameters updated");
        }
    }
    at_expiry(&patch, {
        let (udm, supi) = (udm.clone(), supi.clone());
        move || delete_expired(udm.clone(), supi.clone())
    });
    let reports = Features::of_query(&q, feature::SUPPORTED).is_some_and(|f| f.has(feature::PATCH_REPORT));
    Ok(match discarded.filter(|_| reports) {
        Some(result) => Json(result).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    })
}

fn entry_path(supi: &str, af: &str) -> String {
    format!("{supi}/pp-data-store/{}", percent(af))
}

/// Whether `af` may provision its entry for the UE, for the MTC provider
/// `provider`.
async fn authorize_entry(udm: &Udm, supi: &str, af: &str, provider: Option<&str>) -> Result<(), SbiError> {
    let asking = Asking { af: Some(af), provider };
    asking.authorize(&profile(udm, supi).await?, "COMMUNICATION_CHARACTERISTICS")
}

/// The AF's parameters for the UE, if they have not expired; else 404
/// `CONTEXT_NOT_FOUND`.
async fn entry(udm: &Udm, supi: &str, af: &str) -> Result<Value, SbiError> {
    udm.udr
        .get(&entry_path(supi, af))
        .await?
        .filter(|entry| valid(entry, Utc::now()))
        .ok_or_else(|| context_not_found(format!("no parameters of the AF {af} for {supi}")))
}

/// `Get` of an AF's parameters for the UE (§5.6.2.5.3).
async fn read_entry(
    State(udm): State<Arc<Udm>>,
    Path((ue_id, af)): Path<(String, String)>,
    Query(q): Params,
) -> Result<Json<PpDataEntry>, SbiError> {
    let supi = supi_of(&udm, &ue_id).await?;
    authorize_entry(&udm, &supi, &af, Asking::of_query(&q).provider).await?;
    let mut entry = entry(&udm, &supi, &af).await?;
    if let Some(used) = Features::of_query(&q, feature::SUPPORTED) {
        entry["supportedFeatures"] = json!(used);
    }
    crate::sdm::typed(entry).map(Json)
}

/// `Create` and `Update` of an AF's parameters for the UE (§5.6.2.3.3,
/// §5.6.2.2.5): 201 with them, or 204 if there were some.
async fn put_entry(
    State(udm): State<Arc<Udm>>,
    Path((ue_id, af)): Path<(String, String)>,
    headers: HeaderMap,
    uri: Uri,
    Json(mut body): Json<Value>,
) -> Result<Response, SbiError> {
    let _: PpDataEntry = parse(&without_nulls(&body), "PpDataEntry")?;
    body = without_nulls(&body);
    let used = Features::of_resource(&body, feature::SUPPORTED);
    if let Some(body) = body.as_object_mut() {
        body.remove("supportedFeatures");
    }
    if body.get("referenceId").is_none() {
        return Err(
            SbiError::new(Cause::MandatoryIeMissing, "PpDataEntry: missing field `referenceId`")
                .with_invalid_param("/referenceId", "missing"),
        );
    }
    let supported = ["referenceId", "validityTime", "mtcProviderInformation", COMMUNICATION];
    if let Some(other) = body
        .as_object()
        .into_iter()
        .flat_map(Map::keys)
        .find(|a| !supported.contains(&a.as_str()))
    {
        return Err(SbiError::without_cause(
            StatusCode::NOT_IMPLEMENTED,
            format!("{other} of an AF is not supported"),
        ));
    }
    check_communication(&body[COMMUNICATION])?;
    if !valid(&body, Utc::now()) {
        return Err(incorrect("/validityTime", "in the past"));
    }
    let supi = supi_of(&udm, &ue_id).await?;
    authorize_entry(&udm, &supi, &af, body["mtcProviderInformation"].as_str()).await?;
    let created = {
        let _guard = udm.ue_lock(&supi).lock().await;
        udm.udr.put(&entry_path(&supi, &af), &body).await?
    };
    tracing::info!(%supi, %af, "parameters of an AF provisioned");
    at_expiry(&body, {
        let (udm, supi, af) = (udm.clone(), supi.clone(), af.clone());
        move || delete_expired_entry(udm.clone(), supi.clone(), af.clone())
    });
    if !created {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    if let Some(used) = used {
        body["supportedFeatures"] = json!(used);
    }
    let location = format!(
        "{}{BASE_PATH}/{ue_id}/pp-data-store/{}",
        origin(&headers, &uri),
        percent(&af)
    );
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
}

/// `Delete` of an AF's parameters for the UE (§5.6.2.4.3).
async fn delete_entry(
    State(udm): State<Arc<Udm>>,
    Path((ue_id, af)): Path<(String, String)>,
    Query(q): Params,
) -> Result<StatusCode, SbiError> {
    let supi = supi_of(&udm, &ue_id).await?;
    authorize_entry(&udm, &supi, &af, Asking::of_query(&q).provider).await?;
    let _guard = udm.ue_lock(&supi).lock().await;
    entry(&udm, &supi, &af).await?;
    udm.udr.delete(&entry_path(&supi, &af)).await?;
    tracing::info!(%supi, %af, "parameters of an AF deleted");
    Ok(StatusCode::NO_CONTENT)
}

/// The UDR's resources that provisioned parameters of the UE are in, below
/// `subscription-data/`.
pub(crate) fn resources(supi: &str) -> [String; 2] {
    [format!("{supi}/pp-data"), format!("{supi}/pp-data-store")]
}

/// Whether the URI of a resource at the UDR is one of [`resources`], or in
/// it.
pub(crate) fn is_resource(uri: &str) -> bool {
    uri.ends_with("/pp-data") || uri.contains("/pp-data-store/")
}

/// Whether the UDR's provisioned data `resource` has some of the
/// parameters.
pub(crate) fn part_of(resource: &str) -> bool {
    ["am-data", "sm-data"].contains(&resource)
}

/// The parameters provisioned for a UE, as they count for its subscription
/// data.
#[derive(Debug, Default)]
pub(crate) struct Provided {
    subs_reg_timer: Option<i64>,
    active_time: Option<i64>,
    mps_messaging: Option<bool>,
    packet_counts: Vec<PacketCount>,
    /// `ExpectedUeBehaviourData`.
    behaviour: Option<Value>,
    /// A map of them.
    behaviour_map: Option<Map<String, Value>>,
}

#[derive(Debug)]
struct PacketCount {
    packets: i64,
    validity: Value,
    /// Of this DNN and slice, or of all.
    dnn: Option<String>,
    slice: Option<Value>,
}

impl Provided {
    /// Those for the UE, from the UDR.
    pub(crate) async fn read(udm: &Udm, supi: &str) -> Result<Self, SbiError> {
        let [data, entries] = resources(supi);
        let (data, entries) = tokio::try_join!(udm.udr.get(&data), udm.udr.get(&entries))?;
        let entries = entries.map(|mut e| e["ppDataEntryList"].take()).unwrap_or_default();
        Ok(Provided::of(data.unwrap_or_default(), &entries, Utc::now()))
    }

    /// Of the UE's `PpData` and the AFs' `PpDataEntry`s.
    fn of(data: Value, entries: &Value, now: DateTime<Utc>) -> Self {
        let mut data = unexpired(data, now);
        let entries: Vec<&Value> = entries
            .as_array()
            .into_iter()
            .flatten()
            .filter(|entry| valid(entry, now))
            .collect();
        let of_ue = &data[COMMUNICATION];
        let of_afs = |attribute: &'static str| {
            let of_af = move |entry: &&Value| entry[COMMUNICATION][attribute].as_i64();
            entries.iter().filter_map(of_af)
        };
        let latencies = [
            of_ue["ppMaximumLatency"]["maximumLatency"].as_i64(),
            of_ue["ppSubsRegTimer"]["subsRegTimer"].as_i64(),
        ];
        let response_times = [
            of_ue["ppMaximumResponseTime"]["maximumResponseTime"].as_i64(),
            of_ue["ppActiveTime"]["activeTime"].as_i64(),
        ];
        let extension = &of_ue["ppDlPacketCountExt"];
        let packet_counts = of_ue["ppDlPacketCount"]
            .as_i64()
            .map(|packets| PacketCount {
                packets,
                validity: extension["validityTime"].clone(),
                dnn: extension["dnn"].as_str().map(str::to_string),
                slice: extension.get("singleNssai").cloned(),
            })
            .into_iter()
            .chain(entries.iter().filter_map(|entry| {
                Some(PacketCount {
                    packets: entry[COMMUNICATION]["ppDlPacketCount"].as_i64()?,
                    validity: entry["validityTime"].clone(),
                    dnn: None,
                    slice: None,
                })
            }))
            .collect();
        let mut provided = Provided {
            subs_reg_timer: latencies.into_iter().flatten().chain(of_afs("maximumLatency")).min(),
            active_time: response_times
                .into_iter()
                .flatten()
                .chain(of_afs("maximumResponseTime"))
                .max(),
            mps_messaging: of_ue["ppMpsMsgIndication"].as_bool(),
            packet_counts,
            ..Default::default()
        };
        // The one is to be ignored if there is the other (§6.5.6.2.2).
        if let Value::Object(map) = data[BEHAVIOUR_MAP]["expectedUeBehaviourData"].take() {
            provided.behaviour_map = Some(map);
        } else if let Value::Object(mut behaviour) = data[BEHAVIOUR].take() {
            for who in ["afInstanceId", "referenceId", "mtcProviderInformation"] {
                behaviour.remove(who);
            }
            provided.behaviour = Some(behaviour.into());
        }
        provided
    }

    /// Make them part of the provisioned data `doc` of the UDR's
    /// `resource`.
    pub(crate) fn put_in(&self, resource: &str, doc: &mut Value) {
        match resource {
            "am-data" => self.put_in_am(doc),
            "sm-data" => {
                for entry in doc.as_array_mut().into_iter().flatten() {
                    self.put_in_sm(entry);
                }
            }
            _ => {}
        }
    }

    fn put_in_am(&self, doc: &mut Value) {
        for (attribute, seconds) in [("subsRegTimer", self.subs_reg_timer), ("activeTime", self.active_time)] {
            if let Some(seconds) = seconds {
                doc[attribute] = json!(seconds);
            }
        }
        if let Some(indication) = self.mps_messaging
            && doc["mpsPriority"] == true
        {
            doc["mpsMsgIndication"] = json!(indication);
        }
        if let Some(behaviour) = &self.behaviour {
            doc["expectedUeBehaviourList"] = behaviour.clone();
        }
        if let Some(map) = &self.behaviour_map {
            doc["expectedUeBehaviourData"] = json!(map);
        }
    }

    /// In the data of one slice, by DNN.
    fn put_in_sm(&self, entry: &mut Value) {
        let dnns: Vec<String> = entry["dnnConfigurations"]
            .as_object()
            .into_iter()
            .flat_map(Map::keys)
            .cloned()
            .collect();
        let behaviour = self.behaviour.as_ref().and_then(for_smf);
        let map: Map<String, Value> = self
            .behaviour_map
            .iter()
            .flatten()
            .filter_map(|(key, behaviour)| Some((key.clone(), for_smf(behaviour)?)))
            .collect();
        for dnn in &dnns {
            if let Some(behaviour) = &behaviour {
                entry["expectedUeBehavioursList"][dnn] = behaviour.clone();
            }
            if !map.is_empty() {
                entry["expectedUeBehaviourData"][dnn] = json!(map);
            }
        }
        let mut counts: HashMap<&String, &PacketCount> = HashMap::new();
        for count in &self.packet_counts {
            if count
                .slice
                .as_ref()
                .is_some_and(|slice| !same_snssai(slice, &entry["singleNssai"]))
            {
                continue;
            }
            for dnn in &dnns {
                if count.dnn.as_ref().is_none_or(|of| of.eq_ignore_ascii_case(dnn)) {
                    let highest = counts.entry(dnn).or_insert(count);
                    if count.packets > highest.packets {
                        *highest = count;
                    }
                }
            }
        }
        for (dnn, count) in counts {
            let mut packets = json!({ "suggestedPacketNumDl": count.packets });
            if !count.validity.is_null() {
                packets["validityTime"] = count.validity.clone();
            }
            entry["suggestedPacketNumDlList"][dnn] = packets;
        }
    }
}

/// `ExpectedUeBehaviourData` without what only the AMF uses (§6.1.6.2.49
/// NOTE 4); `None` if that leaves no behaviour.
fn for_smf(behaviour: &Value) -> Option<Value> {
    let mut behaviour = behaviour.as_object()?.clone();
    for of_amf in ["expectedUmts", "trajectorySegments", "acceptDeviateTime"] {
        behaviour.remove(of_amf);
    }
    let about = ["validityTime", "confidenceLevel", "accuracyLevel"];
    behaviour
        .keys()
        .any(|attribute| !about.contains(&attribute.as_str()))
        .then(|| behaviour.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(time: &str) -> DateTime<Utc> {
        time.parse().unwrap()
    }

    fn data() -> Value {
        json!({
            COMMUNICATION: {
                "ppMaximumLatency": { "maximumLatency": 600, "validityTime": "2030-01-01T00:00:00Z" },
                "ppDlPacketCount": 4,
                "ppDlPacketCountExt": { "dnn": "ims", "validityTime": "2031-01-01T00:00:00Z" },
            },
            BEHAVIOUR: { "afInstanceId": "af", "referenceId": 1, "periodicTime": 60,
                "validityTime": "2032-01-01T00:00:00Z" },
        })
    }

    #[test]
    fn what_has_expired() {
        assert_eq!(unexpired(data(), at("2029-12-31T23:59:59Z")), data());
        let later = unexpired(data(), at("2030-01-01T00:00:00Z"));
        assert_eq!(later[COMMUNICATION].as_object().unwrap().len(), 2);
        // The count with its extension.
        let later = unexpired(data(), at("2031-06-01T00:00:00Z"));
        assert!(later.get(COMMUNICATION).is_none());
        assert_eq!(
            difference(&data(), &later),
            [json!({ "op": "remove", "path": "/communicationCharacteristics" })]
        );
        assert_eq!(unexpired(data(), at("2033-01-01T00:00:00Z")), json!({}));
        let mut times = Vec::new();
        expiries(&data(), &mut times);
        assert_eq!(times.len(), 3);
    }

    #[test]
    fn of_several_afs() {
        let entries = json!([
            { COMMUNICATION: { "maximumLatency": 300, "maximumResponseTime": 10, "ppDlPacketCount": 9 } },
            { COMMUNICATION: { "maximumLatency": 900, "maximumResponseTime": 20 } },
            { COMMUNICATION: { "maximumLatency": 1 }, "validityTime": "2001-01-01T00:00:00Z" },
        ]);
        let provided = Provided::of(data(), &entries, at("2029-01-01T00:00:00Z"));
        let mut am = json!({ "subsRegTimer": 3600 });
        provided.put_in("am-data", &mut am);
        assert_eq!(
            am,
            json!({ "subsRegTimer": 300, "activeTime": 20,
                "expectedUeBehaviourList": { "periodicTime": 60, "validityTime": "2032-01-01T00:00:00Z" } })
        );
        let mut sm = json!([{ "singleNssai": { "sst": 1 }, "dnnConfigurations": { "ims": {}, "internet": {} } }]);
        provided.put_in("sm-data", &mut sm);
        // Nine for every DNN, more than the four for one.
        let nine = json!({ "suggestedPacketNumDl": 9 });
        assert_eq!(
            sm[0]["suggestedPacketNumDlList"],
            json!({ "ims": nine, "internet": nine })
        );
        assert_eq!(sm[0]["expectedUeBehavioursList"]["ims"]["periodicTime"], 60);
    }

    #[test]
    fn movement_is_for_the_amf() {
        let moving = json!({ "expectedUmts": [{}], "validityTime": "2032-01-01T00:00:00Z" });
        assert_eq!(for_smf(&moving), None);
        assert_eq!(
            for_smf(&json!({ "expectedUmts": [{}], "periodicTime": 5 })),
            Some(json!({ "periodicTime": 5 }))
        );
    }

    #[test]
    fn who_may_provision() {
        let profile = json!({ "allowedMtcProviders": {
            "ALL": [{ "mtcProviderInformation": "meters" }],
            "EXPECTED_UE_BEHAVIOUR": [{ "mtcProviderInformation": "cars", "afId": "af1" }],
        } });
        let may = |af, provider, of: &str| {
            let asking = Asking { af, provider };
            asking.authorize(&profile, of).err().and_then(|e| e.problem.cause)
        };
        let (behaviour, communication) = ("EXPECTED_UE_BEHAVIOUR", "COMMUNICATION_CHARACTERISTICS");
        assert_eq!(may(Some("any"), Some("meters"), communication), None);
        assert_eq!(may(Some("af1"), Some("cars"), behaviour), None);
        assert_eq!(may(None, None, behaviour), None);
        assert_eq!(
            may(Some("af2"), Some("cars"), behaviour).as_deref(),
            Some("AF_NOT_ALLOWED")
        );
        assert_eq!(
            may(Some("af1"), Some("cars"), communication).as_deref(),
            Some("MTC_PROVIDER_NOT_ALLOWED")
        );
    }
}
