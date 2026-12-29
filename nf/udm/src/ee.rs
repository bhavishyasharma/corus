//! The `Nudm_EventExposure` service (TS 29.503 §5.5; TS 23.502
//! §4.15.3.2.2): an NF, such as the NEF, subscribes to events of a UE,
//! named by SUPI or GPSI.
//!
//! The UDM keeps the subscription in the UDR. Events are detected
//!
//! - by the AMF serving the UE (Namf_EventExposure, TS 29.518), which
//!   reports to the subscriber directly: `LOCATION_REPORTING`,
//!   `UE_REACHABILITY_FOR_DATA`, `CONNECTIVITY_STATE_REPORT`,
//!   `REGISTRATION_STATE_REPORT` and `LOSS_OF_CONNECTIVITY`. The UDM makes
//!   a subscription at the AMF for each monitoring configuration;
//! - by the UDM itself ([`crate::ee_events`]). For those about
//!   reachability, the AMF reports the UE's activity to the UDM
//!   ([`CALLBACK_PATH`]).
//!
//! Reports there are at once come back in the response; those the AMF has,
//! only to a subscriber that supports that (`IERSR`), and are notified to
//! any other. When the UE registers with an AMF afterwards, the UDM moves
//! the subscriptions there ([`follow_ue`]) and notifies the subscriber of
//! that AMF's immediate reports (`MonitoringReport`s at the callback).
//!
//! A subscription ends at its `expiry`, when the UDM next has to do with
//! it, or once every configuration has had `maxNumOfReports` reports, as
//! far as the UDM sees them: the AMF counts those it sends. What may be
//! monitored, and by whom, is in the UE's `ee-profile-data`, if it has any.
//!
//! Not supported: groups of UEs and any UE, and events the SMF detects.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use chrono::{DateTime, Utc};
use corus_sbi::features::Features;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{NudmEeEeSubscription, PatchItem};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Map, Value, json};

use crate::Udm;
use crate::ee_events::{Happened, expired, forget_counts, happened, limit, now, reports_of, state, through_udm};
use crate::features::ee as feature;
use crate::uecm::{origin, parse};

pub const BASE_PATH: &str = "/nudm-ee/v1";

/// Where an AMF notifies the UDM of a UE's activity, for a configuration
/// of an EE subscription.
pub const CALLBACK_PATH: &str = "/nudm-ee-callback/v1/ue-activity";

pub fn router(udm: Arc<Udm>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/{{ueIdentity}}/ee-subscriptions"), post(create))
        .route(
            &format!("{BASE_PATH}/{{ueIdentity}}/ee-subscriptions/{{subscriptionId}}"),
            axum::routing::patch(modify).delete(remove),
        )
        .route(
            &format!("{CALLBACK_PATH}/{{supi}}/{{subscriptionId}}/{{referenceId}}"),
            post(ue_active),
        )
        .with_state(udm)
}

/// Who detects the event of a monitoring configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Detector {
    /// The AMF, by this event type of its, which reports it itself.
    Amf(&'static str),
    /// The UDM, from the UE's activity, which the AMF tells it.
    Activity,
    /// The UDM.
    Udm,
}

/// The AMF event type for reachability.
const REACHABILITY: &str = "REACHABILITY_REPORT";

fn detector(config: &Value) -> Option<Detector> {
    Some(match config["eventType"].as_str()? {
        "LOCATION_REPORTING" => Detector::Amf("LOCATION_REPORT"),
        "UE_REACHABILITY_FOR_DATA" if through_udm(config) => Detector::Activity,
        "UE_REACHABILITY_FOR_DATA" => Detector::Amf(REACHABILITY),
        "CONNECTIVITY_STATE_REPORT" => Detector::Amf("CONNECTIVITY_STATE_REPORT"),
        "REGISTRATION_STATE_REPORT" => Detector::Amf("REGISTRATION_STATE_REPORT"),
        "LOSS_OF_CONNECTIVITY" => Detector::Amf("LOSS_OF_CONNECTIVITY"),
        "UE_REACHABILITY_FOR_SMS" => Detector::Activity,
        "ROAMING_STATUS" | "CHANGE_OF_SUPI_PEI_ASSOCIATION" | "CN_TYPE_CHANGE" | "UE_MEMORY_AVAILABLE_FOR_SMS" => {
            Detector::Udm
        }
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

/// The monitoring configurations of a subscription, by reference.
fn configurations(ee: &Value) -> impl Iterator<Item = (&String, &Value)> {
    ee["monitoringConfigurations"].as_object().into_iter().flatten()
}

/// Whether an immediate report is asked for.
fn immediate(config: &Value) -> bool {
    config["immediateFlag"] == true || config["locationReportingConfiguration"]["currentLocation"] == true
}

fn optional_incorrect() -> Cause {
    Cause::Other(StatusCode::BAD_REQUEST, "OPTIONAL_IE_INCORRECT".into())
}

/// 400 for a subscription that has already expired, or for periodic reports
/// of events that have none (§6.4.6.3.7), or a reference that is no number.
fn check(ee: &Value) -> Result<(), SbiError> {
    if let Some((reference, _)) = configurations(ee).find(|(r, _)| r.parse::<u64>().is_err()) {
        return Err(SbiError::new(
            Cause::MandatoryIeIncorrect,
            format!("the reference ID {reference} is not a number"),
        )
        .with_invalid_param("/monitoringConfigurations", "a key is not a number"));
    }
    if expired(ee) {
        return Err(SbiError::new(optional_incorrect(), "expiry is in the past")
            .with_invalid_param("/reportingOptions/expiry", "in the past"));
    }
    if ee["reportingOptions"]["reportMode"] == "PERIODIC"
        && configurations(ee).any(|(_, c)| c["eventType"] != "LOCATION_REPORTING")
    {
        return Err(
            SbiError::new(optional_incorrect(), "only the location can be reported periodically")
                .with_invalid_param("/reportingOptions/reportMode", "not for all the events"),
        );
    }
    Ok(())
}

/// Why a configuration cannot be served, if so (`FailedCause`), given the
/// UE's `EeProfileData` (null for none).
fn failure(ee: &Value, config: &Value, profile: &Value) -> Option<&'static str> {
    let Some(detector) = detector(config) else {
        return Some("UNSUPPORTED_MONITORING_EVENT_TYPE");
    };
    let event = config["eventType"].as_str().unwrap_or_default();
    if profile["restrictedEventTypes"]
        .as_array()
        .is_some_and(|restricted| restricted.iter().any(|e| e == event))
    {
        return Some("MONITORING_NOT_ALLOWED");
    }
    if let Some(allowed) = profile["allowedMtcProvider"].as_object() {
        let listed = |attribute: &str| {
            let one = &config[attribute];
            one.is_null()
                || ["ALL", event]
                    .iter()
                    .filter_map(|key| allowed.get(*key)?.as_array())
                    .flatten()
                    .any(|provider| provider[attribute] == *one)
        };
        if !listed("mtcProviderInformation") {
            return Some("MTC_PROVIDER_NOT_ALLOWED");
        }
        if !listed("afId") {
            return Some("AF_NOT_ALLOWED");
        }
    }
    let options = &ee["reportingOptions"];
    if options["reportMode"] == "PERIODIC" {
        return Some("UNSUPPORTED_MONITORING_REPORT_OPTIONS");
    }
    // §6.4.6.2.6 NOTE 2.
    if matches!(detector, Detector::Amf(_)) && options["maxNumOfReports"].is_null() && options["expiry"].is_null() {
        return Some("UNSPECIFIED");
    }
    None
}

/// The answer when none of the configurations can be served
/// (`EeSubscriptionError`).
fn none_served(failed: Map<String, Value>) -> Response {
    let causes: Vec<&str> = failed.values().filter_map(|f| f["failedCause"].as_str()).collect();
    let cause = causes
        .iter()
        .find(|c| c.ends_with("_NOT_ALLOWED"))
        .or(causes.iter().find(|c| c.starts_with("UNSUPPORTED")))
        .copied()
        .unwrap_or_default();
    let detail = "none of the monitoring configurations can be served";
    let error = match cause {
        "" => SbiError::new(
            Cause::MandatoryIeMissing,
            "events the AMF detects need maxNumOfReports or expiry",
        )
        .with_invalid_param("/reportingOptions", "neither maxNumOfReports nor expiry"),
        _ if cause.starts_with("UNSUPPORTED") => {
            SbiError::new(Cause::Other(StatusCode::NOT_IMPLEMENTED, cause.into()), detail)
        }
        _ => SbiError::new(Cause::Other(StatusCode::FORBIDDEN, cause.into()), detail),
    };
    let mut problem = json!(error.problem);
    problem["failedMonitoringConfigs"] = failed.into();
    (
        error.status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        problem.to_string(),
    )
        .into_response()
}

async fn profile(udm: &Udm, supi: &str) -> Result<Value, SbiError> {
    Ok(udm
        .udr
        .get(&format!("{supi}/ee-profile-data"))
        .await?
        .unwrap_or_default())
}

/// `CreateEeSubscription` (§5.5.2.2): 201 `CreatedEeSubscription`.
async fn create(
    State(udm): State<Arc<Udm>>,
    Path(ue_identity): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    Json(mut body): Json<Value>,
) -> Result<Response, SbiError> {
    let _: NudmEeEeSubscription = parse(&body, "EeSubscription")?;
    if ue_identity.starts_with("extgroupid-") || ue_identity == "anyUE" {
        return Err(SbiError::new(
            Cause::Other(StatusCode::NOT_IMPLEMENTED, "UNSUPPORTED_UE_IDENTITY".into()),
            format!("events of {ue_identity} (a group or any UE) are not supported"),
        ));
    }
    let supi = supi_of(&udm, &ue_identity).await?;
    let used = Features::negotiate(&mut body, feature::SUPPORTED);
    check(&body)?;
    if let Some(body) = body.as_object_mut() {
        // Only on Nudr.
        for attribute in ["contextInfo", "gpsi", "subscriptionId"] {
            body.remove(attribute);
        }
    }

    // Keep the configurations the UDM can serve; the rest fail.
    let profile = profile(&udm, &supi).await?;
    let failed: Map<String, Value> = configurations(&body)
        .filter_map(|(reference, config)| {
            let cause = failure(&body, config, &profile)?;
            Some((
                reference.clone(),
                json!({ "eventType": config["eventType"], "failedCause": cause }),
            ))
        })
        .collect();
    if let Some(configs) = body["monitoringConfigurations"].as_object_mut() {
        configs.retain(|reference, _| !failed.contains_key(reference));
        if configs.is_empty() {
            return Ok(none_served(failed));
        }
    }

    let origin = origin(&headers, &uri);
    let mut ee = body.clone();
    if ue_identity.starts_with("msisdn-") || ue_identity.starts_with("extid-") {
        ee["gpsi"] = json!(ue_identity);
    }

    // One at a time for the UE, with the UE registering at an AMF
    // ([`follow_ue`]): the subscription is taken to its AMF once.
    let _ue = udm.ue_lock(&supi).lock().await;
    let path = format!("{supi}/context-data/ee-subscriptions");
    let id = udm.udr.create(&path, &ee).await?;
    ee["subscriptionId"] = json!(id);
    body["subscriptionId"] = json!(id);
    tracing::info!(%supi, subscription = %id, configs = ?configurations(&body).count(), "EE subscription created");

    let begun = begin(&udm, &supi, &id, &mut ee, &origin, None).await?;
    let mut created = json!({});
    if let Some(expiry) = ee["reportingOptions"]["expiry"].as_str() {
        body["reportingOptions"]["expiry"] = json!(expiry);
    }
    let reported = |event: &Value| {
        let of = |reports: &[Value]| reports.iter().any(|r| r["eventType"] == *event);
        of(&begun.own) || of(&begun.of_amf)
    };
    let mut unavailable: Vec<Value> = Vec::new();
    for (_, config) in configurations(&body) {
        let event = &config["eventType"];
        if config["immediateFlag"] == true && !reported(event) && !unavailable.contains(event) {
            unavailable.push(event.clone());
        }
    }
    if !unavailable.is_empty() {
        created["currentStatusNotAvailableList"] = unavailable.into();
    }
    let mut reports = begun.own;
    if used.has(feature::IERSR) {
        reports.extend(begun.of_amf);
    } else if !begun.of_amf.is_empty() {
        let (udm, supi, ee) = (udm.clone(), supi.clone(), ee.clone());
        tokio::spawn(async move { notify(&udm, &supi, &ee, &begun.of_amf).await });
    }
    if configurations(&ee).next().is_none() {
        // Each has had its last report already.
        end(&udm, &supi, &id).await?;
        body["reportingOptions"]["expiry"] = json!(now());
    } else if begun.changed {
        udm.udr.put(&format!("{path}/{id}"), &ee).await?;
    }
    created["eeSubscription"] = body;
    if !reports.is_empty() {
        created["eventReports"] = reports.into();
    }
    if !failed.is_empty() {
        created["failedMonitoringConfigs"] = failed.into();
    }
    if created["eeSubscription"]["epcAppliedInd"] == true {
        // There is no EPC here.
        created["epcStatusInd"] = json!(false);
    }
    let location = format!("{origin}{BASE_PATH}/{ue_identity}/ee-subscriptions/{id}");
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(created)).into_response())
}

/// What came of starting to monitor.
#[derive(Default)]
struct Begun {
    /// Immediate reports, of events the UDM detects.
    own: Vec<Value>,
    /// Immediate reports, of events the AMF detects.
    of_amf: Vec<Value>,
    /// The subscription is not as it was in the UDR.
    changed: bool,
}

/// Start monitoring for the subscription's configurations, or for those
/// named in `only`: subscribe at the serving AMF, if there is one, and see
/// what there is to report at once. The configurations that have had their
/// last report with that are taken out of `ee`, and an `expiry` the AMF
/// brought forward is put in it. For a caller that holds the UE's lock.
async fn begin(
    udm: &Udm,
    supi: &str,
    id: &str,
    ee: &mut Value,
    origin: &str,
    only: Option<&[String]>,
) -> Result<Begun, SbiError> {
    let before = ee.clone();
    let asked: Vec<(String, Value)> = configurations(ee)
        .filter(|(reference, _)| only.is_none_or(|only| only.contains(reference)))
        .map(|(reference, config)| (reference.clone(), config.clone()))
        .collect();
    let mut begun = Begun::default();
    let mut active = Vec::new();
    if let Some(amf) = serving_amf(udm, supi).await? {
        let at_amf = take_to_amf(udm, supi, id, ee, &asked, &amf, origin).await?;
        if let Some(expiry) = at_amf.expiry {
            ee["reportingOptions"]["expiry"] = json!(expiry);
        }
        begun.of_amf = at_amf.reports;
        active = at_amf.active.into_iter().map(|r| (r, amf.clone())).collect();
    }
    let sms = match active.is_empty() {
        true => false,
        false => udm.udr.get(&crate::smsf_registration::resource(supi)).await?.is_some(),
    };
    for (reference, amf) in active {
        let mut state = vec![Happened::Reachable { amf }];
        if sms {
            state.push(Happened::ReachableForSms);
        }
        begun.own.extend(reports_of(ee, supi, &state, Some(&reference), None).0);
    }
    for (reference, config) in &asked {
        if detector(config) == Some(Detector::Udm)
            && immediate(config)
            && let Some(state) = state(udm, supi, config).await?
        {
            let pei = match config["peiRequested"] == true {
                true => udm.udr.get(&format!("{supi}/context-data/amf-3gpp-access")).await?,
                false => None,
            };
            let pei = pei.as_ref().and_then(|r| r["pei"].as_str());
            begun.own.extend(reports_of(ee, supi, &[state], Some(reference), pei).0);
        }
        // The AMF ends its subscription by itself, after a last report.
        let reports = begun
            .of_amf
            .iter()
            .filter(|r| r["referenceId"].as_u64().is_some_and(|r| r.to_string() == *reference))
            .count();
        let last = limit(ee, config).is_some_and(|limit| i64::try_from(reports).is_ok_and(|n| n >= limit));
        if last && let Some(configs) = ee["monitoringConfigurations"].as_object_mut() {
            configs.remove(reference);
        }
    }
    // Reported at once, and done with: nothing more from the AMF.
    let done: Vec<String> = asked
        .into_iter()
        .map(|(reference, _)| reference)
        .filter(|reference| ee["monitoringConfigurations"].get(reference).is_none())
        .collect();
    if !done.is_empty() {
        drop_at_amfs(udm, supi, id, Some(&done)).await;
    }
    begun.changed = *ee != before;
    Ok(begun)
}

/// `UpdateEeSubscription` (§5.5.2.5.2), a JSON Patch: 204, or what of it was
/// discarded (`PatchResult`) for a subscriber that supports `PatchReport`.
/// 403 if nothing in it can be modified, or if what would be monitored
/// cannot be. The configurations that changed, or all if how to report did,
/// start anew.
async fn modify(
    State(udm): State<Arc<Udm>>,
    Path((ue_identity, id)): Path<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    uri: Uri,
    Json(ops): Json<Vec<PatchItem>>,
) -> Result<Response, SbiError> {
    const MODIFIABLE: &[&str] = &[
        "callbackReference",
        "monitoringConfigurations",
        "reportingOptions",
        "epcAppliedInd",
        "secondCallbackRef",
        "dataRestorationCallbackUri",
        "subscriptionUpdateCallbackUri",
        "notifyCorrelationId",
    ];
    let forbidden =
        |cause: &str, detail: String| SbiError::new(Cause::Other(StatusCode::FORBIDDEN, cause.into()), detail);
    let supi = supi_of(&udm, &ue_identity).await?;
    let modifiable = |pointer: Option<&str>| {
        pointer.is_none_or(|p| {
            let mut segments = p.split('/').skip(1);
            segments.next().is_some_and(|first| MODIFIABLE.contains(&first))
        })
    };
    let (ops, others): (Vec<PatchItem>, Vec<PatchItem>) = ops
        .into_iter()
        .partition(|op| modifiable(Some(op.path.as_str())) && modifiable(op.from.as_deref()));
    let discarded: Vec<Value> = others
        .iter()
        .map(|op| json!({ "path": op.path, "reason": "cannot be modified" }))
        .collect();

    let _ue = udm.ue_lock(&supi).lock().await;
    let path = format!("{supi}/context-data/ee-subscriptions/{id}");
    let current = find(&udm, &supi, &id).await?;
    if ops.is_empty() && !others.is_empty() {
        return Err(forbidden(
            "MODIFICATION_NOT_ALLOWED",
            "nothing in the patch can be modified".into(),
        ));
    }
    let mut ee: Value = corus_sbi::apply_patch(&current, &ops)?;
    let _: NudmEeEeSubscription = parse(&ee, "EeSubscription")?;
    if ee["reportingOptions"] != current["reportingOptions"]
        || ee["monitoringConfigurations"] != current["monitoringConfigurations"]
    {
        check(&ee)?;
        let profile = profile(&udm, &supi).await?;
        for (reference, config) in configurations(&ee) {
            if let Some(cause) = failure(&ee, config, &profile) {
                return Err(
                    forbidden(cause, format!("the configuration {reference} cannot be served"))
                        .with_invalid_param(format!("/monitoringConfigurations/{reference}"), cause),
                );
            }
        }
        if configurations(&ee).next().is_none() {
            return Err(forbidden(
                "MODIFICATION_NOT_ALLOWED",
                "no monitoring configuration would be left".into(),
            ));
        }
    }

    let all_anew = ["callbackReference", "reportingOptions", "notifyCorrelationId"]
        .iter()
        .any(|attribute| ee[attribute] != current[attribute]);
    let old = &current["monitoringConfigurations"];
    let anew: Vec<String> = configurations(&ee)
        .filter(|(reference, config)| all_anew || old.get(reference) != Some(config))
        .map(|(reference, _)| reference.clone())
        .collect();
    let mut stopped = anew.clone();
    stopped.extend(
        configurations(&current)
            .filter(|(reference, _)| ee["monitoringConfigurations"].get(reference).is_none())
            .map(|(reference, _)| reference.clone()),
    );
    // Reports sent before still count, unless how many there may be, or
    // the event, is another.
    let counted_anew: Vec<String> = stopped
        .iter()
        .filter(|reference| {
            ee["reportingOptions"]["maxNumOfReports"] != current["reportingOptions"]["maxNumOfReports"]
                || old.get(reference) != ee["monitoringConfigurations"].get(reference)
        })
        .cloned()
        .collect();
    forget_counts(&mut ee, &counted_anew);
    udm.udr.put(&path, &ee).await?;
    if !stopped.is_empty() {
        drop_at_amfs(&udm, &supi, &id, Some(&stopped)).await;
    }
    if !anew.is_empty() {
        // Only of what is new is the state reported at once.
        let mut quiet = ee.clone();
        for (reference, config) in quiet["monitoringConfigurations"].as_object_mut().into_iter().flatten() {
            if old.get(reference) == Some(config) {
                config["immediateFlag"] = json!(false);
                if let Some(location) = config["locationReportingConfiguration"].as_object_mut() {
                    location.insert("currentLocation".into(), json!(false));
                }
            }
        }
        let begun = begin(&udm, &supi, &id, &mut quiet, &origin(&headers, &uri), Some(&anew)).await?;
        if let Some(expiry) = quiet["reportingOptions"]["expiry"].as_str() {
            ee["reportingOptions"]["expiry"] = json!(expiry);
        }
        match quiet.get("contextInfo") {
            Some(info) => ee["contextInfo"] = info.clone(),
            None => forget_counts(&mut ee, &anew),
        }
        if let Some(configs) = ee["monitoringConfigurations"].as_object_mut() {
            configs.retain(|reference, _| quiet["monitoringConfigurations"].get(reference).is_some());
        }
        if configurations(&ee).next().is_none() {
            end(&udm, &supi, &id).await?;
        } else if begun.changed {
            udm.udr.put(&path, &ee).await?;
        }
        let mut reports = begun.own;
        reports.extend(begun.of_amf);
        if !reports.is_empty() {
            let (udm, supi) = (udm.clone(), supi.clone());
            tokio::spawn(async move { notify(&udm, &supi, &ee, &reports).await });
        }
    }
    tracing::info!(%supi, subscription = %id, "EE subscription modified");
    let reports = Features::of_query(&q, feature::SUPPORTED).is_some_and(|f| f.has(feature::PATCH_REPORT));
    Ok(if reports && !discarded.is_empty() {
        Json(json!({ "report": discarded })).into_response()
    } else {
        StatusCode::NO_CONTENT.into_response()
    })
}

/// The subscription `id` of the UE, unless it has expired.
async fn find(udm: &Udm, supi: &str, id: &str) -> Result<Value, SbiError> {
    let ee = udm
        .udr
        .get(&format!("{supi}/context-data/ee-subscriptions/{id}"))
        .await?;
    if let Some(ee) = ee {
        if !expired(&ee) {
            return Ok(ee);
        }
        end(udm, supi, id).await?;
    }
    Err(not_found("SUBSCRIPTION_NOT_FOUND", format!("no EE subscription {id}")))
}

/// `DeleteEeSubscription` (§5.5.2.3), with its subscriptions at AMFs.
async fn remove(
    State(udm): State<Arc<Udm>>,
    Path((ue_identity, id)): Path<(String, String)>,
) -> Result<StatusCode, SbiError> {
    let supi = supi_of(&udm, &ue_identity).await?;
    let _ue = udm.ue_lock(&supi).lock().await;
    find(&udm, &supi, &id).await?;
    end(&udm, &supi, &id).await?;
    tracing::info!(%supi, subscription = %id, "EE subscription deleted");
    Ok(StatusCode::NO_CONTENT)
}

/// End a subscription, at the AMFs too.
pub(crate) async fn end(udm: &Udm, supi: &str, id: &str) -> Result<(), SbiError> {
    drop_at_amfs(udm, supi, id, None).await;
    udm.udr
        .delete(&format!("{supi}/context-data/ee-subscriptions/{id}"))
        .await
        .map(drop)
}

/// The UE's EE subscriptions, each with its subscriptions at AMFs.
pub(crate) async fn subscriptions_of(udm: &Udm, supi: &str) -> Result<Vec<Value>, SbiError> {
    Ok(udm
        .udr
        .get(&format!("{supi}/context-data/ee-subscriptions"))
        .await?
        .and_then(|l| l.as_array().cloned())
        .unwrap_or_default())
}

/// An AMF's notification of the UE's activity (`AmfEventNotification`), for
/// a configuration whose events the UDM reports.
async fn ue_active(
    State(udm): State<Arc<Udm>>,
    Path((supi, id, reference)): Path<(String, String, String)>,
    Json(body): Json<Value>,
) -> StatusCode {
    let amf = body["reportList"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|r| r["type"] == REACHABILITY && r["reachability"] == "REACHABLE");
    if amf {
        tokio::spawn(async move {
            let mut what = vec![Happened::Reachable {
                amf: serving_amf(&udm, &supi).await.ok().flatten().unwrap_or_default(),
            }];
            if matches!(
                udm.udr.get(&crate::smsf_registration::resource(&supi)).await,
                Ok(Some(_))
            ) {
                what.push(Happened::ReachableForSms);
            }
            happened(udm, supi, what, Some((id, reference))).await;
        });
    }
    StatusCode::NO_CONTENT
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

/// What an AMF answered to the subscriptions made there.
#[derive(Default)]
struct AtAmf {
    /// Its immediate reports, as the subscriber gets them.
    reports: Vec<Value>,
    /// The configurations for which it says the UE is reachable now, for the
    /// UDM to report.
    active: Vec<String>,
    /// The expiry it gave, if earlier than the subscription's.
    expiry: Option<String>,
}

/// Subscribe at an AMF to the events of these configurations of the EE
/// subscription that it detects (TS 29.518 §5.3.2.2.2), and keep these
/// subscriptions with the others there are for it. One that the AMF does
/// not take is logged, and left until the UE registers at another.
async fn take_to_amf(
    udm: &Udm,
    supi: &str,
    id: &str,
    ee: &Value,
    configs: &[(String, Value)],
    amf: &str,
    origin: &str,
) -> Result<AtAmf, SbiError> {
    let mut at_amf = AtAmf::default();
    let configs: Vec<_> = configs
        .iter()
        .filter_map(|(reference, config)| {
            let detector = detector(config).filter(|d| *d != Detector::Udm)?;
            Some((reference, config, detector))
        })
        .collect();
    if configs.is_empty() {
        return Ok(at_amf);
    }
    let root = match &udm.nrf {
        Some(nrf) => nrf.instance_api_root(amf, "namf-evts").await.ok().flatten(),
        None => None,
    };
    let Some(root) = root else {
        tracing::warn!(%supi, %amf, "no namf-evts of the AMF found, for an EE subscription");
        return Ok(at_amf);
    };
    let path = format!("{supi}/context-data/ee-subscriptions/{id}/amf-subscriptions");
    let mut infos = match udm.udr.get(&path).await? {
        Some(Value::Array(infos)) => infos,
        _ => Vec::new(),
    };
    for (reference, config, detector) in configs {
        let subscription = amf_subscription(udm, supi, id, ee, reference, config, detector, origin);
        let created = udm
            .client
            .post::<_, Value>(&format!("{root}/namf-evts/v1/subscriptions"), &subscription)
            .await;
        let created = match created {
            Ok(created) => created,
            Err(e) => {
                tracing::warn!(%supi, %amf, event = %config["eventType"], error = %e, "subscribing at the AMF failed");
                continue;
            }
        };
        let answer = created.body.unwrap_or_default();
        if let Some(location) = created.headers.get(header::LOCATION).and_then(|l| l.to_str().ok()) {
            // Which configuration it is for: the correlation ID, which is
            // for changes of a subscription, is not used with the AMF.
            infos.push(json!({
                "amfInstanceId": amf,
                "subscriptionId": location,
                "subsChangeNotifyCorrelationId": reference,
            }));
        }
        let time = |v: &Value| DateTime::parse_from_rfc3339(v.as_str()?).ok();
        let given = &answer["subscription"]["options"]["expiry"];
        let earliest = at_amf
            .expiry
            .as_ref()
            .map(|e| json!(e))
            .unwrap_or_else(|| ee["reportingOptions"]["expiry"].clone());
        if let Some(at) = time(given)
            && time(&earliest).is_none_or(|e| at < e)
        {
            at_amf.expiry = given.as_str().map(str::to_string);
        }
        for report in answer["reportList"].as_array().into_iter().flatten() {
            if detector == Detector::Activity {
                if report["reachability"] == "REACHABLE" {
                    at_amf.active.push(reference.clone());
                }
            } else {
                at_amf.reports.extend(monitoring_report(ee, reference, report, amf));
            }
        }
        tracing::info!(%supi, subscription = %id, %amf, event = %config["eventType"], "EE subscription taken to the AMF");
    }
    if !infos.is_empty() {
        udm.udr.put(&path, &infos.into()).await?;
    }
    Ok(at_amf)
}

/// The `AmfCreateEventSubscription` for a configuration: with the
/// subscriber's callback, or the UDM's for a UE's activity.
#[allow(clippy::too_many_arguments)]
fn amf_subscription(
    udm: &Udm,
    supi: &str,
    id: &str,
    ee: &Value,
    reference: &str,
    config: &Value,
    detector: Detector,
    origin: &str,
) -> Value {
    let kind = match detector {
        Detector::Amf(kind) => kind,
        _ => REACHABILITY,
    };
    let mut event = json!({ "type": kind, "refId": reference.parse::<u64>().unwrap_or_default() });
    if immediate(config) {
        event["immediateFlag"] = json!(true);
    }
    if kind == REACHABILITY {
        event["reachabilityFilter"] = json!("UE_REACHABLE_DL_TRAFFIC");
    }
    let interval = [
        &config["reachabilityForDataCfg"]["minInterval"],
        &config["locationReportingConfiguration"]["minInterval"],
    ]
    .into_iter()
    .find(|i| !i.is_null());
    if let Some(interval) = interval {
        event["minInterval"] = interval.clone();
    }
    let options = &ee["reportingOptions"];
    let once = config["locationReportingConfiguration"]["oneTime"] == true;
    let max = match detector {
        // The UDM counts what it reports.
        Detector::Activity => None,
        _ if once => Some(1),
        _ => options["maxNumOfReports"].as_i64(),
    };
    let mut mode = json!({ "trigger": if max == Some(1) { "ONE_TIME" } else { "CONTINUOUS" } });
    if let Some(max) = max {
        mode["maxReports"] = json!(max);
    }
    if !options["expiry"].is_null() {
        mode["expiry"] = options["expiry"].clone();
    }
    let callback = match detector {
        Detector::Activity => json!(format!("{origin}{CALLBACK_PATH}/{supi}/{id}/{reference}")),
        _ => ee["callbackReference"].clone(),
    };
    json!({ "subscription": {
        "eventList": [event],
        "eventNotifyUri": callback,
        "notifyCorrelationId": ee["notifyCorrelationId"].as_str().unwrap_or(id),
        "nfId": udm.nf_instance_id.to_string(),
        "supi": supi,
        "options": mode,
        "sourceNfType": "UDM",
    } })
}

/// End the EE subscription's subscriptions at AMFs, wherever they are: all,
/// or those for the configurations `only`.
pub(crate) async fn drop_at_amfs(udm: &Udm, supi: &str, id: &str, only: Option<&[String]>) {
    let path = format!("{supi}/context-data/ee-subscriptions/{id}/amf-subscriptions");
    let Ok(Some(Value::Array(infos))) = udm.udr.get(&path).await else {
        return;
    };
    let ends = |info: &Value| {
        // One without a configuration is from an earlier version, for all.
        only.is_none_or(|only| {
            info["subsChangeNotifyCorrelationId"]
                .as_str()
                .is_none_or(|reference| only.iter().any(|o| o == reference))
        })
    };
    let (ended, kept): (Vec<Value>, Vec<Value>) = infos.into_iter().partition(ends);
    for info in &ended {
        if let Some(uri) = info["subscriptionId"].as_str()
            && let Err(e) = udm.client.delete::<Value>(uri).await
        {
            tracing::debug!(%supi, error = %e, "ending an AMF subscription failed");
        }
    }
    let written = if kept.is_empty() {
        udm.udr.delete(&path).await
    } else if ended.is_empty() {
        return;
    } else {
        udm.udr.put(&path, &kept.into()).await
    };
    if let Err(e) = written {
        tracing::warn!(%supi, subscription = %id, error = %e, "keeping the AMF subscriptions failed");
    }
}

/// The UE registered with `amf`: take each of its EE subscriptions there,
/// from the AMF that had it, and notify the subscriber of the new AMF's
/// immediate reports. A subscription already at `amf` stays as it is. Of
/// a UE the AMF says is not reachable (`reachable` false: `ueReachableInd`
/// `NOT_REACHABLE`), no reachability is reported at once. `origin` is this
/// UDM's, as the AMF reached it.
pub(crate) async fn follow_ue(udm: Arc<Udm>, supi: String, amf: String, reachable: bool, origin: String) {
    if let Err(e) = follow(&udm, &supi, &amf, reachable, &origin).await {
        tracing::warn!(%supi, %amf, error = %e, "taking EE subscriptions to the AMF failed");
    }
}

async fn follow(udm: &Udm, supi: &str, amf: &str, reachable: bool, origin: &str) -> Result<(), SbiError> {
    let mut to_send = Vec::new();
    {
        let _ue = udm.ue_lock(supi).lock().await;
        for mut ee in subscriptions_of(udm, supi).await? {
            let Some(id) = ee["subscriptionId"].as_str().map(str::to_string) else {
                continue;
            };
            if expired(&ee) {
                end(udm, supi, &id).await?;
                continue;
            }
            // Already at this AMF, which keeps it across the UE's
            // registrations and reports the changes itself.
            let infos = ee.as_object_mut().and_then(|ee| ee.remove("amfSubscriptionInfoList"));
            if infos
                .as_ref()
                .and_then(Value::as_array)
                .is_some_and(|infos| infos.iter().any(|i| i["amfInstanceId"] == amf))
            {
                continue;
            }
            if infos.is_some() {
                drop_at_amfs(udm, supi, &id, None).await;
            }
            // What the UE's activity means, its registration does too.
            let configs: Vec<(String, Value)> = configurations(&ee)
                .map(|(reference, config)| {
                    let mut config = config.clone();
                    let detector = detector(&config);
                    config["immediateFlag"] = json!(
                        detector != Some(Detector::Activity)
                            && (reachable || detector != Some(Detector::Amf(REACHABILITY)))
                    );
                    (reference.clone(), config)
                })
                .collect();
            let at_amf = take_to_amf(udm, supi, &id, &ee, &configs, amf, origin).await?;
            if let Some(expiry) = &at_amf.expiry {
                ee["reportingOptions"]["expiry"] = json!(expiry);
                udm.udr
                    .put(&format!("{supi}/context-data/ee-subscriptions/{id}"), &ee)
                    .await?;
            }
            to_send.push((id, ee, at_amf));
        }
    }
    for (id, ee, at_amf) in to_send {
        notify(udm, supi, &ee, &at_amf.reports).await;
        // §5.5.2.4.5.
        if let (Some(expiry), Some(callback)) = (at_amf.expiry, ee["subscriptionUpdateCallbackUri"].as_str()) {
            let update = json!({ "subscriptionId": id, "expiryTime": expiry });
            if let Err(e) = udm.client.post::<_, Value>(callback, &update).await {
                tracing::warn!(%supi, error = %e, "notifying an EE subscription's new expiry failed");
            }
        }
    }
    Ok(())
}

/// Notify the subscriber of `reports` (`MonitoringReport`s), if any. A
/// failure is logged.
pub(crate) async fn notify(udm: &Udm, supi: &str, ee: &Value, reports: &[Value]) {
    if !reports.is_empty()
        && let Some(callback) = ee["callbackReference"].as_str()
        && let Err(e) = udm.client.post::<_, Value>(callback, &reports).await
    {
        tracing::warn!(%supi, error = %e, "notifying the EE subscriber failed");
    }
}

/// An AMF event report as the `MonitoringReport` of the configuration
/// `reference`; `None` for one that is not to be reported.
fn monitoring_report(ee: &Value, reference: &str, r: &Value, amf: &str) -> Option<Value> {
    let (event, extra) = match r["type"].as_str()? {
        "LOCATION_REPORT" => ("LOCATION_REPORTING", json!({ "report": { "location": r["location"] } })),
        // Only that the UE is reachable is reported (§6.4.6.2.20).
        REACHABILITY if r["reachability"] != "REACHABLE" => return None,
        REACHABILITY => (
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
        // The table of reports has no data type for it.
        "REGISTRATION_STATE_REPORT" => ("REGISTRATION_STATE_REPORT", json!({})),
        "LOSS_OF_CONNECTIVITY" => (
            "LOSS_OF_CONNECTIVITY",
            json!({ "report": { "lossOfConnectReason": r["lossOfConnectReason"] } }),
        ),
        _ => return None,
    };
    let mut report = json!({
        "referenceId": reference.parse::<u64>().ok()?,
        "eventType": event,
        "timeStamp": r["timeStamp"].as_str().map_or_else(|| Utc::now().to_rfc3339(), str::to_string),
    });
    if let Some(gpsi) = ee["gpsi"].as_str() {
        report["gpsi"] = json!(gpsi);
    }
    for (attribute, value) in extra.as_object()? {
        report[attribute] = value.clone();
    }
    Some(report)
}
