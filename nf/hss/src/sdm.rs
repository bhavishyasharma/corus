//! The `Nhss_imsSubscriberDataManagement` service (TS 29.562 §5.3, §6.2):
//! a subscriber's IMS data, for the S-CSCF, I-CSCF and IMS ASs.
//!
//! Served so far: the profile and its iFCs, identities (IRS, private
//! identities, MSISDNs), the S-CSCF name, the registration status, and
//! S-CSCF selection assistance. Repository data and subscriptions are in
//! [`crate::repodata`] and [`crate::changes`]. Not yet: PSI and DSAI
//! state, and access data from the UDM.
//!
//! An `imsUeId` that is an IMPI stands for its subscriber's default IMPU
//! where the data is per IRS.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::routing::get;
use corus_sbi::{Cause, Json, SbiError};
use http::StatusCode;
use serde_json::{Value, json};

use crate::repository::{Identity, Subscriber};
use crate::uecm::registration_state;
use crate::{Hss, user_not_found};

/// API name and version in request paths.
pub const BASE_PATH: &str = "/nhss-ims-sdm/v1";

type Params = Query<HashMap<String, String>>;

pub fn router(hss: Arc<Hss>) -> Router {
    let at = |path: &str| format!("{BASE_PATH}/{{imsUeId}}/{path}");
    Router::new()
        .route(&at("ims-data/registration-status"), get(registration_status))
        .route(&at("ims-data/profile-data"), get(profile_data))
        .route(&at("ims-data/profile-data/ifcs"), get(ifcs))
        .route(&at("ims-data/location-data/server-name"), get(server_name))
        .route(
            &at("ims-data/location-data/scscf-capabilities"),
            get(scscf_capabilities),
        )
        .route(
            &at("ims-data/location-data/scscf-selection-assistance-info"),
            get(scscf_selection_assistance_info),
        )
        .route(&at("identities/private-identities"), get(private_identities))
        .route(&at("identities/msisdns"), get(msisdns))
        .route(&at("identities/ims-associated-identities"), get(associated_identities))
        .with_state(hss)
}

pub(crate) async fn subscriber(hss: &Hss, ims_ue_id: &str) -> Result<(Identity, Subscriber), SbiError> {
    let identity = Identity::from_ims_ue_id(ims_ue_id);
    let subscriber = hss
        .repository
        .subscriber(&identity)
        .await?
        .ok_or_else(|| user_not_found(&identity))?;
    Ok((identity, subscriber))
}

/// The IMPU whose IRS answers for `identity`.
fn impu<'a>(identity: &'a Identity, subscriber: &'a Subscriber) -> Option<&'a str> {
    match identity {
        Identity::Impu(impu) => Some(impu),
        Identity::Impi(_) => subscriber.default_impu(),
    }
}

fn data_not_found(what: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "DATA_NOT_FOUND".into()),
        format!("no {what}"),
    )
}

/// `GET /{imsUeId}/ims-data/registration-status` (§5.3.2.2.3.3).
async fn registration_status(
    State(hss): State<Arc<Hss>>,
    Path(ims_ue_id): Path<String>,
) -> Result<Json<Value>, SbiError> {
    let (_, subscriber) = subscriber(&hss, &ims_ue_id).await?;
    Ok(Json(
        json!({ "imsUserStatus": registration_state(subscriber.registration.as_ref()) }),
    ))
}

/// `GET /{imsUeId}/ims-data/profile-data` (§5.3.2.2.4.1): the whole IMS
/// subscription, as the Cx SAA gives it. With `dataset-names`, only the
/// service profiles' identities and the data sets named.
async fn profile_data(
    State(hss): State<Arc<Hss>>,
    Path(ims_ue_id): Path<String>,
    Query(params): Params,
) -> Result<Json<Value>, SbiError> {
    let (_, subscriber) = subscriber(&hss, &ims_ue_id).await?;
    let mut profile = subscriber.profile;
    if let Some(sets) = params.get("dataset-names") {
        let sets: Vec<&str> = sets.split(',').map(str::trim).collect();
        let keep = |set: &str| sets.contains(&set);
        if !keep("IFC_DATA")
            && let Some(profiles) = profile["imsServiceProfiles"].as_array_mut()
        {
            for p in profiles {
                if let Some(p) = p.as_object_mut() {
                    p.remove("ifcs");
                }
            }
        }
        if let Some(p) = profile.as_object_mut() {
            for (set, fields) in [
                ("CHARGING_DATA", &["chargingInfo"][..]),
                ("TRACE_DATA", &["serviceLevelTraceInfo"][..]),
                (
                    "PRIORITY_DATA",
                    &["servicePriorityLevelList", "servicePriorityLevel"][..],
                ),
            ] {
                if !keep(set) {
                    for f in fields {
                        p.remove(*f);
                    }
                }
            }
        }
    }
    Ok(Json(profile))
}

/// `GET /{imsUeId}/ims-data/profile-data/ifcs` (§5.3.2.2.4.3): the iFCs,
/// or shared iFC set identifiers, of the identity's service profile.
async fn ifcs(State(hss): State<Arc<Hss>>, Path(ims_ue_id): Path<String>) -> Result<Json<Value>, SbiError> {
    let (identity, subscriber) = subscriber(&hss, &ims_ue_id).await?;
    impu(&identity, &subscriber)
        .and_then(|impu| subscriber.service_profile(impu))
        .map(|p| p["ifcs"].clone())
        .filter(|i| !i.is_null())
        .map(Json)
        .ok_or_else(|| data_not_found("iFCs"))
}

/// `GET /{imsUeId}/ims-data/location-data/server-name` (§5.3.2.2.3.2).
async fn server_name(State(hss): State<Arc<Hss>>, Path(ims_ue_id): Path<String>) -> Result<Json<Value>, SbiError> {
    let (_, subscriber) = subscriber(&hss, &ims_ue_id).await?;
    subscriber
        .registration
        .as_ref()
        .and_then(|r| r["cscfServerName"].as_str())
        .map(|name| Json(json!({ "scscfName": name })))
        .ok_or_else(|| data_not_found("S-CSCF assigned"))
}

/// `GET /{imsUeId}/ims-data/location-data/scscf-capabilities`
/// (§5.3.2.2.3.1): from configuration, the same for every subscriber.
async fn scscf_capabilities(
    State(hss): State<Arc<Hss>>,
    Path(ims_ue_id): Path<String>,
) -> Result<Json<Value>, SbiError> {
    subscriber(&hss, &ims_ue_id).await?;
    let s = &hss.config.scscf_selection;
    let mut list = json!({});
    if !s.mandatory_capabilities.is_empty() {
        list["mandatoryCapabilityList"] = json!(s.mandatory_capabilities);
    }
    if !s.optional_capabilities.is_empty() {
        list["optionalCapabilityList"] = json!(s.optional_capabilities);
    }
    if list.as_object().is_some_and(|l| l.is_empty()) {
        return Err(data_not_found("S-CSCF capabilities"));
    }
    Ok(Json(list))
}

/// `GET /{imsUeId}/ims-data/location-data/scscf-selection-assistance-info`
/// (§5.3.2.2.3.4).
async fn scscf_selection_assistance_info(
    State(hss): State<Arc<Hss>>,
    Path(ims_ue_id): Path<String>,
) -> Result<Json<Value>, SbiError> {
    subscriber(&hss, &ims_ue_id).await?;
    let info = crate::uecm::selection_assistance(&hss);
    if info.as_object().is_some_and(|i| i.is_empty()) {
        return Err(data_not_found("S-CSCF selection assistance"));
    }
    Ok(Json(info))
}

/// `GET /{imsUeId}/identities/private-identities` (§5.3.2.2.2.3). With
/// `impi`, only the IMSI that goes with it.
async fn private_identities(
    State(hss): State<Arc<Hss>>,
    Path(ims_ue_id): Path<String>,
    Query(params): Params,
) -> Result<Json<Value>, SbiError> {
    let (_, subscriber) = subscriber(&hss, &ims_ue_id).await?;
    let mut identities = subscriber
        .private_identities
        .ok_or_else(|| data_not_found("private identities"))?;
    if let Some(impi) = params.get("impi") {
        if !subscriber.impis.contains(impi) {
            return Err(data_not_found("such IMPI"));
        }
        if let Some(list) = identities["privateIdentities"].as_array_mut() {
            list.retain(|i| i["privateIdentityType"] == "IMSI");
            if list.is_empty() {
                return Err(data_not_found("IMSI"));
            }
        }
    }
    Ok(Json(identities))
}

/// `GET /{imsUeId}/identities/msisdns` (§5.3.2.2.2.2).
async fn msisdns(State(hss): State<Arc<Hss>>, Path(ims_ue_id): Path<String>) -> Result<Json<Value>, SbiError> {
    let (_, subscriber) = subscriber(&hss, &ims_ue_id).await?;
    let Some((basic, additional)) = subscriber.msisdns.split_first() else {
        return Err(data_not_found("MSISDN"));
    };
    let mut list = json!({ "basicMsisdn": basic });
    if !additional.is_empty() {
        list["additionalMsisdns"] = json!(additional);
    }
    Ok(Json(list))
}

/// `GET /{imsUeId}/identities/ims-associated-identities` (§5.3.2.2.2.1):
/// the identity's IRS and its registration state.
async fn associated_identities(
    State(hss): State<Arc<Hss>>,
    Path(ims_ue_id): Path<String>,
) -> Result<Json<Value>, SbiError> {
    let (identity, subscriber) = subscriber(&hss, &ims_ue_id).await?;
    let identities: Vec<Value> = impu(&identity, &subscriber)
        .and_then(|impu| subscriber.service_profile(impu))
        .and_then(|p| p["publicIdentifierList"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|i| i.get("publicIdentity").cloned())
        .collect();
    if identities.is_empty() {
        return Err(data_not_found("public identities"));
    }
    Ok(Json(json!({
        "irsState": registration_state(subscriber.registration.as_ref()),
        "publicIdentities": { "publicIdentities": identities },
    })))
}
