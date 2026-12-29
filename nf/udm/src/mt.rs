//! The `Nudm_MT` service (TS 29.503 §5.8, §6.7): what the HSS asks of a UE
//! in 5GC for a terminating IMS call or message (TS 23.632 §5.4).
//!
//! - ProvideUeInfo: the T-ADS information (whether IMS voice over PS is
//!   supported where the UE is, and when it was last active), from the
//!   serving AMF's Namf_MT; the user state, from a one-time subscription at
//!   its Namf_EventExposure; and the 5G SRVCC information, from the AMF's
//!   registration and the subscription. What is not available is left out.
//! - ProvideLocationInfo: the serving nodes, and from the AMF's
//!   Namf_Location the UE's location, RAT type and time zone. With
//!   `reqCurrentLoc` the AMF pages an idle UE; should the AMF not answer
//!   that, it is asked for the last known location.
//!
//! The API has no optional features (table 6.7.8-1).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use chrono::{SecondsFormat, Utc};
use corus_sbi::client::ClientError;
use corus_sbi::features::Features;
use corus_sbi::nrf::Bound;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{LocationInfoRequest, LocationInfoResult, NudmMtUeInfo};
use http::{HeaderMap, Uri, header};
use serde_json::{Value, json};

use crate::Udm;
use crate::sdm::{not_found, typed, whole};
use crate::sdm_subscriptions::guami_set;
use crate::uecm::{origin, parse, user_not_found};

pub const BASE_PATH: &str = "/nudm-mt/v1";

/// How long an AMF may take to page a UE and find where it is: by default
/// three times T3513 (4 s, TS 24.501 §10.2), and the UE's answer.
pub(crate) const PAGING_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the one-time subscription to a UE's state is kept, should it
/// neither be answered with a report nor deleted.
const STATE_EXPIRY: Duration = Duration::from_secs(10);

const TADS: &str = "tadsInfo";
const USER_STATE: &str = "userState";
const SRVCC: &str = "5gSrvccInfo";

pub fn router(udm: Arc<Udm>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/{{supi}}"), get(provide_ue_info))
        .route(
            &format!("{BASE_PATH}/{{supi}}/loc-info/provide-loc-info"),
            post(provide_location_info),
        )
        .with_state(udm)
}

/// 404 `USER_NOT_FOUND` without a subscription for the SUPI. Another
/// identity of the UE is none.
async fn check_supi(udm: &Udm, supi: &str) -> Result<(), SbiError> {
    match crate::ee::supi_of(udm, supi).await? {
        found if found == supi => Ok(()),
        _ => Err(user_not_found(supi)),
    }
}

/// The AMF the UE is registered with over 3GPP access.
struct Serving {
    registration: Value,
    set: Option<String>,
}

impl Serving {
    async fn of(udm: &Udm, supi: &str) -> Result<Option<Self>, SbiError> {
        let registration = udm
            .udr
            .get(&format!("{supi}/context-data/amf-3gpp-access"))
            .await?
            .filter(|r| r["purgeFlag"] != true);
        Ok(registration.map(|registration| Serving {
            set: guami_set(&registration["guami"]),
            registration,
        }))
    }

    fn amf(&self) -> &str {
        self.registration["amfInstanceId"].as_str().unwrap_or_default()
    }

    /// Ask the AMF, or, should it be gone, another of its set. `None` if
    /// there is no answer, or it does not know the UE.
    async fn ask<F, Fut>(&self, udm: &Udm, service: &str, send: F) -> Option<Value>
    where
        F: FnMut(String) -> Fut,
        Fut: Future<Output = Result<Value, ClientError>>,
    {
        let to = Bound {
            nf_instance_id: self.amf(),
            nf_set: self.set.as_deref(),
            target_nf_type: "AMF",
            requester_nf_type: "UDM",
            service,
        };
        match udm.nrf.as_ref()?.send_bound(&to, send).await {
            Ok((_, answer)) => Some(answer),
            Err(e) => {
                tracing::warn!(amf = %self.amf(), service, error = %e, "asking the AMF about a UE failed");
                None
            }
        }
    }

    /// `UeContextInfo` (TS 29.518 §5.4.2.3).
    async fn tads(&self, udm: &Udm, supi: &str) -> Option<Value> {
        self.ask(udm, "namf-mt", |root| async move {
            let at = format!("{root}/namf-mt/v1/ue-contexts/{supi}?info-class=TADS");
            Ok(udm.client.get::<Value>(&at).await?.body.unwrap_or_default())
        })
        .await
        .filter(Value::is_object)
    }

    /// `5GsUserState`, by a subscription for one immediate report
    /// (TS 29.518 §5.3.2.2.2).
    async fn user_state(&self, udm: &Udm, supi: &str, origin: &str) -> String {
        let expiry = (Utc::now() + STATE_EXPIRY).to_rfc3339_opts(SecondsFormat::Millis, true);
        let subscription = json!({ "subscription": {
            "eventList": [{ "type": "5GS_USER_STATE_REPORT", "immediateFlag": true }],
            // Mandatory, but not used: the report is in the answer.
            "eventNotifyUri": format!("{origin}/nudm-mt-callback/v1/user-state"),
            "notifyCorrelationId": supi,
            "nfId": udm.nf_instance_id,
            "supi": supi,
            "options": { "trigger": "ONE_TIME", "maxReports": 1, "expiry": expiry },
        } });
        let subscription = &subscription;
        let answer = self
            .ask(udm, "namf-evts", |root| async move {
                let at = format!("{root}/namf-evts/v1/subscriptions");
                let created = udm.client.post::<_, Value>(&at, subscription).await?;
                let answer = created.body.unwrap_or_default();
                // Still there without a report.
                if answer["reportList"].as_array().is_none_or(Vec::is_empty)
                    && let Some(at) = created.headers.get(header::LOCATION).and_then(|l| l.to_str().ok())
                    && let Err(e) = udm.client.delete::<Value>(at).await
                {
                    tracing::debug!(error = %e, "deleting the subscription to a UE's state failed");
                }
                Ok(answer)
            })
            .await
            .unwrap_or_default();
        let states = answer["reportList"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|report| report["5gsUserStateList"].as_array())
            .flatten();
        states
            .filter(|s| s["accessType"] != "NON_3GPP_ACCESS")
            .find_map(|s| s["5gsUserState"].as_str())
            .unwrap_or("NOT_PROVIDED_FROM_AMF")
            .to_string()
    }

    /// `ProvideLocInfo` (TS 29.518 §5.5.2.3).
    async fn location(&self, udm: &Udm, supi: &str, request: &LocationInfoRequest) -> Option<Value> {
        let path = format!("/namf-loc/v1/{supi}/provide-loc-info");
        let mut asked = json!({
            "req5gsLoc": request.req5gs_loc == Some(true) || request.req_current_loc == Some(true),
            "reqRatType": request.req_rat_type == Some(true),
            "reqTimeZone": request.req_time_zone == Some(true),
        });
        // The AMF alone, not its set: another would take the UE over while
        // this one pages it.
        if request.req_current_loc == Some(true)
            && let Some(nrf) = &udm.nrf
            && let Ok(Some(root)) = nrf.instance_api_root(self.amf(), "namf-loc").await
        {
            let mut current = asked.clone();
            current["reqCurrentLoc"] = json!(true);
            let at = format!("{root}{path}");
            match udm.paging_client.post::<_, Value>(&at, &current).await {
                Ok(answer) => return answer.body,
                Err(e) => {
                    tracing::info!(%supi, error = %e, "no current location; asking for the last known");
                }
            }
        }
        asked["reqCurrentLoc"] = json!(false);
        let (path, asked) = (&path, &asked);
        self.ask(udm, "namf-loc", |root| async move {
            let answer = udm.client.post::<_, Value>(&format!("{root}{path}"), asked).await?;
            Ok(answer.body.unwrap_or_default())
        })
        .await
    }
}

/// The attributes of `UeInfo` that `fields` asks for, by its JSON pointers:
/// one into an attribute asks for all of it. Those that are not of
/// `UeInfo` are ignored, but one has to be.
fn fields(query: &HashMap<String, String>) -> Result<Vec<&'static str>, SbiError> {
    let given = query.get("fields").ok_or_else(|| {
        SbiError::new(Cause::MandatoryQueryParamMissing, "fields").with_invalid_param("fields", "missing")
    })?;
    let named: Vec<&str> = given
        .split(',')
        .filter_map(|pointer| pointer.trim().trim_start_matches('/').split('/').next())
        .collect();
    let wanted: Vec<_> = [TADS, USER_STATE, SRVCC]
        .into_iter()
        .filter(|attribute| named.contains(attribute))
        .collect();
    if wanted.is_empty() {
        return Err(
            SbiError::new(Cause::InvalidQueryParam, "fields has no attribute of UeInfo")
                .with_invalid_param("fields", "not of UeInfo"),
        );
    }
    Ok(wanted)
}

/// `5GSrvccInfo`: the UE's capability as its AMF registered it, and the
/// numbers of the subscription. `None` if nothing is known of either.
async fn srvcc(udm: &Udm, supi: &str, serving: Option<&Serving>) -> Result<Option<Value>, SbiError> {
    let am = whole(udm, supi, None, "am-data").await?.unwrap_or_default();
    let capability = serving.map(|s| &s.registration["ueSrvccCapability"]);
    if capability.is_none() && am["stnSr"].is_null() && am["cMsisdn"].is_null() {
        return Ok(None);
    }
    let mut info = json!({ "ue5GSrvccCapability": capability.is_some_and(|c| *c == true) });
    for number in ["stnSr", "cMsisdn"] {
        if !am[number].is_null() {
            info[number] = am[number].clone();
        }
    }
    Ok(Some(info))
}

/// `GET /{supi}` (§5.8.2.2.2): 200 `UeInfo`.
async fn provide_ue_info(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Json<NudmMtUeInfo>, SbiError> {
    let wanted = fields(&query)?;
    check_supi(&udm, &supi).await?;
    let serving = Serving::of(&udm, &supi).await?;
    let mut info = json!({});
    if wanted.contains(&TADS)
        && let Some(serving) = &serving
        && let Some(tads) = serving.tads(&udm, &supi).await
    {
        info[TADS] = tads;
    }
    if wanted.contains(&USER_STATE) {
        info[USER_STATE] = json!(match &serving {
            Some(serving) => serving.user_state(&udm, &supi, &origin(&headers, &uri)).await,
            None => "DEREGISTERED".into(),
        });
    }
    if wanted.contains(&SRVCC)
        && let Some(srvcc) = srvcc(&udm, &supi, serving.as_ref()).await?
    {
        info[SRVCC] = srvcc;
    }
    if info.as_object().is_none_or(|i| i.is_empty()) {
        return Err(not_found(&supi, &wanted.join(", ")));
    }
    tracing::info!(%supi, ?wanted, "UE information provided");
    Ok(Json(typed(info)?))
}

/// What of the AMF's `ProvideLocInfo` goes in the `LocationInfoResult`.
fn located(result: &mut Value, info: &Value) {
    let user = &info["location"];
    for (access, cell) in [("nrLocation", "ncgi"), ("eutraLocation", "ecgi")] {
        let at = &user[access];
        if at.is_null() {
            continue;
        }
        for (name, value) in [
            (cell, &at[cell]),
            ("tai", &at["tai"]),
            ("locationAge", &at["ageOfLocationInformation"]),
        ] {
            if !value.is_null() {
                result[name] = value.clone();
            }
        }
        break;
    }
    for name in ["currentLoc", "geoInfo", "locationAge", "ratType", "timezone"] {
        if !info[name].is_null() {
            result[name] = info[name].clone();
        }
    }
}

/// `POST /{supi}/loc-info/provide-loc-info` (§5.8.2.3.2): 200
/// `LocationInfoResult`; 404 if the UE is not registered, or its AMF does
/// not tell what is asked.
async fn provide_location_info(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<LocationInfoResult>, SbiError> {
    let request: LocationInfoRequest = parse(&body, "LocationInfoRequest")?;
    check_supi(&udm, &supi).await?;
    let serving = Serving::of(&udm, &supi)
        .await?
        .ok_or_else(|| not_found(&supi, "serving AMF"))?;
    let mut result = json!({
        "vPlmnId": serving.registration["guami"]["plmnId"],
        "amfInstanceId": serving.registration["amfInstanceId"],
    });
    let smsf = crate::smsf_registration::smsf_context(&udm, &supi).await?;
    let smsf = &smsf["smsfInfo3GppAccess"]["smsfInstanceId"];
    if !smsf.is_null() {
        result["smsfInstanceId"] = smsf.clone();
    }
    let of_the_amf = [
        request.req5gs_loc,
        request.req_current_loc,
        request.req_rat_type,
        request.req_time_zone,
    ]
    .contains(&Some(true));
    if of_the_amf && request.req_serving_node != Some(true) {
        let info = serving
            .location(&udm, &supi, &request)
            .await
            .ok_or_else(|| not_found(&supi, "location information"))?;
        located(&mut result, &info);
    }
    if let Some(used) = Features::of_resource(&body, Features::NONE) {
        result["supportedFeatures"] = json!(used);
    }
    tracing::info!(%supi, current = %result["currentLoc"], "location information provided");
    Ok(Json(typed(result)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fields_asked_for() {
        let of = |given: &str| fields(&HashMap::from([("fields".to_string(), given.to_string())])).ok();
        assert_eq!(of("tadsInfo"), Some(vec![TADS]));
        assert_eq!(of("/5gSrvccInfo/stnSr,/userState,other"), Some(vec![USER_STATE, SRVCC]));
        assert_eq!(of("other"), None);
        assert!(fields(&HashMap::new()).is_err());
    }

    #[test]
    fn a_location_in_eps() {
        let tai = json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "0001" });
        let ecgi = json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "eutraCellId": "0000001" });
        let mut result = json!({});
        located(
            &mut result,
            &json!({ "location": { "eutraLocation": { "tai": tai, "ecgi": ecgi } }, "currentLoc": false, "locationAge": 3 }),
        );
        assert_eq!(
            result,
            json!({ "tai": tai, "ecgi": ecgi, "currentLoc": false, "locationAge": 3 })
        );
    }
}
