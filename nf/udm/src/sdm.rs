//! The `Nudm_SubscriberDataManagement` service (TS 29.503 §5.2, §6.1): the
//! subscription data the AMF and SMF need, read from the UDR.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::routing::get;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{
    NudmSdmAccessAndMobilitySubscriptionData, NudmSdmSmfSelectionSubscriptionData,
    NudmSdmSmsManagementSubscriptionData, NudmSdmSmsSubscriptionData, SessionManagementSubscriptionData,
    UeContextInSmfData, UeContextInSmsfData,
};
use http::StatusCode;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::Udm;

pub const BASE_PATH: &str = "/nudm-sdm/v2";

pub fn router(udm: Arc<Udm>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/{{supi}}/am-data"), get(am_data))
        .route(&format!("{BASE_PATH}/{{supi}}/smf-select-data"), get(smf_select_data))
        .route(&format!("{BASE_PATH}/{{supi}}/sm-data"), get(sm_data))
        .route(&format!("{BASE_PATH}/{{supi}}/sms-data"), get(sms_data))
        .route(&format!("{BASE_PATH}/{{supi}}/sms-mng-data"), get(sms_mng_data))
        .route(
            &format!("{BASE_PATH}/{{supi}}/ue-context-in-smf-data"),
            get(ue_context_in_smf_data),
        )
        .route(
            &format!("{BASE_PATH}/{{supi}}/ue-context-in-smsf-data"),
            get(ue_context_in_smsf_data),
        )
        .with_state(udm)
}

type Params = Query<HashMap<String, String>>;

/// `GET /{supi}/am-data` (TS 29.503 §5.2.2.2.4).
async fn am_data(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Query(q): Params,
) -> Result<Json<NudmSdmAccessAndMobilitySubscriptionData>, SbiError> {
    let doc = fetch(&udm, &supi, &q, "am-data").await?;
    let plmn = q.get("plmn-id").and_then(|p| serde_json::from_str::<Value>(p).ok());
    let doc = crate::ue_update::am_data(&udm, &supi, plmn.as_ref(), doc, crate::ue_update::Purpose::Get).await;
    typed(doc).map(Json)
}

/// `GET /{supi}/sms-data` (TS 29.503 §5.2.2.2.11): for the AMF.
async fn sms_data(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Query(q): Params,
) -> Result<Json<NudmSdmSmsSubscriptionData>, SbiError> {
    let doc = fetch(&udm, &supi, &q, "sms-data").await?;
    typed(doc).map(Json)
}

/// `GET /{supi}/sms-mng-data` (TS 29.503 §5.2.2.2.12): for the SMSF.
async fn sms_mng_data(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Query(q): Params,
) -> Result<Json<NudmSdmSmsManagementSubscriptionData>, SbiError> {
    let doc = fetch(&udm, &supi, &q, "sms-mng-data").await?;
    typed(doc).map(Json)
}

/// `GET /{supi}/smf-select-data` (TS 29.503 §5.2.2.2.5).
async fn smf_select_data(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Query(q): Params,
) -> Result<Json<NudmSdmSmfSelectionSubscriptionData>, SbiError> {
    let doc = fetch(&udm, &supi, &q, "smf-selection-subscription-data").await?;
    typed(doc).map(Json)
}

/// `GET /{supi}/ue-context-in-smf-data` (TS 29.503 §5.2.2.2.7): the
/// UE's PDU sessions, from the SMF registrations.
async fn ue_context_in_smf_data(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
) -> Result<Json<UeContextInSmfData>, SbiError> {
    if udm.udr.get(&format!("{supi}/identity-data")).await?.is_none() {
        return Err(SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "USER_NOT_FOUND".into()),
            format!("no subscription for {supi}"),
        ));
    }
    let doc = smf_context(&udm, &supi, None).await?;
    typed(doc).map(Json)
}

/// `GET /{supi}/ue-context-in-smsf-data`: the SMSF registered for the UE.
async fn ue_context_in_smsf_data(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
) -> Result<Json<UeContextInSmsfData>, SbiError> {
    if udm.udr.get(&format!("{supi}/identity-data")).await?.is_none() {
        return Err(crate::uecm::user_not_found(&supi));
    }
    let doc = crate::smsf_registration::smsf_context(&udm, &supi).await?;
    typed(doc).map(Json)
}

/// The UE context in SMF data of `supi`, from its SMF registrations at the
/// UDR, for an SDM subscription's `ueConSmfDataSubFilter`, if any.
pub(crate) async fn smf_context(udm: &Udm, supi: &str, filter: Option<&Value>) -> Result<Value, SbiError> {
    let registrations = udm
        .udr
        .get(&format!("{supi}/context-data/smf-registrations"))
        .await?
        .and_then(|l| l.as_array().cloned())
        .unwrap_or_default();
    Ok(ue_context(&registrations, filter))
}

/// `UeContextInSmfData` from `SmfRegistration`s: an emergency PDU session
/// is the emergency information, any other is in `pduSessions`; one with
/// a PGW-C+SMF FQDN (EPS interworking) is in `pgwInfo` too. A
/// `UeContextInSmfDataSubFilter` keeps the sessions of its DNNs and slices,
/// and the emergency information only if `emergencyInd`.
pub(crate) fn ue_context(registrations: &[Value], filter: Option<&Value>) -> Value {
    let listed = |list: &str, value: &Value, same: &dyn Fn(&Value, &Value) -> bool| {
        filter
            .and_then(|f| f[list].as_array())
            .filter(|l| !l.is_empty())
            .is_none_or(|l| l.iter().any(|v| same(v, value)))
    };
    let same_dnn = |a: &Value, b: &Value| {
        a.as_str()
            .zip(b.as_str())
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
    };
    let emergency_wanted = filter.is_none_or(|f| f["emergencyInd"] == Value::Bool(true));
    let mut sessions = serde_json::Map::new();
    let mut pgw_info = Vec::new();
    let mut emergency = None;
    for r in registrations {
        let copy = |into: &mut serde_json::Map<String, Value>, from: &str, to: &str| {
            if !r[from].is_null() {
                into.insert(to.into(), r[from].clone());
            }
        };
        if r["emergencyServices"] == Value::Bool(true) {
            if emergency_wanted {
                let mut info = serde_json::Map::new();
                copy(&mut info, "pgwFqdn", "pgwFqdn");
                copy(&mut info, "pgwIpAddr", "pgwIpAddress");
                copy(&mut info, "smfInstanceId", "smfInstanceId");
                copy(&mut info, "epdgInd", "epdgInd");
                copy(&mut info, "plmnId", "plmnId");
                emergency = Some(Value::Object(info));
            }
            continue;
        }
        if !listed("dnnList", &r["dnn"], &same_dnn) || !listed("snssaiList", &r["singleNssai"], &same_snssai) {
            continue;
        }
        let Some(psi) = r["pduSessionId"].as_u64() else {
            continue;
        };
        let mut session = serde_json::Map::new();
        for field in ["dnn", "smfInstanceId", "plmnId", "singleNssai"] {
            copy(&mut session, field, field);
        }
        sessions.insert(psi.to_string(), Value::Object(session));
        if !r["pgwFqdn"].is_null() {
            let mut info = serde_json::Map::new();
            for field in [
                "dnn",
                "pgwFqdn",
                "pgwIpAddr",
                "plmnId",
                "epdgInd",
                "pcfId",
                "registrationTime",
            ] {
                copy(&mut info, field, field);
            }
            pgw_info.push(Value::Object(info));
        }
    }
    let mut doc = serde_json::Map::new();
    if !sessions.is_empty() {
        doc.insert("pduSessions".into(), Value::Object(sessions));
    }
    if !pgw_info.is_empty() {
        doc.insert("pgwInfo".into(), Value::Array(pgw_info));
    }
    if let Some(info) = emergency {
        doc.insert("emergencyInfo".into(), info);
    }
    Value::Object(doc)
}

/// `GET /{supi}/sm-data` (TS 29.503 §5.2.2.2.8), filtered by the
/// `single-nssai` and `dnn` query parameters.
async fn sm_data(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Query(q): Params,
) -> Result<Json<Vec<SessionManagementSubscriptionData>>, SbiError> {
    let doc = fetch(&udm, &supi, &q, "sm-data").await?;
    let nssai: Option<Value> = match q.get("single-nssai") {
        Some(raw) => Some(serde_json::from_str(raw).map_err(|e| {
            SbiError::new(Cause::InvalidQueryParam, format!("single-nssai: {e}"))
                .with_invalid_param("single-nssai", "not a JSON S-NSSAI")
        })?),
        None => None,
    };
    let entries = filter_sm_data(&doc, nssai.as_ref(), q.get("dnn").map(String::as_str));
    if entries.is_empty() {
        return Err(not_found(&supi, "session management data"));
    }
    typed(Value::Array(entries)).map(Json)
}

/// The entries of session management data (`[SessionManagementSubscriptionData]`)
/// for a slice and a DNN, if given: of a DNN, only its configuration.
pub(crate) fn filter_sm_data(doc: &Value, nssai: Option<&Value>, dnn: Option<&str>) -> Vec<Value> {
    let mut entries: Vec<Value> = doc.as_array().cloned().unwrap_or_default();
    if let Some(n) = nssai {
        entries.retain(|e| same_snssai(&e["singleNssai"], n));
    }
    if let Some(dnn) = dnn {
        for e in &mut entries {
            if let Some(configs) = e["dnnConfigurations"].as_object_mut() {
                configs.retain(|k, _| k.eq_ignore_ascii_case(dnn));
            }
        }
        entries.retain(|e| e["dnnConfigurations"].as_object().is_some_and(|c| !c.is_empty()));
    }
    entries
}

/// The serving PLMN (`mccmnc`) of a `PlmnId`, else the SUPI's home PLMN:
/// the UDR keeps provisioned data for any serving PLMN.
pub(crate) fn serving_plmn(plmn: Option<&Value>, supi: &str) -> String {
    plmn.and_then(|p| Some(format!("{}{}", p["mcc"].as_str()?, p["mnc"].as_str()?)))
        .unwrap_or_else(|| supi.trim_start_matches("imsi-").chars().take(5).collect())
}

/// Read a provisioned data set for the serving PLMN (`plmn-id` query
/// parameter, as JSON) from the UDR.
async fn fetch(udm: &Udm, supi: &str, q: &HashMap<String, String>, resource: &str) -> Result<Value, SbiError> {
    let plmn = q.get("plmn-id").and_then(|p| serde_json::from_str::<Value>(p).ok());
    let plmn = serving_plmn(plmn.as_ref(), supi);
    udm.udr
        .provisioned(supi, &plmn, resource)
        .await?
        .ok_or_else(|| not_found(supi, resource))
}

pub(crate) fn same_snssai(a: &Value, b: &Value) -> bool {
    let sd = |v: &Value| v["sd"].as_str().map(str::to_ascii_lowercase);
    a["sst"] == b["sst"] && sd(a) == sd(b)
}

fn typed<T: DeserializeOwned>(doc: Value) -> Result<T, SbiError> {
    serde_json::from_value(doc).map_err(|e| {
        tracing::error!(error = %e, "subscription data does not match its model");
        SbiError::new(Cause::SystemFailure, "subscription data is invalid")
    })
}

fn not_found(supi: &str, what: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "DATA_NOT_FOUND".into()),
        format!("no {what} for {supi}"),
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_ue_context_in_smf_data_of_smf_registrations() {
        let plmn = json!({ "mcc": "001", "mnc": "01" });
        let registrations = [
            json!({ "smfInstanceId": "5f8e7c1a-0000-4000-8000-000000000001", "pduSessionId": 1, "dnn": "internet",
                    "singleNssai": { "sst": 1 }, "plmnId": plmn }),
            json!({ "smfInstanceId": "5f8e7c1a-0000-4000-8000-000000000002", "pduSessionId": 2, "dnn": "ims",
                    "singleNssai": { "sst": 1, "sd": "00000A" }, "plmnId": plmn,
                    "pgwFqdn": "pgw.example", "registrationTime": "2026-12-25T00:00:00Z" }),
            json!({ "smfInstanceId": "5f8e7c1a-0000-4000-8000-000000000003", "pduSessionId": 3, "dnn": "sos",
                    "singleNssai": { "sst": 1 }, "plmnId": plmn, "emergencyServices": true,
                    "pgwIpAddr": { "ipv4Addr": "10.0.0.1" } }),
        ];
        let all = ue_context(&registrations, None);
        assert_eq!(
            all["pduSessions"]["1"],
            json!({ "dnn": "internet", "smfInstanceId": "5f8e7c1a-0000-4000-8000-000000000001", "plmnId": plmn, "singleNssai": { "sst": 1 } })
        );
        assert_eq!(
            all["pduSessions"]["2"]["smfInstanceId"],
            "5f8e7c1a-0000-4000-8000-000000000002"
        );
        assert!(all["pduSessions"]["3"].is_null());
        assert_eq!(
            all["pgwInfo"],
            json!([{ "dnn": "ims", "pgwFqdn": "pgw.example", "plmnId": plmn, "registrationTime": "2026-12-25T00:00:00Z" }])
        );
        assert_eq!(
            all["emergencyInfo"],
            json!({ "pgwIpAddress": { "ipv4Addr": "10.0.0.1" }, "smfInstanceId": "5f8e7c1a-0000-4000-8000-000000000003", "plmnId": plmn })
        );
        serde_json::from_value::<UeContextInSmfData>(all).unwrap();

        let ims = ue_context(
            &registrations,
            Some(&json!({ "snssaiList": [{ "sst": 1, "sd": "00000a" }] })),
        );
        assert_eq!(
            ims["pduSessions"].as_object().unwrap().keys().collect::<Vec<_>>(),
            ["2"]
        );
        assert!(ims["emergencyInfo"].is_null());
        let internet = ue_context(
            &registrations,
            Some(&json!({ "dnnList": ["Internet"], "emergencyInd": true })),
        );
        assert_eq!(
            internet["pduSessions"].as_object().unwrap().keys().collect::<Vec<_>>(),
            ["1"]
        );
        assert!(internet["pgwInfo"].is_null());
        assert_eq!(
            internet["emergencyInfo"]["smfInstanceId"],
            "5f8e7c1a-0000-4000-8000-000000000003"
        );
        assert_eq!(ue_context(&[], None), json!({}));
    }
}
