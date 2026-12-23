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

fn same_snssai(a: &Value, b: &Value) -> bool {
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
