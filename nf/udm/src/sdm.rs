//! The `Nudm_SubscriberDataManagement` service (TS 29.503 §5.2, §6.1): the
//! subscription data the AMF and SMF need, read from the UDR. What it
//! refers to of shared data is combined with it, unless the consumer
//! supports shared data ([`crate::shared`]). A consumer does not get what
//! belongs to a feature it does not support ([`crate::features`]), and can
//! ask whether what it has still holds ([`corus_sbi::conditional`]).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use corus_sbi::features::Features;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{
    Nssai, NudmSdmAccessAndMobilitySubscriptionData, NudmSdmSmfSelectionSubscriptionData,
    NudmSdmSmsManagementSubscriptionData, NudmSdmSmsSubscriptionData, SessionManagementSubscriptionData,
    SubscriptionDataSets, TraceDataResponse, UeContextInAmfData, UeContextInSmfData, UeContextInSmsfData,
};
use http::{StatusCode, header};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::Udm;
use crate::features::{self, withhold};
use crate::pp::Provided;
use crate::shared;
use crate::ue_update::{self, Purpose};

pub const BASE_PATH: &str = "/nudm-sdm/v2";

pub fn router(udm: Arc<Udm>) -> Router {
    let cacheable = Router::new()
        .route(&format!("{BASE_PATH}/{{supi}}"), get(data_sets))
        .route(&format!("{BASE_PATH}/{{supi}}/nssai"), get(nssai))
        .route(&format!("{BASE_PATH}/{{supi}}/am-data"), get(am_data))
        .route(&format!("{BASE_PATH}/{{supi}}/smf-select-data"), get(smf_select_data))
        .route(&format!("{BASE_PATH}/{{supi}}/sm-data"), get(sm_data))
        .route(&format!("{BASE_PATH}/{{supi}}/sms-data"), get(sms_data))
        .route(&format!("{BASE_PATH}/{{supi}}/sms-mng-data"), get(sms_mng_data))
        .route(&format!("{BASE_PATH}/{{supi}}/trace-data"), get(trace_data))
        .with_state(udm.clone());
    let cacheable = corus_sbi::conditional::cacheable(cacheable, udm.config.sdm.max_age());
    // The UE context changes with what the UE does.
    Router::new()
        .route(
            &format!("{BASE_PATH}/{{supi}}/ue-context-in-amf-data"),
            get(ue_context_in_amf_data),
        )
        .route(
            &format!("{BASE_PATH}/{{supi}}/ue-context-in-smf-data"),
            get(ue_context_in_smf_data),
        )
        .route(
            &format!("{BASE_PATH}/{{supi}}/ue-context-in-smsf-data"),
            get(ue_context_in_smsf_data),
        )
        .with_state(udm)
        .merge(cacheable)
}

pub(crate) type Params = Query<HashMap<String, String>>;

/// `GetDataSets` (`GET /{supi}`): the data sets `dataset-names` lists (two
/// or more), each as its own resource serves it for the other query
/// parameters. One there is no data for, or that this UDM does not keep, is
/// left out; 404 `DATA_NOT_FOUND` if that leaves none.
async fn data_sets(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Query(q): Params,
) -> Result<Response, SbiError> {
    let Some(names) = q.get("dataset-names") else {
        return Err(
            SbiError::new(Cause::MandatoryQueryParamMissing, "dataset-names is missing")
                .with_invalid_param("dataset-names", "missing"),
        );
    };
    let names: Vec<&str> = names.split(',').map(str::trim).filter(|n| !n.is_empty()).collect();
    let unique: HashSet<_> = names.iter().collect();
    if names.len() < 2 || unique.len() != names.len() {
        return Err(SbiError::new(
            Cause::InvalidQueryParam,
            "dataset-names needs two or more distinct names",
        )
        .with_invalid_param("dataset-names", "fewer than two, or repeated"));
    }
    let selection = Selection {
        plmn: plmn_id(&q),
        slice: single_nssai(&q)?,
        dnn: q.get("dnn").cloned(),
        smf_context_filter: None,
        features: features(&q),
        held: held(&q),
    };
    require_user(&udm, &supi).await?;
    let mut sets = serde_json::Map::new();
    for name in names {
        if let Some((attribute, doc)) = data_set(&udm, &supi, &selection, name).await? {
            sets.insert(attribute.into(), doc);
        }
    }
    if sets.is_empty() {
        return Err(not_found(&supi, "data set asked for"));
    }
    let secured = sets.get("amData").is_some_and(secured);
    let sets: SubscriptionDataSets = typed(Value::Object(sets))?;
    Ok(answer(sets, secured))
}

/// Whether access and mobility data has information secured for the UE,
/// with a counter: for one use.
fn secured(am: &Value) -> bool {
    !am["sorInfo"].is_null() || !am["upuInfo"].is_null()
}

/// Data for a consumer, that it is not to keep if it is `secured`.
fn answer<T: serde::Serialize>(data: T, secured: bool) -> Response {
    if secured {
        ([(header::CACHE_CONTROL, "no-store")], Json(data)).into_response()
    } else {
        Json(data).into_response()
    }
}

/// What of a UE's data sets is asked for.
#[derive(Debug, Default)]
pub(crate) struct Selection {
    /// The serving PLMN (`PlmnId`).
    pub plmn: Option<Value>,
    /// Session management data of this slice only.
    pub slice: Option<Value>,
    /// Session management data of this DNN only.
    pub dnn: Option<String>,
    /// A `UeContextInSmfDataSubFilter`.
    pub smf_context_filter: Option<Value>,
    /// The features in use, if the consumer names those it supports.
    pub features: Option<Features>,
    /// The shared access and mobility data the consumer says it has.
    pub held: Option<Vec<String>>,
}

/// The data set `name` (a `DataSetName`), with its attribute in
/// `SubscriptionDataSets`; `None` if there is no data, or this UDM does
/// not keep the data set.
pub(crate) async fn data_set(
    udm: &Udm,
    supi: &str,
    selection: &Selection,
    name: &str,
) -> Result<Option<(&'static str, Value)>, SbiError> {
    let plmn = selection.plmn.as_ref();
    let used = selection.features;
    let (attribute, doc) = match name {
        "AM" => {
            let doc = match provisioned(udm, supi, plmn, "am-data", used).await? {
                Some(doc) => {
                    let doc = with_shared_list(udm, doc, selection.held.as_deref(), used).await?;
                    Some(ue_update::am_data(udm, supi, plmn, doc, Purpose::Get).await)
                }
                None => None,
            };
            ("amData", doc)
        }
        "SMF_SEL" => (
            "smfSelData",
            provisioned(udm, supi, plmn, "smf-selection-subscription-data", used).await?,
        ),
        "SM" => {
            let entries = provisioned(udm, supi, plmn, "sm-data", used)
                .await?
                .map(|doc| filter_sm_data(&doc, selection.slice.as_ref(), selection.dnn.as_deref()))
                .filter(|entries| !entries.is_empty());
            ("smData", entries.map(Value::Array))
        }
        "SMS_SUB" => ("smsSubsData", provisioned(udm, supi, plmn, "sms-data", used).await?),
        "SMS_MNG" => ("smsMngData", provisioned(udm, supi, plmn, "sms-mng-data", used).await?),
        // There is no reference to shared data in the data sets.
        "TRACE" => (
            "traceData",
            provisioned(udm, supi, plmn, "trace-data", None)
                .await?
                .map(|mut doc| doc["traceData"].take()),
        ),
        "UEC_AMF" => ("uecAmfData", Some(amf_context(udm, supi).await?)),
        "UEC_SMF" => (
            "uecSmfData",
            Some(smf_context(udm, supi, selection.smf_context_filter.as_ref()).await?),
        ),
        "UEC_SMSF" => (
            "uecSmsfData",
            Some(crate::smsf_registration::smsf_context(udm, supi).await?),
        ),
        _ => return Ok(None),
    };
    Ok(doc.map(|doc| (attribute, doc)))
}

/// `GetNSSAI` (`GET /{supi}/nssai`): the UE's subscribed slices, from its
/// access and mobility data for the serving PLMN.
async fn nssai(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Query(q): Params,
) -> Result<Json<Nssai>, SbiError> {
    let doc = whole(&udm, &supi, plmn_id(&q).as_ref(), "am-data")
        .await?
        .ok_or_else(|| not_found(&supi, "am-data"))?;
    let used = features(&q);
    let mut nssai = nssai_of(doc, used.unwrap_or_default()).ok_or_else(|| not_found(&supi, "subscribed NSSAI"))?;
    if let Some(used) = used {
        nssai["supportedFeatures"] = json!(used);
    }
    typed(nssai).map(Json)
}

/// The NSSAI for a consumer with the features `used`, of access and
/// mobility data combined with shared data (`Nssai` has no references to
/// it).
pub(crate) fn nssai_of(mut am: Value, used: Features) -> Option<Value> {
    withhold("am-data", &mut am, used);
    Some(am["nssai"].take()).filter(|n| !n.is_null())
}

/// `GET /{supi}/am-data` (TS 29.503 §5.2.2.2.4).
async fn am_data(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Query(q): Params,
) -> Result<Response, SbiError> {
    let doc = fetch(&udm, &supi, &q, "am-data").await?;
    let doc = with_shared_list(&udm, doc, held(&q).as_deref(), features(&q)).await?;
    let plmn = plmn_id(&q);
    let doc = ue_update::am_data(&udm, &supi, plmn.as_ref(), doc, Purpose::Get).await;
    let secured = secured(&doc);
    let data: NudmSdmAccessAndMobilitySubscriptionData = typed(doc)?;
    Ok(answer(data, secured))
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

/// `GetTraceConfigData` (`GET /{supi}/trace-data`, TS 29.503 §5.2.2.2.13):
/// what of the UE is to be traced (TS 32.422 signalling-based activation).
/// The same is in its access and mobility, session management and SMS
/// management data.
async fn trace_data(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Query(q): Params,
) -> Result<Json<TraceDataResponse>, SbiError> {
    let doc = fetch(&udm, &supi, &q, "trace-data").await?;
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

/// 404 `USER_NOT_FOUND` unless `supi` has a subscription.
async fn require_user(udm: &Udm, supi: &str) -> Result<(), SbiError> {
    match udm.udr.get(&format!("{supi}/identity-data")).await? {
        Some(_) => Ok(()),
        None => Err(crate::uecm::user_not_found(supi)),
    }
}

/// `GET /{supi}/ue-context-in-amf-data`: the AMF registered for the UE.
async fn ue_context_in_amf_data(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
) -> Result<Json<UeContextInAmfData>, SbiError> {
    require_user(&udm, &supi).await?;
    typed(amf_context(&udm, &supi).await?).map(Json)
}

/// `UeContextInAmfData` from the AMF's registration for 3GPP access, empty
/// if there is none or the AMF has purged the UE's context.
pub(crate) async fn amf_context(udm: &Udm, supi: &str) -> Result<Value, SbiError> {
    let registration = udm
        .udr
        .get(&format!("{supi}/context-data/amf-3gpp-access"))
        .await?
        .filter(|r| r["purgeFlag"] != true);
    let Some(registration) = registration else {
        return Ok(json!({}));
    };
    let mut doc = json!({ "amfInfo": [{
        "amfInstanceId": registration["amfInstanceId"],
        "guami": registration["guami"],
        "accessType": "3GPP_ACCESS",
    }] });
    if !registration["epsInterworkingInfo"].is_null() {
        doc["epsInterworkingInfo"] = registration["epsInterworkingInfo"].clone();
    }
    Ok(doc)
}

/// `GET /{supi}/ue-context-in-smf-data` (TS 29.503 §5.2.2.2.7): the
/// UE's PDU sessions, from the SMF registrations.
async fn ue_context_in_smf_data(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
) -> Result<Json<UeContextInSmfData>, SbiError> {
    require_user(&udm, &supi).await?;
    let doc = smf_context(&udm, &supi, None).await?;
    typed(doc).map(Json)
}

/// `GET /{supi}/ue-context-in-smsf-data`: the SMSF registered for the UE.
async fn ue_context_in_smsf_data(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
) -> Result<Json<UeContextInSmsfData>, SbiError> {
    require_user(&udm, &supi).await?;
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
    let nssai = single_nssai(&q)?;
    let entries = filter_sm_data(&doc, nssai.as_ref(), q.get("dnn").map(String::as_str));
    if entries.is_empty() {
        return Err(not_found(&supi, "session management data"));
    }
    typed(Value::Array(entries)).map(Json)
}

/// The `plmn-id` query parameter (JSON), if given.
fn plmn_id(q: &HashMap<String, String>) -> Option<Value> {
    q.get("plmn-id").and_then(|p| serde_json::from_str(p).ok())
}

/// The `single-nssai` query parameter (JSON), if given.
fn single_nssai(q: &HashMap<String, String>) -> Result<Option<Value>, SbiError> {
    q.get("single-nssai")
        .map(|raw| {
            serde_json::from_str(raw).map_err(|e| {
                SbiError::new(Cause::InvalidQueryParam, format!("single-nssai: {e}"))
                    .with_invalid_param("single-nssai", "not a JSON S-NSSAI")
            })
        })
        .transpose()
}

/// The entries of session management data (`[SessionManagementSubscriptionData]`)
/// for a slice and a DNN, if given: of a DNN, only its configuration. An
/// entry that refers to shared DNN configurations stays, as they may have
/// the DNN.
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
        entries.retain(|e| {
            e["dnnConfigurations"].as_object().is_some_and(|c| !c.is_empty())
                || !e["sharedDnnConfigurationsId"].is_null()
                || !e["additionalSharedDnnConfigurationsIds"].is_null()
        });
    }
    entries
}

/// The serving PLMN (`mccmnc`) of a `PlmnId`, else the SUPI's home PLMN:
/// the UDR keeps provisioned data for any serving PLMN.
pub(crate) fn serving_plmn(plmn: Option<&Value>, supi: &str) -> String {
    plmn.and_then(|p| Some(format!("{}{}", p["mcc"].as_str()?, p["mnc"].as_str()?)))
        .unwrap_or_else(|| supi.trim_start_matches("imsi-").chars().take(5).collect())
}

/// The features in use for a request with these query parameters, if the
/// consumer names those it supports.
pub(crate) fn features(q: &HashMap<String, String>) -> Option<Features> {
    Features::of_query(q, features::sdm::SUPPORTED)
}

/// The shared access and mobility data the consumer has already, if it says
/// so (`shared-data-ids`).
fn held(q: &HashMap<String, String>) -> Option<Vec<String>> {
    q.get("shared-data-ids").map(|ids| shared::id_list(ids))
}

/// Access and mobility data for a consumer that has the shared data `held`:
/// with the other shared data it refers to (`sharedDataList`).
async fn with_shared_list(
    udm: &Udm,
    mut doc: Value,
    held: Option<&[String]>,
    used: Option<Features>,
) -> Result<Value, SbiError> {
    let Some(held) = held else {
        return Ok(doc);
    };
    let missing: Vec<String> = doc["sharedAmDataIds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|id| !held.iter().any(|h| h == id))
        .map(str::to_string)
        .collect();
    let list = shared::read_for(udm, &missing, used.unwrap_or_default()).await?;
    if !list.is_empty() {
        doc["sharedDataList"] = Value::Array(list);
    }
    Ok(doc)
}

/// Read a provisioned data set for the serving PLMN (`plmn-id` query
/// parameter, as JSON) from the UDR, or 404 `DATA_NOT_FOUND`.
async fn fetch(udm: &Udm, supi: &str, q: &HashMap<String, String>, resource: &str) -> Result<Value, SbiError> {
    provisioned(udm, supi, plmn_id(q).as_ref(), resource, features(q))
        .await?
        .ok_or_else(|| not_found(supi, resource))
}

/// A provisioned data set for the serving PLMN as a consumer gets it that
/// supports `features`, if it names any: with those in use in it. `None`
/// if the UDR has none, or nothing for this consumer.
pub(crate) async fn provisioned(
    udm: &Udm,
    supi: &str,
    plmn: Option<&Value>,
    resource: &str,
    features: Option<Features>,
) -> Result<Option<Value>, SbiError> {
    let raw = udm.udr.provisioned(supi, &serving_plmn(plmn, supi), resource).await?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    let mut doc = served(udm, supi, plmn, resource, raw, features.unwrap_or_default())
        .await?
        .0;
    if let Some(features) = features.filter(|_| resource != "trace-data") {
        for object in doc.iter_mut().flat_map(shared::objects_mut) {
            object["supportedFeatures"] = json!(features);
        }
    }
    Ok(doc)
}

/// The UDR's provisioned data `raw` as a consumer with the features `used`
/// gets it: with references to shared data, or combined with it; with the
/// parameters AFs provisioned for the UE; without what is not for it. And the shared data combined with it.
pub(crate) async fn served(
    udm: &Udm,
    supi: &str,
    plmn: Option<&Value>,
    resource: &str,
    raw: Value,
    used: Features,
) -> Result<(Option<Value>, Vec<String>), SbiError> {
    let (mut doc, ids) = if shared::by_reference(used, resource, &raw) {
        (raw, Vec::new())
    } else {
        let resolved = shared::resolve(udm, resource, raw).await?;
        (resolved.doc, resolved.ids)
    };
    if crate::pp::part_of(resource) {
        Provided::read(udm, supi).await?.put_in(resource, &mut doc);
    }
    withhold(resource, &mut doc, used);
    // Only NFs of the home network trace a subscriber (TS 29.503 table
    // 6.1.6.2.4-1).
    let traced = plmn.is_none_or(|p| ue_update::at_home(udm.config.nid.as_deref(), p, supi));
    if resource == "trace-data" {
        let doc = match doc {
            Value::String(id) => Some(json!({ "sharedTraceDataId": id })),
            Value::Null => None,
            data => Some(json!({ "traceData": data })),
        };
        return Ok((doc.filter(|_| traced), ids));
    }
    for object in shared::objects_mut(&mut doc) {
        if let Some(object) = object.as_object_mut() {
            // The UDR's features are not Nudm's.
            object.remove("supportedFeatures");
            if !traced {
                object.remove("traceData");
                object.remove("sharedTraceDataId");
            }
        }
    }
    Ok((Some(doc), ids))
}

/// A provisioned data set for the serving PLMN with all there is in it,
/// combined with shared data, for the UDM itself; `None` if the UDR has
/// none.
pub(crate) async fn whole(
    udm: &Udm,
    supi: &str,
    plmn: Option<&Value>,
    resource: &str,
) -> Result<Option<Value>, SbiError> {
    match udm.udr.provisioned(supi, &serving_plmn(plmn, supi), resource).await? {
        Some(doc) => Ok(Some(shared::resolve(udm, resource, doc).await?.doc)),
        None => Ok(None),
    }
}

pub(crate) fn same_snssai(a: &Value, b: &Value) -> bool {
    let sd = |v: &Value| v["sd"].as_str().map(str::to_ascii_lowercase);
    a["sst"] == b["sst"] && sd(a) == sd(b)
}

pub(crate) fn typed<T: DeserializeOwned>(doc: Value) -> Result<T, SbiError> {
    serde_json::from_value(doc).map_err(|e| {
        tracing::error!(error = %e, "subscription data does not match its model");
        SbiError::new(Cause::SystemFailure, "subscription data is invalid")
    })
}

pub(crate) fn not_found(supi: &str, what: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "DATA_NOT_FOUND".into()),
        format!("no {what} for {supi}"),
    )
}

#[cfg(test)]
mod tests {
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
