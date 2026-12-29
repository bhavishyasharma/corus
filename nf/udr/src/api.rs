//! The `Nudr_DataRepository` service (TS 29.504, TS 29.505): subscription
//! data the UDM reads, namely authentication data (for 5G-AKA) and the
//! provisioned access and mobility, SMF selection and session management
//! data (for Nudm_SDM), with the shared data they refer to; and policy data the PCF reads (TS 29.519), namely
//! the UE's access and mobility and session management policy data.

use axum::Router;
use std::collections::HashMap;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::routing::get;
use corus_sbi::{Cause, Json, SbiError, apply_patch};
use corus_sbi_models::{
    AmPolicyData, AuthEvent, AuthenticationSubscription, EeProfileData, NudmSdmSharedData, PatchItem,
    SessionManagementSubscriptionData, SmPolicyData, Snssai, SubscriptionDataAccessAndMobilitySubscriptionData,
    SubscriptionDataSmfSelectionSubscriptionData, SubscriptionDataSmsManagementSubscriptionData,
    SubscriptionDataSmsSubscriptionData, TraceDataOrSharedTraceDataId, UePolicySet,
};
use http::StatusCode;
use serde::Serialize;
use serde::de::DeserializeOwned;

use corus_subscriber_store::resource::{
    AM_DATA, AUTHENTICATION_STATUS, AUTHENTICATION_SUBSCRIPTION, EE_PROFILE_DATA, POLICY_AM_DATA, POLICY_SM_DATA,
    POLICY_UE_POLICY_SET, SM_DATA, SMF_SELECTION_DATA, SMS_DATA, SMS_MNG_DATA, TRACE_DATA,
};
use corus_subscriber_store::{Key, SubscriberStore};

/// API name and version in request paths.
pub const BASE_PATH: &str = "/nudr-dr/v2";

/// `max_age` is how long a consumer may keep provisioned data
/// ([`corus_sbi::conditional`]).
pub fn router(store: SubscriberStore, max_age: Duration) -> Router {
    let auth = format!("{BASE_PATH}/subscription-data/{{ueId}}/authentication-data");
    // Provisioned data is kept once per UE, for any serving PLMN.
    let provisioned = Router::new()
        .route(
            &format!("{BASE_PATH}/subscription-data/{{ueId}}/{{servingPlmnId}}/provisioned-data/am-data"),
            get(get_am_data),
        )
        .route(
            &format!(
                "{BASE_PATH}/subscription-data/{{ueId}}/{{servingPlmnId}}/provisioned-data/smf-selection-subscription-data"
            ),
            get(get_smf_selection_data),
        )
        .route(
            &format!("{BASE_PATH}/subscription-data/{{ueId}}/{{servingPlmnId}}/provisioned-data/sm-data"),
            get(get_sm_data),
        )
        .route(
            &format!("{BASE_PATH}/subscription-data/{{ueId}}/{{servingPlmnId}}/provisioned-data/sms-data"),
            get(get_sms_data),
        )
        .route(
            &format!("{BASE_PATH}/subscription-data/{{ueId}}/{{servingPlmnId}}/provisioned-data/sms-mng-data"),
            get(get_sms_mng_data),
        )
        .route(
            &format!("{BASE_PATH}/subscription-data/{{ueId}}/{{servingPlmnId}}/provisioned-data/trace-data"),
            get(get_trace_data),
        )
        .route(
            &format!("{BASE_PATH}/subscription-data/{{ueId}}/ee-profile-data"),
            get(get_ee_profile_data),
        )
        .route(
            &format!("{BASE_PATH}/subscription-data/shared-data/{{sharedDataId}}"),
            get(get_individual_shared_data),
        )
        .with_state(store.clone());
    Router::new()
        .route(
            &format!("{auth}/authentication-subscription"),
            get(get_auth_subscription).patch(patch_auth_subscription),
        )
        .route(
            &format!("{auth}/authentication-status"),
            get(get_auth_status).put(put_auth_status).delete(delete_auth_status),
        )
        .route(
            &format!("{auth}/authentication-status/{{servingNetworkName}}"),
            get(get_auth_status_for)
                .put(put_auth_status_for)
                .delete(delete_auth_status_for),
        )
        .route(
            &format!("{BASE_PATH}/subscription-data/shared-data"),
            get(get_shared_data),
        )
        .route(
            &format!("{BASE_PATH}/policy-data/ues/{{ueId}}/am-data"),
            get(get_am_policy_data),
        )
        .route(
            &format!("{BASE_PATH}/policy-data/ues/{{ueId}}/sm-data"),
            get(get_sm_policy_data),
        )
        .route(
            &format!("{BASE_PATH}/policy-data/ues/{{ueId}}/ue-policy-set"),
            get(get_ue_policy_set),
        )
        .with_state(store)
        .merge(corus_sbi::conditional::cacheable(provisioned, max_age))
}

async fn get_am_data(
    State(store): State<SubscriberStore>,
    Path((ue_id, _plmn)): Path<(String, String)>,
) -> Result<Json<SubscriptionDataAccessAndMobilitySubscriptionData>, SbiError> {
    read(&store, &Key::new(ue_id, AM_DATA)).await.map(Json)
}

async fn get_smf_selection_data(
    State(store): State<SubscriberStore>,
    Path((ue_id, _plmn)): Path<(String, String)>,
) -> Result<Json<SubscriptionDataSmfSelectionSubscriptionData>, SbiError> {
    read(&store, &Key::new(ue_id, SMF_SELECTION_DATA)).await.map(Json)
}

/// All of the UE's session management data, one entry per S-NSSAI; the UDM
/// filters it.
async fn get_sm_data(
    State(store): State<SubscriberStore>,
    Path((ue_id, _plmn)): Path<(String, String)>,
) -> Result<Json<Vec<SessionManagementSubscriptionData>>, SbiError> {
    read(&store, &Key::new(ue_id, SM_DATA)).await.map(Json)
}

/// `ReadAccessAndMobilityPolicyData` (TS 29.519 §5.2.4).
async fn get_am_policy_data(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
) -> Result<Json<AmPolicyData>, SbiError> {
    read(&store, &Key::new(ue_id, POLICY_AM_DATA)).await.map(Json)
}

/// `ReadUEPolicySet` (TS 29.519 §5.2.5).
async fn get_ue_policy_set(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
) -> Result<Json<UePolicySet>, SbiError> {
    read(&store, &Key::new(ue_id, POLICY_UE_POLICY_SET)).await.map(Json)
}

/// `ReadSessionManagementPolicyData` (TS 29.519 §5.2.6): the UE's SM policy
/// data, limited to the S-NSSAI and DNN in the `snssai` (JSON) and `dnn`
/// query parameters where they are given.
async fn get_sm_policy_data(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<SmPolicyData>, SbiError> {
    let snssai: Option<Snssai> = query
        .get("snssai")
        .map(|s| serde_json::from_str(s))
        .transpose()
        .map_err(|e| SbiError::new(Cause::InvalidQueryParam, format!("snssai: {e}")))?;
    let mut data: SmPolicyData = read(&store, &Key::new(ue_id, POLICY_SM_DATA)).await?;
    if let Some(wanted) = &snssai {
        let sd = |s: &Snssai| s.sd.as_ref().map(|sd| sd.to_ascii_lowercase());
        data.sm_policy_snssai_data
            .retain(|_, d| d.snssai.sst == wanted.sst && sd(&d.snssai) == sd(wanted));
    }
    if let Some(dnn) = query.get("dnn") {
        for d in data.sm_policy_snssai_data.values_mut() {
            d.sm_policy_dnn_data.retain(|_, v| v.dnn.eq_ignore_ascii_case(dnn));
        }
    }
    Ok(Json(data))
}

async fn get_sms_data(
    State(store): State<SubscriberStore>,
    Path((ue_id, _plmn)): Path<(String, String)>,
) -> Result<Json<SubscriptionDataSmsSubscriptionData>, SbiError> {
    read(&store, &Key::new(ue_id, SMS_DATA)).await.map(Json)
}

/// `QueryTraceData`: the trace data, or the ID of the shared data that has
/// it.
async fn get_trace_data(
    State(store): State<SubscriberStore>,
    Path((ue_id, _plmn)): Path<(String, String)>,
) -> Result<Json<TraceDataOrSharedTraceDataId>, SbiError> {
    read(&store, &Key::new(ue_id, TRACE_DATA)).await.map(Json)
}

/// `QueryEEData`.
async fn get_ee_profile_data(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
) -> Result<Json<EeProfileData>, SbiError> {
    read(&store, &Key::new(ue_id, EE_PROFILE_DATA)).await.map(Json)
}

async fn get_sms_mng_data(
    State(store): State<SubscriberStore>,
    Path((ue_id, _plmn)): Path<(String, String)>,
) -> Result<Json<SubscriptionDataSmsManagementSubscriptionData>, SbiError> {
    read(&store, &Key::new(ue_id, SMS_MNG_DATA)).await.map(Json)
}

/// `GetSharedData` (TS 29.505): those of `shared-data-ids` there are, in
/// that order; 404 if there are none.
async fn get_shared_data(
    State(store): State<SubscriberStore>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Vec<NudmSdmSharedData>>, SbiError> {
    let ids = query.get("shared-data-ids").ok_or_else(|| {
        SbiError::new(Cause::MandatoryQueryParamMissing, "shared-data-ids is missing")
            .with_invalid_param("shared-data-ids", "missing")
    })?;
    let mut found = Vec::new();
    for id in ids.split(',').filter(|id| !id.is_empty()) {
        if let Some(doc) = store.get(&Key::shared_data(id)).await? {
            found.push(from_stored(doc)?);
        }
    }
    if found.is_empty() {
        return Err(SbiError::without_cause(
            StatusCode::NOT_FOUND,
            format!("no shared data {ids}"),
        ));
    }
    Ok(Json(found))
}

async fn get_individual_shared_data(
    State(store): State<SubscriberStore>,
    Path(id): Path<String>,
) -> Result<Json<NudmSdmSharedData>, SbiError> {
    let doc = store
        .get(&Key::shared_data(&id))
        .await?
        .ok_or_else(|| SbiError::without_cause(StatusCode::NOT_FOUND, format!("no shared data {id}")))?;
    from_stored(doc).map(Json)
}

async fn get_auth_subscription(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
) -> Result<Json<AuthenticationSubscription>, SbiError> {
    read(&store, &Key::new(ue_id, AUTHENTICATION_SUBSCRIPTION))
        .await
        .map(Json)
}

/// The UDM updates the stored SQN this way after generating vectors.
async fn patch_auth_subscription(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
    Json(ops): Json<Vec<PatchItem>>,
) -> Result<StatusCode, SbiError> {
    let key = Key::new(ue_id, AUTHENTICATION_SUBSCRIPTION);
    let updated = store
        .update(&key, |current| {
            let current: AuthenticationSubscription = from_stored(current)?;
            to_stored(&apply_patch(&current, &ops)?)
        })
        .await?;
    match updated {
        Some(_) => Ok(StatusCode::NO_CONTENT),
        None => Err(not_found(&key)),
    }
}

async fn get_auth_status(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
) -> Result<Json<AuthEvent>, SbiError> {
    read(&store, &Key::new(ue_id, AUTHENTICATION_STATUS)).await.map(Json)
}

async fn put_auth_status(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
    Json(event): Json<AuthEvent>,
) -> Result<StatusCode, SbiError> {
    write(&store, &Key::new(ue_id, AUTHENTICATION_STATUS), &event).await
}

async fn delete_auth_status(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
) -> Result<StatusCode, SbiError> {
    remove(&store, &Key::new(ue_id, AUTHENTICATION_STATUS)).await
}

async fn get_auth_status_for(
    State(store): State<SubscriberStore>,
    Path((ue_id, serving_network_name)): Path<(String, String)>,
) -> Result<Json<AuthEvent>, SbiError> {
    let key = Key::new(ue_id, AUTHENTICATION_STATUS).with_key(serving_network_name);
    read(&store, &key).await.map(Json)
}

async fn put_auth_status_for(
    State(store): State<SubscriberStore>,
    Path((ue_id, serving_network_name)): Path<(String, String)>,
    Json(event): Json<AuthEvent>,
) -> Result<StatusCode, SbiError> {
    let key = Key::new(ue_id, AUTHENTICATION_STATUS).with_key(serving_network_name);
    write(&store, &key, &event).await
}

async fn delete_auth_status_for(
    State(store): State<SubscriberStore>,
    Path((ue_id, serving_network_name)): Path<(String, String)>,
) -> Result<StatusCode, SbiError> {
    let key = Key::new(ue_id, AUTHENTICATION_STATUS).with_key(serving_network_name);
    remove(&store, &key).await
}

/// Read a resource and check it against its model.
pub(crate) async fn read<T: DeserializeOwned>(store: &SubscriberStore, key: &Key) -> Result<T, SbiError> {
    let doc = store.get(key).await?.ok_or_else(|| not_found(key))?;
    from_stored(doc)
}

/// Create or replace a resource; 204 either way, as TS 29.505 specifies.
async fn write<T: Serialize>(store: &SubscriberStore, key: &Key, value: &T) -> Result<StatusCode, SbiError> {
    store.put(key, to_stored(value)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove(store: &SubscriberStore, key: &Key) -> Result<StatusCode, SbiError> {
    if store.delete(key).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(not_found(key))
    }
}

fn not_found(key: &Key) -> SbiError {
    SbiError::without_cause(StatusCode::NOT_FOUND, format!("no {} for {}", key.resource, key.ue_id))
}

/// A stored document that no longer fits its model is a fault in the store,
/// not in the request.
fn from_stored<T: DeserializeOwned>(doc: serde_json::Value) -> Result<T, SbiError> {
    serde_json::from_value(doc).map_err(|e| {
        tracing::error!(error = %e, "stored subscription data does not match its model");
        SbiError::new(Cause::SystemFailure, "stored subscription data is invalid")
    })
}

fn to_stored<T: Serialize>(value: &T) -> Result<serde_json::Value, SbiError> {
    serde_json::to_value(value)
        .map_err(|e| SbiError::new(Cause::SystemFailure, format!("serializing subscription data: {e}")))
}
