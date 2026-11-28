//! The `Nudr_DataRepository` service (TS 29.504, TS 29.505): subscription
//! data the UDM reads, namely authentication data (for 5G-AKA) and the
//! provisioned access and mobility, SMF selection and session management
//! data (for Nudm_SDM).

use axum::Router;
use axum::extract::{Path, State};
use axum::routing::get;
use corus_sbi::{Cause, Json, SbiError, apply_patch};
use corus_sbi_models::{
    AuthEvent, AuthenticationSubscription, PatchItem, SessionManagementSubscriptionData,
    SubscriptionDataAccessAndMobilitySubscriptionData, SubscriptionDataSmfSelectionSubscriptionData,
};
use http::StatusCode;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::store::{Key, SubscriberStore};

/// API name and version in request paths.
pub const BASE_PATH: &str = "/nudr-dr/v2";

const AUTHENTICATION_SUBSCRIPTION: &str = "authentication-subscription";
const AUTHENTICATION_STATUS: &str = "authentication-status";
pub(crate) const AM_DATA: &str = "am-data";
pub(crate) const SMF_SELECTION_DATA: &str = "smf-selection-subscription-data";
pub(crate) const SM_DATA: &str = "sm-data";

pub fn router(store: SubscriberStore) -> Router {
    let auth = format!("{BASE_PATH}/subscription-data/{{ueId}}/authentication-data");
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
        // Provisioned data is kept once per UE, for any serving PLMN.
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
        .with_state(store)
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
async fn read<T: DeserializeOwned>(store: &SubscriberStore, key: &Key) -> Result<T, SbiError> {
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
