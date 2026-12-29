//! Parameters that AFs provision for a UE through the UDM (Nudm_PP), as
//! TS 29.505 has them:
//!
//! - `pp-data`: the UE's parameters (`PpData`), changed by a JSON Patch,
//!   which also makes the first of them;
//! - `pp-data-store/{afInstanceId}`: the parameters of one AF
//!   (`PpDataEntry`), of which a UE can have several;
//! - `pp-profile-data`: who may provision what for the UE, which is itself
//!   provisioned by the operator.

use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use corus_sbi::nrf::percent;
use corus_sbi::{Json, SbiError, apply_patch};
use corus_sbi_models::{NudmPpPpData, PatchItem, PpDataEntry, PpProfileData};
use corus_subscriber_store::resource::{PP_DATA, PP_DATA_STORE, PP_PROFILE_DATA};
use corus_subscriber_store::{Key, SubscriberStore};
use http::{HeaderMap, Uri, header};
use serde_json::{Value, json};

use crate::api::BASE_PATH;
use crate::context::{check, not_found, origin};

pub fn router(store: SubscriberStore) -> Router {
    let ue = format!("{BASE_PATH}/subscription-data/{{ueId}}");
    Router::new()
        .route(&format!("{ue}/pp-data"), get(get_data).patch(patch_data))
        .route(&format!("{ue}/pp-profile-data"), get(get_profile))
        .route(&format!("{ue}/pp-data-store"), get(list_entries))
        .route(
            &format!("{ue}/pp-data-store/{{afInstanceId}}"),
            get(get_entry).put(put_entry).delete(delete_entry),
        )
        .with_state(store)
}

async fn found(store: &SubscriberStore, key: &Key, what: &str) -> Result<Json<Value>, SbiError> {
    store
        .get(key)
        .await?
        .map(Json)
        .ok_or_else(|| not_found(what, &key.ue_id))
}

/// `GetppData`.
async fn get_data(State(store): State<SubscriberStore>, Path(ue_id): Path<String>) -> Result<Json<Value>, SbiError> {
    found(&store, &Key::new(ue_id, PP_DATA), "provisioned parameters").await
}

/// `ModifyPpData`. A UE without parameters has empty ones: the API has no
/// other way to make them.
async fn patch_data(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
    Json(ops): Json<Vec<PatchItem>>,
) -> Result<StatusCode, SbiError> {
    let key = Key::new(ue_id, PP_DATA);
    let patched = |current: Value| -> Result<Value, SbiError> {
        let new = apply_patch(&current, &ops)?;
        check::<NudmPpPpData>("PpData", &new)?;
        Ok(new)
    };
    if store.update(&key, &patched).await?.is_none() {
        store.put(&key, patched(json!({}))?).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `QueryPPData`.
async fn get_profile(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
) -> Result<Json<PpProfileData>, SbiError> {
    crate::api::read(&store, &Key::new(ue_id, PP_PROFILE_DATA))
        .await
        .map(Json)
}

/// `Get Multiple PP Data Entries`: of all AFs, an empty list if none.
async fn list_entries(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
) -> Result<Json<Value>, SbiError> {
    let entries: Vec<Value> = store
        .all(&ue_id)
        .await?
        .into_iter()
        .filter(|(key, _)| key.resource == PP_DATA_STORE)
        .map(|(_, entry)| entry)
        .collect();
    Ok(Json(json!({ "ppDataEntryList": entries })))
}

fn entry_key(ue_id: &str, af: &str) -> Key {
    Key::new(ue_id, PP_DATA_STORE).with_key(af)
}

async fn get_entry(
    State(store): State<SubscriberStore>,
    Path((ue_id, af)): Path<(String, String)>,
) -> Result<Json<Value>, SbiError> {
    found(&store, &entry_key(&ue_id, &af), "provisioned parameters of the AF").await
}

async fn put_entry(
    State(store): State<SubscriberStore>,
    Path((ue_id, af)): Path<(String, String)>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<Value>,
) -> Result<Response, SbiError> {
    check::<PpDataEntry>("PpDataEntry", &body)?;
    if store.put(&entry_key(&ue_id, &af), body.clone()).await? {
        let location = format!(
            "{}{BASE_PATH}/subscription-data/{ue_id}/pp-data-store/{}",
            origin(&headers, &uri),
            percent(&af)
        );
        Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
    } else {
        Ok(StatusCode::NO_CONTENT.into_response())
    }
}

async fn delete_entry(
    State(store): State<SubscriberStore>,
    Path((ue_id, af)): Path<(String, String)>,
) -> Result<StatusCode, SbiError> {
    if store.delete(&entry_key(&ue_id, &af)).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(not_found("provisioned parameters of the AF", &ue_id))
    }
}
