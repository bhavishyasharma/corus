//! Groups of UEs (TS 29.505 `group-data`):
//!
//! - `group-identifiers`: the internal group ID of an external one, or the
//!   external of an internal one, with the group's members if asked for;
//! - `{ueGroupId}/ee-profile-data`: which events of a group, or of any UE,
//!   may be monitored, and by whom.
//!
//! The event exposure subscriptions of a group are with those of the UEs
//! ([`crate::context`]). A group's members are the UEs whose access and
//! mobility subscription data has its internal ID
//! ([`corus_subscriber_store::groups`]).

use std::collections::HashMap;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::routing::get;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::EeGroupProfileData;
use corus_subscriber_store::resource::{ANY_UE, EE_PROFILE_DATA, GROUP_PREFIX};
use corus_subscriber_store::{Key, SubscriberStore, groups};
use serde_json::{Value, json};

use crate::api::BASE_PATH;
use crate::context::not_found;

pub fn router(store: SubscriberStore) -> Router {
    let group = format!("{BASE_PATH}/subscription-data/group-data");
    Router::new()
        .route(&format!("{group}/group-identifiers"), get(group_identifiers))
        .route(&format!("{group}/{{ueGroupId}}/ee-profile-data"), get(ee_profile))
        .with_state(store)
}

/// Whether this names a group of UEs, or any UE (`VarUeGroupId`).
pub(crate) fn is_group(id: &str) -> bool {
    id == ANY_UE || id.starts_with(GROUP_PREFIX)
}

/// `GetGroupIdentifiers`: by `ext-group-id` or `int-group-id`, with the
/// members if `ue-id-ind` is set.
async fn group_identifiers(
    State(store): State<SubscriberStore>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>, SbiError> {
    find(&store, &query)
        .await?
        .map(Json)
        .ok_or_else(|| not_found("group identifiers", "that ID"))
}

/// The `GroupIdentifiers` a query asks for.
pub(crate) async fn find(store: &SubscriberStore, query: &HashMap<String, String>) -> Result<Option<Value>, SbiError> {
    let found = match (query.get("ext-group-id"), query.get("int-group-id")) {
        (Some(ext), _) => groups::with_external_id(store, ext).await?,
        (None, Some(int)) => groups::with_internal_id(store, int).await?,
        (None, None) => {
            return Err(SbiError::new(
                Cause::MandatoryQueryParamMissing,
                "ext-group-id or int-group-id is needed",
            )
            .with_invalid_param("ext-group-id", "missing, as is int-group-id"));
        }
    };
    let Some(mut group) = found else {
        return Ok(None);
    };
    if query.get("ue-id-ind").is_some_and(|v| v == "true") {
        let int = group["intGroupId"].as_str().unwrap_or_default();
        let members: Vec<Value> = store
            .group_members(int)
            .await?
            .into_iter()
            .map(|(supi, gpsis)| match gpsis.is_empty() {
                true => json!({ "supi": supi }),
                false => json!({ "supi": supi, "gpsiList": gpsis }),
            })
            .collect();
        if !members.is_empty() {
            group["ueIdList"] = members.into();
        }
    }
    Ok(Some(group))
}

/// `QueryGroupEEData`.
async fn ee_profile(
    State(store): State<SubscriberStore>,
    Path(id): Path<String>,
) -> Result<Json<EeGroupProfileData>, SbiError> {
    if !is_group(&id) {
        return Err(not_found("event exposure profile", &id));
    }
    crate::api::read(&store, &Key::new(id, EE_PROFILE_DATA)).await.map(Json)
}
