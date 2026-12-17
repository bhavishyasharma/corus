//! `Nudr_GroupIDmap` (TS 29.504 §5.6, TS 23.501 §6.2.11): which NF group
//! serves a subscriber, for the NRF's discovery by identity (TS 29.510
//! §5.3.2.2.2). The NRF asks with a SUPI, GPSI, IMPI or IMPU.
//!
//! The subscribers in this UDR are served by one group per NF type, as
//! configured (`group-ids`): the answer is those groups, for a subscriber
//! the store has.
//!
//! Not yet: subscriptions to mapping changes (`/nf-group-ids/subscriptions`).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::Router;
use axum::extract::{Query, State};
use axum::routing::get;
use corus_sbi::{Cause, Json, SbiError};
use corus_subscriber_store::SubscriberStore;
use http::StatusCode;
use serde_json::{Map, Value};

/// API name and version in request paths.
pub const BASE_PATH: &str = "/nudr-group-id-map/v1";

#[derive(Debug)]
struct GroupIdMap {
    store: SubscriberStore,
    /// NF group ID by NF type.
    group_ids: BTreeMap<String, String>,
}

pub fn router(store: SubscriberStore, group_ids: BTreeMap<String, String>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/nf-group-ids"), get(nf_group_ids))
        .with_state(Arc::new(GroupIdMap { store, group_ids }))
}

/// `GET /nf-group-ids?nf-type=…&subscriberId=…` (GetNfGroupIDs): the
/// group of each NF type asked for that has one, as a map by NF type.
async fn nf_group_ids(
    State(map): State<Arc<GroupIdMap>>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>, SbiError> {
    let required = |name: &str| {
        query.get(name).filter(|v| !v.is_empty()).ok_or_else(|| {
            SbiError::new(Cause::MandatoryQueryParamMissing, format!("{name} is required"))
                .with_invalid_param(name, "missing")
        })
    };
    // `style: form, explode: false`: comma-separated.
    let nf_types: Vec<&str> = required("nf-type")?.split(',').map(str::trim).collect();
    let subscriber_id = required("subscriberId")?;

    if subscribers(&map.store, subscriber_id).await?.is_empty() {
        return Err(SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "USER_NOT_FOUND".into()),
            format!("no subscriber {subscriber_id}"),
        ));
    }
    let groups: Map<String, Value> = nf_types
        .iter()
        .filter_map(|t| Some((t.to_string(), Value::String(map.group_ids.get(*t)?.clone()))))
        .collect();
    if groups.is_empty() {
        return Err(SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "DATA_NOT_FOUND".into()),
            format!("no NF group of type {}", nf_types.join(", ")),
        ));
    }
    Ok(Json(Value::Object(groups)))
}

/// The subscribers a `SubscriberId` (TS 29.504) names: `imsi-`, `msisdn-`,
/// `impi-` or `impu-`; without a prefix, an IMPU if it is a `sip:` or
/// `tel:` URI and an IMPI otherwise. Other forms name none here.
async fn subscribers(store: &SubscriberStore, id: &str) -> Result<Vec<String>, SbiError> {
    if id.starts_with("imsi-") {
        let known = !store.all(id).await?.is_empty();
        return Ok(if known { vec![id.to_string()] } else { Vec::new() });
    }
    if id.starts_with("msisdn-") {
        return store.ue_ids_with_gpsi(id).await;
    }
    if let Some(impi) = id.strip_prefix("impi-") {
        return store.ue_ids_with_impi(impi).await;
    }
    if let Some(impu) = id.strip_prefix("impu-") {
        return store.ue_ids_with_impu(impu).await;
    }
    if ["nai-", "extid-", "rid-"].iter().any(|p| id.starts_with(p)) {
        return Ok(Vec::new());
    }
    if id.starts_with("sip:") || id.starts_with("tel:") {
        store.ue_ids_with_impu(id).await
    } else {
        store.ue_ids_with_impi(id).await
    }
}
