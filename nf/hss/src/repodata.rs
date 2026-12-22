//! Repository data (TS 29.562 `Nhss_imsSDM`): transparent data an IMS AS
//! keeps in the HSS, by service indication, as Sh's repository data was
//! (TS 29.328). The MMTel AS keeps its users' service settings here.
//!
//! - Data is shared by an implicit registration set: stored under the
//!   subscriber, keyed by the IRS's default IMPU and the service
//!   indication.
//! - Sequence numbers run as in Sh: the first version is 0, each update
//!   carries the next, and 65535 is followed by 1. An update with another
//!   is refused 409 `OUT_OF_SYNC`; data larger than [`MAX_SERVICE_DATA`],
//!   413 `TOO_MUCH_DATA`.
//! - Subscribers to the data hear of each change ([`crate::changes`]).

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::RepositoryData;
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::changes::{self, Watched};
use crate::repository::{Identity, Subscriber, resource};
use crate::sdm::{BASE_PATH, subscriber};
use crate::{Hss, user_not_found};

/// The largest service data kept, decoded.
pub const MAX_SERVICE_DATA: usize = 64 * 1024;

pub fn router(hss: Arc<Hss>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/{{imsUeId}}/repository-data"), get(list))
        .route(
            &format!("{BASE_PATH}/{{imsUeId}}/repository-data/{{serviceIndication}}"),
            get(read).put(update).delete(remove),
        )
        .with_state(hss)
}

/// The store key prefix of the IRS `identity` is in: its default IMPU.
fn irs(identity: &Identity, subscriber: &Subscriber) -> Result<String, SbiError> {
    let impu = match identity {
        Identity::Impu(impu) => impu.as_str(),
        Identity::Impi(_) => subscriber.default_impu().ok_or_else(|| user_not_found(identity))?,
    };
    let ids = subscriber
        .service_profile(impu)
        .and_then(|p| p["publicIdentifierList"].as_array())
        .ok_or_else(|| user_not_found(identity))?;
    let default = ids
        .iter()
        .find(|i| i["publicIdentity"]["irsIsDefault"] == true)
        .or(ids.first())
        .and_then(|i| i["publicIdentity"]["imsPublicId"].as_str())
        .unwrap_or(impu);
    Ok(format!("{default}|"))
}

fn data_not_found(si: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "DATA_NOT_FOUND".into()),
        format!("no repository data for {si}"),
    )
}

/// The IRS's repository data, by service indication.
async fn all(hss: &Hss, ims_ue_id: &str) -> Result<(Subscriber, String, HashMap<String, Value>), SbiError> {
    let (identity, subscriber) = subscriber(hss, ims_ue_id).await?;
    let prefix = irs(&identity, &subscriber)?;
    let data = hss
        .repository
        .documents(&subscriber.supi, resource::REPOSITORY_DATA)
        .await?
        .into_iter()
        .filter_map(|(k, v)| Some((k.strip_prefix(&prefix)?.to_owned(), v)))
        .collect();
    Ok((subscriber, prefix, data))
}

/// `GET /{imsUeId}/repository-data/{serviceIndication}`.
async fn read(
    State(hss): State<Arc<Hss>>,
    Path((ims_ue_id, si)): Path<(String, String)>,
) -> Result<Json<Value>, SbiError> {
    let (_, _, mut data) = all(&hss, &ims_ue_id).await?;
    data.remove(&si).map(Json).ok_or_else(|| data_not_found(&si))
}

/// `GET /{imsUeId}/repository-data?service-indications=…`: a
/// `RepositoryDataList` of those there are.
async fn list(
    State(hss): State<Arc<Hss>>,
    Path(ims_ue_id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<Value>, SbiError> {
    let Some(wanted) = params.get("service-indications") else {
        return Err(SbiError::new(
            Cause::MandatoryQueryParamMissing,
            "service-indications is required",
        ));
    };
    let (_, _, data) = all(&hss, &ims_ue_id).await?;
    let map: serde_json::Map<String, Value> = wanted
        .split(',')
        .map(str::trim)
        .filter_map(|si| Some((si.to_owned(), data.get(si)?.clone())))
        .collect();
    if map.is_empty() {
        return Err(data_not_found(wanted));
    }
    Ok(Json(json!({ "repositoryDataMap": map })))
}

/// The sequence number after `n` (as in TS 29.328: 65535 is followed by 1).
fn next(n: u64) -> u64 {
    if n >= 65535 { 1 } else { n + 1 }
}

fn out_of_sync(expected: u64) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::CONFLICT, "OUT_OF_SYNC".into()),
        format!("the next sequence number is {expected}"),
    )
}

/// `PUT /{imsUeId}/repository-data/{serviceIndication}`: 201 when created
/// (sequence number 0), else 200 with the stored data.
async fn update(
    State(hss): State<Arc<Hss>>,
    Path((ims_ue_id, si)): Path<(String, String)>,
    uri: Uri,
    headers: HeaderMap,
    Json(request): Json<RepositoryData>,
) -> Result<Response, SbiError> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&request.service_data)
        .map_err(|_| {
            SbiError::new(Cause::InvalidMsgFormat, "serviceData is not base64")
                .with_invalid_param("/serviceData", "not base64")
        })?;
    if decoded.len() > MAX_SERVICE_DATA {
        return Err(SbiError::new(
            Cause::Other(StatusCode::PAYLOAD_TOO_LARGE, "TOO_MUCH_DATA".into()),
            format!("service data over {MAX_SERVICE_DATA} bytes"),
        ));
    }
    let (subscriber, prefix, data) = all(&hss, &ims_ue_id).await?;
    let _guard = hss.ue_lock(&subscriber.supi).lock().await;
    // Again under the lock: another update may have come first.
    let current = hss
        .repository
        .documents(&subscriber.supi, resource::REPOSITORY_DATA)
        .await?
        .into_iter()
        .find(|(k, _)| k.strip_prefix(&prefix) == Some(si.as_str()))
        .map(|(_, v)| v);
    drop(data);
    let sequence = *request.sequence_number;
    let expected = match &current {
        None => 0,
        Some(c) => next(c["sequenceNumber"].as_u64().unwrap_or(0)),
    };
    if sequence != expected {
        return Err(out_of_sync(expected));
    }
    let document = serde_json::to_value(&request).expect("models serialise");
    let key = format!("{prefix}{si}");
    hss.repository
        .put(
            &subscriber.supi,
            resource::REPOSITORY_DATA,
            &key,
            current.is_some(),
            &document,
        )
        .await?;
    tracing::info!(supi = %subscriber.supi, service_indication = %si, sequence, "repository data updated");
    let op = if current.is_some() { "REPLACE" } else { "ADD" };
    changes::notify(
        &hss,
        &subscriber.supi,
        Watched::RepositoryData(si.clone()),
        json!({ "op": op, "path": "", "newValue": document }),
    );
    if current.is_some() {
        return Ok(Json(document).into_response());
    }
    let location = format!(
        "{}://{}{}",
        corus_sbi::tls::scheme(),
        crate::uecm::authority(&uri, &headers),
        uri.path()
    );
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(document)).into_response())
}

/// `DELETE /{imsUeId}/repository-data/{serviceIndication}`.
async fn remove(
    State(hss): State<Arc<Hss>>,
    Path((ims_ue_id, si)): Path<(String, String)>,
) -> Result<StatusCode, SbiError> {
    let (subscriber, prefix, data) = all(&hss, &ims_ue_id).await?;
    let Some(old) = data.get(&si) else {
        return Err(data_not_found(&si));
    };
    hss.repository
        .delete(&subscriber.supi, resource::REPOSITORY_DATA, &format!("{prefix}{si}"))
        .await?;
    tracing::info!(supi = %subscriber.supi, service_indication = %si, "repository data deleted");
    changes::notify(
        &hss,
        &subscriber.supi,
        Watched::RepositoryData(si),
        json!({ "op": "REMOVE", "path": "", "origValue": old }),
    );
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_numbers_wrap_to_1() {
        assert_eq!(next(0), 1);
        assert_eq!(next(41), 42);
        assert_eq!(next(65535), 1);
    }
}
