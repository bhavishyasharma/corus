//! The `Nnrf_NFManagement` service (TS 29.510 §5.2, §6.1): NF register,
//! update and heartbeat, deregister, and read.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use corus_sbi::server::ClientIdentity;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{Link, LinksValueSchema, NnrfNfManagementNfProfile as NfProfile, PatchItem, Uri, UriList};
use http::{HeaderMap, StatusCode, header};
use uuid::Uuid;

use crate::Nrf;
use crate::registry::{PutOutcome, not_found};

/// API name and version in request paths.
pub const BASE_PATH: &str = "/nnrf-nfm/v1";

/// JSON Patch paths that a heartbeat may touch (TS 29.510 §5.2.2.3.2).
/// A PATCH that only touches these is answered with 204 No Content.
const HEARTBEAT_PATHS: &[&str] = &["/nfStatus", "/load", "/loadTimeStamp"];

pub fn router(nrf: Arc<Nrf>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/nf-instances"), get(list))
        .route(
            &format!("{BASE_PATH}/nf-instances/{{nfInstanceID}}"),
            get(read).put(register).patch(update).delete(deregister),
        )
        .with_state(nrf)
}

/// Whether the client may register, change or deregister the NF `id` (of
/// type `nf_type`, when known): after TLS authenticates it, the NRF decides
/// (TS 33.501 §13.3.1.3). An NF manages only itself: the NF Instance ID and
/// an NF type its certificate names (TS 33.310 §6.1.3c.3).
///
/// Not checked: in cleartext, where NDS/IP or physical security
/// authenticates (TS 33.501 §13.1); and an SCP's requests, which may be
/// other NFs' it forwards, authenticated hop by hop (§13.3.1.2).
pub(crate) fn may_manage(client: &ClientIdentity, id: Uuid, nf_type: Option<&str>) -> Result<(), SbiError> {
    let identity = match client {
        ClientIdentity::Cleartext => return Ok(()),
        ClientIdentity::Anonymous => return Err(forbidden("the client has no certificate".to_string())),
        ClientIdentity::Certificate(identity) => identity,
    };
    if identity.is_scp() {
        return Ok(());
    }
    if identity.nf_instance_id != Some(id) {
        return Err(forbidden(format!(
            "the client's certificate names {}, not NF instance {id}",
            identity
                .nf_instance_id
                .map_or("no NF Instance ID".to_string(), |i| format!("NF instance {i}"))
        )));
    }
    if let Some(nf_type) = nf_type
        && !identity.has_type(nf_type)
    {
        return Err(forbidden(format!(
            "the client's certificate names the NF types {:?}, not {nf_type}",
            identity.nf_types
        )));
    }
    Ok(())
}

/// 403: TS 29.500 has no application error for a client its peer's local
/// policy refuses.
pub(crate) fn forbidden(detail: String) -> SbiError {
    SbiError::without_cause(StatusCode::FORBIDDEN, detail)
}

/// `PUT /nf-instances/{nfInstanceID}`: register an NF, or replace its profile.
async fn register(
    State(nrf): State<Arc<Nrf>>,
    client: ClientIdentity,
    Path(id): Path<String>,
    headers: HeaderMap,
    uri: http::Uri,
    Json(profile): Json<NfProfile>,
) -> Result<Response, SbiError> {
    let id = parse_id(&id)?;
    if profile.nf_instance_id.0 != id {
        return Err(SbiError::new(
            Cause::MandatoryIeIncorrect,
            "nfInstanceId does not match the nfInstanceID in the URI",
        )
        .with_invalid_param("/nfInstanceId", "does not match the URI"));
    }
    may_manage(&client, id, Some(&profile.nf_type.to_string()))?;
    let (outcome, stored) = nrf.registry.put(profile, Instant::now());
    tracing::info!(
        nf_instance_id = %id,
        nf_type = %stored.nf_type,
        replaced = outcome == PutOutcome::Replaced,
        "NF registered"
    );
    Ok(match outcome {
        PutOutcome::Created => {
            let location = format!("{}/nf-instances/{id}", nrf.api_root(&headers, &uri));
            (StatusCode::CREATED, [(header::LOCATION, location)], Json(stored)).into_response()
        }
        PutOutcome::Replaced => (StatusCode::OK, Json(stored)).into_response(),
    })
}

/// `PATCH /nf-instances/{nfInstanceID}`: update a profile or send a heartbeat.
async fn update(
    State(nrf): State<Arc<Nrf>>,
    client: ClientIdentity,
    Path(id): Path<String>,
    Json(ops): Json<Vec<PatchItem>>,
) -> Result<Response, SbiError> {
    let id = parse_id(&id)?;
    // The type is the registered one: an update may not change it.
    may_manage(&client, id, None)?;
    let profile = nrf.registry.patch(id, &ops, Instant::now())?;
    let heartbeat = ops.iter().all(|op| HEARTBEAT_PATHS.contains(&op.path.as_str()));
    if heartbeat {
        tracing::debug!(nf_instance_id = %id, "heartbeat");
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        tracing::info!(nf_instance_id = %id, "NF profile updated");
        Ok(Json(profile).into_response())
    }
}

/// `DELETE /nf-instances/{nfInstanceID}`: deregister an NF.
async fn deregister(
    State(nrf): State<Arc<Nrf>>,
    client: ClientIdentity,
    Path(id): Path<String>,
) -> Result<StatusCode, SbiError> {
    let id = parse_id(&id)?;
    may_manage(&client, id, None)?;
    if nrf.registry.remove(id) {
        tracing::info!(nf_instance_id = %id, "NF deregistered");
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(not_found(id))
    }
}

/// `GET /nf-instances/{nfInstanceID}`: read a profile.
async fn read(State(nrf): State<Arc<Nrf>>, Path(id): Path<String>) -> Result<Json<NfProfile>, SbiError> {
    let id = parse_id(&id)?;
    nrf.registry.get(id).map(Json).ok_or_else(|| not_found(id))
}

/// `GET /nf-instances`: list the URIs of registered NF instances, filtered by
/// `nf-type` and limited by `limit` or paged by `page-number` and `page-size`.
async fn list(
    State(nrf): State<Arc<Nrf>>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    uri: http::Uri,
) -> Result<Json<UriList>, SbiError> {
    let limit = positive(&query, "limit")?;
    let page_number = positive(&query, "page-number")?;
    let page_size = positive(&query, "page-size")?;
    if page_number.is_some() != page_size.is_some() {
        return Err(SbiError::new(
            Cause::InvalidQueryParam,
            "page-number and page-size must be given together",
        ));
    }

    let ids = nrf.registry.list(query.get("nf-type").map(String::as_str));
    let total = ids.len();
    let skip = match (page_number, page_size) {
        (Some(number), Some(size)) => (number - 1).saturating_mul(size),
        _ => 0,
    };
    let take = page_size.unwrap_or(usize::MAX).min(limit.unwrap_or(usize::MAX));

    let api_root = nrf.api_root(&headers, &uri);
    let link = |href: String| Link { href: Some(Uri(href)) };
    let items = ids
        .into_iter()
        .skip(skip)
        .take(take)
        .map(|id| link(format!("{api_root}/nf-instances/{id}")))
        .collect();
    let self_href = format!(
        "{api_root}/nf-instances{}",
        uri.query().map(|q| format!("?{q}")).unwrap_or_default()
    );
    Ok(Json(UriList {
        links: HashMap::from([
            ("items".to_string(), LinksValueSchema::Array(items)),
            ("self".to_string(), LinksValueSchema::Link(link(self_href))),
        ]),
        total_item_count: Some(total as i64),
    }))
}

fn parse_id(id: &str) -> Result<Uuid, SbiError> {
    id.parse().map_err(|_| {
        SbiError::new(
            Cause::MandatoryIeIncorrect,
            format!("nfInstanceID {id:?} is not a UUID"),
        )
        .with_invalid_param("nfInstanceID", "not a UUID")
    })
}

/// A query parameter that, if present, must be a positive integer.
fn positive(query: &HashMap<String, String>, name: &str) -> Result<Option<usize>, SbiError> {
    let Some(value) = query.get(name) else {
        return Ok(None);
    };
    match value.parse::<usize>() {
        Ok(n) if n > 0 => Ok(Some(n)),
        _ => Err(
            SbiError::new(Cause::InvalidQueryParam, format!("{name} must be a positive integer"))
                .with_invalid_param(name, "must be a positive integer"),
        ),
    }
}
