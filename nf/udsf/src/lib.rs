//! Unstructured Data Storage Function (TS 23.501 §6.2.11, TS 29.598).
//!
//! `Nudsf_DataRepository`: NFs keep their state here as Records, so that
//! any instance can take over a UE or session. A Record lives in a Realm
//! and a Storage (`/{realmId}/{storageId}/records/{recordId}`) and has
//! meta (tags to find it by, a TTL, a callback for its expiry) and Blocks
//! of any media type, carried as `multipart/mixed` (the meta part first).
//!
//! - Records: get, create or replace (PUT), delete; conditional on their
//!   ETag (`If-Match`, `If-None-Match`), and `get-previous`.
//! - Meta: get, and JSON Patch.
//! - Blocks: list, get, create or replace, delete.
//! - Search by tags (`SearchExpression`: AND, OR, NOT of comparisons, or
//!   Record IDs), with counts, references or the Records themselves; and
//!   bulk delete.
//! - A Record whose TTL passes is removed, and its callback, if it has one,
//!   is sent the Record (`recordExpired`).
//!
//! Records are kept in PostgreSQL, which UDSF instances can share, or in
//! memory ([`store`]). The UDSF registers with the NRF when one is
//! configured.

pub mod config;
pub mod managed;
pub mod search;
pub mod store;

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bytes::Bytes;
use chrono::Utc;
use corus_sbi::client::SbiClient;
use corus_sbi::multipart::{self, Part};
use corus_sbi::nrf::{Endpoint, NrfClient, Registration, Service, advertised, nf_profile};
use corus_sbi::{Cause, SbiError};
use corus_sbi_models::{PatchItem, RecordMeta};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;

pub use config::Config;
use search::Expression;
pub use store::Store;
use store::{Block, Conditions, Key, Put, Record};

pub const PATH: &str = "/nudsf-dr/v1";

/// The services this UDSF offers.
pub const SERVICES: &[Service] = &[Service {
    name: "nudsf-dr",
    api_version_in_uri: "v1",
    api_full_version: "1.3.0",
}];

/// The meta part's Content-Id (TS 29.598 §6.1.2.2.2).
const META: &str = "meta";

/// Application errors (TS 29.598 §6.1.7.3).
const RECORD_NOT_FOUND: &str = "RECORD_NOT_FOUND";
const BLOCK_NOT_FOUND: &str = "BLOCK_NOT_FOUND";

/// How often expired Records are swept.
const SWEEP: Duration = Duration::from_millis(500);

/// The UDSF's shared state.
#[derive(Debug)]
pub struct Udsf {
    pub config: Config,
    pub nf_instance_id: uuid::Uuid,
    pub store: Store,
    /// `http://{address}{PATH}` of this UDSF, for Records' URIs.
    pub api_root: String,
    client: SbiClient,
    /// For another NF of a Record's set when its callback's is gone.
    nrf: Option<NrfClient>,
}

pub fn router(udsf: Arc<Udsf>) -> Router {
    let records = "/{realmId}/{storageId}/records";
    Router::new()
        .route(&format!("{PATH}{records}"), get(search).delete(bulk_delete))
        .route(
            &format!("{PATH}{records}/{{recordId}}"),
            get(get_record).put(put_record).delete(delete_record),
        )
        .route(
            &format!("{PATH}{records}/{{recordId}}/meta"),
            get(get_meta).patch(patch_meta),
        )
        .route(&format!("{PATH}{records}/{{recordId}}/blocks"), get(get_blocks))
        .route(
            &format!("{PATH}{records}/{{recordId}}/blocks/{{blockId}}"),
            get(get_block).put(put_block).delete(delete_block),
        )
        .with_state(udsf)
}

fn problem(status: StatusCode, cause: &str, detail: String) -> SbiError {
    SbiError::new(Cause::Other(status, cause.into()), detail)
}

fn record_not_found(id: &str) -> SbiError {
    problem(StatusCode::NOT_FOUND, RECORD_NOT_FOUND, format!("no Record {id}"))
}

fn block_not_found(id: &str, block: &str) -> SbiError {
    problem(
        StatusCode::NOT_FOUND,
        BLOCK_NOT_FOUND,
        format!("no Block {block} in Record {id}"),
    )
}

fn header_str(headers: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn conditions(headers: &HeaderMap) -> Conditions {
    Conditions {
        if_match: header_str(headers, header::IF_MATCH).map(str::to_string),
        if_none_match: header_str(headers, header::IF_NONE_MATCH).map(str::to_string),
    }
}

/// The `multipart/mixed` body of a Record: the meta part, then its Blocks.
fn record_parts(record: &Record) -> Vec<Part> {
    let meta = serde_json::to_vec(&record.meta).expect("RecordMeta serializes");
    std::iter::once(Part::new(META, "application/json", meta))
        .chain(
            record
                .blocks
                .iter()
                .map(|b| Part::new(b.id.clone(), &b.content_type, b.body.clone())),
        )
        .collect()
}

fn validators(record: &Record) -> [(header::HeaderName, String); 2] {
    [
        (header::ETAG, record.etag()),
        (header::LAST_MODIFIED, record.last_modified()),
    ]
}

fn with_headers(mut response: Response, headers: impl IntoIterator<Item = (header::HeaderName, String)>) -> Response {
    for (name, value) in headers {
        if let Ok(v) = HeaderValue::from_str(&value) {
            response.headers_mut().insert(name, v);
        }
    }
    response
}

fn multipart_response(status: StatusCode, parts: &[Part]) -> Response {
    let (content_type, body) = multipart::encode_mixed(parts);
    (status, [(header::CONTENT_TYPE, content_type)], body).into_response()
}

fn record_response(status: StatusCode, record: &Record) -> Response {
    with_headers(multipart_response(status, &record_parts(record)), validators(record))
}

/// A Record from a request body: the meta part, then the Blocks.
fn parse_record(headers: &HeaderMap, body: &[u8]) -> Result<(RecordMeta, Vec<Block>), SbiError> {
    let content_type = header_str(headers, header::CONTENT_TYPE).unwrap_or("");
    let mut parts = multipart::decode_mixed(content_type, body).map_err(|_| {
        problem(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "UNSUPPORTED_MEDIA_TYPE",
            format!("a Record is multipart/mixed, not {content_type:?}"),
        )
    })?;
    if parts.is_empty() {
        return Err(SbiError::new(
            Cause::MandatoryIeMissing,
            "a Record without its meta part",
        ));
    }
    let meta_part = parts.remove(0);
    let meta: RecordMeta = if meta_part.body.iter().all(u8::is_ascii_whitespace) {
        RecordMeta::default()
    } else {
        corus_sbi::parse_json(&meta_part.body)?
    };
    let mut blocks: Vec<Block> = Vec::new();
    for p in parts {
        if p.content_id.is_empty() {
            return Err(SbiError::new(Cause::MandatoryIeMissing, "a Block without a Content-Id"));
        }
        if blocks.iter().any(|b| b.id == p.content_id) {
            return Err(SbiError::new(
                Cause::MandatoryIeIncorrect,
                format!("two Blocks {}", p.content_id),
            ));
        }
        blocks.push(Block {
            id: p.content_id,
            content_type: if p.content_type.is_empty() {
                "application/octet-stream".into()
            } else {
                p.content_type
            },
            body: p.body,
        });
    }
    Ok((meta, blocks))
}

fn flag(query: &HashMap<String, String>, name: &str) -> bool {
    query.get(name).is_some_and(|v| v == "true")
}

// ---- Records -------------------------------------------------------------

/// `GET /records/{recordId}` (TS 29.598 §5.2.2.2.2).
async fn get_record(
    State(udsf): State<Arc<Udsf>>,
    Path((realm, storage, id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<Response, SbiError> {
    let record = udsf
        .store
        .get(&Key::new(&realm, &storage, &id), Utc::now())
        .await?
        .ok_or_else(|| record_not_found(&id))?;
    if let Some(c) = header_str(&headers, header::IF_NONE_MATCH)
        && store::names(c, Some(&record.etag()))
    {
        return Ok(with_headers(
            StatusCode::NOT_MODIFIED.into_response(),
            [(header::ETAG, record.etag())],
        ));
    }
    Ok(record_response(StatusCode::OK, &record))
}

/// `PUT /records/{recordId}` (TS 29.598 §5.2.2.2.3): create (`201`) or
/// replace (`204`, or `200` with the Record before with `get-previous`).
async fn put_record(
    State(udsf): State<Arc<Udsf>>,
    Path((realm, storage, id)): Path<(String, String, String)>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SbiError> {
    let (meta, blocks) = parse_record(&headers, &body)?;
    let key = Key::new(&realm, &storage, &id);
    // Where its expiry notification goes when the NF of its callback is
    // gone (TS 29.500 §6.12.4; ADR 0024).
    let binding = {
        use corus_sbi::binding::{Binding, CALLBACK};
        Binding::for_scope(&Binding::from_headers(&headers), CALLBACK).map(|b| b.to_header())
    };
    let put = udsf
        .store
        .put(&key, meta, binding, blocks, &conditions(&headers), Utc::now())
        .await?;
    Ok(match put {
        Put::Created(record) => {
            tracing::debug!(%realm, %storage, record = %id, version = record.version, "Record created");
            let location = format!("{}/{realm}/{storage}/records/{id}", udsf.api_root);
            with_headers(
                record_response(StatusCode::CREATED, &record),
                [(header::LOCATION, location)],
            )
        }
        Put::Updated { record, previous } => {
            tracing::debug!(%realm, %storage, record = %id, version = record.version, "Record replaced");
            if flag(&query, "get-previous") {
                with_headers(
                    multipart_response(StatusCode::OK, &record_parts(&previous)),
                    validators(&record),
                )
            } else {
                with_headers(StatusCode::NO_CONTENT.into_response(), validators(&record))
            }
        }
    })
}

/// `DELETE /records/{recordId}` (TS 29.598 §5.2.2.2.5): `204`, or `200`
/// with the Record with `get-previous`.
async fn delete_record(
    State(udsf): State<Arc<Udsf>>,
    Path((realm, storage, id)): Path<(String, String, String)>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Result<Response, SbiError> {
    let conditions = Conditions {
        if_none_match: None,
        ..conditions(&headers)
    };
    let record = udsf
        .store
        .delete(&Key::new(&realm, &storage, &id), &conditions, Utc::now())
        .await?
        .ok_or_else(|| record_not_found(&id))?;
    tracing::debug!(%realm, %storage, record = %id, "Record deleted");
    Ok(if flag(&query, "get-previous") {
        record_response(StatusCode::OK, &record)
    } else {
        StatusCode::NO_CONTENT.into_response()
    })
}

// ---- Meta ----------------------------------------------------------------

/// `GET /records/{recordId}/meta` (TS 29.598 §5.2.2.3.2).
async fn get_meta(
    State(udsf): State<Arc<Udsf>>,
    Path((realm, storage, id)): Path<(String, String, String)>,
) -> Result<Response, SbiError> {
    let record = udsf
        .store
        .get(&Key::new(&realm, &storage, &id), Utc::now())
        .await?
        .ok_or_else(|| record_not_found(&id))?;
    Ok(with_headers(
        corus_sbi::Json(record.meta.clone()).into_response(),
        validators(&record),
    ))
}

/// `PATCH /records/{recordId}/meta` (TS 29.598 §5.2.2.3.3): a JSON Patch
/// of the meta.
async fn patch_meta(
    State(udsf): State<Arc<Udsf>>,
    Path((realm, storage, id)): Path<(String, String, String)>,
    headers: HeaderMap,
    corus_sbi::Json(ops): corus_sbi::Json<Vec<PatchItem>>,
) -> Result<Response, SbiError> {
    if let Some(c) = header_str(&headers, header::CONTENT_TYPE)
        && !c.starts_with(corus_sbi::APPLICATION_JSON_PATCH)
    {
        return Err(problem(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "UNSUPPORTED_MEDIA_TYPE",
            format!("expected {}, got {c:?}", corus_sbi::APPLICATION_JSON_PATCH),
        ));
    }
    let record = udsf
        .store
        .patch_meta(&Key::new(&realm, &storage, &id), Utc::now(), |meta| {
            corus_sbi::apply_patch(meta, &ops)
        })
        .await?
        .ok_or_else(|| record_not_found(&id))?;
    Ok(with_headers(
        StatusCode::NO_CONTENT.into_response(),
        validators(&record),
    ))
}

// ---- Blocks --------------------------------------------------------------

/// `GET /records/{recordId}/blocks` (TS 29.598 §5.2.2.4.2): every Block,
/// `multipart/mixed`; `204` if there are none.
async fn get_blocks(
    State(udsf): State<Arc<Udsf>>,
    Path((realm, storage, id)): Path<(String, String, String)>,
) -> Result<Response, SbiError> {
    let record = udsf
        .store
        .get(&Key::new(&realm, &storage, &id), Utc::now())
        .await?
        .ok_or_else(|| record_not_found(&id))?;
    if record.blocks.is_empty() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let parts: Vec<Part> = record
        .blocks
        .iter()
        .map(|b| Part::new(b.id.clone(), &b.content_type, b.body.clone()))
        .collect();
    Ok(with_headers(
        multipart_response(StatusCode::OK, &parts),
        validators(&record),
    ))
}

/// `GET /records/{recordId}/blocks/{blockId}` (TS 29.598 §5.2.2.5.2).
async fn get_block(
    State(udsf): State<Arc<Udsf>>,
    Path((realm, storage, id, block)): Path<(String, String, String, String)>,
) -> Result<Response, SbiError> {
    let record = udsf
        .store
        .get(&Key::new(&realm, &storage, &id), Utc::now())
        .await?
        .ok_or_else(|| record_not_found(&id))?;
    let b = record.block(&block).ok_or_else(|| block_not_found(&id, &block))?;
    let response = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, b.content_type.clone())],
        b.body.clone(),
    )
        .into_response();
    Ok(with_headers(response, validators(&record)))
}

/// `PUT /records/{recordId}/blocks/{blockId}` (TS 29.598 §5.2.2.5.3):
/// create (`201`) or replace (`204`) a Block of a Record.
async fn put_block(
    State(udsf): State<Arc<Udsf>>,
    Path((realm, storage, id, block)): Path<(String, String, String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SbiError> {
    let new = Block {
        id: block.clone(),
        content_type: header_str(&headers, header::CONTENT_TYPE)
            .unwrap_or("application/octet-stream")
            .to_string(),
        body: body.to_vec(),
    };
    let (created, record) = udsf
        .store
        .put_block(&Key::new(&realm, &storage, &id), new, Utc::now())
        .await?
        .ok_or_else(|| record_not_found(&id))?;
    Ok(if created {
        let location = format!("{}/{realm}/{storage}/records/{id}/blocks/{block}", udsf.api_root);
        with_headers(
            StatusCode::CREATED.into_response(),
            validators(&record).into_iter().chain([(header::LOCATION, location)]),
        )
    } else {
        with_headers(StatusCode::NO_CONTENT.into_response(), validators(&record))
    })
}

/// `DELETE /records/{recordId}/blocks/{blockId}` (TS 29.598 §5.2.2.5.4).
async fn delete_block(
    State(udsf): State<Arc<Udsf>>,
    Path((realm, storage, id, block)): Path<(String, String, String, String)>,
) -> Result<Response, SbiError> {
    let removed = udsf
        .store
        .delete_block(&Key::new(&realm, &storage, &id), &block, Utc::now())
        .await?
        .ok_or_else(|| record_not_found(&id))?;
    if !removed {
        return Err(block_not_found(&id, &block));
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---- Search --------------------------------------------------------------

/// The `filter` query parameter, if given.
fn filter(query: &HashMap<String, String>) -> Result<Option<Expression>, SbiError> {
    let Some(f) = query.get("filter") else { return Ok(None) };
    let v: Value = serde_json::from_str(f).map_err(|e| {
        SbiError::new(Cause::InvalidQueryParam, format!("filter: {e}")).with_invalid_param("filter", "not JSON")
    })?;
    Expression::parse(&v)
        .map(Some)
        .map_err(|e| SbiError::new(Cause::InvalidQueryParam, format!("filter: {e}")).with_invalid_param("filter", &e))
}

/// `GET /records` (TS 29.598 §5.2.2.2.6): the Records matching `filter`
/// (all, without one): their count, and their references unless
/// `count-indicator`, up to `limit-range`; with `retrieve-records`, the
/// Records too (`multipart/mixed`: the descriptor, then each Record's meta,
/// `{recordId}/meta`, and Blocks, `{recordId}/{blockId}`). `204` if none
/// match.
async fn search(
    State(udsf): State<Arc<Udsf>>,
    Path((realm, storage)): Path<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response, SbiError> {
    let expression = filter(&query)?;
    let limit = match query.get("limit-range") {
        Some(l) => Some(l.parse::<usize>().map_err(|_| {
            SbiError::new(Cause::InvalidQueryParam, "limit-range is not a number")
                .with_invalid_param("limit-range", "not a number")
        })?),
        None => None,
    };
    let retrieve = match query.get("retrieve-records").map(String::as_str) {
        None => None,
        Some("ONLY_META") => Some(false),
        Some("META_AND_BLOCKS") => Some(true),
        Some(other) => {
            return Err(
                SbiError::new(Cause::InvalidQueryParam, format!("retrieve-records {other:?}"))
                    .with_invalid_param("retrieve-records", "unknown"),
            );
        }
    };
    let matching = udsf
        .store
        .search(&realm, &storage, expression.as_ref(), Utc::now())
        .await?;
    if matching.is_empty() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let mut descriptor = json!({ "count": matching.len() });
    let shown: Vec<&(String, Record)> = matching.iter().take(limit.unwrap_or(usize::MAX)).collect();
    if !flag(&query, "count-indicator") && !shown.is_empty() {
        let references: Vec<String> = shown
            .iter()
            .map(|(id, _)| format!("{realm}/{storage}/records/{id}"))
            .collect();
        descriptor["references"] = json!(references);
    }
    let Some(with_blocks) = retrieve else {
        return Ok(corus_sbi::Json(descriptor).into_response());
    };
    let mut parts = vec![Part::new(
        "descriptor",
        "application/json",
        serde_json::to_vec(&descriptor).expect("serializes"),
    )];
    for (id, record) in shown {
        parts.push(Part::new(
            format!("{id}/{META}"),
            "application/json",
            serde_json::to_vec(&record.meta).expect("RecordMeta serializes"),
        ));
        if with_blocks {
            for b in &record.blocks {
                parts.push(Part::new(format!("{id}/{}", b.id), &b.content_type, b.body.clone()));
            }
        }
    }
    Ok(multipart_response(StatusCode::OK, &parts))
}

/// `DELETE /records?filter=…` (TS 29.598 §5.2.2.2.7): delete the Records
/// matching; `200` with their IDs, `204` if none matched.
async fn bulk_delete(
    State(udsf): State<Arc<Udsf>>,
    Path((realm, storage)): Path<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response, SbiError> {
    let expression = filter(&query)?.ok_or_else(|| {
        SbiError::new(Cause::MandatoryQueryParamMissing, "no filter").with_invalid_param("filter", "missing")
    })?;
    let ids = udsf
        .store
        .delete_matching(&realm, &storage, &expression, Utc::now())
        .await?;
    tracing::debug!(%realm, %storage, deleted = ids.len(), "Records deleted by filter");
    Ok(if ids.is_empty() {
        StatusCode::NO_CONTENT.into_response()
    } else {
        corus_sbi::Json(json!({ "recordIdList": ids })).into_response()
    })
}

// ---- Expiry --------------------------------------------------------------

/// Remove expired Records, and send each with a callback to it
/// (`recordExpired`, TS 29.598 §5.2.2.2.3): the Record, with its URI in
/// Content-Location.
async fn expire(udsf: &Udsf) {
    let expired = match udsf.store.take_expired(Utc::now()).await {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(error = %e, "sweeping expired Records failed");
            return;
        }
    };
    for (key, record) in expired {
        tracing::info!(realm = %key.realm, storage = %key.storage, record = %key.id, "Record expired");
        let Some(callback) = record.meta.callback_reference.as_ref().map(ToString::to_string) else {
            continue;
        };
        let (content_type, body) = multipart::encode_mixed(&record_parts(&record));
        let location = format!("{}/{}/{}/records/{}", udsf.api_root, key.realm, key.storage, key.id);
        let binding = record
            .binding
            .as_deref()
            .and_then(|b| corus_sbi::binding::Binding::parse(b).ok());
        let client = udsf.client.routed(binding.as_ref());
        let send = |uri: String| {
            let (client, content_type, body, location) = (&client, &content_type, body.clone(), location.clone());
            async move {
                client
                    .send_raw(
                        Method::POST,
                        &uri,
                        Some((content_type.as_str(), body)),
                        &[(header::CONTENT_LOCATION, location)],
                    )
                    .await
            }
        };
        // To another NF of the set the Record is bound to, should the
        // callback's be gone (ADR 0024).
        let bound = binding
            .as_ref()
            .and_then(|b| Some((b.nf_instance()?.to_string(), b.nf_set()?)));
        let sent = match (&udsf.nrf, &bound) {
            (Some(nrf), Some((nf, set))) => nrf.send_callback(&callback, Some((nf, set)), "UDSF", send).await,
            _ => send(callback.clone()).await,
        };
        match sent {
            Ok((status, _, _)) if status.is_success() => {}
            Ok((status, _, _)) => tracing::warn!(%callback, %status, "Record expiry notification refused"),
            Err(e) => tracing::warn!(%callback, error = %e, "Record expiry notification failed"),
        }
    }
}

/// Bind the configured address and serve until `shutdown` completes.
pub async fn run<F>(config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(config.sbi.bind)
        .await
        .with_context(|| format!("binding {}", config.sbi.bind))?;
    serve(listener, config, shutdown).await
}

/// Serve on an already bound listener until `shutdown` completes,
/// registering with the NRF (if configured) meanwhile.
pub async fn serve<F>(listener: TcpListener, config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_with(listener, config, shutdown, |_| {}).await
}

/// [`serve`], handing the UDSF's state to `started` first.
pub async fn serve_with<F>(
    listener: TcpListener,
    config: Config,
    shutdown: F,
    started: impl FnOnce(Arc<Udsf>),
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let store = Store::open(&config.store).await.context("opening the Record store")?;
    let local = listener.local_addr()?;
    let nf_instance_id = config
        .nrf
        .as_ref()
        .and_then(|n| n.nf_instance_id)
        .unwrap_or_else(uuid::Uuid::new_v4);
    let client = SbiClient::for_nf("UDSF", config.nrf.as_ref())?;
    let registration = config.nrf.as_ref().map(|nrf_config| {
        let nrf = NrfClient::new(client.clone(), &nrf_config.api_root);
        let profile = nf_profile(nf_instance_id, "UDSF", advertised(nrf_config, local), SERVICES);
        Registration::start(nrf, profile)
    });
    // By its FQDN over "https" (TS 33.310 §6.1.3c.3 NOTE 2).
    let api_root = format!(
        "{}{PATH}",
        config
            .nrf
            .as_ref()
            .map_or_else(|| Endpoint::from(local), |n| advertised(n, local))
            .api_root()
    );
    let kind = match &config.store {
        store::StoreConfig::Memory => "memory",
        store::StoreConfig::Postgres { .. } => "postgres",
    };
    let nrf = config.nrf.as_ref().map(|n| NrfClient::new(client.clone(), &n.api_root));
    let udsf = Arc::new(Udsf {
        config,
        nf_instance_id,
        store,
        api_root,
        client,
        nrf,
    });
    started(udsf.clone());
    let sweeper = {
        let udsf = udsf.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(SWEEP);
            loop {
                tick.tick().await;
                expire(&udsf).await;
            }
        })
    };
    tracing::info!(addr = %local, %nf_instance_id, store = kind, "UDSF serving SBI");
    let result = corus_sbi::server::serve(listener, router(udsf), shutdown).await;
    sweeper.abort();
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving SBI")
}
