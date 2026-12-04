//! Binding Support Function (TS 23.501 §6.2.13, TS 29.521).
//!
//! `Nbsf_Management` for PDU sessions: the PCF serving a session registers
//! its binding (the UE's address, SUPI, DNN and S-NSSAI, and the PCF) when
//! the SM policy association is created, and deregisters it when the
//! association ends; AFs, the NEF and other PCFs find the session's PCF by
//! the UE's address.
//!
//! - `POST /pcfBindings`: register (`201`, with the binding's URI). A
//!   binding for the same UE address replaces the older one.
//! - `GET /pcfBindings?ipv4Addr=…`: discover: the newest binding matching
//!   every parameter given, or `204`.
//! - `PATCH /pcfBindings/{id}` (merge patch): update its addresses or PCF.
//! - `DELETE /pcfBindings/{id}`: deregister.
//!
//! Bindings are kept in memory. The BSF registers with the NRF when one is
//! configured.

pub mod bindings;
pub mod config;
pub mod managed;

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{patch, post};
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{NrfClient, Registration, Service, advertised_addr, nf_profile};
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::PcfBinding;
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::Value;
use tokio::net::TcpListener;

pub use bindings::Bindings;
pub use config::Config;

pub const PATH: &str = "/nbsf-management/v1";

/// The services this BSF offers.
pub const SERVICES: &[Service] = &[Service {
    name: "nbsf-management",
    api_version_in_uri: "v1",
    api_full_version: "1.4.0",
}];

/// The BSF's shared state.
#[derive(Debug)]
pub struct Bsf {
    pub config: Config,
    pub nf_instance_id: uuid::Uuid,
    pub bindings: Mutex<Bindings>,
}

impl Bsf {
    pub fn bindings(&self) -> std::sync::MutexGuard<'_, Bindings> {
        self.bindings.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub fn router(bsf: Arc<Bsf>) -> Router {
    Router::new()
        .route(&format!("{PATH}/pcfBindings"), post(create).get(discover))
        .route(
            &format!("{PATH}/pcfBindings/{{bindingId}}"),
            patch(update).delete(delete),
        )
        .with_state(bsf)
}

fn not_found(id: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "RESOURCE_NOT_FOUND".into()),
        format!("no PCF binding {id}"),
    )
}

/// A `PcfBinding` as the spec has it, with a UE address.
fn check(binding: &Value) -> Result<(), SbiError> {
    serde_json::from_value::<PcfBinding>(binding.clone()).map_err(|e| {
        let cause = if e.to_string().starts_with("missing field") {
            Cause::MandatoryIeMissing
        } else {
            Cause::MandatoryIeIncorrect
        };
        SbiError::new(cause, format!("PcfBinding: {e}"))
    })?;
    if !bindings::has_address(binding) {
        return Err(SbiError::new(
            Cause::MandatoryIeMissing,
            "PcfBinding: no ipv4Addr, ipv6Prefix or macAddr48",
        ));
    }
    Ok(())
}

/// `http://<authority>` of a request, for the Location of what it creates.
fn api_root(headers: &HeaderMap, uri: &Uri) -> String {
    let authority = uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default();
    format!("{}://{authority}", corus_sbi::tls::scheme())
}

/// `POST /pcfBindings` (TS 29.521 §5.3.2.3.1): Nbsf_Management_Register.
async fn create(
    State(bsf): State<Arc<Bsf>>,
    headers: HeaderMap,
    uri: Uri,
    Json(binding): Json<Value>,
) -> Result<Response, SbiError> {
    check(&binding)?;
    let id = uuid::Uuid::new_v4().to_string();
    let replaced = bsf.bindings().create(id.clone(), binding.clone());
    tracing::info!(
        binding = %id,
        supi = binding["supi"].as_str().unwrap_or(""),
        ipv4 = binding["ipv4Addr"].as_str().unwrap_or(""),
        dnn = binding["dnn"].as_str().unwrap_or(""),
        pcf = binding["pcfId"].as_str().unwrap_or(""),
        ?replaced,
        "PCF binding registered"
    );
    let location = format!("{}{PATH}/pcfBindings/{id}", api_root(&headers, &uri));
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(binding)).into_response())
}

fn param_error(name: &str, why: &str) -> SbiError {
    SbiError::new(Cause::InvalidQueryParam, format!("{name}: {why}")).with_invalid_param(name, why)
}

/// `GET /pcfBindings` (TS 29.521 §5.3.2.3.2): Nbsf_Management_Discovery.
async fn discover(
    State(bsf): State<Arc<Bsf>>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Response, SbiError> {
    let ipv4_addr = params
        .get("ipv4Addr")
        .map(|a| a.parse().map_err(|_| param_error("ipv4Addr", "not an IPv4 address")))
        .transpose()?;
    let snssai = params
        .get("snssai")
        .map(|s| serde_json::from_str::<Value>(s).map_err(|_| param_error("snssai", "not JSON")))
        .transpose()?;
    let query = bindings::Query {
        ipv4_addr,
        ip_domain: params.get("ipDomain").cloned(),
        ipv6_prefix: params.get("ipv6Prefix").cloned(),
        mac_addr48: params.get("macAddr48").cloned(),
        supi: params.get("supi").cloned(),
        gpsi: params.get("gpsi").cloned(),
        dnn: params.get("dnn").cloned(),
        snssai,
    };
    if !query.identifies() {
        return Err(SbiError::new(
            Cause::MandatoryQueryParamMissing,
            "no ipv4Addr, ipv6Prefix, macAddr48, supi or gpsi",
        ));
    }
    let found = bsf.bindings().find(&query).map(|(_, b)| b.clone());
    Ok(match found {
        Some(binding) => Json(binding).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    })
}

/// `PATCH /pcfBindings/{bindingId}` (TS 29.521 §5.3.3.3.2):
/// Nbsf_Management_Update, a JSON merge patch of a `PcfBindingPatch`.
async fn update(
    State(bsf): State<Arc<Bsf>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(patch): Json<Value>,
) -> Result<Json<Value>, SbiError> {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !content_type.starts_with("application/merge-patch+json") {
        return Err(SbiError::new(
            Cause::Other(StatusCode::UNSUPPORTED_MEDIA_TYPE, "UNSUPPORTED_MEDIA_TYPE".into()),
            format!("expected application/merge-patch+json, got {content_type:?}"),
        ));
    }
    let Some(patch) = patch.as_object() else {
        return Err(SbiError::new(Cause::InvalidMsgFormat, "PcfBindingPatch: not an object"));
    };
    if let Some(field) = patch.keys().find(|k| !bindings::PATCHABLE.contains(&k.as_str())) {
        return Err(SbiError::new(
            Cause::MandatoryIeIncorrect,
            format!("PcfBindingPatch: {field} cannot be changed"),
        ));
    }
    let mut bindings = bsf.bindings();
    let mut binding = bindings.get(&id).ok_or_else(|| not_found(&id))?.clone();
    bindings::merge(&mut binding, patch);
    check(&binding)?;
    bindings.replace(&id, binding.clone());
    tracing::info!(binding = %id, "PCF binding updated");
    Ok(Json(binding))
}

/// `DELETE /pcfBindings/{bindingId}` (TS 29.521 §5.3.3.3.1):
/// Nbsf_Management_Deregister.
async fn delete(State(bsf): State<Arc<Bsf>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    let removed = bsf.bindings().remove(&id).ok_or_else(|| not_found(&id))?;
    tracing::info!(
        binding = %id,
        supi = removed["supi"].as_str().unwrap_or(""),
        "PCF binding deregistered"
    );
    Ok(StatusCode::NO_CONTENT)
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

/// [`serve`], handing the BSF's state to `started` first.
pub async fn serve_with<F>(
    listener: TcpListener,
    config: Config,
    shutdown: F,
    started: impl FnOnce(Arc<Bsf>),
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let local = listener.local_addr()?;
    let nf_instance_id = config
        .nrf
        .as_ref()
        .and_then(|n| n.nf_instance_id)
        .unwrap_or_else(uuid::Uuid::new_v4);
    let registration = match &config.nrf {
        Some(nrf_config) => {
            let nrf = NrfClient::new(SbiClient::new()?, &nrf_config.api_root);
            let profile = nf_profile(nf_instance_id, "BSF", advertised_addr(nrf_config, local), SERVICES);
            Some(Registration::start(nrf, profile))
        }
        None => None,
    };
    let bsf = Arc::new(Bsf {
        config,
        nf_instance_id,
        bindings: Mutex::default(),
    });
    started(bsf.clone());
    tracing::info!(addr = %local, %nf_instance_id, "BSF serving SBI");
    let result = corus_sbi::server::serve(listener, router(bsf), shutdown).await;
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving SBI")
}
