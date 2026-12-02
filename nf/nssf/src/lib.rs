//! Network Slice Selection Function (TS 23.501 §6.2.14, TS 29.531).
//!
//! - `Nnssf_NSSelection` (`GET /network-slice-information`): at
//!   registration, the Allowed NSSAI for the UE's requested and subscribed
//!   S-NSSAIs in its tracking area, those rejected (in the PLMN, or in the
//!   TA), and the Configured NSSAI ([`selection`]); for a PDU session,
//!   whether its S-NSSAI is available there.
//! - `Nnssf_NSSAIAvailability` (`PUT`, `DELETE /nssai-availability/{nfId}`):
//!   AMFs report the S-NSSAIs they support in each TA; what a TA offers is
//!   the configured slices narrowed to what its AMFs support.
//!
//! The NSSF registers with the NRF when one is configured.

pub mod config;
pub mod managed;
pub mod selection;

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::routing::{get, put};
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{NrfClient, Registration, Service, advertised_addr, nf_profile};
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::NssaiAvailabilityInfo;
use http::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;

pub use config::Config;
use selection::{Availability, Slice};

pub const SELECTION_PATH: &str = "/nnssf-nsselection/v2";
pub const AVAILABILITY_PATH: &str = "/nnssf-nssaiavailability/v1";

/// The services this NSSF offers.
pub const SERVICES: &[Service] = &[
    Service {
        name: "nnssf-nsselection",
        api_version_in_uri: "v2",
        api_full_version: "2.4.0",
    },
    Service {
        name: "nnssf-nssaiavailability",
        api_version_in_uri: "v1",
        api_full_version: "1.4.1",
    },
];

/// The NSSF's shared state.
#[derive(Debug)]
pub struct Nssf {
    pub config: Config,
    pub nf_instance_id: uuid::Uuid,
    pub availability: Mutex<Availability>,
}

impl Nssf {
    fn availability(&self) -> std::sync::MutexGuard<'_, Availability> {
        self.availability.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The TAC of a `tai` query parameter (JSON), if it is in the PLMN.
    fn tac(&self, query: &HashMap<String, String>) -> Result<Option<u32>, SbiError> {
        let Some(tai) = query.get("tai") else { return Ok(None) };
        let tai: Value = serde_json::from_str(tai).map_err(|e| {
            SbiError::new(Cause::InvalidQueryParam, format!("tai: {e}")).with_invalid_param("tai", "not JSON")
        })?;
        Ok(selection::tac(&tai, &self.config.plmn.mcc, &self.config.plmn.mnc))
    }
}

pub fn router(nssf: Arc<Nssf>) -> Router {
    Router::new()
        .route(
            &format!("{SELECTION_PATH}/network-slice-information"),
            get(network_slice_information),
        )
        .route(
            &format!("{AVAILABILITY_PATH}/nssai-availability/{{nfId}}"),
            put(put_availability).delete(delete_availability),
        )
        .with_state(nssf)
}

fn json_param(query: &HashMap<String, String>, name: &str) -> Result<Option<Value>, SbiError> {
    query
        .get(name)
        .map(|v| serde_json::from_str(v))
        .transpose()
        .map_err(|e| {
            SbiError::new(Cause::InvalidQueryParam, format!("{name}: {e}")).with_invalid_param(name, "not JSON")
        })
}

/// `GET /network-slice-information` (TS 29.531 §5.2.2.2.2).
async fn network_slice_information(
    State(nssf): State<Arc<Nssf>>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>, SbiError> {
    for name in ["nf-type", "nf-id"] {
        if !query.contains_key(name) {
            return Err(SbiError::new(Cause::MandatoryQueryParamMissing, format!("no {name}"))
                .with_invalid_param(name, "missing"));
        }
    }
    let tac = nssf.tac(&query)?;
    if let Some(info) = json_param(&query, "slice-info-request-for-registration")? {
        let mut request = selection::Registration::from_json(&info);
        request.tac = tac;
        let decision = selection::for_registration(&nssf.config, &nssf.availability(), &request);
        tracing::info!(
            nf_id = %query["nf-id"],
            ?tac,
            allowed = ?decision.allowed,
            rejected_in_ta = ?decision.rejected_in_ta,
            rejected_in_plmn = ?decision.rejected_in_plmn,
            "slices selected for a registration"
        );
        return Ok(Json(decision.to_json()));
    }
    if let Some(info) = json_param(&query, "slice-info-request-for-pdu-session")? {
        let slice = Slice::from_json(&info["sNssai"]).ok_or_else(|| {
            SbiError::new(
                Cause::InvalidQueryParam,
                "slice-info-request-for-pdu-session: no valid sNssai",
            )
            .with_invalid_param("slice-info-request-for-pdu-session", "sNssai")
        })?;
        if !nssf.availability().available(&nssf.config, &slice, tac) {
            return Err(SbiError::new(
                Cause::Other(StatusCode::FORBIDDEN, "SNSSAI_NOT_SUPPORTED".into()),
                format!("S-NSSAI {slice:?} is not available here"),
            ));
        }
        // One NRF serves every slice.
        let mut out = json!({});
        if let Some(nrf) = &nssf.config.nrf {
            out["nsiInformation"] =
                json!({ "nrfId": format!("{}/nnrf-nfm/v1/nf-instances", nrf.api_root.trim_end_matches('/')) });
        }
        return Ok(Json(out));
    }
    Err(SbiError::new(
        Cause::InvalidQueryParam,
        "no slice-info-request-for-registration or slice-info-request-for-pdu-session",
    ))
}

/// `PUT /nssai-availability/{nfId}` (TS 29.531 §5.3.2.2.2): the NF's
/// supported S-NSSAIs per TA. The answer is what the NSSF authorises of
/// them: those the PLMN offers there.
async fn put_availability(
    State(nssf): State<Arc<Nssf>>,
    Path(nf_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, SbiError> {
    serde_json::from_value::<NssaiAvailabilityInfo>(body.clone())
        .map_err(|e| SbiError::new(Cause::MandatoryIeIncorrect, format!("NssaiAvailabilityInfo: {e}")))?;
    let (mcc, mnc) = (&nssf.config.plmn.mcc, &nssf.config.plmn.mnc);
    let mut reported = Vec::new();
    let mut authorized = Vec::new();
    for data in body["supportedNssaiAvailabilityData"].as_array().into_iter().flatten() {
        let slices: Vec<Slice> = data["supportedSnssaiList"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Slice::from_json)
            .collect();
        let Some(tac) = selection::tac(&data["tai"], mcc, mnc) else {
            continue;
        };
        let offered: Vec<Value> = slices
            .iter()
            .filter(|s| {
                nssf.config
                    .slices
                    .iter()
                    .any(|c| Slice::new(c.sst, c.sd.as_deref()) == **s && (c.tacs.is_empty() || c.tacs.contains(&tac)))
            })
            .map(Slice::to_json)
            .collect();
        authorized.push(json!({ "tai": data["tai"], "supportedSnssaiList": offered }));
        reported.push((tac, slices));
    }
    tracing::info!(%nf_id, tais = reported.len(), "NSSAI availability reported");
    nssf.availability().reported.insert(nf_id, reported);
    Ok(Json(json!({ "authorizedNssaiAvailabilityData": authorized })))
}

/// `DELETE /nssai-availability/{nfId}` (TS 29.531 §5.3.2.2.4).
async fn delete_availability(State(nssf): State<Arc<Nssf>>, Path(nf_id): Path<String>) -> Result<StatusCode, SbiError> {
    match nssf.availability().reported.remove(&nf_id) {
        Some(_) => Ok(StatusCode::NO_CONTENT),
        None => Err(SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "RESOURCE_NOT_FOUND".into()),
            format!("no NSSAI availability of {nf_id}"),
        )),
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

/// [`serve`], handing the NSSF's state to `started` first.
pub async fn serve_with<F>(
    listener: TcpListener,
    config: Config,
    shutdown: F,
    started: impl FnOnce(Arc<Nssf>),
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    config.validate()?;
    let local = listener.local_addr()?;
    let nf_instance_id = config
        .nrf
        .as_ref()
        .and_then(|n| n.nf_instance_id)
        .unwrap_or_else(uuid::Uuid::new_v4);
    let registration = match &config.nrf {
        Some(nrf_config) => {
            let nrf = NrfClient::new(SbiClient::new()?, &nrf_config.api_root);
            let profile = nf_profile(nf_instance_id, "NSSF", advertised_addr(nrf_config, local), SERVICES);
            Some(Registration::start(nrf, profile))
        }
        None => None,
    };
    let nssf = Arc::new(Nssf {
        config,
        nf_instance_id,
        availability: Mutex::default(),
    });
    started(nssf.clone());
    tracing::info!(addr = %local, %nf_instance_id, "NSSF serving SBI");
    let result = corus_sbi::server::serve(listener, router(nssf), shutdown).await;
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving SBI")
}
