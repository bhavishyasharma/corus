//! 5G Equipment Identity Register (TS 23.501 §6.2.12, TS 29.511).
//!
//! `N5g-eir_EquipmentIdentityCheck` (`GET /equipment-status?pei=…`): the
//! status of a UE's equipment, which the AMF asks for at registration
//! (TS 23.502 §4.2.2.2.2): whitelisted (permitted), blacklisted
//! (prohibited) or greylisted (permitted, but tracked). The equipment the
//! EIR knows is in its configuration, by IMEI or by type allocation code;
//! for other equipment it answers 404 (ERROR_EQUIPMENT_UNKNOWN), or a
//! configured status.
//!
//! The EIR registers with the NRF when one is configured.

pub mod config;
pub mod managed;

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;

use anyhow::Context;
use axum::Router;
use axum::extract::{Query, State};
use axum::routing::get;
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{NrfClient, Registration, Service, advertised_addr, nf_profile};
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{EirResponseData, EquipmentStatus};
use http::StatusCode;
use tokio::net::TcpListener;

pub use config::Config;
use config::Status;

pub const PATH: &str = "/n5g-eir-eic/v1";

/// The services this EIR offers.
pub const SERVICES: &[Service] = &[Service {
    name: "n5g-eir-eic",
    api_version_in_uri: "v1",
    api_full_version: "1.4.0",
}];

/// The equipment the EIR knows, for lookups.
#[derive(Debug, Default)]
pub struct Register {
    /// By the IMEI's first 14 digits (TAC and serial number).
    imeis: HashMap<String, Status>,
    /// By type allocation code.
    tacs: HashMap<String, Status>,
    unknown: Option<Status>,
}

/// What a PEI is, for the EIR.
#[derive(Debug, PartialEq, Eq)]
pub enum Pei<'a> {
    /// An IMEI or IMEISV: its 14 digits of TAC and serial number.
    Imei(&'a str),
    /// Another kind (a MAC address, an EUI-64, …): no equipment the EIR
    /// can know.
    Other,
}

impl<'a> Pei<'a> {
    /// A TS 29.571 `Pei`: `imei-` and 15 digits, `imeisv-` and 16, or
    /// another kind. `None` for an IMEI or IMEISV of the wrong form.
    pub fn parse(pei: &'a str) -> Option<Self> {
        let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
        if let Some(imei) = pei.strip_prefix("imei-") {
            return digits(imei, 15).then(|| Pei::Imei(&imei[..14]));
        }
        if let Some(imeisv) = pei.strip_prefix("imeisv-") {
            return digits(imeisv, 16).then(|| Pei::Imei(&imeisv[..14]));
        }
        Some(Pei::Other)
    }
}

impl Register {
    pub fn new(config: &Config) -> Self {
        let mut register = Register {
            unknown: config.unknown.status(),
            ..Default::default()
        };
        for e in &config.equipment {
            if let Some(imei) = &e.imei {
                register.imeis.insert(imei[..14].to_string(), e.status);
            } else if let Some(tac) = &e.tac {
                register.tacs.insert(tac.clone(), e.status);
            }
        }
        register
    }

    /// The status of equipment: its IMEI's entry, else its TAC's, else
    /// the status for unknown equipment, if one is configured.
    pub fn status(&self, pei: &Pei<'_>) -> Option<Status> {
        let known = match pei {
            Pei::Imei(imei) => self.imeis.get(*imei).or_else(|| self.tacs.get(&imei[..8])).copied(),
            Pei::Other => None,
        };
        known.or(self.unknown)
    }
}

/// The EIR's shared state.
#[derive(Debug)]
pub struct Eir {
    pub config: Config,
    pub nf_instance_id: uuid::Uuid,
    pub register: Register,
}

pub fn router(eir: Arc<Eir>) -> Router {
    Router::new()
        .route(&format!("{PATH}/equipment-status"), get(equipment_status))
        .with_state(eir)
}

/// `GET /equipment-status` (TS 29.511 §5.2.2.2.2).
async fn equipment_status(
    State(eir): State<Arc<Eir>>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<EirResponseData>, SbiError> {
    let Some(pei) = query.get("pei") else {
        return Err(SbiError::new(Cause::MandatoryQueryParamMissing, "no pei").with_invalid_param("pei", "missing"));
    };
    let parsed = Pei::parse(pei).ok_or_else(|| {
        SbiError::new(
            Cause::InvalidQueryParam,
            format!("pei {pei:?} is not a valid IMEI or IMEISV"),
        )
        .with_invalid_param("pei", "not a valid IMEI or IMEISV")
    })?;
    let supi = query.get("supi").map(String::as_str).unwrap_or("");
    let Some(status) = eir.register.status(&parsed) else {
        tracing::info!(%pei, supi, "equipment unknown");
        return Err(SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "ERROR_EQUIPMENT_UNKNOWN".into()),
            format!("equipment {pei} is not known"),
        ));
    };
    match status {
        // Greylisted equipment is tracked: every check is logged.
        Status::Greylisted => tracing::warn!(%pei, supi, "greylisted equipment checked"),
        Status::Blacklisted => tracing::warn!(%pei, supi, "blacklisted equipment refused"),
        Status::Whitelisted => tracing::debug!(%pei, supi, "whitelisted equipment"),
    }
    Ok(Json(EirResponseData {
        status: EquipmentStatus::from(status),
    }))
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
            let profile = nf_profile(nf_instance_id, "5G_EIR", advertised_addr(nrf_config, local), SERVICES);
            Some(Registration::start(nrf, profile))
        }
        None => None,
    };
    let register = Register::new(&config);
    tracing::info!(
        addr = %local,
        %nf_instance_id,
        imeis = register.imeis.len(),
        tacs = register.tacs.len(),
        "5G-EIR serving SBI"
    );
    let eir = Arc::new(Eir {
        config,
        nf_instance_id,
        register,
    });
    let result = corus_sbi::server::serve(listener, router(eir), shutdown).await;
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving SBI")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peis() {
        assert_eq!(Pei::parse("imei-356938035643809"), Some(Pei::Imei("35693803564380")));
        assert_eq!(Pei::parse("imeisv-3569380356438091"), Some(Pei::Imei("35693803564380")));
        assert_eq!(Pei::parse("mac-00-11-22-33-44-55"), Some(Pei::Other));
        assert_eq!(Pei::parse("imei-1234"), None);
        assert_eq!(Pei::parse("imeisv-356938035643809"), None);
    }

    #[test]
    fn lookups() {
        let config = Config::from_toml(
            r#"
            [[equipment]]
            imei = "35693803564380"
            status = "blacklisted"
            [[equipment]]
            tac = "35693803"
            status = "greylisted"
            "#,
        )
        .unwrap();
        let r = Register::new(&config);
        assert_eq!(r.status(&Pei::Imei("35693803564380")), Some(Status::Blacklisted));
        assert_eq!(
            r.status(&Pei::Imei("35693803000000")),
            Some(Status::Greylisted),
            "by TAC"
        );
        assert_eq!(r.status(&Pei::Imei("49015420323751")), None);
        assert_eq!(r.status(&Pei::Other), None);
        let config = Config {
            unknown: config::Unknown::Whitelisted,
            ..config
        };
        let r = Register::new(&config);
        assert_eq!(r.status(&Pei::Imei("49015420323751")), Some(Status::Whitelisted));
        assert_eq!(r.status(&Pei::Imei("35693803564380")), Some(Status::Blacklisted));
    }
}
