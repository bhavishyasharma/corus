//! Policy Control Function (TS 23.501 §6.2.4, TS 23.503).
//!
//! Implemented so far: `Npcf_SMPolicyControl` ([`smpolicy`], TS 29.512) for
//! the SMF's PDU sessions, `Npcf_AMPolicyControl` ([`ampolicy`], TS 29.507)
//! for the AMF's UEs, and `Npcf_UEPolicyControl` ([`uepolicy`], TS 29.525):
//! URSP rules sent to the UE through the AMF; and `Npcf_PolicyAuthorization`
//! ([`authorization`], TS 29.514), through which AFs add PCC rules to a
//! session. The PCF authorises the subscribed values the
//! SMF and AMF pass in, within the operator's rules in its configuration
//! ([`policy`]), which can match the subscriber categories in the UE's
//! policy data from the UDR ([`udr`], TS 29.519); and PCC rules, QoS for
//! service data flows (TS 23.503 §6.3). The PCF subscribes to
//! changes of that data, and when a change alters a decision it notifies
//! the SMF or AMF of the new one. The PCF registers with the NRF when one
//! is configured, and discovers the UDR through it.

pub mod ampolicy;
pub mod authorization;
pub mod bsf;
pub mod chf;
pub mod config;
pub mod managed;
pub mod media;
pub mod policy;
pub mod smpolicy;
pub mod udr;
pub mod uepolicy;

use std::future::Future;
use std::sync::Arc;

use anyhow::Context;
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{Endpoint, NrfClient, Registration, Service, advertised, nf_profile};
use corus_sbi::{Cause, SbiError};
use http::{HeaderMap, Uri, header};
use tokio::net::TcpListener;
use uuid::Uuid;

pub use config::Config;

/// The services this PCF offers.
pub const SERVICES: &[Service] = &[
    Service {
        name: "npcf-smpolicycontrol",
        api_version_in_uri: "v1",
        api_full_version: "1.4.2",
    },
    Service {
        name: "npcf-am-policy-control",
        api_version_in_uri: "v1",
        api_full_version: "1.4.2",
    },
    Service {
        name: "npcf-ue-policy-control",
        api_version_in_uri: "v1",
        api_full_version: "1.4.2",
    },
    Service {
        name: "npcf-policyauthorization",
        api_version_in_uri: "v1",
        api_full_version: "1.4.2",
    },
];

/// The PCF's shared state.
#[derive(Debug)]
pub struct Pcf {
    pub config: Config,
    pub nf_instance_id: Uuid,
    pub sm_policies: smpolicy::Associations,
    pub am_policies: ampolicy::Associations,
    pub ue_policies: uepolicy::Associations,
    pub app_sessions: authorization::AppSessions,
    /// Where policy data is read, if anywhere.
    pub udr: Option<udr::UdrClient>,
    /// Sends policy update notifications.
    pub client: SbiClient,
    /// `{scheme}://{host}:{port}` of this PCF, for its notification URIs:
    /// [`Pcf::sbi`]'s.
    pub api_root: String,
    /// Where this PCF serves: its address, and its FQDN if it has one.
    pub sbi: Endpoint,
}

/// Where the UDR notifies the PCF of policy data changes (TS 29.519
/// `PolicyDataChangeNotification`): `{CALLBACK}/am/{id}` for an AM policy
/// association, `{CALLBACK}/sm/{id}` for an SM one.
pub(crate) const CALLBACK: &str = "/npcf-callback/v1/policy-data";

/// `http://<authority>` of a request, for the Location of what it creates.
pub(crate) fn api_root(headers: &HeaderMap, uri: &Uri) -> String {
    let authority = uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default();
    format!("{}://{authority}", corus_sbi::tls::scheme())
}

/// A request body that does not decode: a missing mandatory IE, or one that
/// is wrong.
pub(crate) fn invalid(what: &str, e: &serde_json::Error) -> SbiError {
    let cause = if e.to_string().starts_with("missing field") {
        Cause::MandatoryIeMissing
    } else {
        Cause::MandatoryIeIncorrect
    };
    SbiError::new(cause, format!("{what}: {e}"))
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

/// [`serve`], handing the PCF's state to `started` first.
pub async fn serve_with<F>(
    listener: TcpListener,
    config: Config,
    shutdown: F,
    started: impl FnOnce(Arc<Pcf>),
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    config.validate()?;
    let local = listener.local_addr()?;
    let client = SbiClient::for_nf("PCF", config.nrf.as_ref())?;
    let nf_instance_id = config
        .nrf
        .as_ref()
        .and_then(|n| n.nf_instance_id)
        .unwrap_or_else(Uuid::new_v4);
    let udr = match (&config.udr.api_root, &config.nrf) {
        (Some(root), _) => Some(udr::UdrClient::fixed(client.clone(), root)),
        (None, Some(nrf)) => Some(udr::UdrClient::discovered(
            client.clone(),
            NrfClient::new(client.clone(), &nrf.api_root),
        )),
        (None, None) => {
            tracing::info!("no [udr] api-root or [nrf]: deciding without policy data");
            None
        }
    };
    let registration = config.nrf.as_ref().map(|nrf_config| {
        let nrf = NrfClient::new(client.clone(), &nrf_config.api_root);
        let profile = nf_profile(nf_instance_id, "PCF", advertised(nrf_config, local), SERVICES);
        Registration::start(nrf, profile)
    });

    // By its FQDN over "https" (TS 33.310 §6.1.3c.3 NOTE 2).
    let sbi = config
        .nrf
        .as_ref()
        .map_or_else(|| Endpoint::from(local), |n| advertised(n, local));
    let api_root = sbi.api_root();
    let pcf = Arc::new(Pcf {
        config,
        nf_instance_id,
        sm_policies: Default::default(),
        am_policies: Default::default(),
        ue_policies: Default::default(),
        app_sessions: Default::default(),
        udr,
        client: client.clone(),
        api_root,
        sbi,
    });
    started(pcf.clone());
    tracing::info!(addr = %local, %nf_instance_id, "PCF serving SBI");
    let router = smpolicy::router(pcf.clone())
        .merge(ampolicy::router(pcf.clone()))
        .merge(uepolicy::router(pcf.clone()))
        .merge(authorization::router(pcf));
    let result = corus_sbi::server::serve(listener, router, shutdown).await;
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving SBI")
}
