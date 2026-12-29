//! SMS Function (TS 23.502 §4.13.3, TS 29.540): SMS over NAS.
//!
//! The AMF activates a UE's SMS context here at registration
//! (`Nsmsf_SMService_Activate`) and hands over the UE's SMS
//! (`UplinkSMS`). The SMSF answers the UE's CP-DATA with CP-ACK and, as
//! the SMS service centre itself, takes its SMS-SUBMIT: to a UE registered
//! for SMS, it delivers an SMS-DELIVER through that UE's AMF (N1N2 message
//! transfer, class SMS); for another number, it keeps the message (up to a
//! limit) and delivers it when that number registers. The sender gets
//! RP-ACK, or RP-ERROR if it may not send. What a UE may send and receive
//! is its SMS management subscription data from the UDM, where the SMSF
//! registers as serving the UE (Nudm_UECM) while SMS is active.

pub mod config;
pub mod managed;
pub mod relay;
pub mod service;

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{NrfClient, Registration, Service, advertised, nf_profile};
use tokio::net::TcpListener;

pub use config::Config;

/// The services this SMSF offers.
pub const SERVICES: &[Service] = &[Service {
    name: "nsmsf-sms",
    api_version_in_uri: "v2",
    api_full_version: "2.4.1",
}];

/// A UE registered for SMS.
#[derive(Debug, Clone)]
pub struct UeContext {
    /// Its MSISDN, digits.
    pub msisdn: Option<String>,
    /// The AMF serving it (its NF instance ID).
    pub amf_id: String,
    /// The AMF's AMF Set, from its binding indication (TS 29.500 §6.12):
    /// where SMS go when that AMF is gone (ADR 0024).
    pub amf_set: Option<String>,
    /// This SMSF's registration for the UE at the UDM, if it has one.
    pub registration: Option<UdmRegistration>,
    /// Whether it may send (MO) and receive (MT) SMS.
    pub mo: bool,
    pub mt: bool,
    /// The next transaction identifier and RP message reference for
    /// messages to it.
    pub next_ti: u8,
    pub next_mr: u8,
    /// Deliveries awaiting the UE's RP-ACK: the sender, by TI.
    pub in_flight: HashMap<u8, String>,
}

/// The SMSF's registration for a UE at the UDM (TS 29.503 §5.3.2.2.5).
#[derive(Debug, Clone)]
pub struct UdmRegistration {
    /// Its entity tag, by which only this registration is removed.
    pub etag: Option<String>,
}

/// A message for a number, as kept: the sender's MSISDN and its
/// SMS-SUBMIT.
#[derive(Debug, Clone)]
pub struct Stored {
    pub to: String,
    pub from: String,
    pub submit: corus_nas::sms::Submit,
}

/// The SMSF's shared state.
#[derive(Debug)]
pub struct Smsf {
    pub config: Config,
    pub nf_instance_id: uuid::Uuid,
    client: SbiClient,
    nrf: Option<NrfClient>,
    ues: Mutex<HashMap<String, UeContext>>,
    stored: Mutex<Vec<Stored>>,
    /// Messages delivered (the receiver's RP-ACK came): sender, receiver.
    delivered: Mutex<Vec<(String, String)>>,
}

impl Smsf {
    fn ues(&self) -> std::sync::MutexGuard<'_, HashMap<String, UeContext>> {
        self.ues.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The number of UEs registered for SMS.
    pub fn ue_count(&self) -> usize {
        self.ues().len()
    }

    /// The number of messages kept for numbers not registered.
    pub fn stored_count(&self) -> usize {
        self.stored.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// The messages delivered so far: (sender, receiver) MSISDNs.
    pub fn delivered(&self) -> Vec<(String, String)> {
        self.delivered.lock().unwrap_or_else(|e| e.into_inner()).clone()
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

/// [`serve`], handing the SMSF's state to `started` first.
pub async fn serve_with<F>(
    listener: TcpListener,
    config: Config,
    shutdown: F,
    started: impl FnOnce(Arc<Smsf>),
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    config.validate()?;
    let local = listener.local_addr()?;
    let client = SbiClient::for_nf("SMSF", config.nrf.as_ref())?;
    let nf_instance_id = config
        .nrf
        .as_ref()
        .and_then(|n| n.nf_instance_id)
        .unwrap_or_else(uuid::Uuid::new_v4);
    let nrf = config.nrf.as_ref().map(|n| NrfClient::new(client.clone(), &n.api_root));
    let registration = config.nrf.as_ref().zip(nrf.clone()).map(|(nrf_config, nrf)| {
        let profile = nf_profile(nf_instance_id, "SMSF", advertised(nrf_config, local), SERVICES);
        Registration::start(nrf, profile)
    });
    let smsf = Arc::new(Smsf {
        config,
        nf_instance_id,
        client,
        nrf,
        ues: Mutex::default(),
        stored: Mutex::default(),
        delivered: Mutex::default(),
    });
    started(smsf.clone());
    tracing::info!(addr = %local, %nf_instance_id, "SMSF serving SBI");
    let result = corus_sbi::server::serve(listener, service::router(smsf), shutdown).await;
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving SBI")
}
