//! Access and Mobility Management Function (TS 23.501 §6.2.1).
//!
//! Implemented so far: N2 with NG Setup ([`gnb`]); UE registration with
//! 5G-AKA through the AUSF, NAS security mode control and initial context
//! setup; UE-initiated deregistration ([`ue`]). Session management, paging,
//! service requests, mobility and the AMF's SBI services are still to come.
//!
//! The core works on [`Association`]s: NGAP PDUs in and out over channels.
//! On Linux, [`run`] makes them from SCTP connections ([`sctp`]); tests make
//! them in memory.

pub mod config;
mod gnb;
pub mod ngap;
#[cfg(target_os = "linux")]
pub mod sctp;
pub mod ue;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use corus_nas::types::SNssai;
use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::nrf::NrfClient;
use serde_json::{Value, json};
use tokio::sync::mpsc;

pub use config::Config;
use ue::UeEvent;
use ue::security::Algorithms;

/// An NGAP PDU to send to a gNB, with the SCTP stream to send it on.
#[derive(Debug)]
pub struct N2Out {
    /// 0 for non-UE-associated signalling, another stream for UE-associated
    /// signalling (TS 38.412 §7).
    pub stream: u16,
    pub pdu: Vec<u8>,
}

impl N2Out {
    pub(crate) fn ue(pdu: Vec<u8>) -> Self {
        N2Out { stream: 1, pdu }
    }

    pub(crate) fn non_ue(pdu: &corus_ngap::NGAP_PDU) -> Option<Self> {
        match corus_ngap::encode(pdu) {
            Ok(pdu) => Some(N2Out { stream: 0, pdu }),
            Err(e) => {
                tracing::error!(error = %e, "encoding NGAP failed");
                None
            }
        }
    }
}

/// An N2 association with a gNB: the NGAP PDUs it sends, and a sender for
/// those to it.
#[derive(Debug)]
pub struct Association {
    /// The gNB, for logs.
    pub peer: String,
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub tx: mpsc::Sender<N2Out>,
}

/// The AMF's shared state.
#[derive(Debug)]
pub struct Amf {
    pub config: Config,
    slices: Vec<SNssai>,
    algorithms: Algorithms,
    client: SbiClient,
    nrf: Option<NrfClient>,
    next_amf_ue_ngap_id: AtomicU64,
    ues: Mutex<HashMap<u64, mpsc::Sender<UeEvent>>>,
    tmsis: Mutex<HashSet<u32>>,
}

/// An authentication started at the AUSF (TS 29.509 §5.2.2.2.2).
#[derive(Debug)]
pub(crate) struct AuthContext {
    pub rand: [u8; 16],
    pub autn: [u8; 16],
    pub hxres_star: [u8; 16],
    /// The 5g-aka-confirmation URI.
    pub confirmation: String,
}

impl Amf {
    pub fn new(config: Config) -> anyhow::Result<Arc<Self>> {
        config.validate()?;
        let slices = config
            .slices
            .iter()
            .map(|s| s.s_nssai())
            .collect::<anyhow::Result<_>>()?;
        let algorithms = ue::security::algorithms(&config.security)?;
        let client = SbiClient::new()?;
        let nrf = config.nrf.as_ref().map(|n| NrfClient::new(client.clone(), &n.api_root));
        anyhow::ensure!(
            config.ausf.api_root.is_some() || nrf.is_some(),
            "configure [ausf] api-root or an [nrf] to discover the AUSF through"
        );
        Ok(Arc::new(Amf {
            config,
            slices,
            algorithms,
            client,
            nrf,
            next_amf_ue_ngap_id: AtomicU64::new(1),
            ues: Mutex::default(),
            tmsis: Mutex::default(),
        }))
    }

    /// `5G:mnc<MNC>.mcc<MCC>.3gppnetwork.org` for the GUAMI's PLMN.
    pub fn serving_network_name(&self) -> String {
        corus_crypto::kdf::serving_network_name(&self.config.guami.mcc, &self.config.guami.mnc)
    }

    fn t3550(&self) -> Duration {
        Duration::from_secs(self.config.timers.t3550)
    }

    fn t3560(&self) -> Duration {
        Duration::from_secs(self.config.timers.t3560)
    }

    fn add_ue(&self, events: mpsc::Sender<UeEvent>) -> u64 {
        let id = self.next_amf_ue_ngap_id.fetch_add(1, Ordering::Relaxed);
        self.ues.lock().unwrap_or_else(|e| e.into_inner()).insert(id, events);
        id
    }

    fn ue(&self, id: u64) -> Option<mpsc::Sender<UeEvent>> {
        self.ues.lock().unwrap_or_else(|e| e.into_inner()).get(&id).cloned()
    }

    fn remove_ue(&self, id: u64) {
        self.ues.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    }

    /// The number of UE contexts.
    pub fn ue_count(&self) -> usize {
        self.ues.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// A 5G-TMSI no other UE has.
    fn allocate_tmsi(&self) -> u32 {
        let mut tmsis = self.tmsis.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let mut octets = [0u8; 4];
            getrandom::fill(&mut octets).expect("randomness");
            let tmsi = u32::from_be_bytes(octets);
            // All ones is reserved (TS 23.003 §2.4).
            if tmsi != u32::MAX && tmsis.insert(tmsi) {
                return tmsi;
            }
        }
    }

    fn free_tmsi(&self, tmsi: u32) {
        self.tmsis.lock().unwrap_or_else(|e| e.into_inner()).remove(&tmsi);
    }

    async fn ausf_api_root(&self) -> anyhow::Result<String> {
        if let Some(root) = &self.config.ausf.api_root {
            return Ok(root.trim_end_matches('/').to_string());
        }
        let nrf = self.nrf.as_ref().context("no NRF")?;
        nrf.discover_api_root("AUSF", "AMF", "nausf-auth")
            .await?
            .context("no AUSF found through the NRF")
    }

    /// Start 5G-AKA at the AUSF (TS 29.509 §5.2.2.2.2).
    pub(crate) async fn ausf_authenticate(
        &self,
        suci: &str,
        serving_network_name: &str,
        resynchronization_info: Option<Value>,
    ) -> anyhow::Result<AuthContext> {
        let root = self.ausf_api_root().await?;
        let mut info = json!({ "supiOrSuci": suci, "servingNetworkName": serving_network_name });
        if let Some(resync) = resynchronization_info {
            info["resynchronizationInfo"] = resync;
        }
        let ctx: Value = self
            .client
            .post(&format!("{root}/nausf-auth/v1/ue-authentications"), &info)
            .await
            .map_err(describe)?
            .body
            .context("empty authentication context")?;
        let field = |name: &str| -> anyhow::Result<[u8; 16]> {
            let hex_value = ctx["5gAuthData"][name].as_str().with_context(|| format!("no {name}"))?;
            hex::decode(hex_value)
                .ok()
                .and_then(|v| v.try_into().ok())
                .with_context(|| format!("invalid {name}"))
        };
        Ok(AuthContext {
            rand: field("rand")?,
            autn: field("autn")?,
            hxres_star: field("hxresStar")?,
            confirmation: ctx["_links"]["5g-aka"]["href"]
                .as_str()
                .context("no 5g-aka link")?
                .to_string(),
        })
    }

    /// Confirm 5G-AKA at the AUSF (TS 29.509 §5.2.2.2.2): the SUPI and K_SEAF.
    pub(crate) async fn ausf_confirm(
        &self,
        confirmation: &str,
        res_star: &[u8; 16],
    ) -> anyhow::Result<(String, [u8; 32])> {
        let result: Value = self
            .client
            .put(confirmation, &json!({ "resStar": hex::encode(res_star) }))
            .await
            .map_err(describe)?
            .body
            .context("empty confirmation result")?;
        anyhow::ensure!(
            result["authResult"] == "AUTHENTICATION_SUCCESS",
            "authentication result {}",
            result["authResult"]
        );
        let supi = result["supi"].as_str().context("no SUPI")?.to_string();
        let kseaf = result["kseaf"]
            .as_str()
            .and_then(|k| hex::decode(k).ok())
            .and_then(|k| k.try_into().ok())
            .context("no K_SEAF")?;
        Ok((supi, kseaf))
    }
}

fn describe(e: ClientError) -> anyhow::Error {
    match e {
        ClientError::Problem(p) => anyhow::anyhow!("{} {}", p.status, p.cause().unwrap_or_default()),
        other => anyhow::anyhow!(other),
    }
}

/// Handle associations as they come, until `shutdown` completes.
pub async fn serve<F>(amf: Arc<Amf>, mut associations: mpsc::Receiver<Association>, shutdown: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        tokio::select! {
            association = associations.recv() => match association {
                Some(association) => {
                    tokio::spawn(gnb::run(amf.clone(), association));
                }
                None => break,
            },
            () = &mut shutdown => break,
        }
    }
}

/// Run the AMF: N2 over SCTP on the configured address, until `shutdown`
/// completes. SCTP needs Linux.
pub async fn run<F>(config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let amf = Amf::new(config)?;
    #[cfg(target_os = "linux")]
    {
        let (addr, associations) = sctp::listen(amf.config.n2.bind).await?;
        tracing::info!(%addr, "AMF serving N2");
        serve(amf, associations, shutdown).await;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (amf, shutdown);
        anyhow::bail!("N2 needs SCTP, which corus supports on Linux only")
    }
}
