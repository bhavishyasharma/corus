//! The AMF's UE contexts in the UDSF (Nudsf_DataRepository, TS 29.598):
//! where they are, saving and finding them, and restoring a UE the AMF has
//! no task for ([`crate::ue::context`]).

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use corus_sbi::multipart;
use http::{Method, StatusCode, header};
use serde_json::json;
use tokio::sync::mpsc;

use crate::Amf;
use crate::ue::context::{Kept, STORAGE};
use crate::ue::{Ue, UeEvent};

/// How long a failed UDSF discovery is remembered before trying again.
const RETRY_DISCOVERY: Duration = Duration::from_secs(10);

/// A query parameter's value, percent-encoded (RFC 3986 §2.1).
fn percent(v: &str) -> String {
    v.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Where a UE is.
pub(crate) enum Located {
    /// Its task in this worker.
    Here(mpsc::Sender<UeEvent>),
    /// Another worker serves it: that worker's slot.
    Elsewhere(u16),
    Nowhere,
}

impl Located {
    pub(crate) fn here(self) -> Option<mpsc::Sender<UeEvent>> {
        match self {
            Located::Here(ue) => Some(ue),
            _ => None,
        }
    }
}

/// What an SBI request about a UE goes to.
pub(crate) enum ForSbi {
    Ue(mpsc::Sender<UeEvent>),
    /// Another worker serves the UE.
    Redirect(axum::response::Response),
}

/// The UDSF's apiRoot as last found.
#[derive(Debug, Default)]
pub(crate) struct UdsfRoot(std::sync::Mutex<Option<(Option<String>, Instant)>>);

impl Amf {
    /// Whether UE contexts are kept in a UDSF: one is configured, or there
    /// is an NRF to discover one through.
    pub(crate) fn keeps_ue_contexts(&self) -> bool {
        self.config.udsf.api_root.is_some() || self.nrf.is_some()
    }

    /// The mobile reachable timer (TS 24.501 §5.3.7).
    pub(crate) fn mobile_reachable(&self) -> Duration {
        crate::ue::context::mobile_reachable(self.config.timers.t3512)
    }

    /// The AMF Set's realm: every AMF of the set finds its UEs there.
    fn realm(&self) -> String {
        format!(
            "amf-set-{:02x}-{:03x}",
            self.config.guami.region_id, self.config.guami.set_id
        )
    }

    async fn udsf_api_root(&self) -> Option<String> {
        if let Some(root) = &self.config.udsf.api_root {
            return Some(root.trim_end_matches('/').to_string());
        }
        let nrf = self.nrf.as_ref()?;
        if let Some((root, at)) = self.udsf_root.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
            && (root.is_some() || at.elapsed() < RETRY_DISCOVERY)
        {
            return root;
        }
        let root = match nrf.discover_api_root("UDSF", "AMF", "nudsf-dr").await {
            Ok(root) => root.map(|r| r.trim_end_matches('/').to_string()),
            Err(e) => {
                tracing::warn!(error = %e, "UDSF discovery failed");
                None
            }
        };
        if root.is_none() {
            tracing::warn!("no UDSF: UE contexts are kept by this worker only");
        }
        *self.udsf_root.0.lock().unwrap_or_else(|e| e.into_inner()) = Some((root.clone(), Instant::now()));
        root
    }

    async fn records(&self) -> Option<String> {
        Some(format!(
            "{}/nudsf-dr/v1/{}/{STORAGE}/records",
            self.udsf_api_root().await?,
            self.realm()
        ))
    }

    /// Create or replace the UE's Record.
    pub(crate) async fn put_ue_context(&self, supi: &str, kept: &Kept) -> anyhow::Result<()> {
        let Some(records) = self.records().await else {
            return Ok(());
        };
        let (content_type, body) = multipart::encode_mixed(&kept.parts());
        let (status, _, body) = self
            .client
            .send_bytes(
                Method::PUT,
                &format!("{records}/{supi}"),
                Some((&content_type, body)),
                &[],
            )
            .await?;
        anyhow::ensure!(status.is_success(), "{status}: {}", String::from_utf8_lossy(&body));
        Ok(())
    }

    pub(crate) async fn delete_ue_context(&self, supi: &str) -> anyhow::Result<()> {
        let Some(records) = self.records().await else {
            return Ok(());
        };
        let (status, _, _) = self
            .client
            .send_bytes(Method::DELETE, &format!("{records}/{supi}"), None, &[])
            .await?;
        anyhow::ensure!(status.is_success() || status == StatusCode::NOT_FOUND, "{status}");
        Ok(())
    }

    /// The UE's Record, if it has one.
    async fn get_ue_context(&self, supi: &str) -> anyhow::Result<Option<Kept>> {
        let Some(records) = self.records().await else {
            return Ok(None);
        };
        let (status, headers, body) = self
            .client
            .send_bytes(Method::GET, &format!("{records}/{supi}"), None, &[])
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        anyhow::ensure!(status.is_success(), "{status}");
        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let parts = multipart::decode_mixed(content_type, &body).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        Kept::from_parts(&parts, "")
            .map(Some)
            .context("a UE context Record without its Blocks")
    }

    /// The Record of the UE with this 5G-TMSI, if there is one.
    async fn find_ue_context(&self, tmsi: u32) -> anyhow::Result<Option<Kept>> {
        let Some(records) = self.records().await else {
            return Ok(None);
        };
        let filter = json!({ "op": "EQ", "tag": "tmsi", "value": format!("{tmsi:08x}") }).to_string();
        let url = format!(
            "{records}?filter={}&retrieve-records=META_AND_BLOCKS&limit-range=1",
            percent(&filter)
        );
        let (status, headers, body) = self.client.send_bytes(Method::GET, &url, None, &[]).await?;
        if status == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        anyhow::ensure!(status.is_success(), "{status}");
        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let parts = multipart::decode_mixed(content_type, &body).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        // The descriptor, then `{recordId}/meta` and `{recordId}/{blockId}`.
        let Some(id) = parts
            .iter()
            .find_map(|p| p.content_id.strip_suffix("/meta"))
            .map(str::to_string)
        else {
            return Ok(None);
        };
        Ok(Kept::from_parts(&parts, &format!("{id}/")))
    }

    /// Whether a kept UE context has this 5G-TMSI.
    pub(crate) async fn tmsi_kept(&self, tmsi: u32) -> bool {
        match self.find_ue_context(tmsi).await {
            Ok(found) => found.is_some(),
            Err(e) => {
                tracing::warn!(error = %e, "searching the UDSF for a 5G-TMSI failed");
                false
            }
        }
    }

    /// The task of the UE with this SUPI: this worker's, or one restored
    /// from its kept context; or the worker that serves it, if another
    /// (unless `here_only`).
    pub(crate) async fn ue_by_supi_or_kept(self: &Arc<Self>, supi: &str, here_only: bool) -> Located {
        if let Some(ue) = self.ue_by_supi(supi) {
            return Located::Here(ue);
        }
        if !self.keeps_ue_contexts() {
            return Located::Nowhere;
        }
        let _restoring = self.restoring.lock().await;
        if let Some(ue) = self.ue_by_supi(supi) {
            return Located::Here(ue);
        }
        let kept = match self.get_ue_context(supi).await {
            Ok(Some(kept)) => kept,
            Ok(None) => return Located::Nowhere,
            Err(e) => {
                tracing::warn!(%supi, error = %e, "reading the UE context from the UDSF failed");
                return Located::Nowhere;
            }
        };
        self.here_or_elsewhere(&kept, here_only)
    }

    /// The task of the UE with this 5G-TMSI: this worker's, or one restored
    /// from its kept context; or the worker that serves it, if another
    /// (unless `here_only`).
    pub(crate) async fn ue_by_tmsi_or_kept(self: &Arc<Self>, tmsi: u32, here_only: bool) -> Located {
        if let Some(ue) = self.ue_by_tmsi(tmsi) {
            return Located::Here(ue);
        }
        if !self.keeps_ue_contexts() {
            return Located::Nowhere;
        }
        let _restoring = self.restoring.lock().await;
        if let Some(ue) = self.ue_by_tmsi(tmsi) {
            return Located::Here(ue);
        }
        let kept = match self.find_ue_context(tmsi).await {
            Ok(Some(kept)) => kept,
            Ok(None) => return Located::Nowhere,
            Err(e) => {
                tracing::warn!(tmsi = format!("{tmsi:08x}"), error = %e, "searching the UDSF failed");
                return Located::Nowhere;
            }
        };
        if kept.supi().is_some_and(|supi| self.ue_by_supi(supi).is_some()) {
            // Registered afresh with another 5G-GUTI since.
            return Located::Nowhere;
        }
        self.here_or_elsewhere(&kept, here_only)
    }

    /// The worker that serves a kept UE, if another and alive; else the
    /// UE restored here.
    fn here_or_elsewhere(self: &Arc<Self>, kept: &Kept, here_only: bool) -> Located {
        match kept.worker() {
            Some(slot) if !here_only && self.live_elsewhere(slot) => Located::Elsewhere(slot),
            _ => self.restore(kept).map_or(Located::Nowhere, Located::Here),
        }
    }

    /// The UE an SBI request at `uri` is about, by its SUPI: its task, or a
    /// redirect to the worker that serves it.
    pub(crate) async fn ue_for_sbi(self: &Arc<Self>, supi: &str, uri: &http::Uri) -> Option<ForSbi> {
        match self.ue_by_supi_or_kept(supi, false).await {
            Located::Here(ue) => Some(ForSbi::Ue(ue)),
            Located::Nowhere => None,
            Located::Elsewhere(slot) => match self.redirect(slot, uri) {
                Some(redirect) => Some(ForSbi::Redirect(redirect)),
                None => self.ue_by_supi_or_kept(supi, true).await.here().map(ForSbi::Ue),
            },
        }
    }

    /// Start a task for a kept UE context, in CM-IDLE.
    fn restore(self: &Arc<Self>, kept: &Kept) -> Option<mpsc::Sender<UeEvent>> {
        let (tx, rx) = mpsc::channel(16);
        let restored = match Ue::restore(self.clone(), kept, (tx.clone(), rx)) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(supi = ?kept.supi(), error = %e, "a kept UE context could not be restored");
                return None;
            }
        };
        tracing::info!(supi = ?kept.supi(), "UE context restored from the UDSF");
        tokio::spawn(restored.ue.run_restored(restored.connected, restored.reachable_until));
        Some(tx)
    }

    /// A kept UE context expired at the UDSF: nobody restored the UE within
    /// its mobile reachable time. Unless a task has it, the UE is implicitly
    /// deregistered (TS 23.502 §4.2.2.3.3): its sessions, policy
    /// associations and SMS context are released.
    pub(crate) async fn kept_ue_expired(self: &Arc<Self>, kept: Kept) {
        let Some(supi) = kept.supi().map(str::to_string) else {
            return;
        };
        let _restoring = self.restoring.lock().await;
        if self.ue_by_supi(&supi).is_some() {
            tracing::debug!(%supi, "UE context expired at the UDSF, but a task serves it");
            return;
        }
        if kept.worker().is_some_and(|slot| self.live_elsewhere(slot)) {
            // That worker's task has its own mobile reachable timer.
            tracing::debug!(%supi, "UE context expired at the UDSF, but another worker serves it");
            return;
        }
        let (tx, rx) = mpsc::channel(1);
        match Ue::restore(self.clone(), &kept, (tx, rx)) {
            Ok(restored) => {
                tracing::info!(%supi, "kept UE context expired; implicitly deregistered");
                tokio::spawn(restored.ue.expire());
            }
            Err(e) => tracing::warn!(%supi, error = %e, "an expired UE context could not be read"),
        }
    }
}
