//! The AMF's UE contexts in the UDSF (Nudsf_DataRepository, TS 29.598):
//! where they are, saving and finding them, and restoring a UE the AMF has
//! no task for ([`crate::ue::context`]).

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use chrono::{DateTime, Utc};
use corus_sbi::multipart::{self, Part};
use http::{Method, StatusCode, header};
use serde_json::json;
use tokio::sync::mpsc;

use crate::Amf;
use crate::ue::context::{Kept, STORAGE, stmsi_tag};
use crate::ue::{Deregistration, Ue, UeEvent};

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

/// Where the AMF Set's recovery time is kept: a Record of its own in the
/// set's realm, beside the UE contexts' storage.
const SET_STORAGE: &str = "amf-set";
const SET_RECORD: &str = "set";
const SET_BLOCK: &str = "set";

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

    /// This AMF's AMF Set as an NF Set ID (TS 23.003 §28.12).
    pub(crate) fn nf_set_id(&self) -> String {
        let g = &self.config.guami;
        corus_sbi::sets::amf_set_id(g.region_id, g.set_id, &g.mcc, &g.mnc)
    }

    /// The AMF Set's recovery time (TS 23.527 §6.2.3; ADR 0024): when the
    /// set's UE contexts began, which one AMF restarting does not change.
    /// The first AMF of the set to ask keeps the time it asked in the set's
    /// realm (`If-None-Match: *`); the others read it there. None without
    /// a UDSF.
    pub(crate) async fn set_recovery_time(&self) -> anyhow::Result<Option<DateTime<Utc>>> {
        let Some(root) = self.udsf_api_root().await else {
            return Ok(None);
        };
        let url = format!("{root}/nudsf-dr/v1/{}/{SET_STORAGE}/records/{SET_RECORD}", self.realm());
        let now = Utc::now();
        let block = json!({ "recoveryTime": now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true) });
        let (content_type, body) = multipart::encode_mixed(&[
            Part::new("meta", "application/json", b"{}".to_vec()),
            Part::new(SET_BLOCK, "application/json", serde_json::to_vec(&block)?),
        ]);
        let (status, _, _) = self
            .client
            .send_bytes(
                Method::PUT,
                &url,
                Some((&content_type, body)),
                &[(header::IF_NONE_MATCH, "*".to_string())],
            )
            .await?;
        if status.is_success() {
            return Ok(Some(now));
        }
        anyhow::ensure!(status == StatusCode::PRECONDITION_FAILED, "keeping it: {status}");
        let (status, headers, body) = self.client.send_bytes(Method::GET, &url, None, &[]).await?;
        anyhow::ensure!(status.is_success(), "reading it: {status}");
        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let parts = multipart::decode_mixed(content_type, &body).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let block: serde_json::Value = parts
            .iter()
            .find(|p| p.content_id == SET_BLOCK)
            .and_then(|p| serde_json::from_slice(&p.body).ok())
            .context("the set's Record without its Block")?;
        let at = block["recoveryTime"].as_str().context("no recoveryTime")?;
        Ok(Some(DateTime::parse_from_rfc3339(at)?.to_utc()))
    }

    /// Learn the AMF Set's recovery time, for the NRF profile, retrying
    /// while the UDSF cannot be reached.
    pub(crate) async fn learn_set_recovery_time(&self) {
        if !self.keeps_ue_contexts() {
            return;
        }
        let set = self.nf_set_id();
        loop {
            match self.set_recovery_time().await {
                Ok(Some(at)) => {
                    tracing::info!(%set, recovery_time = %at, "the AMF Set's recovery time");
                    corus_sbi::sets::set_recovery_time(&set, at);
                    return;
                }
                Ok(None) => {}
                Err(e) => tracing::warn!(%set, error = %format_args!("{e:#}"), "the AMF Set's recovery time"),
            }
            tokio::time::sleep(RETRY_DISCOVERY).await;
        }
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
            tracing::warn!("no UDSF: UE contexts are lost when the AMF restarts");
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
        // Its expiry notification to the set (TS 29.500 §6.12.4).
        let (status, _, body) = self
            .bound(&[corus_sbi::binding::CALLBACK])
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

    /// The Record of the UE with this AMF Pointer and 5G-TMSI, if there is
    /// one. For this AMF's own, also a Record that has only the 5G-TMSI's
    /// tag (as saved before the `stmsi` tag was).
    async fn find_ue_context(&self, pointer: u8, tmsi: u32) -> anyhow::Result<Option<Kept>> {
        if let Some(kept) = self.find_tagged("stmsi", &stmsi_tag(pointer, tmsi)).await? {
            return Ok(Some(kept));
        }
        if pointer != self.config.guami.pointer {
            return Ok(None);
        }
        Ok(self
            .find_tagged("tmsi", &format!("{tmsi:08x}"))
            .await?
            .filter(|kept| kept.meta["tags"].get("stmsi").is_none()))
    }

    /// The first Record with `tag` of `value`, if there is one.
    async fn find_tagged(&self, tag: &str, value: &str) -> anyhow::Result<Option<Kept>> {
        let Some(records) = self.records().await else {
            return Ok(None);
        };
        let filter = json!({ "op": "EQ", "tag": tag, "value": value }).to_string();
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

    /// Whether a kept UE context has this 5G-TMSI of this AMF.
    pub(crate) async fn tmsi_kept(&self, tmsi: u32) -> bool {
        match self.find_ue_context(self.config.guami.pointer, tmsi).await {
            Ok(found) => found.is_some(),
            Err(e) => {
                tracing::warn!(error = %e, "searching the UDSF for a 5G-TMSI failed");
                false
            }
        }
    }

    /// The task of the UE with this SUPI: this AMF's, or one restored from
    /// its kept context.
    pub(crate) async fn ue_by_supi_or_kept(self: &Arc<Self>, supi: &str) -> Option<mpsc::Sender<UeEvent>> {
        if let Some(ue) = self.ue_by_supi(supi) {
            return Some(ue);
        }
        if !self.keeps_ue_contexts() {
            return None;
        }
        let _restoring = self.restoring.lock().await;
        if let Some(ue) = self.ue_by_supi(supi) {
            return Some(ue);
        }
        let kept = match self.get_ue_context(supi).await {
            Ok(Some(kept)) => kept,
            Ok(None) => return None,
            Err(e) => {
                tracing::warn!(%supi, error = %e, "reading the UE context from the UDSF failed");
                return None;
            }
        };
        self.restore(&kept)
    }

    /// The task of the UE with this 5G-TMSI: this AMF's, or one restored
    /// from its kept context.
    pub(crate) async fn ue_by_tmsi_or_kept(self: &Arc<Self>, tmsi: u32) -> Option<mpsc::Sender<UeEvent>> {
        if let Some(ue) = self.ue_by_tmsi(tmsi) {
            return Some(ue);
        }
        if !self.keeps_ue_contexts() {
            return None;
        }
        let _restoring = self.restoring.lock().await;
        if let Some(ue) = self.ue_by_tmsi(tmsi) {
            return Some(ue);
        }
        let kept = match self.find_ue_context(self.config.guami.pointer, tmsi).await {
            Ok(Some(kept)) => kept,
            Ok(None) => return None,
            Err(e) => {
                tracing::warn!(tmsi = format!("{tmsi:08x}"), error = %e, "searching the UDSF failed");
                return None;
            }
        };
        if kept.supi().is_some_and(|supi| self.ue_by_supi(supi).is_some()) {
            // Registered afresh with another 5G-GUTI since.
            return None;
        }
        self.restore(&kept)
    }

    /// The task of the UE with a 5G-S-TMSI that another AMF of the set
    /// assigned (TS 23.501 §5.21.2.1): this AMF's, if it took the UE over;
    /// else the UE restored from its kept context, which this AMF takes
    /// over if that AMF saved it last.
    pub(crate) async fn ue_from_set(self: &Arc<Self>, pointer: u8, tmsi: u32) -> Option<mpsc::Sender<UeEvent>> {
        if !self.keeps_ue_contexts() {
            return None;
        }
        let _restoring = self.restoring.lock().await;
        let kept = match self.find_ue_context(pointer, tmsi).await {
            Ok(Some(kept)) => kept,
            Ok(None) => return None,
            Err(e) => {
                tracing::warn!(pointer, tmsi = format!("{tmsi:08x}"), error = %e, "searching the UDSF failed");
                return None;
            }
        };
        if let Some(ue) = kept.supi().and_then(|supi| self.ue_by_supi(supi)) {
            return Some(ue);
        }
        self.restore(&kept)
    }

    /// Whether another AMF of the set saved the UE's context last: it took
    /// the UE over from this one.
    pub(crate) async fn taken_over(&self, supi: &str) -> bool {
        match self.get_ue_context(supi).await {
            Ok(kept) => kept
                .and_then(|k| k.owner())
                .is_some_and(|p| p != self.config.guami.pointer),
            Err(e) => {
                tracing::warn!(%supi, error = %e, "reading the UE context from the UDSF failed");
                false
            }
        }
    }

    /// The task of the UE with this SUPI, for an SBI request about it.
    pub(crate) async fn ue_for_sbi(self: &Arc<Self>, supi: &str) -> Option<mpsc::Sender<UeEvent>> {
        self.ue_by_supi_or_kept(supi).await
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

    /// Another AMF, or the MME, serves the UE now, by the UDM's
    /// notification: its task drops it. Without one, its kept context is
    /// dropped without restoring the UE, which would deactivate sessions
    /// that moved; unless the UE is still in this AMF Set, whose AMF that
    /// serves it has the Record.
    pub(crate) async fn ue_left(self: &Arc<Self>, supi: &str, deregistration: Deregistration) {
        if let Some(ue) = self.ue_by_supi(supi) {
            let _ = ue.send(UeEvent::Deregister(deregistration)).await;
            return;
        }
        if !self.keeps_ue_contexts() || matches!(deregistration, Deregistration::ToAmf { same_set: true, .. }) {
            return;
        }
        let _restoring = self.restoring.lock().await;
        if let Some(ue) = self.ue_by_supi(supi) {
            let _ = ue.send(UeEvent::Deregister(deregistration)).await;
            return;
        }
        let kept = match self.get_ue_context(supi).await {
            Ok(Some(kept)) => kept,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(%supi, error = %e, "reading the UE context from the UDSF failed");
                return;
            }
        };
        let (tx, rx) = mpsc::channel(1);
        match Ue::restore(self.clone(), &kept, (tx, rx)) {
            Ok(restored) => {
                tracing::info!(%supi, ?deregistration, "kept UE context dropped");
                tokio::spawn(restored.ue.drop_kept(deregistration));
            }
            Err(e) => tracing::warn!(%supi, error = %e, "a kept UE context could not be read"),
        }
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
