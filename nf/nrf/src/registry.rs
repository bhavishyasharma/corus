//! The NF instances registered in this NRF, held in memory.

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

use corus_sbi::{Cause, SbiError, apply_patch};
use corus_sbi_models::{
    NnrfNfManagementNfProfile as NfProfile, NnrfNfManagementNfStatus as NfStatus,
    NnrfNfManagementNfStatusKnown as NfStatusKnown, PatchItem,
};
use http::StatusCode;
use uuid::Uuid;

use crate::config::NfManagementConfig;

/// Whether a registration created a new NF instance or replaced one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutOutcome {
    Created,
    Replaced,
}

#[derive(Debug)]
struct Entry {
    profile: NfProfile,
    /// When the NF last registered, updated or sent a heartbeat.
    last_seen: Instant,
}

/// A change to the registry: an NF's profile before and after (None: not
/// registered).
#[derive(Debug, Clone)]
pub struct Change {
    pub before: Option<NfProfile>,
    pub after: Option<NfProfile>,
}

#[derive(Debug)]
pub struct Registry {
    config: NfManagementConfig,
    /// Keyed by NF instance ID; ordered so that listings and pages are stable.
    nfs: RwLock<BTreeMap<Uuid, Entry>>,
    /// Where changes go, in the order they are made (sent under the lock).
    changes: std::sync::OnceLock<tokio::sync::mpsc::UnboundedSender<Change>>,
}

impl Registry {
    pub fn new(config: NfManagementConfig) -> Self {
        Registry {
            config,
            nfs: RwLock::new(BTreeMap::new()),
            changes: std::sync::OnceLock::new(),
        }
    }

    /// Changes from now on, in order (NFStatusNotify's source). Only one
    /// receiver: a second call gets None.
    pub fn changes(&self) -> Option<tokio::sync::mpsc::UnboundedReceiver<Change>> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        self.changes.set(tx).ok().map(|()| rx)
    }

    fn changed(&self, before: Option<NfProfile>, after: Option<NfProfile>) {
        if let Some(tx) = self.changes.get() {
            let _ = tx.send(Change { before, after });
        }
    }

    /// Store a profile (TS 29.510 §5.2.2.2), choosing its heartbeat timer.
    /// Returns the profile as stored.
    pub fn put(&self, mut profile: NfProfile, now: Instant) -> (PutOutcome, NfProfile) {
        profile.heart_beat_timer = Some(self.heartbeat_timer(profile.heart_beat_timer));
        let id = profile.nf_instance_id.0;
        let mut nfs = self.write();
        let previous = nfs.insert(
            id,
            Entry {
                profile: profile.clone(),
                last_seen: now,
            },
        );
        self.changed(previous.as_ref().map(|e| e.profile.clone()), Some(profile.clone()));
        drop(nfs);
        let outcome = if previous.is_some() {
            PutOutcome::Replaced
        } else {
            PutOutcome::Created
        };
        (outcome, profile)
    }

    pub fn get(&self, id: Uuid) -> Option<NfProfile> {
        self.read().get(&id).map(|entry| entry.profile.clone())
    }

    /// Apply a JSON Patch to a profile (TS 29.510 §5.2.2.3). This is also how
    /// NFs send heartbeats, so it refreshes the NF's heartbeat.
    pub fn patch(&self, id: Uuid, ops: &[PatchItem], now: Instant) -> Result<NfProfile, SbiError> {
        let mut nfs = self.write();
        let entry = nfs.get_mut(&id).ok_or_else(|| not_found(id))?;
        let mut updated = apply_patch(&entry.profile, ops)?;

        if updated.nf_instance_id.0 != id {
            return Err(modification_not_allowed(
                "/nfInstanceId",
                "the NF instance ID cannot change",
            ));
        }
        if updated.nf_type.to_string() != entry.profile.nf_type.to_string() {
            return Err(modification_not_allowed("/nfType", "the NF type cannot change"));
        }
        updated.heart_beat_timer = Some(self.heartbeat_timer(updated.heart_beat_timer));

        let before = std::mem::replace(&mut entry.profile, updated.clone());
        entry.last_seen = now;
        self.changed(Some(before), Some(updated.clone()));
        Ok(updated)
    }

    /// Remove an NF instance. Returns whether it existed.
    pub fn remove(&self, id: Uuid) -> bool {
        let mut nfs = self.write();
        let removed = nfs.remove(&id);
        let existed = removed.is_some();
        if let Some(entry) = removed {
            self.changed(Some(entry.profile), None);
        }
        existed
    }

    /// IDs of registered NF instances, optionally only those of one NF type,
    /// in a stable order.
    pub fn list(&self, nf_type: Option<&str>) -> Vec<Uuid> {
        self.read()
            .iter()
            .filter(|(_, entry)| nf_type.is_none_or(|t| entry.profile.nf_type.to_string() == t))
            .map(|(id, _)| *id)
            .collect()
    }

    /// Copies of every stored profile, in NF instance ID order.
    pub fn profiles(&self) -> Vec<NfProfile> {
        self.read().values().map(|entry| entry.profile.clone()).collect()
    }

    /// Mark `SUSPENDED` every NF whose heartbeat is overdue at `now`, and
    /// return their IDs.
    pub fn suspend_overdue(&self, now: Instant) -> Vec<Uuid> {
        let grace = Duration::from_secs(self.config.heartbeat_grace);
        let mut suspended = Vec::new();
        for (id, entry) in self.write().iter_mut() {
            if matches!(entry.profile.nf_status, NfStatus::Known(NfStatusKnown::Suspended)) {
                continue;
            }
            let timer = entry.profile.heart_beat_timer.map_or(0, NonZeroU64::get);
            if now.saturating_duration_since(entry.last_seen) > Duration::from_secs(timer) + grace {
                let before = entry.profile.clone();
                entry.profile.nf_status = NfStatus::Known(NfStatusKnown::Suspended);
                suspended.push(*id);
                if let Some(tx) = self.changes.get() {
                    let _ = tx.send(Change {
                        before: Some(before),
                        after: Some(entry.profile.clone()),
                    });
                }
            }
        }
        suspended
    }

    fn heartbeat_timer(&self, requested: Option<NonZeroU64>) -> NonZeroU64 {
        requested.map_or(self.config.default_heartbeat_timer, |t| {
            t.max(self.config.min_heartbeat_timer)
        })
    }

    // A panic while holding the lock cannot leave an entry half-written (each
    // write replaces whole values), so recover from poisoning.
    fn read(&self) -> RwLockReadGuard<'_, BTreeMap<Uuid, Entry>> {
        self.nfs.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, BTreeMap<Uuid, Entry>> {
        self.nfs.write().unwrap_or_else(|e| e.into_inner())
    }
}

pub fn not_found(id: Uuid) -> SbiError {
    SbiError::without_cause(StatusCode::NOT_FOUND, format!("no NF instance {id}"))
}

fn modification_not_allowed(param: &str, reason: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::FORBIDDEN, "MODIFICATION_NOT_ALLOWED".into()),
        reason,
    )
    .with_invalid_param(param, reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "4947a69a-f61b-4bc1-b9da-47c9c5d14b64";

    fn registry() -> Registry {
        Registry::new(NfManagementConfig {
            default_heartbeat_timer: NonZeroU64::new(10).unwrap(),
            min_heartbeat_timer: NonZeroU64::new(5).unwrap(),
            heartbeat_grace: 2,
            ..Default::default()
        })
    }

    fn profile(extra: serde_json::Value) -> NfProfile {
        let mut json = serde_json::json!({
            "nfInstanceId": ID,
            "nfType": "AMF",
            "nfStatus": "REGISTERED",
        });
        json.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        serde_json::from_value(json).unwrap()
    }

    fn ops(json: serde_json::Value) -> Vec<PatchItem> {
        serde_json::from_value(json).unwrap()
    }

    fn id() -> Uuid {
        ID.parse().unwrap()
    }

    fn status(registry: &Registry) -> String {
        registry.get(id()).unwrap().nf_status.to_string()
    }

    #[test]
    fn put_creates_then_replaces() {
        let registry = registry();
        let now = Instant::now();
        assert_eq!(registry.put(profile(serde_json::json!({})), now).0, PutOutcome::Created);
        assert_eq!(
            registry.put(profile(serde_json::json!({})), now).0,
            PutOutcome::Replaced
        );
        assert_eq!(registry.list(None), vec![id()]);
    }

    #[test]
    fn heartbeat_timer_is_defaulted_and_clamped() {
        let registry = registry();
        let now = Instant::now();
        let (_, stored) = registry.put(profile(serde_json::json!({})), now);
        assert_eq!(stored.heart_beat_timer.unwrap().get(), 10);
        let (_, stored) = registry.put(profile(serde_json::json!({ "heartBeatTimer": 1 })), now);
        assert_eq!(stored.heart_beat_timer.unwrap().get(), 5);
        let (_, stored) = registry.put(profile(serde_json::json!({ "heartBeatTimer": 60 })), now);
        assert_eq!(stored.heart_beat_timer.unwrap().get(), 60);
    }

    #[test]
    fn missed_heartbeats_suspend_and_a_heartbeat_restores() {
        let registry = registry();
        let start = Instant::now();
        registry.put(profile(serde_json::json!({})), start);

        // Timer 10 s plus 2 s grace.
        assert!(registry.suspend_overdue(start + Duration::from_secs(12)).is_empty());
        assert_eq!(registry.suspend_overdue(start + Duration::from_secs(13)), vec![id()]);
        assert_eq!(status(&registry), "SUSPENDED");
        // Already suspended: not reported again.
        assert!(registry.suspend_overdue(start + Duration::from_secs(30)).is_empty());

        let heartbeat = ops(serde_json::json!([{ "op": "replace", "path": "/nfStatus", "value": "REGISTERED" }]));
        registry
            .patch(id(), &heartbeat, start + Duration::from_secs(31))
            .unwrap();
        assert_eq!(status(&registry), "REGISTERED");
        assert!(registry.suspend_overdue(start + Duration::from_secs(40)).is_empty());
    }

    #[test]
    fn patch_updates_the_profile() {
        let registry = registry();
        registry.put(profile(serde_json::json!({})), Instant::now());
        let updated = registry
            .patch(
                id(),
                &ops(serde_json::json!([
                    { "op": "add", "path": "/load", "value": 42 },
                    { "op": "add", "path": "/fqdn", "value": "amf.example.org" },
                ])),
                Instant::now(),
            )
            .unwrap();
        assert_eq!(updated.load, Some(42));
        assert_eq!(registry.get(id()).unwrap().load, Some(42));
    }

    #[test]
    fn patch_cannot_change_identity() {
        let registry = registry();
        registry.put(profile(serde_json::json!({})), Instant::now());
        let err = registry
            .patch(
                id(),
                &ops(serde_json::json!([{ "op": "replace", "path": "/nfType", "value": "SMF" }])),
                Instant::now(),
            )
            .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        assert_eq!(err.cause(), Some("MODIFICATION_NOT_ALLOWED"));
        assert_eq!(registry.get(id()).unwrap().nf_type.to_string(), "AMF");
    }

    #[test]
    fn patch_that_breaks_the_profile_is_rejected_and_not_applied() {
        let registry = registry();
        registry.put(profile(serde_json::json!({})), Instant::now());
        let err = registry
            .patch(
                id(),
                &ops(serde_json::json!([{ "op": "remove", "path": "/nfStatus" }])),
                Instant::now(),
            )
            .unwrap_err();
        assert_eq!(err.cause(), Some("MANDATORY_IE_MISSING"));
        assert_eq!(status(&registry), "REGISTERED");

        let err = registry
            .patch(
                id(),
                &ops(serde_json::json!([{ "op": "remove", "path": "/nope" }])),
                Instant::now(),
            )
            .unwrap_err();
        assert_eq!(err.cause(), Some("INVALID_MSG_FORMAT"));
    }

    #[test]
    fn list_filters_by_nf_type() {
        let registry = registry();
        registry.put(profile(serde_json::json!({})), Instant::now());
        let smf = Uuid::new_v4();
        registry.put(
            profile(serde_json::json!({ "nfInstanceId": smf, "nfType": "SMF" })),
            Instant::now(),
        );
        assert_eq!(registry.list(Some("SMF")), vec![smf]);
        assert_eq!(registry.list(Some("AMF")), vec![id()]);
        assert_eq!(registry.list(None).len(), 2);
    }
}
