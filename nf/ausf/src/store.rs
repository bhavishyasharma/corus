//! Where the AUSF keeps its state: authentications in progress and the
//! K_AUSF of each SUPI. In the UDSF (Nudsf_DataRepository, TS 29.598) when
//! one is configured or found through the NRF, so that any AUSF worker can
//! take a UE's answer and a restarted one still has K_AUSF; else in this
//! worker's memory.
//!
//! Each item is a Record in the AUSF's Realm with one JSON Block
//! (`state`), tagged with its SUPI, and optionally a TTL. Writes may be
//! conditional on the version read (the Record's ETag), for the one
//! confirmation an authentication gets and for counters.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use anyhow::Context;
use chrono::{DateTime, Utc};
use corus_sbi::client::SbiClient;
use corus_sbi::multipart::{self, Part};
use corus_sbi::nrf::NrfClient;
use http::{Method, StatusCode, header};
use serde_json::{Value, json};
use tokio::sync::Mutex;

/// The Block that holds an item.
const BLOCK: &str = "state";

/// How long a failed UDSF discovery is remembered before trying again.
const RETRY_DISCOVERY: Duration = Duration::from_secs(10);

/// An item as read, with its version for a conditional write.
#[derive(Debug, Clone)]
pub struct Entry {
    pub value: Value,
    pub version: String,
}

/// A write's condition.
#[derive(Debug, Clone)]
pub enum Condition {
    Always,
    /// Only if the item is still at this version.
    Version(String),
}

#[derive(Debug)]
struct Kept {
    value: Value,
    version: u64,
    supi: String,
    expires: Option<DateTime<Utc>>,
}

/// The AUSF's state store.
#[derive(Debug)]
pub struct Store {
    client: SbiClient,
    nrf: Option<NrfClient>,
    /// A configured UDSF apiRoot.
    configured: Option<String>,
    realm: String,
    /// The UDSF's apiRoot as last found, and when.
    found: std::sync::Mutex<Option<(Option<String>, Instant)>>,
    memory: Mutex<HashMap<(String, String), Kept>>,
}

impl Store {
    /// A store in `realm` of the configured UDSF, or of one found through
    /// `nrf`.
    pub fn new(client: SbiClient, nrf: Option<NrfClient>, configured: Option<String>, realm: String) -> Self {
        Store {
            client,
            nrf,
            configured: configured.map(|r| r.trim_end_matches('/').to_string()),
            realm,
            found: Default::default(),
            memory: Default::default(),
        }
    }

    /// A store in this worker's memory only.
    pub fn memory() -> Self {
        Store::new(SbiClient::new().expect("an SBI client"), None, None, "ausf".into())
    }

    async fn udsf(&self) -> Option<String> {
        if let Some(root) = &self.configured {
            return Some(root.clone());
        }
        let nrf = self.nrf.as_ref()?;
        if let Some((root, at)) = self.found.lock().unwrap_or_else(|e| e.into_inner()).clone()
            && (root.is_some() || at.elapsed() < RETRY_DISCOVERY)
        {
            return root;
        }
        let root = match nrf.discover_api_root("UDSF", "AUSF", "nudsf-dr").await {
            Ok(root) => root.map(|r| r.trim_end_matches('/').to_string()),
            Err(e) => {
                tracing::warn!(error = %e, "UDSF discovery failed");
                None
            }
        };
        match &root {
            Some(root) => tracing::info!(udsf = %root, "keeping authentication state in the UDSF"),
            None => tracing::warn!("no UDSF: authentication state is kept by this worker only"),
        }
        *self.found.lock().unwrap_or_else(|e| e.into_inner()) = Some((root.clone(), Instant::now()));
        root
    }

    async fn records(&self, storage: &str) -> Option<String> {
        Some(format!(
            "{}/nudsf-dr/v1/{}/{storage}/records",
            self.udsf().await?,
            self.realm
        ))
    }

    /// The item, if there is one.
    pub async fn get(&self, storage: &str, id: &str) -> anyhow::Result<Option<Entry>> {
        let Some(records) = self.records(storage).await else {
            let mut memory = self.memory.lock().await;
            sweep(&mut memory);
            return Ok(memory.get(&(storage.into(), id.into())).map(|k| Entry {
                value: k.value.clone(),
                version: k.version.to_string(),
            }));
        };
        let (status, headers, body) = self
            .client
            .send_bytes(Method::GET, &format!("{records}/{id}"), None, &[])
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        anyhow::ensure!(status.is_success(), "reading Record {id}: {status}");
        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let parts = multipart::decode_mixed(content_type, &body).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let block = parts
            .iter()
            .find(|p| p.content_id == BLOCK)
            .with_context(|| format!("Record {id} has no {BLOCK} Block"))?;
        let version = headers
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        Ok(Some(Entry {
            value: serde_json::from_slice(&block.body)?,
            version,
        }))
    }

    /// Create or replace the item; false if `condition` no longer holds.
    pub async fn put(
        &self,
        storage: &str,
        id: &str,
        value: &Value,
        supi: &str,
        expires: Option<DateTime<Utc>>,
        condition: Condition,
    ) -> anyhow::Result<bool> {
        let Some(records) = self.records(storage).await else {
            let mut memory = self.memory.lock().await;
            sweep(&mut memory);
            let key = (storage.to_string(), id.to_string());
            let current = memory.get(&key).map(|k| k.version);
            if let Condition::Version(v) = &condition
                && current.map(|c| c.to_string()).as_deref() != Some(v.as_str())
            {
                return Ok(false);
            }
            let kept = Kept {
                value: value.clone(),
                version: current.map_or(1, |c| c + 1),
                supi: supi.to_string(),
                expires,
            };
            memory.insert(key, kept);
            return Ok(true);
        };
        let mut meta = json!({ "tags": { "supi": [supi] } });
        if let Some(expires) = expires {
            meta["ttl"] = json!(expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
        }
        let parts = [
            Part::new("meta", "application/json", serde_json::to_vec(&meta)?),
            Part::new(BLOCK, "application/json", serde_json::to_vec(value)?),
        ];
        let (content_type, body) = multipart::encode_mixed(&parts);
        let conditions = match &condition {
            Condition::Always => vec![],
            Condition::Version(v) => vec![(header::IF_MATCH, v.clone())],
        };
        let (status, _, answer) = self
            .client
            .send_bytes(
                Method::PUT,
                &format!("{records}/{id}"),
                Some((&content_type, body)),
                &conditions,
            )
            .await?;
        if status == StatusCode::PRECONDITION_FAILED {
            return Ok(false);
        }
        anyhow::ensure!(
            status.is_success(),
            "writing Record {id}: {status}: {}",
            String::from_utf8_lossy(&answer)
        );
        Ok(true)
    }

    /// Remove the item; whether there was one.
    pub async fn delete(&self, storage: &str, id: &str) -> anyhow::Result<bool> {
        let Some(records) = self.records(storage).await else {
            let mut memory = self.memory.lock().await;
            sweep(&mut memory);
            return Ok(memory.remove(&(storage.into(), id.into())).is_some());
        };
        let (status, _, _) = self
            .client
            .send_bytes(Method::DELETE, &format!("{records}/{id}"), None, &[])
            .await?;
        anyhow::ensure!(
            status.is_success() || status == StatusCode::NOT_FOUND,
            "deleting Record {id}: {status}"
        );
        Ok(status.is_success())
    }

    /// The IDs of the SUPI's items.
    pub async fn ids_of(&self, storage: &str, supi: &str) -> anyhow::Result<Vec<String>> {
        let Some(records) = self.records(storage).await else {
            let mut memory = self.memory.lock().await;
            sweep(&mut memory);
            return Ok(memory
                .iter()
                .filter(|((s, _), k)| s == storage && k.supi == supi)
                .map(|((_, id), _)| id.clone())
                .collect());
        };
        let filter = json!({ "op": "EQ", "tag": "supi", "value": supi }).to_string();
        let url = format!("{records}?filter={}", percent(&filter));
        let (status, _, body) = self.client.send_bytes(Method::GET, &url, None, &[]).await?;
        if status == StatusCode::NO_CONTENT {
            return Ok(vec![]);
        }
        anyhow::ensure!(status.is_success(), "searching Records: {status}");
        let found: Value = serde_json::from_slice(&body)?;
        Ok(found["references"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| r.as_str()?.rsplit('/').next().map(str::to_string))
            .collect())
    }
}

/// Drop items past their time.
fn sweep(memory: &mut HashMap<(String, String), Kept>) {
    let now = Utc::now();
    memory.retain(|_, k| k.expires.is_none_or(|e| e > now));
}

/// A query parameter's value, percent-encoded (RFC 3986 §2.1).
fn percent(v: &str) -> String {
    v.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Octets as hex in JSON, for `#[serde(with = "crate::store::hex_octets")]`.
pub mod hex_octets {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer, T: AsRef<[u8]>>(octets: &T, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(octets))
    }

    pub fn deserialize<'de, D: Deserializer<'de>, T: TryFrom<Vec<u8>>>(d: D) -> Result<T, D::Error> {
        let text = String::deserialize(d)?;
        let octets = hex::decode(&text).map_err(D::Error::custom)?;
        T::try_from(octets).map_err(|_| D::Error::custom("wrong length"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn memory_items() {
        let store = Store::memory();
        let supi = "imsi-001010000000001";
        assert!(store.get("s", "a").await.unwrap().is_none());
        assert!(
            store
                .put("s", "a", &json!(1), supi, None, Condition::Always)
                .await
                .unwrap()
        );
        let read = store.get("s", "a").await.unwrap().unwrap();
        assert_eq!(read.value, json!(1));
        let stale = Condition::Version(read.version.clone());
        assert!(store.put("s", "a", &json!(2), supi, None, stale.clone()).await.unwrap());
        assert!(
            !store.put("s", "a", &json!(3), supi, None, stale).await.unwrap(),
            "a stale version"
        );
        assert_eq!(store.get("s", "a").await.unwrap().unwrap().value, json!(2));
        assert_eq!(store.ids_of("s", supi).await.unwrap(), ["a"]);

        let past = Utc::now() - chrono::Duration::seconds(1);
        store
            .put("s", "b", &json!(1), supi, Some(past), Condition::Always)
            .await
            .unwrap();
        assert!(store.get("s", "b").await.unwrap().is_none(), "expired");

        assert!(store.delete("s", "a").await.unwrap());
        assert!(!store.delete("s", "a").await.unwrap());
    }
}
