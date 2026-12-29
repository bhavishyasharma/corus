//! Where subscription data is kept: PostgreSQL, or memory for tests and
//! labs.
//!
//! Resources are JSON documents addressed by a [`Key`]. The store does not
//! know the 3GPP data types; writers check documents against them.
//!
//! Every write is announced on a change feed ([`SubscriberStore::changes`]),
//! whoever makes it: the UDR, or a provisioning tool writing the store
//! directly. PostgreSQL announces them with `NOTIFY` (from a trigger), so
//! a UDR sees the writes of other processes.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use corus_sbi::{Cause, SbiError};
use serde_json::Value;
use sqlx::postgres::{PgPool, PgPoolOptions};
use tokio::sync::{Mutex, broadcast};

/// The address of one resource.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub ue_id: String,
    /// The resource type, such as `authentication-subscription`.
    pub resource: Cow<'static, str>,
    /// Distinguishes resources of one type for one UE; empty if there is one.
    pub key: String,
}

impl Key {
    pub fn new(ue_id: impl Into<String>, resource: impl Into<Cow<'static, str>>) -> Self {
        Key {
            ue_id: ue_id.into(),
            resource: resource.into(),
            key: String::new(),
        }
    }

    /// The shared data `id` (TS 29.503 `SharedData`).
    pub fn shared_data(id: impl Into<String>) -> Self {
        Key::new(crate::resource::SHARED_DATA, crate::resource::SHARED_DATA).with_key(id)
    }

    /// The IDs of the group of UEs with the external ID `ext`.
    pub fn group(ext: impl Into<String>) -> Self {
        use crate::resource::GROUP_IDENTIFIERS;
        Key::new(GROUP_IDENTIFIERS, GROUP_IDENTIFIERS).with_key(ext)
    }

    pub fn with_key(mut self, key: impl Into<String>) -> Self {
        self.key = key.into();
        self
    }
}

/// What happened to a resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Create,
    Update,
    Delete,
}

/// One change on the feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub key: Key,
    pub op: Op,
}

/// The subscriber store.
#[derive(Debug, Clone)]
pub enum SubscriberStore {
    Memory(Arc<MemoryStore>),
    Postgres(PgPool),
}

/// Resources in memory, and their change feed.
#[derive(Debug)]
pub struct MemoryStore {
    map: Mutex<BTreeMap<Key, Value>>,
    changes: broadcast::Sender<Change>,
}

/// The PostgreSQL channel that `0002_changes.sql`'s trigger notifies.
const CHANNEL: &str = "subscription_data";

/// How many changes a feed's reader may fall behind before it loses some.
const FEED_DEPTH: usize = 1024;

impl SubscriberStore {
    pub fn memory() -> Self {
        SubscriberStore::Memory(Arc::new(MemoryStore {
            map: Mutex::default(),
            changes: broadcast::channel(FEED_DEPTH).0,
        }))
    }

    /// Resources as they are created, replaced or deleted. A
    /// reader that falls far behind, or a PostgreSQL connection that is
    /// lost for a while, misses changes (the receiver reports how many
    /// when it lags).
    pub async fn changes(&self) -> anyhow::Result<broadcast::Receiver<Change>> {
        match self {
            SubscriberStore::Memory(m) => Ok(m.changes.subscribe()),
            SubscriberStore::Postgres(pool) => {
                let mut listener = sqlx::postgres::PgListener::connect_with(pool).await?;
                listener.listen(CHANNEL).await?;
                let (tx, rx) = broadcast::channel(FEED_DEPTH);
                tokio::spawn(async move {
                    loop {
                        match listener.recv().await {
                            Ok(n) => match changed(n.payload()) {
                                Some(change) => {
                                    if tx.send(change).is_err() {
                                        return;
                                    }
                                }
                                None => tracing::warn!(payload = n.payload(), "unreadable change notification"),
                            },
                            Err(e) => {
                                // The next recv reconnects.
                                tracing::warn!(error = %e, "subscriber store change feed");
                                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                                if tx.receiver_count() == 0 {
                                    return;
                                }
                            }
                        }
                    }
                });
                Ok(rx)
            }
        }
    }

    /// Connect to PostgreSQL and bring the schema up to date.
    pub async fn postgres(url: &str, max_connections: u32) -> anyhow::Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .connect(url)
            .await?;
        sqlx::migrate!("./migrations").run(&pool).await?;
        Ok(SubscriberStore::Postgres(pool))
    }

    pub async fn get(&self, key: &Key) -> Result<Option<Value>, SbiError> {
        match self {
            SubscriberStore::Memory(m) => Ok(m.map.lock().await.get(key).cloned()),
            SubscriberStore::Postgres(pool) => {
                sqlx::query_scalar("SELECT data FROM subscription_data WHERE ue_id = $1 AND resource = $2 AND key = $3")
                    .bind(&key.ue_id)
                    .bind(key.resource.as_ref())
                    .bind(&key.key)
                    .fetch_optional(pool)
                    .await
                    .map_err(db_error)
            }
        }
    }

    /// Create or replace a resource. Returns whether it was created.
    pub async fn put(&self, key: &Key, data: Value) -> Result<bool, SbiError> {
        match self {
            SubscriberStore::Memory(m) => {
                let created = m.map.lock().await.insert(key.clone(), data).is_none();
                let op = if created { Op::Create } else { Op::Update };
                let _ = m.changes.send(Change { key: key.clone(), op });
                Ok(created)
            }
            SubscriberStore::Postgres(pool) => {
                // `xmax = 0` holds for a freshly inserted row, not an updated one.
                sqlx::query_scalar(
                    "INSERT INTO subscription_data (ue_id, resource, key, data) VALUES ($1, $2, $3, $4)
                     ON CONFLICT (ue_id, resource, key) DO UPDATE SET data = EXCLUDED.data, updated_at = now()
                     RETURNING (xmax = 0)",
                )
                .bind(&key.ue_id)
                .bind(key.resource.as_ref())
                .bind(&key.key)
                .bind(&data)
                .fetch_one(pool)
                .await
                .map_err(db_error)
            }
        }
    }

    /// Replace a resource with `update(current)`, atomically: concurrent
    /// updates of one resource apply one after the other. Returns the new
    /// document, or `None` if the resource does not exist.
    pub async fn update<F>(&self, key: &Key, update: F) -> Result<Option<Value>, SbiError>
    where
        F: FnOnce(Value) -> Result<Value, SbiError>,
    {
        match self {
            SubscriberStore::Memory(m) => {
                let mut map = m.map.lock().await;
                let Some(current) = map.get(key) else {
                    return Ok(None);
                };
                let new = update(current.clone())?;
                map.insert(key.clone(), new.clone());
                let _ = m.changes.send(Change {
                    key: key.clone(),
                    op: Op::Update,
                });
                Ok(Some(new))
            }
            SubscriberStore::Postgres(pool) => {
                let mut tx = pool.begin().await.map_err(db_error)?;
                let current: Option<Value> = sqlx::query_scalar(
                    "SELECT data FROM subscription_data WHERE ue_id = $1 AND resource = $2 AND key = $3 FOR UPDATE",
                )
                .bind(&key.ue_id)
                .bind(key.resource.as_ref())
                .bind(&key.key)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_error)?;
                let Some(current) = current else {
                    return Ok(None);
                };
                let new = update(current)?;
                sqlx::query(
                    "UPDATE subscription_data SET data = $4, updated_at = now()
                     WHERE ue_id = $1 AND resource = $2 AND key = $3",
                )
                .bind(&key.ue_id)
                .bind(key.resource.as_ref())
                .bind(&key.key)
                .bind(&new)
                .execute(&mut *tx)
                .await
                .map_err(db_error)?;
                tx.commit().await.map_err(db_error)?;
                Ok(Some(new))
            }
        }
    }

    /// Delete a resource. Returns whether it existed.
    pub async fn delete(&self, key: &Key) -> Result<bool, SbiError> {
        match self {
            SubscriberStore::Memory(m) => {
                let existed = m.map.lock().await.remove(key).is_some();
                if existed {
                    let _ = m.changes.send(Change {
                        key: key.clone(),
                        op: Op::Delete,
                    });
                }
                Ok(existed)
            }
            SubscriberStore::Postgres(pool) => {
                let result =
                    sqlx::query("DELETE FROM subscription_data WHERE ue_id = $1 AND resource = $2 AND key = $3")
                        .bind(&key.ue_id)
                        .bind(key.resource.as_ref())
                        .bind(&key.key)
                        .execute(pool)
                        .await
                        .map_err(db_error)?;
                Ok(result.rows_affected() > 0)
            }
        }
    }
}

/// One write of a batch, with the condition it needs.
#[derive(Debug, Clone, PartialEq)]
pub enum Write {
    /// Create a resource that does not exist.
    Create(Key, Value),
    /// Replace a resource that exists.
    Replace(Key, Value),
    /// Delete a resource that exists.
    Delete(Key),
}

impl Write {
    pub fn key(&self) -> &Key {
        match self {
            Write::Create(k, _) | Write::Replace(k, _) | Write::Delete(k) => k,
        }
    }
}

impl SubscriberStore {
    /// Apply writes together: all of them, or none if any one's condition
    /// fails, in which case its index is returned.
    pub async fn write_all(&self, writes: &[Write]) -> Result<Result<(), usize>, SbiError> {
        match self {
            SubscriberStore::Memory(m) => {
                let mut map = m.map.lock().await;
                let mut present: BTreeMap<&Key, bool> = BTreeMap::new();
                for (i, w) in writes.iter().enumerate() {
                    let exists = *present.entry(w.key()).or_insert_with(|| map.contains_key(w.key()));
                    let ok = match w {
                        Write::Create(..) => !exists,
                        Write::Replace(..) | Write::Delete(..) => exists,
                    };
                    if !ok {
                        return Ok(Err(i));
                    }
                    present.insert(w.key(), !matches!(w, Write::Delete(_)));
                }
                for w in writes {
                    let op = match w {
                        Write::Create(k, v) | Write::Replace(k, v) => match map.insert(k.clone(), v.clone()) {
                            None => Op::Create,
                            Some(_) => Op::Update,
                        },
                        Write::Delete(k) => {
                            map.remove(k);
                            Op::Delete
                        }
                    };
                    let _ = m.changes.send(Change {
                        key: w.key().clone(),
                        op,
                    });
                }
                Ok(Ok(()))
            }
            SubscriberStore::Postgres(pool) => {
                let mut tx = pool.begin().await.map_err(db_error)?;
                for (i, w) in writes.iter().enumerate() {
                    let k = w.key();
                    let (sql, data) = match w {
                        Write::Create(_, v) => (
                            "INSERT INTO subscription_data (ue_id, resource, key, data) VALUES ($1, $2, $3, $4)
                             ON CONFLICT (ue_id, resource, key) DO NOTHING",
                            Some(v),
                        ),
                        Write::Replace(_, v) => (
                            "UPDATE subscription_data SET data = $4, updated_at = now()
                             WHERE ue_id = $1 AND resource = $2 AND key = $3",
                            Some(v),
                        ),
                        Write::Delete(_) => (
                            "DELETE FROM subscription_data WHERE ue_id = $1 AND resource = $2 AND key = $3",
                            None,
                        ),
                    };
                    let mut query = sqlx::query(sql).bind(&k.ue_id).bind(k.resource.as_ref()).bind(&k.key);
                    if let Some(data) = data {
                        query = query.bind(data);
                    }
                    let result = query.execute(&mut *tx).await.map_err(db_error)?;
                    if result.rows_affected() == 0 {
                        // Dropping the transaction rolls it back.
                        return Ok(Err(i));
                    }
                }
                tx.commit().await.map_err(db_error)?;
                Ok(Ok(()))
            }
        }
    }

    /// UE IDs with any data that start with `prefix`, in order, after
    /// `after`, at most `limit`. Shared data is no UE's, nor is what there is
    /// of groups and of any UE.
    pub async fn ue_ids(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<Vec<String>, SbiError> {
        match self {
            SubscriberStore::Memory(m) => {
                let map = m.map.lock().await;
                let mut ids: Vec<String> = Vec::new();
                for key in map.keys() {
                    if !key.ue_id.starts_with(prefix)
                        || no_ue(&key.ue_id)
                        || after.is_some_and(|a| key.ue_id.as_str() <= a)
                        || ids.last() == Some(&key.ue_id)
                    {
                        continue;
                    }
                    if ids.len() == limit {
                        break;
                    }
                    ids.push(key.ue_id.clone());
                }
                Ok(ids)
            }
            SubscriberStore::Postgres(pool) => sqlx::query_scalar(
                "SELECT DISTINCT ue_id FROM subscription_data
                 WHERE ue_id > $1 AND starts_with(ue_id, $3)
                 AND ue_id NOT IN ('shared-data', 'group-identifiers', 'anyUE')
                 AND NOT starts_with(ue_id, 'extgroupid-') ORDER BY ue_id LIMIT $2",
            )
            .bind(after.unwrap_or(""))
            .bind(i64::try_from(limit).unwrap_or(i64::MAX))
            .bind(prefix)
            .fetch_all(pool)
            .await
            .map_err(db_error),
        }
    }

    /// The UEs whose access and mobility subscription data lists `gpsi`
    /// (`msisdn-…` or `extid-…`), or whose identity data has it as the one
    /// a particular AF knows the UE by; in order.
    pub async fn ue_ids_with_gpsi(&self, gpsi: &str) -> Result<Vec<String>, SbiError> {
        match self {
            SubscriberStore::Memory(m) => {
                let map = m.map.lock().await;
                let ues: std::collections::BTreeSet<&String> = map
                    .iter()
                    .filter(|(k, v)| match &*k.resource {
                        crate::resource::AM_DATA => v["gpsis"]
                            .as_array()
                            .is_some_and(|g| g.iter().any(|g| g.as_str() == Some(gpsi))),
                        crate::resource::IDENTITY_DATA => af_gpsis(v).any(|g| g == gpsi),
                        _ => false,
                    })
                    .map(|(k, _)| &k.ue_id)
                    .collect();
                Ok(ues.into_iter().cloned().collect())
            }
            // The expressions match the indexes of 0003_gpsis.sql and
            // 0006_af_gpsis.sql.
            SubscriberStore::Postgres(pool) => sqlx::query_scalar(&format!(
                "SELECT ue_id FROM subscription_data WHERE resource = 'am-data' AND data -> 'gpsis' ? $1 \
                 UNION \
                 SELECT ue_id FROM subscription_data WHERE resource = 'identity-data' \
                 AND jsonb_path_query_array(data, '{AF_GPSIS_PATH}') ? $1 \
                 ORDER BY ue_id"
            ))
            .bind(gpsi)
            .fetch_all(pool)
            .await
            .map_err(db_error),
        }
    }

    /// The members of the group with the internal group ID `group`, each
    /// with its GPSIs, from their access and mobility subscription data; in
    /// the order of the SUPIs.
    pub async fn group_members(&self, group: &str) -> Result<Vec<(String, Vec<String>)>, SbiError> {
        let has = |list: &Value| -> Vec<String> {
            let list = list.as_array().into_iter().flatten();
            list.filter_map(|v| v.as_str().map(str::to_string)).collect()
        };
        match self {
            SubscriberStore::Memory(m) => Ok(m
                .map
                .lock()
                .await
                .iter()
                .filter(|(k, v)| {
                    k.resource == crate::resource::AM_DATA && has(&v["internalGroupIds"]).iter().any(|g| g == group)
                })
                .map(|(k, v)| (k.ue_id.clone(), has(&v["gpsis"])))
                .collect()),
            // The expression matches the index of 0007_groups.sql.
            SubscriberStore::Postgres(pool) => {
                let rows: Vec<(String, Option<Value>)> = sqlx::query_as(
                    "SELECT ue_id, data -> 'gpsis' FROM subscription_data
                     WHERE resource = 'am-data' AND data -> 'internalGroupIds' ? $1 ORDER BY ue_id",
                )
                .bind(group)
                .fetch_all(pool)
                .await
                .map_err(db_error)?;
                Ok(rows
                    .into_iter()
                    .map(|(ue, gpsis)| (ue, has(&gpsis.unwrap_or_default())))
                    .collect())
            }
        }
    }

    /// The UEs whose IMS profile lists the public identity `impu` (exactly
    /// as stored, such as `sip:…` or `tel:+…`), in order.
    pub async fn ue_ids_with_impu(&self, impu: &str) -> Result<Vec<String>, SbiError> {
        self.ue_ids_with_identity(crate::resource::IMS_PROFILE_DATA, impu, IMPUS_PATH, impus)
            .await
    }

    /// The UEs with the IMS private identity `impi`, in order.
    pub async fn ue_ids_with_impi(&self, impi: &str) -> Result<Vec<String>, SbiError> {
        self.ue_ids_with_identity(crate::resource::IMS_PRIVATE_IDENTITIES, impi, IMPIS_PATH, impis)
            .await
    }

    async fn ue_ids_with_identity(
        &self,
        resource: &str,
        identity: &str,
        path: &str,
        read: fn(&Value) -> Vec<&str>,
    ) -> Result<Vec<String>, SbiError> {
        match self {
            SubscriberStore::Memory(m) => Ok(m
                .map
                .lock()
                .await
                .iter()
                .filter(|(k, v)| k.resource == resource && read(v).contains(&identity))
                .map(|(k, _)| k.ue_id.clone())
                .collect()),
            // The expression matches 0004_ims_identities.sql's index.
            SubscriberStore::Postgres(pool) => sqlx::query_scalar(&format!(
                "SELECT ue_id FROM subscription_data WHERE resource = $1 \
                 AND jsonb_path_query_array(data, '{path}') ? $2 ORDER BY ue_id"
            ))
            .bind(resource)
            .bind(identity)
            .fetch_all(pool)
            .await
            .map_err(db_error),
        }
    }

    /// Every resource of one UE, in key order.
    pub async fn all(&self, ue_id: &str) -> Result<Vec<(Key, Value)>, SbiError> {
        match self {
            SubscriberStore::Memory(m) => Ok(m
                .map
                .lock()
                .await
                .iter()
                .filter(|(k, _)| k.ue_id == ue_id)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()),
            SubscriberStore::Postgres(pool) => {
                let rows: Vec<(String, String, Value)> = sqlx::query_as(
                    "SELECT resource, key, data FROM subscription_data WHERE ue_id = $1 ORDER BY resource, key",
                )
                .bind(ue_id)
                .fetch_all(pool)
                .await
                .map_err(db_error)?;
                Ok(rows
                    .into_iter()
                    .map(|(resource, key, data)| (Key::new(ue_id, resource).with_key(key), data))
                    .collect())
            }
        }
    }

    /// Delete every resource of one UE. Returns how many there were.
    pub async fn delete_all(&self, ue_id: &str) -> Result<u64, SbiError> {
        match self {
            SubscriberStore::Memory(m) => {
                let mut map = m.map.lock().await;
                let gone: Vec<Key> = map.keys().filter(|k| k.ue_id == ue_id).cloned().collect();
                for key in &gone {
                    map.remove(key);
                    let _ = m.changes.send(Change {
                        key: key.clone(),
                        op: Op::Delete,
                    });
                }
                Ok(gone.len() as u64)
            }
            SubscriberStore::Postgres(pool) => Ok(sqlx::query("DELETE FROM subscription_data WHERE ue_id = $1")
                .bind(ue_id)
                .execute(pool)
                .await
                .map_err(db_error)?
                .rows_affected()),
        }
    }
}

/// The key in a change notification: `{"ueId", "resource", "key"}`.
/// The public identities of an IMS profile, as 0004_ims_identities.sql
/// indexes them.
const IMPUS_PATH: &str = "$.imsServiceProfiles[*].publicIdentifierList[*].publicIdentity.imsPublicId";
/// The IMPIs of an IMS subscription's private identities.
const IMPIS_PATH: &str = r#"$.privateIdentities[*] ? (@.privateIdentityType == "IMPI").privateIdentity"#;

/// The GPSIs in the maps of identity data (by AF, application port and MTC
/// provider), as 0006_af_gpsis.sql indexes them.
const AF_GPSIS_PATH: &str = "$.*.*";

fn af_gpsis(doc: &Value) -> impl Iterator<Item = &str> {
    let maps = doc.as_object().into_iter().flat_map(|d| d.values());
    maps.filter_map(Value::as_object)
        .flat_map(|m| m.values())
        .filter_map(Value::as_str)
}

/// Whether what is kept as this UE ID is of no one UE.
fn no_ue(ue_id: &str) -> bool {
    use crate::resource::{ANY_UE, GROUP_IDENTIFIERS, GROUP_PREFIX, SHARED_DATA};
    [SHARED_DATA, GROUP_IDENTIFIERS, ANY_UE].contains(&ue_id) || ue_id.starts_with(GROUP_PREFIX)
}

fn impus(doc: &Value) -> Vec<&str> {
    let profiles = doc["imsServiceProfiles"].as_array().into_iter().flatten();
    profiles
        .flat_map(|p| p["publicIdentifierList"].as_array().into_iter().flatten())
        .filter_map(|i| i["publicIdentity"]["imsPublicId"].as_str())
        .collect()
}

fn impis(doc: &Value) -> Vec<&str> {
    let ids = doc["privateIdentities"].as_array().into_iter().flatten();
    ids.filter(|i| i["privateIdentityType"] == "IMPI")
        .filter_map(|i| i["privateIdentity"].as_str())
        .collect()
}

/// A change notification's payload: the key, and the trigger's operation
/// (migration 0005; notifications without one are updates).
fn changed(payload: &str) -> Option<Change> {
    let v: Value = serde_json::from_str(payload).ok()?;
    let key =
        Key::new(v["ueId"].as_str()?.to_string(), v["resource"].as_str()?.to_string()).with_key(v["key"].as_str()?);
    let op = match v["op"].as_str() {
        Some("INSERT") => Op::Create,
        Some("DELETE") => Op::Delete,
        _ => Op::Update,
    };
    Some(Change { key, op })
}

/// Database failures are 500 `SYSTEM_FAILURE` to the consumer; the detail
/// goes to the log, not the response.
fn db_error(e: sqlx::Error) -> SbiError {
    tracing::error!(error = %e, "subscriber store");
    SbiError::new(Cause::SystemFailure, "subscriber store failure")
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn feed(store: &SubscriberStore) {
        let mut changes = store.changes().await.unwrap();
        let ue = format!("imsi-00101{:010}", std::process::id());
        let key = Key::new(ue.clone(), "policy-am-data");
        store
            .put(&key, serde_json::json!({ "subscCats": ["gold"] }))
            .await
            .unwrap();
        store.update(&key, Ok).await.unwrap();
        store.delete(&key).await.unwrap();
        store.put(&key, serde_json::json!({})).await.unwrap();
        store.delete_all(&ue).await.unwrap();
        // The feed carries every writer's changes; other tests write too.
        let mut seen = 0;
        let mut ops = Vec::new();
        while seen < 5 {
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), changes.recv())
                .await
                .expect("a change")
                .unwrap();
            if got.key.ue_id == ue {
                assert_eq!(got.key, key);
                ops.push(got.op);
                seen += 1;
            }
        }
        assert_eq!(ops, [Op::Create, Op::Update, Op::Delete, Op::Create, Op::Delete]);
    }

    async fn ims_identities(store: &SubscriberStore) {
        let ue = format!("imsi-00102{:010}", std::process::id());
        let impu = format!("sip:{ue}@ims.test");
        let impi = format!("{ue}@ims.test");
        let profile = serde_json::json!({ "imsServiceProfiles": [{ "publicIdentifierList": [
            { "publicIdentity": { "imsPublicId": impu, "identityType": "DISTINCT_IMPU" } },
        ]}]});
        let private = serde_json::json!({ "privateIdentities": [
            { "privateIdentity": impi, "privateIdentityType": "IMPI" },
            { "privateIdentity": "001020000000001", "privateIdentityType": "IMSI" },
        ]});
        store
            .put(&Key::new(ue.clone(), crate::resource::IMS_PROFILE_DATA), profile)
            .await
            .unwrap();
        store
            .put(&Key::new(ue.clone(), crate::resource::IMS_PRIVATE_IDENTITIES), private)
            .await
            .unwrap();
        assert_eq!(store.ue_ids_with_impu(&impu).await.unwrap(), vec![ue.clone()]);
        assert_eq!(store.ue_ids_with_impi(&impi).await.unwrap(), vec![ue.clone()]);
        // An IMSI is a private identity, not an IMPI.
        assert!(store.ue_ids_with_impi("001020000000001").await.unwrap().is_empty());
        assert!(store.ue_ids_with_impu(&impi).await.unwrap().is_empty());
        store.delete_all(&ue).await.unwrap();
        assert!(store.ue_ids_with_impu(&impu).await.unwrap().is_empty());
    }

    async fn batch(store: &SubscriberStore) {
        let ue = format!("imsi-00103{:010}", std::process::id());
        let a = Key::new(ue.clone(), "ims-a");
        let b = Key::new(ue.clone(), "ims-b");
        let v = |n: i32| serde_json::json!({ "n": n });
        assert_eq!(
            store
                .write_all(&[Write::Create(a.clone(), v(1)), Write::Create(b.clone(), v(2))])
                .await
                .unwrap(),
            Ok(())
        );
        // The second write's condition fails: neither applies.
        assert_eq!(
            store
                .write_all(&[Write::Replace(a.clone(), v(3)), Write::Create(b.clone(), v(4))])
                .await
                .unwrap(),
            Err(1)
        );
        assert_eq!(store.get(&a).await.unwrap(), Some(v(1)));
        // A delete then a create of one key, in order.
        assert_eq!(
            store
                .write_all(&[
                    Write::Delete(b.clone()),
                    Write::Create(b.clone(), v(5)),
                    Write::Replace(a.clone(), v(6))
                ])
                .await
                .unwrap(),
            Ok(())
        );
        assert_eq!(store.get(&b).await.unwrap(), Some(v(5)));
        assert_eq!(store.get(&a).await.unwrap(), Some(v(6)));
        assert_eq!(
            store
                .write_all(&[Write::Delete(Key::new(ue.clone(), "x"))])
                .await
                .unwrap(),
            Err(0)
        );
        store.delete_all(&ue).await.unwrap();
    }

    #[tokio::test]
    async fn batches_apply_whole() {
        batch(&SubscriberStore::memory()).await;
        match std::env::var("CORUS_TEST_DATABASE_URL") {
            Ok(url) => batch(&SubscriberStore::postgres(&url, 2).await.unwrap()).await,
            Err(_) => eprintln!("CORUS_TEST_DATABASE_URL is not set; testing the in-memory store only"),
        }
    }

    #[tokio::test]
    async fn ue_ids_by_ims_identity() {
        ims_identities(&SubscriberStore::memory()).await;
        match std::env::var("CORUS_TEST_DATABASE_URL") {
            Ok(url) => ims_identities(&SubscriberStore::postgres(&url, 2).await.unwrap()).await,
            Err(_) => eprintln!("CORUS_TEST_DATABASE_URL is not set; testing the in-memory store only"),
        }
    }

    #[tokio::test]
    async fn changes_are_announced() {
        feed(&SubscriberStore::memory()).await;
        match std::env::var("CORUS_TEST_DATABASE_URL") {
            Ok(url) => feed(&SubscriberStore::postgres(&url, 2).await.unwrap()).await,
            Err(_) => eprintln!("CORUS_TEST_DATABASE_URL is not set; testing the in-memory store only"),
        }
    }
}
