//! Where subscription data is kept: PostgreSQL, or memory for tests and
//! labs.
//!
//! Resources are JSON documents addressed by a [`Key`]. The store does not
//! know the 3GPP data types; writers check documents against them.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use corus_sbi::{Cause, SbiError};
use serde_json::Value;
use sqlx::postgres::{PgPool, PgPoolOptions};
use tokio::sync::Mutex;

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

    pub fn with_key(mut self, key: impl Into<String>) -> Self {
        self.key = key.into();
        self
    }
}

/// The subscriber store.
#[derive(Debug, Clone)]
pub enum SubscriberStore {
    Memory(Arc<Mutex<BTreeMap<Key, Value>>>),
    Postgres(PgPool),
}

impl SubscriberStore {
    pub fn memory() -> Self {
        SubscriberStore::Memory(Arc::default())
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
            SubscriberStore::Memory(map) => Ok(map.lock().await.get(key).cloned()),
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
            SubscriberStore::Memory(map) => Ok(map.lock().await.insert(key.clone(), data).is_none()),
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
            SubscriberStore::Memory(map) => {
                let mut map = map.lock().await;
                let Some(current) = map.get(key) else {
                    return Ok(None);
                };
                let new = update(current.clone())?;
                map.insert(key.clone(), new.clone());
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
            SubscriberStore::Memory(map) => Ok(map.lock().await.remove(key).is_some()),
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

impl SubscriberStore {
    /// UE IDs with any data that start with `prefix`, in order, after
    /// `after`, at most `limit`.
    pub async fn ue_ids(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<Vec<String>, SbiError> {
        match self {
            SubscriberStore::Memory(map) => {
                let map = map.lock().await;
                let mut ids: Vec<String> = Vec::new();
                for key in map.keys() {
                    if !key.ue_id.starts_with(prefix)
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
                 WHERE ue_id > $1 AND starts_with(ue_id, $3) ORDER BY ue_id LIMIT $2",
            )
            .bind(after.unwrap_or(""))
            .bind(i64::try_from(limit).unwrap_or(i64::MAX))
            .bind(prefix)
            .fetch_all(pool)
            .await
            .map_err(db_error),
        }
    }

    /// Every resource of one UE, in key order.
    pub async fn all(&self, ue_id: &str) -> Result<Vec<(Key, Value)>, SbiError> {
        match self {
            SubscriberStore::Memory(map) => Ok(map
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
            SubscriberStore::Memory(map) => {
                let mut map = map.lock().await;
                let before = map.len();
                map.retain(|k, _| k.ue_id != ue_id);
                Ok((before - map.len()) as u64)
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

/// Database failures are 500 `SYSTEM_FAILURE` to the consumer; the detail
/// goes to the log, not the response.
fn db_error(e: sqlx::Error) -> SbiError {
    tracing::error!(error = %e, "subscriber store");
    SbiError::new(Cause::SystemFailure, "subscriber store failure")
}
