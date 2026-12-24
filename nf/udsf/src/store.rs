//! The UDSF's Records (TS 29.598 §5.2.2.1), kept in PostgreSQL or in
//! memory: in each Realm and Storage, by Record ID, a Record's meta (tags,
//! a TTL, a callback) and its Blocks. Each change gives the Record a new
//! version, its ETag.
//!
//! Conditional writes are checked and made together (in PostgreSQL, in one
//! transaction with the Record's row locked), so UDSF instances sharing a
//! database do not race. Expired Records are taken by one instance only
//! (`FOR UPDATE SKIP LOCKED`).

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use corus_sbi::{Cause, SbiError};
use corus_sbi_models::RecordMeta;
use http::StatusCode;
use serde::Deserialize;
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use sqlx::types::Json;
use sqlx::{Postgres, QueryBuilder, Row};

use crate::search::{Cond, Expression, Op};

/// A Block: opaque content of any media type, by its ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub id: String,
    pub content_type: String,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Record {
    pub meta: RecordMeta,
    /// The binding indication it was written with, for its expiry
    /// notification (TS 29.500 §6.12.4; ADR 0024).
    pub binding: Option<String>,
    pub blocks: Vec<Block>,
    pub version: u64,
    pub modified: DateTime<Utc>,
}

impl Record {
    /// Its strong validator (RFC 9110 §8.8.3).
    pub fn etag(&self) -> String {
        format!("\"{}\"", self.version)
    }

    /// Its Last-Modified (an HTTP date).
    pub fn last_modified(&self) -> String {
        self.modified.format("%a, %d %b %Y %H:%M:%S GMT").to_string()
    }

    pub fn expired(&self, now: DateTime<Utc>) -> bool {
        self.meta.ttl.is_some_and(|ttl| ttl <= now)
    }

    pub fn block(&self, id: &str) -> Option<&Block> {
        self.blocks.iter().find(|b| b.id == id)
    }
}

/// A Record's place.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Key {
    pub realm: String,
    pub storage: String,
    pub id: String,
}

impl Key {
    pub fn new(realm: &str, storage: &str, id: &str) -> Self {
        Key {
            realm: realm.into(),
            storage: storage.into(),
            id: id.into(),
        }
    }
}

/// `If-Match` and `If-None-Match` on a write.
#[derive(Debug, Default, Clone)]
pub struct Conditions {
    pub if_match: Option<String>,
    pub if_none_match: Option<String>,
}

/// Whether an `If-Match` or `If-None-Match` value names `etag` (or is `*`
/// and there is a Record).
pub fn names(condition: &str, etag: Option<&str>) -> bool {
    condition
        .split(',')
        .map(str::trim)
        .any(|c| (c == "*" && etag.is_some()) || Some(c) == etag)
}

impl Conditions {
    fn check(&self, etag: Option<&str>) -> Result<(), SbiError> {
        let failed = self.if_none_match.as_deref().is_some_and(|c| names(c, etag))
            || self.if_match.as_deref().is_some_and(|c| !names(c, etag));
        if failed { Err(precondition_failed()) } else { Ok(()) }
    }
}

pub fn precondition_failed() -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::PRECONDITION_FAILED, "PRECONDITION_FAILED".into()),
        "the Record's ETag does not satisfy the condition",
    )
}

/// What a put did.
#[derive(Debug)]
pub enum Put {
    /// Created: the new Record.
    Created(Box<Record>),
    /// Replaced: the new Record, and the one before.
    Updated { record: Box<Record>, previous: Box<Record> },
}

/// Where Records are kept.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum StoreConfig {
    /// In memory: lost on restart, and not shared. For tests and labs.
    #[default]
    Memory,
    /// PostgreSQL. The schema is created or migrated on start.
    #[serde(rename_all = "kebab-case")]
    Postgres {
        /// Such as `postgres://corus:secret@localhost/corus`.
        url: String,
        #[serde(default = "default_max_connections")]
        max_connections: u32,
        /// The PostgreSQL schema the UDSF's tables are in.
        #[serde(default = "default_schema")]
        schema: String,
    },
}

fn default_max_connections() -> u32 {
    10
}

fn default_schema() -> String {
    "udsf".into()
}

/// The Records.
#[derive(Debug, Clone)]
pub enum Store {
    Memory(Arc<Mutex<Memory>>),
    Postgres(PgPool),
}

#[derive(Debug, Default)]
pub struct Memory {
    records: HashMap<Key, Record>,
    version: u64,
}

impl Memory {
    fn next_version(&mut self) -> u64 {
        self.version += 1;
        self.version
    }

    fn live(&self, key: &Key, now: DateTime<Utc>) -> Option<&Record> {
        self.records.get(key).filter(|r| !r.expired(now))
    }

    fn live_mut(&mut self, key: &Key, now: DateTime<Utc>) -> Option<&mut Record> {
        self.records.get_mut(key).filter(|r| !r.expired(now))
    }
}

fn db_error(e: sqlx::Error) -> SbiError {
    tracing::error!(error = %e, "UDSF database");
    SbiError::new(Cause::SystemFailure, "the Record store failed")
}

/// A schema name safe to use unquoted.
fn valid_schema(s: &str) -> bool {
    s.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

impl Store {
    pub fn memory() -> Self {
        Store::Memory(Arc::default())
    }

    /// Open the configured store.
    pub async fn open(config: &StoreConfig) -> anyhow::Result<Self> {
        match config {
            StoreConfig::Memory => Ok(Store::memory()),
            StoreConfig::Postgres {
                url,
                max_connections,
                schema,
            } => Store::postgres(url, *max_connections, schema).await,
        }
    }

    /// Connect to PostgreSQL and bring `schema` up to date.
    pub async fn postgres(url: &str, max_connections: u32, schema: &str) -> anyhow::Result<Self> {
        anyhow::ensure!(
            valid_schema(schema),
            "schema {schema:?}: lower-case letters, digits and _"
        );
        let options = PgConnectOptions::from_str(url)?;
        // The schema first, then connections that use it.
        let setup = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(options.clone())
            .await?;
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS {schema}"))
            .execute(&setup)
            .await?;
        setup.close().await;
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .connect_with(options.options([("search_path", schema)]))
            .await?;
        sqlx::migrate!("./migrations").run(&pool).await?;
        Ok(Store::Postgres(pool))
    }

    fn memory_lock(m: &Mutex<Memory>) -> std::sync::MutexGuard<'_, Memory> {
        m.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The Record, unless it has expired.
    pub async fn get(&self, key: &Key, now: DateTime<Utc>) -> Result<Option<Record>, SbiError> {
        match self {
            Store::Memory(m) => Ok(Self::memory_lock(m).live(key, now).cloned()),
            Store::Postgres(pool) => {
                let mut c = pool.acquire().await.map_err(db_error)?;
                pg::get(&mut c, key, now, false).await
            }
        }
    }

    /// Create or replace a Record, if `conditions` hold.
    pub async fn put(
        &self,
        key: &Key,
        meta: RecordMeta,
        binding: Option<String>,
        blocks: Vec<Block>,
        conditions: &Conditions,
        now: DateTime<Utc>,
    ) -> Result<Put, SbiError> {
        match self {
            Store::Memory(m) => {
                let mut m = Self::memory_lock(m);
                let previous = m.live(key, now).cloned();
                conditions.check(previous.as_ref().map(Record::etag).as_deref())?;
                let record = Record {
                    meta,
                    binding,
                    blocks,
                    version: m.next_version(),
                    modified: now,
                };
                m.records.insert(key.clone(), record.clone());
                Ok(match previous {
                    Some(p) => Put::Updated {
                        record: Box::new(record),
                        previous: Box::new(p),
                    },
                    None => Put::Created(Box::new(record)),
                })
            }
            Store::Postgres(pool) => {
                let mut tx = pool.begin().await.map_err(db_error)?;
                let previous = pg::get(&mut tx, key, now, true).await?;
                conditions.check(previous.as_ref().map(Record::etag).as_deref())?;
                let record = pg::write(&mut tx, key, meta, binding, blocks, now).await?;
                tx.commit().await.map_err(db_error)?;
                Ok(match previous {
                    Some(p) => Put::Updated {
                        record: Box::new(record),
                        previous: Box::new(p),
                    },
                    None => Put::Created(Box::new(record)),
                })
            }
        }
    }

    /// Delete a Record, if `conditions` hold: the Record, or `None` if
    /// there was none.
    pub async fn delete(
        &self,
        key: &Key,
        conditions: &Conditions,
        now: DateTime<Utc>,
    ) -> Result<Option<Record>, SbiError> {
        match self {
            Store::Memory(m) => {
                let mut m = Self::memory_lock(m);
                let Some(r) = m.live(key, now) else { return Ok(None) };
                conditions.check(Some(&r.etag()))?;
                Ok(m.records.remove(key))
            }
            Store::Postgres(pool) => {
                let mut tx = pool.begin().await.map_err(db_error)?;
                let Some(r) = pg::get(&mut tx, key, now, true).await? else {
                    return Ok(None);
                };
                conditions.check(Some(&r.etag()))?;
                pg::delete(&mut tx, key).await?;
                tx.commit().await.map_err(db_error)?;
                Ok(Some(r))
            }
        }
    }

    /// Change a Record's meta with `change`: the Record after, or `None`
    /// if there is no such Record.
    pub async fn patch_meta(
        &self,
        key: &Key,
        now: DateTime<Utc>,
        change: impl FnOnce(&RecordMeta) -> Result<RecordMeta, SbiError>,
    ) -> Result<Option<Record>, SbiError> {
        match self {
            Store::Memory(m) => {
                let mut m = Self::memory_lock(m);
                let version = m.version + 1;
                let Some(r) = m.live_mut(key, now) else { return Ok(None) };
                r.meta = change(&r.meta)?;
                r.version = version;
                r.modified = now;
                let r = r.clone();
                m.version = version;
                Ok(Some(r))
            }
            Store::Postgres(pool) => {
                let mut tx = pool.begin().await.map_err(db_error)?;
                let Some(r) = pg::get(&mut tx, key, now, true).await? else {
                    return Ok(None);
                };
                let meta = change(&r.meta)?;
                let r = pg::touch(&mut tx, key, Some(meta), r.blocks, now).await?;
                tx.commit().await.map_err(db_error)?;
                Ok(Some(r))
            }
        }
    }

    /// Create or replace one Block of a Record: whether it was created,
    /// and the Record after; `None` if there is no such Record.
    pub async fn put_block(
        &self,
        key: &Key,
        block: Block,
        now: DateTime<Utc>,
    ) -> Result<Option<(bool, Record)>, SbiError> {
        match self {
            Store::Memory(m) => {
                let mut m = Self::memory_lock(m);
                let version = m.version + 1;
                let Some(r) = m.live_mut(key, now) else { return Ok(None) };
                let created = match r.blocks.iter_mut().find(|b| b.id == block.id) {
                    Some(b) => {
                        *b = block;
                        false
                    }
                    None => {
                        r.blocks.push(block);
                        true
                    }
                };
                r.version = version;
                r.modified = now;
                let r = r.clone();
                m.version = version;
                Ok(Some((created, r)))
            }
            Store::Postgres(pool) => {
                let mut tx = pool.begin().await.map_err(db_error)?;
                let Some(mut r) = pg::get(&mut tx, key, now, true).await? else {
                    return Ok(None);
                };
                let created = !r.blocks.iter().any(|b| b.id == block.id);
                pg::upsert_block(&mut tx, key, &block).await?;
                match r.blocks.iter_mut().find(|b| b.id == block.id) {
                    Some(b) => *b = block,
                    None => r.blocks.push(block),
                }
                let r = pg::touch(&mut tx, key, None, r.blocks, now).await?;
                tx.commit().await.map_err(db_error)?;
                Ok(Some((created, r)))
            }
        }
    }

    /// Delete one Block of a Record: whether there was one; `None` if
    /// there is no such Record.
    pub async fn delete_block(&self, key: &Key, block: &str, now: DateTime<Utc>) -> Result<Option<bool>, SbiError> {
        match self {
            Store::Memory(m) => {
                let mut m = Self::memory_lock(m);
                let version = m.version + 1;
                let Some(r) = m.live_mut(key, now) else { return Ok(None) };
                let before = r.blocks.len();
                r.blocks.retain(|b| b.id != block);
                let removed = r.blocks.len() < before;
                if removed {
                    r.version = version;
                    r.modified = now;
                    m.version = version;
                }
                Ok(Some(removed))
            }
            Store::Postgres(pool) => {
                let mut tx = pool.begin().await.map_err(db_error)?;
                let Some(mut r) = pg::get(&mut tx, key, now, true).await? else {
                    return Ok(None);
                };
                let removed = r.blocks.iter().any(|b| b.id == block);
                if removed {
                    sqlx::query(
                        "DELETE FROM blocks WHERE realm = $1 AND storage = $2 AND record_id = $3 AND block_id = $4",
                    )
                    .bind(&key.realm)
                    .bind(&key.storage)
                    .bind(&key.id)
                    .bind(block)
                    .execute(&mut *tx)
                    .await
                    .map_err(db_error)?;
                    r.blocks.retain(|b| b.id != block);
                    pg::touch(&mut tx, key, None, r.blocks, now).await?;
                }
                tx.commit().await.map_err(db_error)?;
                Ok(Some(removed))
            }
        }
    }

    /// The Records of a Storage matching `filter` (all, without one), in
    /// ID order.
    pub async fn search(
        &self,
        realm: &str,
        storage: &str,
        filter: Option<&Expression>,
        now: DateTime<Utc>,
    ) -> Result<Vec<(String, Record)>, SbiError> {
        let mut found = match self {
            Store::Memory(m) => {
                let m = Self::memory_lock(m);
                m.records
                    .iter()
                    .filter(|(k, r)| k.realm == realm && k.storage == storage && !r.expired(now))
                    .map(|(k, r)| (k.id.clone(), r.clone()))
                    .collect::<Vec<_>>()
            }
            Store::Postgres(pool) => pg::search(pool, realm, storage, filter, now).await?,
        };
        // The database may only narrow the search: the filter decides.
        found.retain(|(id, r)| filter.is_none_or(|f| f.matches(id, &r.meta.tags)));
        found.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(found)
    }

    /// Delete the Records of a Storage matching `filter`: their IDs.
    pub async fn delete_matching(
        &self,
        realm: &str,
        storage: &str,
        filter: &Expression,
        now: DateTime<Utc>,
    ) -> Result<Vec<String>, SbiError> {
        let ids: Vec<String> = self
            .search(realm, storage, Some(filter), now)
            .await?
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        match self {
            Store::Memory(m) => {
                let mut m = Self::memory_lock(m);
                for id in &ids {
                    m.records.remove(&Key::new(realm, storage, id));
                }
                Ok(ids)
            }
            Store::Postgres(pool) => {
                let deleted: Vec<String> = sqlx::query_scalar(
                    "DELETE FROM records WHERE realm = $1 AND storage = $2 AND id = ANY($3) RETURNING id",
                )
                .bind(realm)
                .bind(storage)
                .bind(&ids)
                .fetch_all(pool)
                .await
                .map_err(db_error)?;
                let mut deleted = deleted;
                deleted.sort();
                Ok(deleted)
            }
        }
    }

    /// Remove the Records whose TTL has passed (up to a batch): each, with
    /// its place.
    pub async fn take_expired(&self, now: DateTime<Utc>) -> Result<Vec<(Key, Record)>, SbiError> {
        match self {
            Store::Memory(m) => {
                let mut m = Self::memory_lock(m);
                let keys: Vec<Key> = m
                    .records
                    .iter()
                    .filter(|(_, r)| r.expired(now))
                    .map(|(k, _)| k.clone())
                    .collect();
                Ok(keys
                    .into_iter()
                    .filter_map(|k| m.records.remove(&k).map(|r| (k, r)))
                    .collect())
            }
            Store::Postgres(pool) => pg::take_expired(pool, now).await,
        }
    }
}

/// The PostgreSQL side.
mod pg {
    use super::*;

    type Conn = sqlx::PgConnection;

    fn record(row: &sqlx::postgres::PgRow, blocks: Vec<Block>) -> Result<Record, SbiError> {
        let Json(meta): Json<RecordMeta> = row.try_get("meta").map_err(db_error)?;
        let version: i64 = row.try_get("version").map_err(db_error)?;
        Ok(Record {
            meta,
            binding: row.try_get("binding").map_err(db_error)?,
            blocks,
            version: version as u64,
            modified: row.try_get("modified").map_err(db_error)?,
        })
    }

    async fn blocks(c: &mut Conn, key: &Key) -> Result<Vec<Block>, SbiError> {
        let rows = sqlx::query(
            "SELECT block_id, content_type, body FROM blocks \
             WHERE realm = $1 AND storage = $2 AND record_id = $3 ORDER BY position",
        )
        .bind(&key.realm)
        .bind(&key.storage)
        .bind(&key.id)
        .fetch_all(&mut *c)
        .await
        .map_err(db_error)?;
        rows.iter()
            .map(|r| {
                Ok(Block {
                    id: r.try_get("block_id").map_err(db_error)?,
                    content_type: r.try_get("content_type").map_err(db_error)?,
                    body: r.try_get("body").map_err(db_error)?,
                })
            })
            .collect()
    }

    /// Serialize the writers of one Record for the transaction: its row
    /// may not exist yet, so `FOR UPDATE` alone would not.
    async fn lock(c: &mut Conn, key: &Key) -> Result<(), SbiError> {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            // Path segments: none contains a '/'.
            .bind(format!("{}/{}/{}", key.realm, key.storage, key.id))
            .execute(&mut *c)
            .await
            .map_err(db_error)?;
        Ok(())
    }

    /// The Record, unless expired; with `lock`, its row locked for the
    /// transaction.
    pub(super) async fn get(
        c: &mut Conn,
        key: &Key,
        now: DateTime<Utc>,
        lock: bool,
    ) -> Result<Option<Record>, SbiError> {
        if lock {
            self::lock(c, key).await?;
        }
        let sql = format!(
            "SELECT meta, binding, version, modified FROM records \
             WHERE realm = $1 AND storage = $2 AND id = $3 AND (expires IS NULL OR expires > $4){}",
            if lock { " FOR UPDATE" } else { "" }
        );
        let Some(row) = sqlx::query(&sql)
            .bind(&key.realm)
            .bind(&key.storage)
            .bind(&key.id)
            .bind(now)
            .fetch_optional(&mut *c)
            .await
            .map_err(db_error)?
        else {
            return Ok(None);
        };
        let blocks = blocks(c, key).await?;
        record(&row, blocks).map(Some)
    }

    async fn next_version(c: &mut Conn) -> Result<u64, SbiError> {
        let v: i64 = sqlx::query_scalar("SELECT nextval('record_version')")
            .fetch_one(&mut *c)
            .await
            .map_err(db_error)?;
        Ok(v as u64)
    }

    /// Write a whole Record (replacing any, expired or not).
    pub(super) async fn write(
        c: &mut Conn,
        key: &Key,
        meta: RecordMeta,
        binding: Option<String>,
        blocks: Vec<Block>,
        now: DateTime<Utc>,
    ) -> Result<Record, SbiError> {
        let version = next_version(c).await?;
        sqlx::query(
            "INSERT INTO records (realm, storage, id, meta, version, modified, expires, binding) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             ON CONFLICT (realm, storage, id) DO UPDATE SET \
             meta = EXCLUDED.meta, version = EXCLUDED.version, modified = EXCLUDED.modified, \
             expires = EXCLUDED.expires, binding = EXCLUDED.binding",
        )
        .bind(&key.realm)
        .bind(&key.storage)
        .bind(&key.id)
        .bind(Json(&meta))
        .bind(version as i64)
        .bind(now)
        .bind(meta.ttl)
        .bind(&binding)
        .execute(&mut *c)
        .await
        .map_err(db_error)?;
        sqlx::query("DELETE FROM blocks WHERE realm = $1 AND storage = $2 AND record_id = $3")
            .bind(&key.realm)
            .bind(&key.storage)
            .bind(&key.id)
            .execute(&mut *c)
            .await
            .map_err(db_error)?;
        for b in &blocks {
            upsert_block(c, key, b).await?;
        }
        Ok(Record {
            meta,
            binding,
            blocks,
            version,
            modified: now,
        })
    }

    pub(super) async fn upsert_block(c: &mut Conn, key: &Key, b: &Block) -> Result<(), SbiError> {
        sqlx::query(
            "INSERT INTO blocks (realm, storage, record_id, block_id, content_type, body) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (realm, storage, record_id, block_id) DO UPDATE SET \
             content_type = EXCLUDED.content_type, body = EXCLUDED.body",
        )
        .bind(&key.realm)
        .bind(&key.storage)
        .bind(&key.id)
        .bind(&b.id)
        .bind(&b.content_type)
        .bind(&b.body)
        .execute(&mut *c)
        .await
        .map_err(db_error)?;
        Ok(())
    }

    /// Give a Record a new version (and, with `meta`, new meta): the
    /// Record after, with `blocks`.
    pub(super) async fn touch(
        c: &mut Conn,
        key: &Key,
        meta: Option<RecordMeta>,
        blocks: Vec<Block>,
        now: DateTime<Utc>,
    ) -> Result<Record, SbiError> {
        let version = next_version(c).await?;
        let row = match &meta {
            Some(meta) => sqlx::query(
                "UPDATE records SET meta = $4, expires = $5, version = $6, modified = $7 \
                 WHERE realm = $1 AND storage = $2 AND id = $3 RETURNING meta, binding, version, modified",
            )
            .bind(&key.realm)
            .bind(&key.storage)
            .bind(&key.id)
            .bind(Json(meta))
            .bind(meta.ttl)
            .bind(version as i64)
            .bind(now),
            None => sqlx::query(
                "UPDATE records SET version = $4, modified = $5 \
                 WHERE realm = $1 AND storage = $2 AND id = $3 RETURNING meta, binding, version, modified",
            )
            .bind(&key.realm)
            .bind(&key.storage)
            .bind(&key.id)
            .bind(version as i64)
            .bind(now),
        }
        .fetch_one(&mut *c)
        .await
        .map_err(db_error)?;
        record(&row, blocks)
    }

    pub(super) async fn delete(c: &mut Conn, key: &Key) -> Result<(), SbiError> {
        sqlx::query("DELETE FROM records WHERE realm = $1 AND storage = $2 AND id = $3")
            .bind(&key.realm)
            .bind(&key.storage)
            .bind(&key.id)
            .execute(&mut *c)
            .await
            .map_err(db_error)?;
        Ok(())
    }

    /// Whether the database can apply `e` exactly: equality comparisons
    /// and Record IDs, combined any way. Ordering comparisons (numbers or
    /// strings, as the filter decides) are left to the filter.
    fn exact(e: &Expression) -> bool {
        match e {
            Expression::Ids(_) => true,
            Expression::Comparison { op, .. } => matches!(op, Op::Eq | Op::Neq),
            Expression::Condition(_, units) => units.iter().all(exact),
        }
    }

    fn push(q: &mut QueryBuilder<'_, Postgres>, e: &Expression) {
        match e {
            Expression::Ids(ids) => {
                q.push("id = ANY(").push_bind(ids.clone()).push(")");
            }
            Expression::Comparison { op, tag, value } => {
                // As `records_tags` indexes it: a Record without tags has none.
                if *op == Op::Neq {
                    q.push("NOT ");
                }
                q.push("COALESCE(meta->'tags', '{}'::jsonb) @> ")
                    .push_bind(Json(serde_json::json!({ tag: [value] })));
            }
            Expression::Condition(cond, units) => {
                let joiner = match cond {
                    Cond::And => " AND ",
                    Cond::Or | Cond::Not => " OR ",
                };
                if *cond == Cond::Not {
                    q.push("NOT ");
                }
                q.push("(");
                for (i, u) in units.iter().enumerate() {
                    if i > 0 {
                        q.push(joiner);
                    }
                    q.push("(");
                    push(q, u);
                    q.push(")");
                }
                q.push(")");
            }
        }
    }

    pub(super) async fn search(
        pool: &PgPool,
        realm: &str,
        storage: &str,
        filter: Option<&Expression>,
        now: DateTime<Utc>,
    ) -> Result<Vec<(String, Record)>, SbiError> {
        let mut q =
            QueryBuilder::<Postgres>::new("SELECT id, meta, binding, version, modified FROM records WHERE realm = ");
        q.push_bind(realm.to_string())
            .push(" AND storage = ")
            .push_bind(storage.to_string())
            .push(" AND (expires IS NULL OR expires > ")
            .push_bind(now)
            .push(")");
        if let Some(f) = filter.filter(|f| exact(f)) {
            q.push(" AND (");
            push(&mut q, f);
            q.push(")");
        }
        let mut c = pool.acquire().await.map_err(db_error)?;
        let rows = q.build().fetch_all(&mut *c).await.map_err(db_error)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let id: String = row.try_get("id").map_err(db_error)?;
            let b = blocks(&mut c, &Key::new(realm, storage, &id)).await?;
            out.push((id, record(row, b)?));
        }
        Ok(out)
    }

    /// How many expired Records one sweep takes.
    const BATCH: i64 = 500;

    pub(super) async fn take_expired(pool: &PgPool, now: DateTime<Utc>) -> Result<Vec<(Key, Record)>, SbiError> {
        let mut tx = pool.begin().await.map_err(db_error)?;
        let rows = sqlx::query(
            "SELECT realm, storage, id, meta, binding, version, modified FROM records \
             WHERE expires <= $1 ORDER BY expires LIMIT $2 FOR UPDATE SKIP LOCKED",
        )
        .bind(now)
        .bind(BATCH)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_error)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let key = Key {
                realm: row.try_get("realm").map_err(db_error)?,
                storage: row.try_get("storage").map_err(db_error)?,
                id: row.try_get("id").map_err(db_error)?,
            };
            let b = blocks(&mut tx, &key).await?;
            let r = record(row, b)?;
            delete(&mut tx, &key).await?;
            out.push((key, r));
        }
        tx.commit().await.map_err(db_error)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use serde_json::json;

    fn key(id: &str) -> Key {
        Key::new("r", "s", id)
    }

    fn meta(tags: serde_json::Value) -> RecordMeta {
        serde_json::from_value(json!({ "tags": tags })).unwrap()
    }

    fn block(id: &str, body: &[u8]) -> Block {
        Block {
            id: id.into(),
            content_type: "application/octet-stream".into(),
            body: body.to_vec(),
        }
    }

    /// The same behaviour of every store.
    async fn behaves(s: &Store) {
        let now = Utc::now();
        let none = Conditions::default();

        // Put, conditionally.
        let created = match s
            .put(
                &key("a"),
                meta(json!({ "supi": ["imsi-1"] })),
                None,
                vec![block("x", b"1")],
                &none,
                now,
            )
            .await
            .unwrap()
        {
            Put::Created(r) => r,
            other => panic!("{other:?}"),
        };
        let absent = Conditions {
            if_none_match: Some("*".into()),
            ..Default::default()
        };
        let e = s
            .put(&key("a"), RecordMeta::default(), None, vec![], &absent, now)
            .await
            .unwrap_err();
        assert_eq!(e.status, StatusCode::PRECONDITION_FAILED);
        let stale = Conditions {
            if_match: Some("\"0\"".into()),
            ..Default::default()
        };
        assert!(
            s.put(&key("a"), RecordMeta::default(), None, vec![], &stale, now)
                .await
                .is_err()
        );
        let at = Conditions {
            if_match: Some(created.etag()),
            ..Default::default()
        };
        let Put::Updated { record, previous } = s
            .put(
                &key("a"),
                meta(json!({ "supi": ["imsi-1"], "tac": ["7"] })),
                None,
                vec![block("x", b"2"), block("y", b"3")],
                &at,
                now,
            )
            .await
            .unwrap()
        else {
            panic!("updated")
        };
        assert_eq!(previous.blocks, [block("x", b"1")]);
        assert!(record.version > created.version);

        // Get.
        let got = s.get(&key("a"), now).await.unwrap().unwrap();
        assert_eq!(got.blocks, [block("x", b"2"), block("y", b"3")], "in order");
        assert_eq!(got.meta.tags["tac"], ["7"]);
        assert_eq!(got.version, record.version);
        assert!(s.get(&Key::new("r", "other", "a"), now).await.unwrap().is_none());

        // Meta and Blocks.
        let r = s
            .patch_meta(&key("a"), now, |m| {
                let mut m = m.clone();
                m.tags.insert("guti".into(), vec!["g-1".into()]);
                Ok(m)
            })
            .await
            .unwrap()
            .unwrap();
        assert!(r.version > got.version);
        assert_eq!(r.blocks.len(), 2);
        let (created_block, r) = s.put_block(&key("a"), block("z", b"4"), now).await.unwrap().unwrap();
        assert!(created_block);
        assert_eq!(r.blocks.len(), 3);
        let (created_block, _) = s.put_block(&key("a"), block("x", b"5"), now).await.unwrap().unwrap();
        assert!(!created_block);
        assert_eq!(s.delete_block(&key("a"), "y", now).await.unwrap(), Some(true));
        assert_eq!(s.delete_block(&key("a"), "y", now).await.unwrap(), Some(false));
        let got = s.get(&key("a"), now).await.unwrap().unwrap();
        assert_eq!(got.blocks, [block("x", b"5"), block("z", b"4")]);
        assert_eq!(got.meta.tags["guti"], ["g-1"]);
        assert!(
            s.put_block(&key("missing"), block("x", b""), now)
                .await
                .unwrap()
                .is_none()
        );

        // Search.
        s.put(
            &key("b"),
            meta(json!({ "supi": ["imsi-2"], "tac": ["10"] })),
            None,
            vec![],
            &none,
            now,
        )
        .await
        .unwrap();
        s.put(&key("c"), RecordMeta::default(), None, vec![], &none, now)
            .await
            .unwrap();
        let ids = |found: Vec<(String, Record)>| found.into_iter().map(|(id, _)| id).collect::<Vec<_>>();
        let f = |v: serde_json::Value| Expression::parse(&v).unwrap();
        let search = |e: serde_json::Value| {
            let e = f(e);
            async move { ids(s.search("r", "s", Some(&e), now).await.unwrap()) }
        };
        assert_eq!(ids(s.search("r", "s", None, now).await.unwrap()), ["a", "b", "c"]);
        assert_eq!(
            search(json!({ "op": "EQ", "tag": "supi", "value": "imsi-2" })).await,
            ["b"]
        );
        assert_eq!(
            search(json!({ "op": "NEQ", "tag": "supi", "value": "imsi-2" })).await,
            ["a", "c"]
        );
        assert_eq!(
            search(json!({ "op": "GT", "tag": "tac", "value": "8" })).await,
            ["b"],
            "numerically"
        );
        assert_eq!(
            search(json!({ "cond": "NOT", "units": [{ "op": "EQ", "tag": "supi", "value": "imsi-1" }] })).await,
            ["b", "c"]
        );
        assert_eq!(
            search(json!({ "cond": "OR", "units": [
                { "recordIdList": ["c"] },
                { "cond": "AND", "units": [
                    { "op": "EQ", "tag": "supi", "value": "imsi-1" },
                    { "op": "EQ", "tag": "guti", "value": "g-1" },
                ] },
            ] }))
            .await,
            ["a", "c"]
        );

        // Delete.
        let gone = s
            .delete_matching(
                "r",
                "s",
                &f(json!({ "op": "EQ", "tag": "supi", "value": "imsi-2" })),
                now,
            )
            .await
            .unwrap();
        assert_eq!(gone, ["b"]);
        let stale = Conditions {
            if_match: Some("\"0\"".into()),
            ..Default::default()
        };
        assert!(s.delete(&key("c"), &stale, now).await.is_err());
        assert!(s.delete(&key("c"), &none, now).await.unwrap().is_some());
        assert!(s.delete(&key("c"), &none, now).await.unwrap().is_none());

        // Expiry.
        let soon: RecordMeta =
            serde_json::from_value(json!({ "ttl": (now + Duration::seconds(1)).to_rfc3339() })).unwrap();
        s.put(&key("t"), soon, None, vec![block("timer", b"t3512")], &none, now)
            .await
            .unwrap();
        assert!(s.take_expired(now).await.unwrap().is_empty());
        let later = now + Duration::seconds(2);
        assert!(
            s.get(&key("t"), later).await.unwrap().is_none(),
            "expired, not yet swept"
        );
        let expired = s.take_expired(later).await.unwrap();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0, key("t"));
        assert_eq!(expired[0].1.blocks, [block("timer", b"t3512")]);
        assert!(s.take_expired(later).await.unwrap().is_empty());
        assert_eq!(ids(s.search("r", "s", None, later).await.unwrap()), ["a"]);
    }

    /// Of writers racing to create one Record if absent, one wins.
    async fn one_creator(s: &Store) {
        let now = Utc::now();
        let absent = Conditions {
            if_none_match: Some("*".into()),
            ..Default::default()
        };
        let tries = (0..16).map(|i| {
            let (s, absent) = (s.clone(), absent.clone());
            tokio::spawn(async move {
                let blocks = vec![block("who", i.to_string().as_bytes())];
                s.put(&key("race"), RecordMeta::default(), None, blocks, &absent, now)
                    .await
            })
        });
        let mut won = 0;
        for t in tries.collect::<Vec<_>>() {
            match t.await.unwrap() {
                Ok(Put::Created(_)) => won += 1,
                Ok(other) => panic!("{other:?}"),
                Err(e) => assert_eq!(e.status, StatusCode::PRECONDITION_FAILED),
            }
        }
        assert_eq!(won, 1);
    }

    #[tokio::test]
    async fn memory() {
        behaves(&Store::memory()).await;
        one_creator(&Store::memory()).await;
    }

    #[tokio::test]
    async fn postgres() {
        let Ok(url) = std::env::var("CORUS_TEST_DATABASE_URL") else {
            eprintln!("CORUS_TEST_DATABASE_URL is not set; testing the in-memory store only");
            return;
        };
        // A schema of its own, dropped after.
        let schema = format!("udsf_test_{}", uuid::Uuid::new_v4().simple());
        let store = Store::postgres(&url, 8, &schema).await.unwrap();
        behaves(&store).await;
        one_creator(&store).await;
        let Store::Postgres(pool) = &store else { unreachable!() };
        sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
            .execute(pool)
            .await
            .unwrap();
    }

    #[test]
    fn schema_names() {
        assert!(valid_schema("udsf"));
        assert!(valid_schema("udsf_test_1"));
        assert!(!valid_schema("Udsf"));
        assert!(!valid_schema("udsf; DROP"));
        assert!(!valid_schema("1udsf"));
    }
}
