//! Where an NF keeps its managed-object tree, so that it survives restarts
//! and heals (ADR 0006 §6). Each NF instance runs one worker, the only
//! writer of its tree; a write still checks that nothing else wrote since
//! it read ([`Store::begin`]), and each commit gets the next version.
//!
//! - In memory: tests and lab runs; lost on restart.
//! - PostgreSQL: the UDR's and the UDSF's store, which they keep for their
//!   own data anyway; also outside a VNF, a database named in the
//!   bootstrap. Each NF keeps one row, under its own key.

use std::sync::{Arc, Mutex};

use serde::Deserialize;
use serde_json::Value;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgPool, Postgres, Transaction};

/// The bootstrap's `[mns.store]` table.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum StoreConfig {
    /// In memory: the tree is lost on restart. Tests only.
    #[default]
    Memory,
    /// PostgreSQL: the table is created on start if missing.
    #[serde(rename_all = "kebab-case")]
    Postgres {
        /// Such as `postgres://corus:secret@localhost/corus`.
        url: String,
    },
}

/// The first key of the advisory lock a write holds; the second is the
/// NF's key, hashed.
const LOCK_WRITE: i32 = 0x636f_7201;
/// Creating the table.
const LOCK_SCHEMA: i64 = 0x636f_7204;
/// The NF's key as the second key of an advisory lock.
const KEY_HASH: &str = "hashtext($2) & 2147483647";

/// A stored tree and its version: 1 for the first commit, then one more
/// for each.
#[derive(Debug, Clone, PartialEq)]
pub struct Stored {
    pub tree: Value,
    pub version: i64,
}

#[derive(Clone)]
pub enum Store {
    Memory(Arc<Memory>),
    Postgres { pool: PgPool, key: String },
}

impl std::fmt::Debug for Store {
    // Not the pool's options: they hold the password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Store::Memory(_) => f.write_str("Store::Memory"),
            Store::Postgres { key, .. } => f
                .debug_struct("Store::Postgres")
                .field("key", key)
                .finish_non_exhaustive(),
        }
    }
}

#[derive(Debug, Default)]
pub struct Memory {
    stored: Mutex<Option<Stored>>,
}

impl Store {
    pub fn memory() -> Self {
        Store::Memory(Arc::default())
    }

    /// Open the store, keeping this NF's tree under `key`.
    pub async fn open(config: &StoreConfig, key: &str) -> anyhow::Result<Self> {
        match config {
            StoreConfig::Memory => Ok(Store::memory()),
            StoreConfig::Postgres { url } => {
                let options: PgConnectOptions = url.parse()?;
                let pool = PgPoolOptions::new().max_connections(4).connect_with(options).await?;
                // Processes starting together would race creating the
                // table: one at a time.
                let mut tx = pool.begin().await?;
                sqlx::query("SELECT pg_advisory_xact_lock($1)")
                    .bind(LOCK_SCHEMA)
                    .execute(&mut *tx)
                    .await?;
                for ddl in [
                    "CREATE TABLE IF NOT EXISTS mns_nrm (
                        key TEXT PRIMARY KEY,
                        tree JSONB NOT NULL,
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
                    )",
                    "ALTER TABLE mns_nrm ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1",
                ] {
                    sqlx::query(ddl).execute(&mut *tx).await?;
                }
                tx.commit().await?;
                Ok(Store::Postgres {
                    pool,
                    key: key.to_string(),
                })
            }
        }
    }

    /// The stored tree, if any.
    pub async fn load(&self) -> anyhow::Result<Option<Value>> {
        Ok(self.load_versioned().await?.map(|s| s.tree))
    }

    /// The stored tree and its version, if any.
    pub async fn load_versioned(&self) -> anyhow::Result<Option<Stored>> {
        match self {
            Store::Memory(m) => Ok(m.stored.lock().expect("store lock").clone()),
            Store::Postgres { pool, key } => {
                let row: Option<(Value, i64)> = sqlx::query_as("SELECT tree, version FROM mns_nrm WHERE key = $1")
                    .bind(key)
                    .fetch_optional(pool)
                    .await?;
                Ok(row.map(|(tree, version)| Stored { tree, version }))
            }
        }
    }

    /// Replace the stored tree. A crash leaves the old tree or the new one.
    pub async fn save(&self, tree: &Value) -> anyhow::Result<()> {
        self.begin().await?.commit(tree).await?;
        Ok(())
    }

    /// Start a write: [`Write::stored`] is the latest commit, and the
    /// commit fails if another one comes first.
    pub async fn begin(&self) -> anyhow::Result<Write> {
        match self {
            Store::Memory(m) => Ok(Write {
                stored: m.stored.lock().expect("store lock").clone(),
                inner: WriteInner::Memory(m.clone()),
            }),
            Store::Postgres { pool, key } => {
                let mut tx = pool.begin().await?;
                sqlx::query(&format!("SELECT pg_advisory_xact_lock($1, {KEY_HASH})"))
                    .bind(LOCK_WRITE)
                    .bind(key)
                    .execute(&mut *tx)
                    .await?;
                let row: Option<(Value, i64)> = sqlx::query_as("SELECT tree, version FROM mns_nrm WHERE key = $1")
                    .bind(key)
                    .fetch_optional(&mut *tx)
                    .await?;
                Ok(Write {
                    stored: row.map(|(tree, version)| Stored { tree, version }),
                    inner: WriteInner::Postgres { tx, key: key.clone() },
                })
            }
        }
    }
}

/// A write in progress; see [`Store::begin`].
pub struct Write {
    stored: Option<Stored>,
    inner: WriteInner,
}

enum WriteInner {
    Memory(Arc<Memory>),
    Postgres {
        tx: Transaction<'static, Postgres>,
        key: String,
    },
}

impl std::fmt::Debug for Write {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Write")
            .field("stored", &self.stored)
            .finish_non_exhaustive()
    }
}

impl Write {
    /// The latest commit, which this write follows.
    pub fn stored(&self) -> Option<&Stored> {
        self.stored.as_ref()
    }

    /// Commit `tree` as the next version. Returns the version.
    pub async fn commit(self, tree: &Value) -> anyhow::Result<i64> {
        let version = self.stored.as_ref().map_or(1, |s| s.version + 1);
        match self.inner {
            WriteInner::Memory(m) => {
                let mut stored = m.stored.lock().expect("store lock");
                if stored.as_ref().map(|s| s.version) != self.stored.as_ref().map(|s| s.version) {
                    anyhow::bail!("the managed objects changed since they were read");
                }
                *stored = Some(Stored {
                    tree: tree.clone(),
                    version,
                });
            }
            WriteInner::Postgres { mut tx, key } => {
                sqlx::query(
                    "INSERT INTO mns_nrm (key, tree, version) VALUES ($1, $2, $3)
                     ON CONFLICT (key) DO UPDATE SET tree = EXCLUDED.tree, version = EXCLUDED.version, updated_at = now()",
                )
                .bind(&key)
                .bind(tree)
                .bind(version)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
            }
        }
        Ok(version)
    }
}
