//! Where an NF keeps its managed-object tree, so that it survives restarts
//! and heals (ADR 0006 §6). In a VNF package this is the store VNFC; outside
//! one, a PostgreSQL database named in the NF's bootstrap. Each NF keeps
//! one row, under its own key.
//!
//! An NF may run as several workers on one store. Then:
//! - writes are serialised across workers ([`Store::begin`]), and each
//!   commit gets the next version;
//! - each commit is announced to the other workers ([`Store::changes`]),
//!   which load and apply it;
//! - the notifications a commit causes go into an outbox in the same
//!   transaction, and one worker, the notifier ([`Worker::notifier`]),
//!   delivers them in order and sends the heartbeats, so a consumer hears
//!   one producer;
//! - each worker holds a membership ([`Worker`]), so a worker that stops
//!   can tell whether others still serve ([`Worker::others`]).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Connection, PgConnection, PgPool, Postgres, Transaction};
use tokio::sync::watch;

/// The bootstrap's `[mns.store]` table.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum StoreConfig {
    /// In memory: the tree is lost on restart. Tests only.
    #[default]
    Memory,
    /// PostgreSQL: the tables are created on start if missing.
    #[serde(rename_all = "kebab-case")]
    Postgres {
        /// Such as `postgres://corus:secret@localhost/corus`.
        url: String,
    },
}

/// The channel commits and outbox entries are announced on.
const CHANNEL: &str = "corus_mns";
/// The first key of the advisory locks, per purpose; the second is the
/// NF's key, hashed.
const LOCK_WRITE: i32 = 0x636f_7201;
const LOCK_WORKERS: i32 = 0x636f_7202;
const LOCK_NOTIFIER: i32 = 0x636f_7203;
/// Creating the tables.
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

/// A notification a commit caused, for the notifier to deliver.
#[derive(Debug, Clone, PartialEq)]
pub struct Outgoing {
    /// The subscription's id (its DN) and where it is delivered.
    pub subscription: String,
    pub recipient: String,
    /// The notification, without `notificationId` and `sequenceNo`, which
    /// the notifier assigns.
    pub body: Value,
}

#[derive(Clone)]
pub enum Store {
    Memory(Arc<Memory>),
    Postgres {
        pool: PgPool,
        options: Box<PgConnectOptions>,
        key: String,
    },
}

impl std::fmt::Debug for Store {
    // Not the connection options: they hold the password.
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

#[derive(Debug)]
pub struct Memory {
    stored: Mutex<Option<Stored>>,
    /// The workers' slots, mail and records ([`crate::peers`]).
    pub(crate) peers: Mutex<crate::peers::MemoryPeers>,
    /// Bumped on every commit, for other workers on the same store.
    changes: watch::Sender<u64>,
}

impl Store {
    pub fn memory() -> Self {
        Store::Memory(Arc::new(Memory {
            stored: Mutex::new(None),
            peers: Mutex::default(),
            changes: watch::channel(0).0,
        }))
    }

    /// Open the store, keeping this NF's tree under `key`.
    pub async fn open(config: &StoreConfig, key: &str) -> anyhow::Result<Self> {
        match config {
            StoreConfig::Memory => Ok(Store::memory()),
            StoreConfig::Postgres { url } => {
                let options: PgConnectOptions = url.parse()?;
                let pool = PgPoolOptions::new()
                    .max_connections(4)
                    .connect_with(options.clone())
                    .await?;
                // Workers starting together would race creating the
                // tables: one at a time.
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
                    "CREATE TABLE IF NOT EXISTS mns_outbox (
                        id BIGSERIAL PRIMARY KEY,
                        key TEXT NOT NULL,
                        subscription TEXT NOT NULL,
                        recipient TEXT NOT NULL,
                        body JSONB NOT NULL
                    )",
                    // The workers' slots, mail and records (crate::peers).
                    "CREATE TABLE IF NOT EXISTS mns_workers (
                        key TEXT NOT NULL,
                        slot INT NOT NULL,
                        info JSONB NOT NULL,
                        joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                        PRIMARY KEY (key, slot)
                    )",
                    "CREATE TABLE IF NOT EXISTS mns_mail (
                        id BIGSERIAL PRIMARY KEY,
                        key TEXT NOT NULL,
                        slot INT NOT NULL,
                        body BYTEA NOT NULL,
                        sent_at TIMESTAMPTZ NOT NULL DEFAULT now()
                    )",
                    "CREATE INDEX IF NOT EXISTS mns_mail_to ON mns_mail (key, slot)",
                    "CREATE TABLE IF NOT EXISTS mns_records (
                        key TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        id TEXT NOT NULL,
                        value JSONB NOT NULL,
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                        PRIMARY KEY (key, kind, id)
                    )",
                ] {
                    sqlx::query(ddl).execute(&mut *tx).await?;
                }
                tx.commit().await?;
                Ok(Store::Postgres {
                    pool,
                    options: Box::new(options),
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
            Store::Postgres { pool, key, .. } => {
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
        self.begin().await?.commit(tree, &[]).await?;
        Ok(())
    }

    /// Start a write: until it is committed or dropped, no other worker on
    /// this store writes. [`Write::stored`] is the latest commit.
    pub async fn begin(&self) -> anyhow::Result<Write> {
        match self {
            Store::Memory(m) => Ok(Write {
                stored: m.stored.lock().expect("store lock").clone(),
                inner: WriteInner::Memory(m.clone()),
            }),
            Store::Postgres { pool, key, .. } => {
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

    /// A signal that changes whenever another worker may have committed
    /// (or the announcements may have been missed): then load and compare
    /// versions.
    pub async fn changes(&self) -> anyhow::Result<watch::Receiver<u64>> {
        match self {
            Store::Memory(m) => Ok(m.changes.subscribe()),
            Store::Postgres { pool, key, .. } => {
                let mut listener = sqlx::postgres::PgListener::connect_with(pool).await?;
                listener.listen(CHANNEL).await?;
                let (tx, rx) = watch::channel(0u64);
                let key = key.clone();
                tokio::spawn(async move {
                    loop {
                        match listener.try_recv().await {
                            Ok(Some(n)) => {
                                if n.payload() == key {
                                    tx.send_modify(|n| *n += 1);
                                }
                            }
                            // The connection was lost and is restored on the
                            // next call: announcements may have been missed.
                            Ok(None) => tx.send_modify(|n| *n += 1),
                            Err(e) => {
                                tracing::warn!(error = %e, "the store's change announcements");
                                tokio::time::sleep(Duration::from_secs(1)).await;
                            }
                        }
                        if tx.is_closed() {
                            return;
                        }
                    }
                });
                Ok(rx)
            }
        }
    }

    /// Join the NF's workers on this store; see [`Worker`].
    pub async fn join(&self) -> Worker {
        match self {
            Store::Memory(_) => Worker {
                notifier: watch::channel(true).1,
                inner: WorkerInner::Memory,
            },
            Store::Postgres { pool, options, key } => {
                let (tx, rx) = watch::channel(false);
                let task = tokio::spawn(membership((**options).clone(), key.clone(), tx));
                Worker {
                    notifier: rx,
                    inner: WorkerInner::Postgres {
                        pool: pool.clone(),
                        key: key.clone(),
                        task,
                    },
                }
            }
        }
    }

    /// Take the outbox's notifications, oldest first.
    pub async fn take_outbox(&self) -> anyhow::Result<Vec<Outgoing>> {
        match self {
            Store::Memory(_) => Ok(Vec::new()),
            Store::Postgres { pool, key, .. } => {
                let rows: Vec<(i64, String, String, Value)> =
                    sqlx::query_as("DELETE FROM mns_outbox WHERE key = $1 RETURNING id, subscription, recipient, body")
                        .bind(key)
                        .fetch_all(pool)
                        .await?;
                let mut rows = rows;
                rows.sort_by_key(|r| r.0);
                Ok(rows
                    .into_iter()
                    .map(|(_, subscription, recipient, body)| Outgoing {
                        subscription,
                        recipient,
                        body,
                    })
                    .collect())
            }
        }
    }

    /// Whether this store is shared by workers in other processes: then
    /// notifications go through the outbox.
    pub fn is_shared(&self) -> bool {
        matches!(self, Store::Postgres { .. })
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

    /// Commit `tree` as the next version, with the notifications it causes,
    /// and announce it. Returns the version.
    pub async fn commit(self, tree: &Value, outgoing: &[Outgoing]) -> anyhow::Result<i64> {
        let version = self.stored.as_ref().map_or(1, |s| s.version + 1);
        match self.inner {
            WriteInner::Memory(m) => {
                *m.stored.lock().expect("store lock") = Some(Stored {
                    tree: tree.clone(),
                    version,
                });
                m.changes.send_modify(|n| *n += 1);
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
                for o in outgoing {
                    sqlx::query("INSERT INTO mns_outbox (key, subscription, recipient, body) VALUES ($1, $2, $3, $4)")
                        .bind(&key)
                        .bind(&o.subscription)
                        .bind(&o.recipient)
                        .bind(&o.body)
                        .execute(&mut *tx)
                        .await?;
                }
                // Delivered when the transaction commits.
                sqlx::query("SELECT pg_notify($1, $2)")
                    .bind(CHANNEL)
                    .bind(&key)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
            }
        }
        Ok(version)
    }
}

/// This worker's membership of the NF's workers on a store, held while it
/// lives: on PostgreSQL, a connection holding a shared advisory lock, and
/// trying for the exclusive notifier lock.
#[derive(Debug)]
pub struct Worker {
    notifier: watch::Receiver<bool>,
    inner: WorkerInner,
}

#[derive(Debug)]
enum WorkerInner {
    Memory,
    Postgres {
        pool: PgPool,
        key: String,
        task: tokio::task::JoinHandle<()>,
    },
}

impl Worker {
    /// Whether this worker is the notifier: the one that delivers the
    /// outbox and sends heartbeats. Changes when it becomes or stops being
    /// it.
    pub fn notifier(&self) -> watch::Receiver<bool> {
        self.notifier.clone()
    }

    /// How many other workers hold memberships now.
    pub async fn others(&self) -> anyhow::Result<i64> {
        match &self.inner {
            WorkerInner::Memory => Ok(0),
            WorkerInner::Postgres { pool, key, .. } => {
                let n: i64 = sqlx::query_scalar(&format!(
                    "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted
                       AND classid::int8 = $1 AND objid::int8 = {KEY_HASH} AND objsubid = 2"
                ))
                .bind(LOCK_WORKERS as i64)
                .bind(key)
                .fetch_one(pool)
                .await?;
                Ok((n - 1).max(0))
            }
        }
    }

    /// Leave: release the membership (and the notifier role).
    pub fn leave(self) {}
}

impl Drop for Worker {
    fn drop(&mut self) {
        if let WorkerInner::Postgres { task, .. } = &self.inner {
            task.abort();
        }
    }
}

/// Hold a membership and try for the notifier role, reconnecting as
/// needed. The locks are the connection's: they go with it.
async fn membership(options: PgConnectOptions, key: String, notifier: watch::Sender<bool>) {
    loop {
        let mut conn = match PgConnection::connect_with(&options).await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "joining the NF's workers: the store cannot be reached");
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        let joined = sqlx::query(&format!("SELECT pg_advisory_lock_shared($1, {KEY_HASH})"))
            .bind(LOCK_WORKERS)
            .bind(&key)
            .execute(&mut conn)
            .await;
        if let Err(e) = joined {
            tracing::warn!(error = %e, "joining the NF's workers");
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        }
        loop {
            let lead = if *notifier.borrow() {
                // Still connected, so still holding it.
                sqlx::query("SELECT 1").execute(&mut conn).await.map(|_| true)
            } else {
                sqlx::query_scalar::<_, bool>(&format!("SELECT pg_try_advisory_lock($1, {KEY_HASH})"))
                    .bind(LOCK_NOTIFIER)
                    .bind(&key)
                    .fetch_one(&mut conn)
                    .await
            };
            match lead {
                Ok(lead) => {
                    if lead != *notifier.borrow() {
                        tracing::info!(notifier = lead, "this worker's notifier role");
                        notifier.send_replace(lead);
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "the NF's workers: the store connection was lost");
                    notifier.send_replace(false);
                    let _ = conn.close().await;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
}
