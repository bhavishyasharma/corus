//! What the workers of one NF share besides its managed objects (ADR 0006
//! §6): who the others are, mail between them, and records they all read.
//! The store holds it; nothing outside the VNF sees it.
//!
//! - **Slots.** Each worker holds a slot, a small number no other live
//!   worker of the NF holds, for as long as it lives. An NF uses it to make
//!   identifiers unique across its workers (the AMF: AMF UE NGAP IDs).
//! - **Members.** Each worker publishes what the others need of it (the
//!   AMF: its N2 and SBI addresses), and sees the live workers' as they
//!   come and go.
//! - **Mail.** A worker sends octets to another by its slot. Mail to a
//!   worker that went, or that waits more than [`MAIL_LIFETIME`], is lost.
//! - **Records.** JSON values by kind and ID, the latest write winning;
//!   listed by kind.
//!
//! On PostgreSQL a worker's slot is an advisory lock its own connection
//! holds, so it goes with a worker that dies; in memory (tests) the workers
//! are in one process.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use sqlx::postgres::{PgConnectOptions, PgListener};
use sqlx::{Connection, PgConnection, PgPool};
use tokio::sync::{mpsc, watch};

use crate::store::{Memory, Store};

/// Mail older than this is dropped unread.
pub const MAIL_LIFETIME: Duration = Duration::from_secs(5);
/// How often the members are looked at, besides when one joins.
const LOOK: Duration = Duration::from_secs(2);
/// The channels joins and mail are announced on.
const JOINED: &str = "corus_mns_workers";
const MAIL: &str = "corus_mns_mail";
/// A slot's advisory lock: the NF's key, hashed with this suffix, and the
/// slot.
const SLOT_HASH: &str = "hashtext($1 || '/slots') & 2147483647";

/// The live workers' published details, by slot.
pub type Members = BTreeMap<u16, Value>;

/// This worker's place among the NF's workers; see the module. Dropping it
/// leaves.
pub struct Peers {
    slot: u16,
    members: watch::Receiver<Members>,
    inbox: Option<mpsc::Receiver<Vec<u8>>>,
    inner: Inner,
}

enum Inner {
    Memory(Arc<Memory>),
    Postgres {
        pool: PgPool,
        key: String,
        tasks: Vec<tokio::task::JoinHandle<()>>,
    },
}

impl std::fmt::Debug for Peers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Peers")
            .field("slot", &self.slot)
            .finish_non_exhaustive()
    }
}

/// The workers in one process, on a memory store.
#[derive(Debug, Default)]
pub(crate) struct MemoryPeers {
    slots: BTreeMap<u16, (Value, mpsc::Sender<Vec<u8>>)>,
    records: HashMap<(String, String), Value>,
    members: Option<watch::Sender<Members>>,
}

impl MemoryPeers {
    fn members(&self) -> Members {
        self.slots.iter().map(|(s, (info, _))| (*s, info.clone())).collect()
    }

    fn announce(&mut self) {
        let members = self.members();
        if let Some(tx) = &self.members {
            tx.send_replace(members);
        }
    }
}

impl Store {
    /// Join the NF's workers with a slot below `slots`, publishing `info`.
    /// Waits while every slot is taken.
    pub async fn peers(&self, info: Value, slots: u16) -> Peers {
        match self {
            Store::Memory(m) => {
                let (tx, rx) = mpsc::channel(256);
                let mut wait = Duration::from_millis(10);
                let slot = loop {
                    let free = {
                        let mut peers = m.peers.lock().expect("peers lock");
                        let free = (0..slots).find(|s| !peers.slots.contains_key(s));
                        if let Some(slot) = free {
                            peers.slots.insert(slot, (info.clone(), tx.clone()));
                        }
                        free
                    };
                    if let Some(slot) = free {
                        break slot;
                    }
                    tokio::time::sleep(wait).await;
                    wait = (wait * 2).min(LOOK);
                };
                let members = {
                    let mut peers = m.peers.lock().expect("peers lock");
                    let members = peers
                        .members
                        .get_or_insert_with(|| watch::channel(Members::new()).0)
                        .subscribe();
                    peers.announce();
                    members
                };
                Peers {
                    slot,
                    members,
                    inbox: Some(rx),
                    inner: Inner::Memory(m.clone()),
                }
            }
            Store::Postgres { pool, options, key } => {
                let (slot, conn) = claim(options, key, &info, slots).await;
                let (members_tx, members) = watch::channel(Members::new());
                let (mail_tx, inbox) = mpsc::channel(256);
                let tasks = vec![
                    tokio::spawn(hold((**options).clone(), key.clone(), info, slot, conn)),
                    tokio::spawn(look(pool.clone(), key.clone(), members_tx)),
                    tokio::spawn(deliver(pool.clone(), key.clone(), slot, mail_tx)),
                ];
                Peers {
                    slot,
                    members,
                    inbox: Some(inbox),
                    inner: Inner::Postgres {
                        pool: pool.clone(),
                        key: key.clone(),
                        tasks,
                    },
                }
            }
        }
    }
}

impl Peers {
    /// This worker's slot.
    pub fn slot(&self) -> u16 {
        self.slot
    }

    /// The live workers, this one included, as they change.
    pub fn members(&self) -> watch::Receiver<Members> {
        self.members.clone()
    }

    /// The mail sent to this worker; taken once.
    pub fn inbox(&mut self) -> Option<mpsc::Receiver<Vec<u8>>> {
        self.inbox.take()
    }

    /// Send `body` to the worker in `slot`.
    pub async fn send(&self, slot: u16, body: &[u8]) -> anyhow::Result<()> {
        match &self.inner {
            Inner::Memory(m) => {
                let to = m
                    .peers
                    .lock()
                    .expect("peers lock")
                    .slots
                    .get(&slot)
                    .map(|(_, tx)| tx.clone());
                let to = to.ok_or_else(|| anyhow::anyhow!("no worker in slot {slot}"))?;
                to.try_send(body.to_vec())
                    .map_err(|_| anyhow::anyhow!("the worker in slot {slot} is not reading its mail"))
            }
            Inner::Postgres { pool, key, .. } => {
                let mut tx = pool.begin().await?;
                sqlx::query("INSERT INTO mns_mail (key, slot, body) VALUES ($1, $2, $3)")
                    .bind(key)
                    .bind(i32::from(slot))
                    .bind(body)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query("SELECT pg_notify($1, $2)")
                    .bind(MAIL)
                    .bind(format!("{key}/{slot}"))
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
                Ok(())
            }
        }
    }

    /// Write the record `kind`/`id`.
    pub async fn put(&self, kind: &str, id: &str, value: &Value) -> anyhow::Result<()> {
        match &self.inner {
            Inner::Memory(m) => {
                m.peers
                    .lock()
                    .expect("peers lock")
                    .records
                    .insert((kind.to_string(), id.to_string()), value.clone());
                Ok(())
            }
            Inner::Postgres { pool, key, .. } => {
                sqlx::query(
                    "INSERT INTO mns_records (key, kind, id, value) VALUES ($1, $2, $3, $4)
                     ON CONFLICT (key, kind, id) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
                )
                .bind(key)
                .bind(kind)
                .bind(id)
                .bind(value)
                .execute(pool)
                .await?;
                Ok(())
            }
        }
    }

    /// The record `kind`/`id`, if there is one.
    pub async fn get(&self, kind: &str, id: &str) -> anyhow::Result<Option<Value>> {
        match &self.inner {
            Inner::Memory(m) => Ok(m
                .peers
                .lock()
                .expect("peers lock")
                .records
                .get(&(kind.to_string(), id.to_string()))
                .cloned()),
            Inner::Postgres { pool, key, .. } => Ok(sqlx::query_scalar(
                "SELECT value FROM mns_records WHERE key = $1 AND kind = $2 AND id = $3",
            )
            .bind(key)
            .bind(kind)
            .bind(id)
            .fetch_optional(pool)
            .await?),
        }
    }

    /// Every record of `kind`, by ID.
    pub async fn list(&self, kind: &str) -> anyhow::Result<BTreeMap<String, Value>> {
        match &self.inner {
            Inner::Memory(m) => Ok(m
                .peers
                .lock()
                .expect("peers lock")
                .records
                .iter()
                .filter(|((k, _), _)| k == kind)
                .map(|((_, id), v)| (id.clone(), v.clone()))
                .collect()),
            Inner::Postgres { pool, key, .. } => {
                let rows: Vec<(String, Value)> =
                    sqlx::query_as("SELECT id, value FROM mns_records WHERE key = $1 AND kind = $2")
                        .bind(key)
                        .bind(kind)
                        .fetch_all(pool)
                        .await?;
                Ok(rows.into_iter().collect())
            }
        }
    }

    /// Remove the record `kind`/`id`; whether there was one.
    pub async fn remove(&self, kind: &str, id: &str) -> anyhow::Result<bool> {
        match &self.inner {
            Inner::Memory(m) => Ok(m
                .peers
                .lock()
                .expect("peers lock")
                .records
                .remove(&(kind.to_string(), id.to_string()))
                .is_some()),
            Inner::Postgres { pool, key, .. } => Ok(sqlx::query(
                "DELETE FROM mns_records WHERE key = $1 AND kind = $2 AND id = $3",
            )
            .bind(key)
            .bind(kind)
            .bind(id)
            .execute(pool)
            .await?
            .rows_affected()
                > 0),
        }
    }
}

impl Drop for Peers {
    fn drop(&mut self) {
        match &self.inner {
            Inner::Memory(m) => {
                let mut peers = m.peers.lock().expect("peers lock");
                peers.slots.remove(&self.slot);
                peers.announce();
            }
            Inner::Postgres { tasks, .. } => tasks.iter().for_each(|t| t.abort()),
        }
    }
}

/// Take a free slot below `slots`, on a connection of its own, and publish
/// `info` in it. Waits until one is free.
async fn claim(options: &PgConnectOptions, key: &str, info: &Value, slots: u16) -> (u16, PgConnection) {
    let mut wait = Duration::from_millis(100);
    loop {
        match try_claim(options, key, info, 0..slots).await {
            Ok(Some(claimed)) => return claimed,
            Ok(None) => tracing::warn!(slots, "every worker slot is taken; waiting"),
            Err(e) => tracing::warn!(error = %e, "taking a worker slot: the store cannot be reached"),
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(LOOK);
    }
}

async fn try_claim(
    options: &PgConnectOptions,
    key: &str,
    info: &Value,
    candidates: impl IntoIterator<Item = u16>,
) -> anyhow::Result<Option<(u16, PgConnection)>> {
    let mut conn = PgConnection::connect_with(options).await?;
    for slot in candidates {
        let taken: bool = sqlx::query_scalar(&format!("SELECT pg_try_advisory_lock({SLOT_HASH}, $2)"))
            .bind(key)
            .bind(i32::from(slot))
            .fetch_one(&mut conn)
            .await?;
        if !taken {
            continue;
        }
        // Mail left for a worker that held the slot before is not ours.
        sqlx::query("DELETE FROM mns_mail WHERE key = $1 AND slot = $2")
            .bind(key)
            .bind(i32::from(slot))
            .execute(&mut conn)
            .await?;
        sqlx::query(
            "INSERT INTO mns_workers (key, slot, info) VALUES ($1, $2, $3)
             ON CONFLICT (key, slot) DO UPDATE SET info = EXCLUDED.info, joined_at = now()",
        )
        .bind(key)
        .bind(i32::from(slot))
        .bind(info)
        .execute(&mut conn)
        .await?;
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(JOINED)
            .bind(key)
            .execute(&mut conn)
            .await?;
        tracing::info!(slot, "joined the NF's workers");
        return Ok(Some((slot, conn)));
    }
    Ok(None)
}

/// Keep the slot's connection, taking the slot again if it is lost. Another
/// worker may take it meanwhile: then this one has none until it is free.
async fn hold(options: PgConnectOptions, key: String, info: Value, slot: u16, mut conn: PgConnection) {
    loop {
        tokio::time::sleep(LOOK).await;
        if sqlx::query("SELECT 1").execute(&mut conn).await.is_ok() {
            continue;
        }
        tracing::warn!(slot, "the store connection holding this worker's slot was lost");
        let _ = conn.close().await;
        conn = loop {
            match try_claim(&options, &key, &info, [slot]).await {
                Ok(Some((_, c))) => break c,
                Ok(None) => tracing::error!(slot, "another worker holds this worker's slot"),
                Err(e) => tracing::warn!(error = %e, "taking the worker slot again"),
            }
            tokio::time::sleep(LOOK).await;
        };
    }
}

/// The live workers: those whose slot lock is held.
async fn live(pool: &PgPool, key: &str) -> anyhow::Result<Members> {
    let rows: Vec<(i32, Value)> = sqlx::query_as(&format!(
        "SELECT w.slot, w.info FROM mns_workers w WHERE w.key = $1 AND EXISTS (
           SELECT 1 FROM pg_locks l WHERE l.locktype = 'advisory' AND l.granted AND l.objsubid = 2
             AND l.classid::int8 = {SLOT_HASH} AND l.objid::int8 = w.slot)"
    ))
    .bind(key)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(slot, info)| Some((u16::try_from(slot).ok()?, info)))
        .collect())
}

/// Look at the members when one joins, and every [`LOOK`] for those gone.
async fn look(pool: PgPool, key: String, members: watch::Sender<Members>) {
    let mut listener = None;
    loop {
        match live(&pool, &key).await {
            Ok(now) => {
                members.send_if_modified(|m| {
                    let changed = *m != now;
                    *m = now;
                    changed
                });
            }
            Err(e) => tracing::warn!(error = %e, "looking at the NF's workers"),
        }
        if listener.is_none() {
            listener = match PgListener::connect_with(&pool).await {
                Ok(mut l) => l.listen(JOINED).await.is_ok().then_some(l),
                Err(_) => None,
            };
        }
        match listener.as_mut() {
            Some(l) => {
                if let Ok(Err(_)) = tokio::time::timeout(LOOK, l.try_recv()).await {
                    listener = None;
                }
            }
            None => tokio::time::sleep(LOOK).await,
        }
        if members.is_closed() {
            return;
        }
    }
}

/// Deliver this slot's mail as it is announced, and look every second.
async fn deliver(pool: PgPool, key: String, slot: u16, inbox: mpsc::Sender<Vec<u8>>) {
    let mut listener = None;
    let lifetime = MAIL_LIFETIME.as_secs_f64();
    loop {
        let taken: Result<Vec<(i64, Vec<u8>, bool)>, _> = sqlx::query_as(
            "DELETE FROM mns_mail WHERE key = $1 AND slot = $2
             RETURNING id, body, sent_at > now() - make_interval(secs => $3)",
        )
        .bind(&key)
        .bind(i32::from(slot))
        .bind(lifetime)
        .fetch_all(&pool)
        .await;
        match taken {
            Ok(mut mail) => {
                mail.sort_by_key(|m| m.0);
                for (_, body, fresh) in mail {
                    if fresh && inbox.send(body).await.is_err() {
                        return;
                    }
                }
            }
            Err(e) => tracing::warn!(error = %e, "taking this worker's mail"),
        }
        if listener.is_none() {
            listener = match PgListener::connect_with(&pool).await {
                Ok(mut l) => l.listen(MAIL).await.is_ok().then_some(l),
                Err(_) => None,
            };
        }
        match listener.as_mut() {
            Some(l) => {
                if let Ok(Err(_)) = tokio::time::timeout(Duration::from_secs(1), l.try_recv()).await {
                    listener = None;
                }
            }
            None => tokio::time::sleep(Duration::from_secs(1)).await,
        }
        if inbox.is_closed() {
            return;
        }
    }
}
