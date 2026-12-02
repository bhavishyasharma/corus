//! Where an NF keeps its managed-object tree, so that it survives restarts
//! and heals (ADR 0006 §6). In a VNF package this is the store VNFC; outside
//! one, a PostgreSQL database named in the NF's bootstrap. Each NF keeps
//! one row, under its own key.

use std::sync::{Arc, Mutex};

use serde::Deserialize;
use serde_json::Value;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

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

#[derive(Debug, Clone)]
pub enum Store {
    Memory(Arc<Mutex<Option<Value>>>),
    Postgres { pool: PgPool, key: String },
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
                let pool = PgPoolOptions::new().max_connections(2).connect(url).await?;
                sqlx::query(
                    "CREATE TABLE IF NOT EXISTS mns_nrm (
                        key TEXT PRIMARY KEY,
                        tree JSONB NOT NULL,
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
                    )",
                )
                .execute(&pool)
                .await?;
                Ok(Store::Postgres {
                    pool,
                    key: key.to_string(),
                })
            }
        }
    }

    /// The stored tree, if any.
    pub async fn load(&self) -> anyhow::Result<Option<Value>> {
        match self {
            Store::Memory(m) => Ok(m.lock().expect("store lock").clone()),
            Store::Postgres { pool, key } => Ok(sqlx::query_scalar("SELECT tree FROM mns_nrm WHERE key = $1")
                .bind(key)
                .fetch_optional(pool)
                .await?),
        }
    }

    /// Replace the stored tree. A crash leaves the old tree or the new one.
    pub async fn save(&self, tree: &Value) -> anyhow::Result<()> {
        match self {
            Store::Memory(m) => {
                *m.lock().expect("store lock") = Some(tree.clone());
                Ok(())
            }
            Store::Postgres { pool, key } => {
                sqlx::query(
                    "INSERT INTO mns_nrm (key, tree) VALUES ($1, $2)
                     ON CONFLICT (key) DO UPDATE SET tree = EXCLUDED.tree, updated_at = now()",
                )
                .bind(key)
                .bind(tree)
                .execute(pool)
                .await?;
                Ok(())
            }
        }
    }
}
