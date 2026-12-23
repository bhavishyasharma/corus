//! Where an NF keeps its managed-object tree, so that it survives restarts
//! and heals (ADR 0006 §6). Each NF instance runs one worker, the only
//! writer of its tree; a write still checks that nothing else wrote since
//! it read ([`Store::begin`]), and each commit gets the next version.
//!
//! - Kubernetes: the NF's own ConfigMap, which the VNF package creates
//!   ([`kubernetes`]). Every NF in a VNF.
//! - In memory: NFs run outside Kubernetes (tests, the benchmark, the
//!   UPF's datapath test); lost on restart.

use std::sync::{Arc, Mutex};

use serde::Deserialize;
use serde_json::Value;

pub mod kubernetes;

pub use kubernetes::Cluster;

/// The bootstrap's `[mns.store]` table.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum StoreConfig {
    /// In memory: the tree is lost on restart. Outside Kubernetes only.
    #[default]
    Memory,
    /// The NF's ConfigMap in the namespace of its pod, through the API
    /// as the pod reaches it ([`Cluster::in_cluster`]).
    #[serde(rename_all = "kebab-case")]
    Kubernetes {
        /// The ConfigMap's name, such as `corus-amf-nrm`.
        config_map: String,
    },
}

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
    Kubernetes(Arc<kubernetes::ConfigMap>),
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Store::Memory(_) => f.write_str("Store::Memory"),
            Store::Kubernetes(map) => f.debug_tuple("Store::Kubernetes").field(&map.name()).finish(),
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

    /// The ConfigMap `name` in `cluster`.
    pub async fn config_map(cluster: &Cluster, name: &str) -> anyhow::Result<Self> {
        Ok(Store::Kubernetes(Arc::new(
            kubernetes::ConfigMap::open(cluster, name).await?,
        )))
    }

    /// Open the store the bootstrap names.
    pub async fn open(config: &StoreConfig) -> anyhow::Result<Self> {
        match config {
            StoreConfig::Memory => Ok(Store::memory()),
            StoreConfig::Kubernetes { config_map } => Store::config_map(&Cluster::in_cluster()?, config_map).await,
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
            Store::Kubernetes(map) => Ok(map.read().await?.stored),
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
            Store::Kubernetes(map) => {
                let read = map.read().await?;
                Ok(Write {
                    stored: read.stored,
                    inner: WriteInner::Kubernetes {
                        map: map.clone(),
                        resource_version: read.resource_version,
                    },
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
    Kubernetes {
        map: Arc<kubernetes::ConfigMap>,
        resource_version: String,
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
            WriteInner::Kubernetes { map, resource_version } => {
                map.write(&resource_version, tree, version).await?;
            }
        }
        Ok(version)
    }
}
