//! The tree in the NF's own ConfigMap (ADR 0006 §6), through the
//! Kubernetes API of the cluster the NF runs in (ETSI GS NFV-SOL 018
//! §11.5.2). The VNF package creates the ConfigMap empty and gives the NF's
//! service account get, update and patch on it and nothing else; the NF
//! writes its `data`:
//!
//! - `nrm.json`: the tree, as JSON;
//! - `version`: the version of that tree.
//!
//! A write is a JSON merge patch (RFC 7386) carrying the
//! `metadata.resourceVersion` it read: the API server refuses it with 409
//! if anything wrote in between. A merge patch, unlike a replace, keeps the
//! labels and annotations the package set.

use std::path::PathBuf;
use std::time::Duration;

use reqwest::StatusCode;
use serde_json::{Value, json};

use super::Stored;

/// The data key holding the tree.
pub const TREE: &str = "nrm.json";
/// The data key holding its version.
pub const VERSION: &str = "version";

/// The most a ConfigMap holds is 1 MiB, with its metadata; the tree has to
/// leave room for that.
const MAX_TREE: usize = 1_000_000;

/// Where a pod's service account credentials are mounted.
const SERVICE_ACCOUNT: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

/// The Kubernetes API and the credentials to call it with.
#[derive(Debug, Clone)]
pub struct Cluster {
    /// Such as `https://10.96.0.1:443`.
    pub api: String,
    pub namespace: String,
    /// The bearer token, read again for every request: the kubelet
    /// rotates a projected token.
    pub token_file: PathBuf,
    /// The CA certificate the API server's chains to; without one, the
    /// API's own trust (or cleartext, for an `http` API in tests).
    pub ca_file: Option<PathBuf>,
}

impl Cluster {
    /// The cluster as seen from inside a pod: the API from the
    /// `KUBERNETES_SERVICE_HOST` and `KUBERNETES_SERVICE_PORT` the kubelet
    /// sets, the service account's token, CA and namespace from their
    /// mount.
    pub fn in_cluster() -> anyhow::Result<Self> {
        let host = std::env::var("KUBERNETES_SERVICE_HOST")
            .map_err(|_| anyhow::anyhow!("KUBERNETES_SERVICE_HOST is not set: the NF is not in a pod"))?;
        let port = std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|_| "443".to_string());
        // An IPv6 address goes in brackets.
        let host = if host.contains(':') { format!("[{host}]") } else { host };
        let dir = PathBuf::from(SERVICE_ACCOUNT);
        let namespace = std::fs::read_to_string(dir.join("namespace"))
            .map_err(|e| anyhow::anyhow!("the pod's namespace cannot be read: {e}"))?;
        Ok(Cluster {
            api: format!("https://{host}:{port}"),
            namespace: namespace.trim().to_string(),
            token_file: dir.join("token"),
            ca_file: Some(dir.join("ca.crt")),
        })
    }
}

/// One ConfigMap.
#[derive(Debug)]
pub struct ConfigMap {
    http: reqwest::Client,
    url: String,
    name: String,
    token_file: PathBuf,
}

/// What a read finds: the stored tree, if any, and the resourceVersion to
/// write after.
#[derive(Debug)]
pub struct Read {
    pub stored: Option<Stored>,
    pub resource_version: String,
}

impl ConfigMap {
    /// The ConfigMap `name` in the cluster's namespace. Reads it once, so
    /// that a missing ConfigMap or a refused read shows at start.
    pub async fn open(cluster: &Cluster, name: &str) -> anyhow::Result<Self> {
        corus_sbi::tls::crypto_provider();
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none());
        if let Some(ca) = &cluster.ca_file {
            let pem = std::fs::read(ca).map_err(|e| anyhow::anyhow!("{}: {e}", ca.display()))?;
            builder = builder.tls_certs_only([reqwest::Certificate::from_pem(&pem)?]);
        }
        let map = ConfigMap {
            http: builder.build()?,
            url: format!(
                "{}/api/v1/namespaces/{}/configmaps/{}",
                cluster.api.trim_end_matches('/'),
                cluster.namespace,
                name
            ),
            name: name.to_string(),
            token_file: cluster.token_file.clone(),
        };
        map.read().await?;
        Ok(map)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    fn token(&self) -> anyhow::Result<String> {
        let token = std::fs::read_to_string(&self.token_file)
            .map_err(|e| anyhow::anyhow!("the service account token cannot be read: {e}"))?;
        Ok(token.trim().to_string())
    }

    /// The stored tree and the ConfigMap's resourceVersion.
    pub async fn read(&self) -> anyhow::Result<Read> {
        let response = self.http.get(&self.url).bearer_auth(self.token()?).send().await?;
        let body = self.check(response).await?;
        let resource_version = body["metadata"]["resourceVersion"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("the ConfigMap {} has no resourceVersion", self.name))?
            .to_string();
        let data = &body["data"];
        let stored = match data[TREE].as_str() {
            None => None,
            Some(tree) => {
                let tree: Value = serde_json::from_str(tree)
                    .map_err(|e| anyhow::anyhow!("the ConfigMap {} holds no JSON tree: {e}", self.name))?;
                let version = data[VERSION]
                    .as_str()
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(|| anyhow::anyhow!("the ConfigMap {} has a tree but no version", self.name))?;
                Some(Stored { tree, version })
            }
        };
        Ok(Read {
            stored,
            resource_version,
        })
    }

    /// Write `tree` as `version`, if the ConfigMap is still at
    /// `resource_version`.
    pub async fn write(&self, resource_version: &str, tree: &Value, version: i64) -> anyhow::Result<()> {
        let tree = serde_json::to_string(tree)?;
        if tree.len() > MAX_TREE {
            anyhow::bail!(
                "the managed objects take {} bytes, more than a ConfigMap holds ({MAX_TREE})",
                tree.len()
            );
        }
        let patch = json!({
            "metadata": { "resourceVersion": resource_version },
            "data": { TREE: tree, VERSION: version.to_string() },
        });
        let response = self
            .http
            .patch(&self.url)
            .bearer_auth(self.token()?)
            .header(http::header::CONTENT_TYPE, "application/merge-patch+json")
            .body(patch.to_string())
            .send()
            .await?;
        if response.status() == StatusCode::CONFLICT {
            anyhow::bail!("the managed objects changed since they were read");
        }
        self.check(response).await?;
        Ok(())
    }

    /// The body of a success; for a failure, an error with the API's
    /// message (a `Status`).
    async fn check(&self, response: reqwest::Response) -> anyhow::Result<Value> {
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if status.is_success() {
            return Ok(body);
        }
        let message = body["message"].as_str().unwrap_or("");
        match status {
            StatusCode::NOT_FOUND => anyhow::bail!(
                "the ConfigMap {} does not exist: the VNF package creates it ({message})",
                self.name
            ),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                anyhow::bail!("the ConfigMap {} is not ours to use: {status} {message}", self.name)
            }
            _ => anyhow::bail!("the ConfigMap {}: {status} {message}", self.name),
        }
    }
}
