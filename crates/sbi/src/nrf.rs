//! Using the NRF (TS 29.510): registering this NF and keeping it registered
//! with heartbeats, and discovering other NFs.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use corus_sbi_models::{NnrfNfManagementNfProfile as NfProfile, SearchResult};
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::client::{ClientError, SbiClient};

/// How to reach the NRF and how to describe this NF to it. NFs take this as
/// an optional `[nrf]` table: without it they neither register nor discover.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct NrfConfig {
    /// The NRF's apiRoot, such as `http://127.0.0.1:7777`.
    pub api_root: String,
    /// This NF's instance ID. A new one is made at each start if unset.
    pub nf_instance_id: Option<Uuid>,
    /// The IP address other NFs reach this NF at. Defaults to the SBI bind
    /// address, or 127.0.0.1 if that is unspecified (0.0.0.0).
    pub advertise: Option<IpAddr>,
    /// An SCP's apiRoot: this NF's requests to other NFs then go through it
    /// (indirect communication, TS 23.501 §7.1.1, Model C). The NRF is
    /// still reached directly.
    #[serde(default)]
    pub scp: Option<String>,
}

/// One service this NF offers, for its profile.
#[derive(Debug, Clone, Copy)]
pub struct Service {
    /// Such as `nudm-ueau`.
    pub name: &'static str,
    /// The version in the URI, such as `v1`.
    pub api_version_in_uri: &'static str,
    /// The full API version, such as `1.4.0`.
    pub api_full_version: &'static str,
}

/// Build this NF's profile: `REGISTERED`, reachable at `addr` for each of
/// `services`, over "https" with this process's TLS identity, else "http"
/// ([`crate::tls::scheme`]).
pub fn nf_profile(nf_instance_id: Uuid, nf_type: &str, addr: SocketAddr, services: &[Service]) -> NfProfile {
    let ip = addr.ip().to_string();
    let services: Vec<Value> = services
        .iter()
        .map(|s| {
            json!({
                "serviceInstanceId": s.name,
                "serviceName": s.name,
                "versions": [{ "apiVersionInUri": s.api_version_in_uri, "apiFullVersion": s.api_full_version }],
                "scheme": crate::tls::scheme(),
                "nfServiceStatus": "REGISTERED",
                "ipEndPoints": [{ "ipv4Address": ip, "transport": "TCP", "port": addr.port() }],
            })
        })
        .collect();
    let profile = json!({
        "nfInstanceId": nf_instance_id,
        "nfType": nf_type,
        "nfStatus": "REGISTERED",
        "ipv4Addresses": [ip],
        "nfServices": services,
    });
    serde_json::from_value(profile).expect("the profile fits the NFProfile model")
}

/// The address to advertise for an NF bound to `bind`.
pub fn advertised_addr(config: &NrfConfig, bind: SocketAddr) -> SocketAddr {
    let ip = config.advertise.unwrap_or(match bind.ip() {
        ip if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        ip => ip,
    });
    SocketAddr::new(ip, bind.port())
}

/// A client of the NRF's NF management and discovery services.
#[derive(Debug, Clone)]
pub struct NrfClient {
    client: SbiClient,
    api_root: String,
    cache: Arc<Mutex<HashMap<String, (Instant, SearchResult)>>>,
}

impl NrfClient {
    pub fn new(client: SbiClient, api_root: &str) -> Self {
        NrfClient {
            // The NRF directly, not through an SCP.
            client: client.direct(),
            api_root: api_root.trim_end_matches('/').to_string(),
            cache: Arc::default(),
        }
    }

    fn instance_url(&self, id: Uuid) -> String {
        format!("{}/nnrf-nfm/v1/nf-instances/{id}", self.api_root)
    }

    /// Register (or re-register) a profile. Returns the profile as the NRF
    /// stored it, with the heartbeat timer it chose.
    pub async fn register(&self, profile: &NfProfile) -> Result<NfProfile, ClientError> {
        let response = self
            .client
            .put::<_, NfProfile>(&self.instance_url(profile.nf_instance_id.0), profile)
            .await?;
        Ok(response.body.unwrap_or_else(|| profile.clone()))
    }

    /// Send a heartbeat (TS 29.510 §5.2.2.3.2).
    pub async fn heartbeat(&self, id: Uuid) -> Result<(), ClientError> {
        let patch = json!([{ "op": "replace", "path": "/nfStatus", "value": "REGISTERED" }]);
        self.client
            .patch::<_, Value>(&self.instance_url(id), &patch)
            .await
            .map(drop)
    }

    pub async fn deregister(&self, id: Uuid) -> Result<(), ClientError> {
        self.client.delete::<Value>(&self.instance_url(id)).await.map(drop)
    }

    /// Discover NF instances (TS 29.510 §5.3.2.2), from a cache while the
    /// last result for the same query is within its `validityPeriod`.
    pub async fn discover(
        &self,
        target_nf_type: &str,
        requester_nf_type: &str,
        service_names: &[&str],
    ) -> Result<SearchResult, ClientError> {
        let mut query = format!("target-nf-type={target_nf_type}&requester-nf-type={requester_nf_type}");
        if !service_names.is_empty() {
            query.push_str(&format!("&service-names={}", service_names.join(",")));
        }
        if let Some((expires, result)) = self.cache.lock().unwrap_or_else(|e| e.into_inner()).get(&query)
            && Instant::now() < *expires
        {
            return Ok(result.clone());
        }
        let url = format!("{}/nnrf-disc/v1/nf-instances?{query}", self.api_root);
        let result: SearchResult = self
            .client
            .get(&url)
            .await?
            .body
            .ok_or_else(|| ClientError::InvalidBody {
                status: StatusCode::OK,
                source: crate::SbiError::new(crate::Cause::InvalidMsgFormat, "empty search result"),
            })?;
        let validity = Duration::from_secs(u64::try_from(result.validity_period).unwrap_or(0));
        // Only non-empty results are cached, so a newly started NF is found soon.
        if !result.nf_instances.is_empty() {
            self.cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(query, (Instant::now() + validity, result.clone()));
        }
        Ok(result)
    }

    /// The apiRoot of `service_name` of a known NF instance, from its profile
    /// (TS 29.510 §5.2.2.4, NFProfile retrieval).
    pub async fn instance_api_root(
        &self,
        nf_instance_id: &str,
        service_name: &str,
    ) -> Result<Option<String>, ClientError> {
        let url = format!("{}/nnrf-nfm/v1/nf-instances/{nf_instance_id}", self.api_root);
        let profile = self.client.get::<Value>(&url).await?.body.unwrap_or_default();
        Ok(service_api_root(&profile, service_name))
    }

    /// The apiRoot of the first discovered NF offering `service_name`.
    pub async fn discover_api_root(
        &self,
        target_nf_type: &str,
        requester_nf_type: &str,
        service_name: &str,
    ) -> Result<Option<String>, ClientError> {
        let result = self
            .discover(target_nf_type, requester_nf_type, &[service_name])
            .await?;
        Ok(result.nf_instances.iter().find_map(|profile| {
            let profile = serde_json::to_value(profile).ok()?;
            service_api_root(&profile, service_name)
        }))
    }
}

/// The apiRoot (`{scheme}://{host}:{port}{apiPrefix}`) of a service in an NF
/// profile (as JSON), from the service's endpoint, FQDN or the NF's addresses.
pub fn service_api_root(profile: &Value, service_name: &str) -> Option<String> {
    let services = profile["nfServices"].as_array().into_iter().flatten().chain(
        profile["nfServiceList"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.values()),
    );
    let service = services.into_iter().find(|s| s["serviceName"] == service_name)?;
    let scheme = service["scheme"].as_str().unwrap_or("http");
    let endpoint = &service["ipEndPoints"][0];
    let host = endpoint["ipv4Address"]
        .as_str()
        .map(str::to_string)
        .or_else(|| endpoint["ipv6Address"].as_str().map(|ip| format!("[{ip}]")))
        .or_else(|| service["fqdn"].as_str().map(str::to_string))
        .or_else(|| profile["fqdn"].as_str().map(str::to_string))
        .or_else(|| profile["ipv4Addresses"][0].as_str().map(str::to_string))?;
    let port = endpoint["port"]
        .as_u64()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let prefix = service["apiPrefix"].as_str().unwrap_or("");
    Some(format!("{scheme}://{host}:{port}{prefix}"))
}

/// Keeps an NF registered: registers, sends heartbeats at the interval the
/// NRF chose, re-registers if the NRF has lost the profile, and retries while
/// the NRF is unreachable.
#[derive(Debug)]
pub struct Registration {
    client: NrfClient,
    id: Uuid,
    task: JoinHandle<()>,
}

/// Wait between attempts while the NRF is unreachable.
const RETRY: Duration = Duration::from_secs(2);

/// Whether this process's registrations stay at the NRF when they stop:
/// set when other workers of the same NF instance still serve, which keep
/// the shared profile registered ([`keep_registered_on_stop`]).
static KEEP_ON_STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Leave this process's registrations at the NRF when they stop, instead
/// of deregistering: other workers of the same NF instance still serve
/// under the profile.
pub fn keep_registered_on_stop() {
    KEEP_ON_STOP.store(true, std::sync::atomic::Ordering::Relaxed);
}

impl Registration {
    pub fn start(client: NrfClient, profile: NfProfile) -> Self {
        let id = profile.nf_instance_id.0;
        let task = tokio::spawn(keep_registered(client.clone(), profile));
        Registration { client, id, task }
    }

    pub fn nf_instance_id(&self) -> Uuid {
        self.id
    }

    /// Stop heartbeats and deregister, unless other workers keep the
    /// profile ([`keep_registered_on_stop`]).
    pub async fn stop(self) {
        self.task.abort();
        if KEEP_ON_STOP.load(std::sync::atomic::Ordering::Relaxed) {
            tracing::info!(nf_instance_id = %self.id, "other workers serve on: left registered with the NRF");
            return;
        }
        match self.client.deregister(self.id).await {
            Ok(()) => tracing::info!(nf_instance_id = %self.id, "deregistered from the NRF"),
            Err(e) => tracing::warn!(nf_instance_id = %self.id, error = %e, "deregistering from the NRF failed"),
        }
    }
}

async fn keep_registered(client: NrfClient, profile: NfProfile) {
    let id = profile.nf_instance_id.0;
    'register: loop {
        let timer = match client.register(&profile).await {
            Ok(stored) => {
                let timer = stored.heart_beat_timer.map_or(10, |t| t.get());
                tracing::info!(nf_instance_id = %id, heartbeat_timer = timer, "registered with the NRF");
                Duration::from_secs(timer)
            }
            Err(e) => {
                tracing::warn!(nf_instance_id = %id, error = %e, "registering with the NRF failed; retrying");
                tokio::time::sleep(RETRY).await;
                continue;
            }
        };
        loop {
            tokio::time::sleep(timer).await;
            match client.heartbeat(id).await {
                Ok(()) => tracing::trace!(nf_instance_id = %id, "heartbeat"),
                Err(ClientError::Problem(p)) if p.status == StatusCode::NOT_FOUND => {
                    tracing::warn!(nf_instance_id = %id, "the NRF lost this NF's profile; registering again");
                    continue 'register;
                }
                Err(e) => tracing::warn!(nf_instance_id = %id, error = %e, "heartbeat failed"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_and_api_root() {
        let addr: SocketAddr = "10.0.0.5:7779".parse().unwrap();
        let profile = nf_profile(
            Uuid::nil(),
            "UDM",
            addr,
            &[Service {
                name: "nudm-ueau",
                api_version_in_uri: "v1",
                api_full_version: "1.4.0",
            }],
        );
        let json = serde_json::to_value(&profile).unwrap();
        assert_eq!(
            service_api_root(&json, "nudm-ueau").as_deref(),
            Some("http://10.0.0.5:7779")
        );
        assert_eq!(service_api_root(&json, "nudm-sdm"), None);
    }

    #[test]
    fn advertised_address() {
        let config = NrfConfig {
            api_root: String::new(),
            nf_instance_id: None,
            advertise: None,
            scp: None,
        };
        assert_eq!(
            advertised_addr(&config, "0.0.0.0:80".parse().unwrap()).to_string(),
            "127.0.0.1:80"
        );
        assert_eq!(
            advertised_addr(&config, "10.1.1.1:80".parse().unwrap()).to_string(),
            "10.1.1.1:80"
        );
    }
}
