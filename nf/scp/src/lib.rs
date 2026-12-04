//! Service Communication Proxy (TS 23.501 §6.2.19, §7.1.1; TS 29.500 §6.10).
//!
//! NFs send their SBI requests here instead of to the producer (indirect
//! communication), with the request's own path:
//!
//! - **Model C**: the consumer discovered the producer itself and names it
//!   in `3gpp-Sbi-Target-apiRoot`; the SCP forwards the request there.
//! - **Model D** (delegated discovery): the consumer gives the discovery
//!   parameters in `3gpp-Sbi-Discovery-*` headers (`target-nf-type`,
//!   `service-names` and any other NRF discovery query parameter); the SCP
//!   discovers the producers through the NRF (cached for the result's
//!   validity period), picks one in turn, falls back to the next if one
//!   cannot be reached, and tells the consumer which it picked
//!   (`3gpp-Sbi-Producer-Id`).
//!
//! The SCP adds itself to the request's `Via`, and passes everything else,
//! the answer too, through as it is. A producer it cannot reach is `504`
//! (TARGET_NF_NOT_REACHABLE, TS 29.500 §5.2.7.2).
//!
//! The SCP registers with the NRF (NF type SCP) when one is configured.

pub mod config;
pub mod managed;

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context;
use axum::Router;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use corus_sbi::client::{SbiClient, TARGET_API_ROOT};
use corus_sbi::nrf::{NrfClient, Registration, advertised_addr, nf_profile, service_api_root};
use corus_sbi::{Cause, SbiError};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use serde_json::Value;
use tokio::net::TcpListener;

pub use config::Config;

/// Discovery parameters for delegated discovery (TS 29.500 §5.2.3.2.7):
/// `3gpp-Sbi-Discovery-{query parameter}`.
pub const DISCOVERY_PREFIX: &str = "3gpp-sbi-discovery-";

/// The producer the SCP picked (TS 29.500 §5.2.3.2.14).
pub const PRODUCER_ID: &str = "3gpp-sbi-producer-id";

/// How long a discovery result is used when the NRF gives no validity.
const DEFAULT_VALIDITY: Duration = Duration::from_secs(60);

/// Headers of one hop, not passed on (RFC 9110 §7.6.1), with those the SCP
/// sets itself.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
];

/// A producer found by discovery: its NF instance ID and the apiRoot of
/// the service asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub nf_instance_id: String,
    pub api_root: String,
}

#[derive(Debug)]
struct Discovered {
    candidates: Vec<Candidate>,
    until: Instant,
}

/// The SCP's shared state.
#[derive(Debug)]
pub struct Scp {
    pub config: Config,
    pub nf_instance_id: uuid::Uuid,
    /// To the producers and the NRF, directly.
    client: SbiClient,
    /// This SCP's own apiRoot, which no request may target.
    api_root: String,
    /// Discovery results, by their query.
    discovered: Mutex<HashMap<String, Discovered>>,
    /// Turns through candidates.
    next: AtomicUsize,
    /// Requests forwarded.
    pub forwarded: AtomicUsize,
    /// The producers (apiRoots) requests have gone to.
    targets: Mutex<std::collections::HashSet<String>>,
}

pub fn router(scp: Arc<Scp>) -> Router {
    Router::new().fallback(forward).with_state(scp)
}

fn unreachable(detail: String) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::GATEWAY_TIMEOUT, "TARGET_NF_NOT_REACHABLE".into()),
        detail,
    )
}

/// The NRF discovery query in a request's `3gpp-Sbi-Discovery-*` headers,
/// as `name=value` pairs in a stable order; empty if there are none.
fn discovery_query(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut query: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(name, value)| {
            let param = name.as_str().strip_prefix(DISCOVERY_PREFIX)?;
            Some((param.to_string(), value.to_str().ok()?.to_string()))
        })
        .collect();
    query.sort();
    query
}

fn percent(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// The producers in an NRF `SearchResult`: for each NF instance, the
/// apiRoot of the first of `services` it offers (or of its addresses, if
/// no service was asked for).
pub fn candidates(result: &Value, services: &[&str]) -> Vec<Candidate> {
    let mut found: Vec<(i64, Candidate)> = Vec::new();
    for profile in result["nfInstances"].as_array().into_iter().flatten() {
        let Some(id) = profile["nfInstanceId"].as_str() else {
            continue;
        };
        let api_root = if services.is_empty() {
            profile["ipv4Addresses"][0]
                .as_str()
                .map(|a| format!("{}://{a}", corus_sbi::tls::scheme()))
        } else {
            services.iter().find_map(|s| service_api_root(profile, s))
        };
        if let Some(api_root) = api_root {
            // Lower priority values first (TS 29.510 §6.1.6.2.2).
            let priority = profile["priority"].as_i64().unwrap_or(i64::MAX);
            found.push((
                priority,
                Candidate {
                    nf_instance_id: id.to_string(),
                    api_root,
                },
            ));
        }
    }
    found.sort_by_key(|(p, _)| *p);
    found.into_iter().map(|(_, c)| c).collect()
}

impl Scp {
    /// The producers for a discovery query, from the cache or the NRF.
    async fn discover(&self, query: &[(String, String)]) -> Result<Vec<Candidate>, SbiError> {
        let key: String = query
            .iter()
            .map(|(k, v)| format!("{k}={}", percent(v)))
            .collect::<Vec<_>>()
            .join("&");
        if let Some(d) = self.discovered().get(&key)
            && d.until > Instant::now()
        {
            return Ok(d.candidates.clone());
        }
        let Some(nrf) = &self.config.nrf else {
            return Err(unreachable("delegated discovery without an NRF".into()));
        };
        let url = format!("{}/nnrf-disc/v1/nf-instances?{key}", nrf.api_root.trim_end_matches('/'));
        let result = match self.client.get::<Value>(&url).await {
            Ok(r) => r.body.unwrap_or_default(),
            Err(e) => return Err(unreachable(format!("discovery at the NRF failed: {e}"))),
        };
        let services: Vec<&str> = query
            .iter()
            .filter(|(k, _)| k == "service-names")
            .flat_map(|(_, v)| v.split(','))
            .collect();
        let candidates = candidates(&result, &services);
        let validity = result["validityPeriod"]
            .as_u64()
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_VALIDITY);
        self.discovered().insert(
            key,
            Discovered {
                candidates: candidates.clone(),
                until: Instant::now() + validity,
            },
        );
        Ok(candidates)
    }

    fn discovered(&self) -> std::sync::MutexGuard<'_, HashMap<String, Discovered>> {
        self.discovered.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// This SCP's token in `Via` (TS 29.500 §5.2.2.2: `2.0 SCP-{id}`).
    fn via(&self) -> String {
        format!("2.0 SCP-{}", self.nf_instance_id)
    }
}

/// Send the request to `api_root`: the answer, or `None` if the producer
/// could not be reached.
async fn send(
    scp: &Scp,
    api_root: &str,
    method: &Method,
    path: &str,
    headers: &[(HeaderName, String)],
    body: &Bytes,
    content_type: Option<&str>,
) -> Option<(StatusCode, HeaderMap, Vec<u8>)> {
    let url = format!("{}{path}", api_root.trim_end_matches('/'));
    let body = content_type.map(|t| (t, body.to_vec())).or_else(|| {
        // A body without a Content-Type is passed on as it is.
        (!body.is_empty()).then(|| ("application/octet-stream", body.to_vec()))
    });
    match scp.client.send_raw(method.clone(), &url, body, headers).await {
        Ok(answer) => {
            let new = scp
                .targets
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(api_root.to_string());
            if new {
                tracing::info!(target = %api_root, "first request forwarded to a producer");
            }
            Some(answer)
        }
        Err(e) => {
            tracing::warn!(target = %api_root, error = %e, "producer not reachable");
            None
        }
    }
}

fn answer(status: StatusCode, headers: HeaderMap, body: Vec<u8>, producer: Option<&str>) -> Response {
    let mut response = (status, body).into_response();
    // The producer's headers, not axum's defaults for a body of octets.
    response.headers_mut().remove(header::CONTENT_TYPE);
    for (name, value) in &headers {
        if !HOP_BY_HOP.contains(&name.as_str()) {
            response.headers_mut().append(name.clone(), value.clone());
        }
    }
    if let Some(p) = producer.and_then(|p| HeaderValue::from_str(p).ok()) {
        response.headers_mut().insert(HeaderName::from_static(PRODUCER_ID), p);
    }
    response
}

/// Every request: forward it to its target (Model C) or to a producer
/// discovered for it (Model D).
async fn forward(
    State(scp): State<Arc<Scp>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SbiError> {
    let path = uri.path_and_query().map_or("/", |p| p.as_str()).to_string();
    let target = headers
        .get(TARGET_API_ROOT)
        .and_then(|v| v.to_str().ok())
        .map(|t| t.trim_end_matches('/').to_string());
    let discovery = discovery_query(&headers);

    // The headers to pass on: not this hop's, nor those for the SCP; and
    // this SCP in Via.
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let mut via = scp.via();
    let mut out: Vec<(HeaderName, String)> = Vec::new();
    for (name, value) in &headers {
        let n = name.as_str();
        if HOP_BY_HOP.contains(&n) || n == TARGET_API_ROOT || n.starts_with(DISCOVERY_PREFIX) || n == "content-type" {
            continue;
        }
        let Ok(v) = value.to_str() else { continue };
        if n == "via" {
            via = format!("{v}, {via}");
            continue;
        }
        out.push((name.clone(), v.to_string()));
    }
    out.push((header::VIA, via));

    if let Some(target) = target {
        // Model C.
        if target.eq_ignore_ascii_case(&scp.api_root) {
            return Err(SbiError::new(
                Cause::MandatoryIeIncorrect,
                "3gpp-Sbi-Target-apiRoot is this SCP",
            ));
        }
        tracing::debug!(%method, %path, %target, "forwarding");
        let Some((status, headers, body)) =
            send(&scp, &target, &method, &path, &out, &body, content_type.as_deref()).await
        else {
            return Err(unreachable(format!("{target} is not reachable")));
        };
        scp.forwarded.fetch_add(1, Ordering::Relaxed);
        return Ok(answer(status, headers, body, None));
    }

    if discovery.is_empty() {
        return Err(SbiError::new(
            Cause::MandatoryIeMissing,
            "neither 3gpp-Sbi-Target-apiRoot nor 3gpp-Sbi-Discovery-* headers",
        ));
    }
    if !discovery.iter().any(|(k, _)| k == "target-nf-type") {
        return Err(SbiError::new(
            Cause::MandatoryIeMissing,
            "3gpp-Sbi-Discovery-target-nf-type is missing",
        ));
    }
    // Model D: the producers in turn, from the next one.
    let candidates = scp.discover(&discovery).await?;
    if candidates.is_empty() {
        return Err(unreachable(format!("no producer found for {discovery:?}")));
    }
    let start = scp.next.fetch_add(1, Ordering::Relaxed);
    for i in 0..candidates.len() {
        let c = &candidates[(start + i) % candidates.len()];
        tracing::debug!(%method, %path, target = %c.api_root, producer = %c.nf_instance_id, "forwarding (delegated discovery)");
        if let Some((status, headers, body)) =
            send(&scp, &c.api_root, &method, &path, &out, &body, content_type.as_deref()).await
        {
            scp.forwarded.fetch_add(1, Ordering::Relaxed);
            return Ok(answer(status, headers, body, Some(&c.nf_instance_id)));
        }
    }
    Err(unreachable(format!(
        "none of the {} producers is reachable",
        candidates.len()
    )))
}

/// Bind the configured address and serve until `shutdown` completes.
pub async fn run<F>(config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(config.sbi.bind)
        .await
        .with_context(|| format!("binding {}", config.sbi.bind))?;
    serve(listener, config, shutdown).await
}

/// Serve on an already bound listener until `shutdown` completes,
/// registering with the NRF (if configured) meanwhile.
pub async fn serve<F>(listener: TcpListener, config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_with(listener, config, shutdown, |_| {}).await
}

/// [`serve`], handing the SCP's state to `started` first.
pub async fn serve_with<F>(
    listener: TcpListener,
    config: Config,
    shutdown: F,
    started: impl FnOnce(Arc<Scp>),
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let local = listener.local_addr()?;
    let nf_instance_id = config
        .nrf
        .as_ref()
        .and_then(|n| n.nf_instance_id)
        .unwrap_or_else(uuid::Uuid::new_v4);
    // The SCP itself always sends directly.
    let client = SbiClient::new()?;
    let registration = config.nrf.as_ref().map(|nrf_config| {
        let nrf = NrfClient::new(client.clone(), &nrf_config.api_root);
        let profile = nf_profile(nf_instance_id, "SCP", advertised_addr(nrf_config, local), &[]);
        Registration::start(nrf, profile)
    });
    let api_root = format!(
        "{}://{}",
        corus_sbi::tls::scheme(),
        config.nrf.as_ref().map_or(local, |n| advertised_addr(n, local))
    );
    let scp = Arc::new(Scp {
        config,
        nf_instance_id,
        client,
        api_root,
        discovered: Mutex::default(),
        next: AtomicUsize::new(0),
        forwarded: AtomicUsize::new(0),
        targets: Mutex::default(),
    });
    started(scp.clone());
    tracing::info!(addr = %local, %nf_instance_id, "SCP serving SBI");
    let result = corus_sbi::server::serve_as_is(listener, router(scp), shutdown).await;
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving SBI")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn discovery_headers() {
        let mut h = HeaderMap::new();
        h.insert("3gpp-sbi-discovery-target-nf-type", "UDM".parse().unwrap());
        h.insert("3gpp-sbi-discovery-service-names", "nudm-sdm".parse().unwrap());
        h.insert("content-type", "application/json".parse().unwrap());
        assert_eq!(
            discovery_query(&h),
            [
                ("service-names".to_string(), "nudm-sdm".to_string()),
                ("target-nf-type".to_string(), "UDM".to_string()),
            ]
        );
    }

    #[test]
    fn candidates_by_priority() {
        let result = json!({ "nfInstances": [
            { "nfInstanceId": "b", "priority": 10, "nfServices": [
                { "serviceName": "nudm-sdm", "scheme": "http", "ipEndPoints": [{ "ipv4Address": "10.0.0.2", "port": 80 }] },
            ] },
            { "nfInstanceId": "a", "priority": 1, "nfServices": [
                { "serviceName": "nudm-sdm", "scheme": "http", "ipEndPoints": [{ "ipv4Address": "10.0.0.1", "port": 8080 }] },
            ] },
            { "nfInstanceId": "c", "nfServices": [{ "serviceName": "nudm-uecm" }] },
        ] });
        let c = candidates(&result, &["nudm-sdm"]);
        assert_eq!(
            c.iter().map(|c| c.nf_instance_id.as_str()).collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert_eq!(c[0].api_root, "http://10.0.0.1:8080");
    }
}
