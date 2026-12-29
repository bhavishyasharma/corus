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
//!
//! **Complete profiles** (TS 29.510 §5.3.2.1, §5.3.2.2.2): the SCP asks the
//! NRF for the complete profiles of the producers (`complete-profile`),
//! authorization attributes and all. If it gets them, it keeps them by the
//! query's filters alone, not by who asked, and checks each consumer's
//! authorization itself: the profile's and the service's `allowedNfTypes`
//! against the consumer's `requester-nf-type`, which its certificate must
//! name. If not (an NRF that does not give them, or does not authorize
//! this SCP), it keeps the NRF's answer for that query as it is. And it
//! subscribes to the status of the NF types it keeps profiles of
//! ([`status`]), so that a producer's change or departure takes effect at
//! once rather than when the result expires.
//!
//! **Event exposure** (TS 29.570, [`events`]): the SCP counts what it
//! forwards, per producer and consumer, and reports it to the NWDAFs and
//! DCCFs that subscribe (its service `nscp-ee`, which it serves itself
//! under the authorization every NF's services have; a request there with
//! a target or discovery headers is forwarded like any other).

pub mod events;
pub mod status;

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
use corus_sbi::binding::{Binding, ROUTING_BINDING};
use corus_sbi::client::{SbiClient, TARGET_API_ROOT};
use corus_sbi::nrf::{Endpoint, NrfClient, Registration, advertised, nf_profile, service_api_root};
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
    /// The service instance's ID (`serviceInstanceId`), if a service was
    /// asked for.
    pub service_instance_id: Option<String>,
}

#[derive(Debug)]
struct Discovered {
    found: Found,
    /// The target NF type, to drop the result when one of that type changes.
    nf_type: String,
    until: Instant,
}

#[derive(Debug, Clone)]
enum Found {
    /// The NRF's answer to one requester's query.
    Producers(Vec<Candidate>),
    /// Complete profiles, for any requester the SCP authorizes.
    Complete(Vec<Value>),
}

/// The discovery query parameters that describe the requester, not the
/// producers sought (TS 29.510 §6.2.3.2.3.1).
fn describes_requester(param: &str) -> bool {
    param.starts_with("requester-")
}

/// Whether a profile or service's `allowedNfTypes` (if any) admits `nf_type`.
fn allows(doc: &Value, nf_type: &str) -> bool {
    match doc["allowedNfTypes"].as_array() {
        Some(allowed) if !allowed.is_empty() => allowed.iter().any(|t| t == nf_type),
        _ => true,
    }
}

/// The complete profiles a requester of `nf_type` may use, with only the
/// services it may use: what the NRF would have answered it (TS 29.510
/// §5.3.2.1).
pub fn authorized(profiles: &[Value], nf_type: &str) -> Vec<Value> {
    profiles
        .iter()
        .filter(|p| allows(p, nf_type))
        .map(|p| {
            let mut p = p.clone();
            if let Some(list) = p.get_mut("nfServices").and_then(Value::as_array_mut) {
                list.retain(|s| allows(s, nf_type));
            }
            if let Some(map) = p.get_mut("nfServiceList").and_then(Value::as_object_mut) {
                map.retain(|_, s| allows(s, nf_type));
            }
            p
        })
        .collect()
}

/// The SCP's shared state.
pub struct Scp {
    pub config: Config,
    pub nf_instance_id: uuid::Uuid,
    /// To the producers and the NRF, directly.
    client: SbiClient,
    /// This SCP's own apiRoot, which no request may target.
    api_root: String,
    /// Discovery results, by their query (complete profiles: by its
    /// filters).
    discovered: Mutex<HashMap<String, Discovered>>,
    /// The SCP's subscriptions to NF status at the NRF.
    pub status: status::Subscriptions,
    /// Turns through candidates.
    next: AtomicUsize,
    /// Requests forwarded.
    pub forwarded: AtomicUsize,
    /// The producers (apiRoots) requests have gone to.
    targets: Mutex<std::collections::HashSet<String>>,
    /// What it forwarded, for event exposure.
    pub events: events::Events,
}

impl std::fmt::Debug for Scp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scp")
            .field("nf_instance_id", &self.nf_instance_id)
            .field("api_root", &self.api_root)
            .finish_non_exhaustive()
    }
}

pub fn router(scp: Arc<Scp>) -> Router {
    use axum::routing::{patch, post};
    // Its own service, authorized as every NF's are; unless the request is
    // for another (a target or discovery headers): then forwarded.
    let own = Router::new()
        .route(events::SUBSCRIPTIONS, post(events::create))
        .route(
            &format!("{}/{{id}}", events::SUBSCRIPTIONS),
            patch(events::modify).delete(events::delete),
        )
        .route_layer(axum::middleware::from_fn(corus_sbi::authz::authorize))
        .route_layer(axum::middleware::from_fn_with_state(scp.clone(), proxied));
    Router::new()
        .route(status::CALLBACK_PATH, axum::routing::post(status::notified))
        .merge(own)
        .fallback(forward)
        .with_state(scp)
}

/// A request to the SCP's own service that is for another: forwarded.
async fn proxied(
    State(scp): State<Arc<Scp>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let headers = request.headers();
    let elsewhere = headers
        .get(TARGET_API_ROOT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| !t.trim_end_matches('/').eq_ignore_ascii_case(&scp.api_root))
        || headers.keys().any(|k| k.as_str().starts_with(DISCOVERY_PREFIX));
    if !elsewhere {
        return next.run(request).await;
    }
    use axum::extract::FromRequestParts;
    let (mut parts, body) = request.into_parts();
    let client = corus_sbi::server::ClientIdentity::from_request_parts(&mut parts, &())
        .await
        .unwrap_or_default();
    let body = match axum::body::to_bytes(body, usize::MAX).await {
        Ok(b) => b,
        Err(e) => return SbiError::new(Cause::InvalidMsgFormat, format!("reading the body: {e}")).into_response(),
    };
    forward(State(scp), client, parts.method, parts.uri, parts.headers, body)
        .await
        .into_response()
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
    candidates_of(
        result["nfInstances"].as_array().map_or(&[][..], Vec::as_slice),
        services,
    )
}

/// The producers among `profiles`, as [`candidates`].
pub fn candidates_of(profiles: &[Value], services: &[&str]) -> Vec<Candidate> {
    let mut found: Vec<(i64, Candidate)> = Vec::new();
    for profile in profiles {
        let Some(id) = profile["nfInstanceId"].as_str() else {
            continue;
        };
        let (api_root, service) = if services.is_empty() {
            (corus_sbi::nrf::profile_api_root(profile), None)
        } else {
            services
                .iter()
                .find_map(|s| service_api_root(profile, s).map(|r| (r, Some(*s))))
                .map_or((None, None), |(r, s)| (Some(r), s))
        };
        let service_instance_id = service.and_then(|name| {
            profile["nfServices"]
                .as_array()
                .into_iter()
                .flatten()
                .chain(
                    profile["nfServiceList"]
                        .as_object()
                        .into_iter()
                        .flat_map(|m| m.values()),
                )
                .find(|s| s["serviceName"] == name)
                .and_then(|s| s["serviceInstanceId"].as_str())
                .map(str::to_string)
        });
        if let Some(api_root) = api_root {
            // Lower priority values first (TS 29.510 §6.1.6.2.2).
            let priority = profile["priority"].as_i64().unwrap_or(i64::MAX);
            found.push((
                priority,
                Candidate {
                    nf_instance_id: id.to_string(),
                    api_root,
                    service_instance_id,
                },
            ));
        }
    }
    found.sort_by_key(|(p, _)| *p);
    found.into_iter().map(|(_, c)| c).collect()
}

impl Scp {
    /// The producers for a discovery query, from the cache or the NRF.
    async fn discover(self: &Arc<Self>, query: &[(String, String)]) -> Result<Vec<Candidate>, SbiError> {
        let encode = |q: &mut dyn Iterator<Item = &(String, String)>| {
            q.map(|(k, v)| format!("{k}={}", percent(v)))
                .collect::<Vec<_>>()
                .join("&")
        };
        let key = encode(&mut query.iter());
        let filters = encode(&mut query.iter().filter(|(k, _)| !describes_requester(k)));
        let param = |name: &str| query.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
        let requester = param("requester-nf-type").unwrap_or_default();
        let nf_type = param("target-nf-type").unwrap_or_default();
        let services: Vec<&str> = query
            .iter()
            .filter(|(k, _)| k == "service-names")
            .flat_map(|(_, v)| v.split(','))
            .collect();
        let now = Instant::now();
        let kept = {
            let discovered = self.discovered();
            match discovered.get(&format!("complete:{filters}")).filter(|d| d.until > now) {
                Some(d) => Some(d.found.clone()),
                None => discovered.get(&key).filter(|d| d.until > now).map(|d| d.found.clone()),
            }
        };
        let found = match kept {
            Some(found) => found,
            None => {
                let Some(nrf) = &self.config.nrf else {
                    return Err(unreachable("delegated discovery without an NRF".into()));
                };
                let url = format!(
                    "{}/nnrf-disc/v1/nf-instances?{key}&complete-profile=true",
                    nrf.api_root.trim_end_matches('/')
                );
                let result = match self.client.get::<Value>(&url).await {
                    Ok(r) => r.body.unwrap_or_default(),
                    Err(e) => return Err(unreachable(format!("discovery at the NRF failed: {e}"))),
                };
                let validity = result["validityPeriod"]
                    .as_u64()
                    .map(Duration::from_secs)
                    .unwrap_or(DEFAULT_VALIDITY);
                let (cache_key, found) = match result["completeNfInstances"].as_array() {
                    Some(complete) => {
                        self.status.watch(self, &nf_type);
                        (format!("complete:{filters}"), Found::Complete(complete.clone()))
                    }
                    None => (key, Found::Producers(candidates(&result, &services))),
                };
                self.discovered().insert(
                    cache_key,
                    Discovered {
                        found: found.clone(),
                        nf_type: nf_type.clone(),
                        until: now + validity,
                    },
                );
                found
            }
        };
        Ok(match found {
            Found::Producers(c) => c,
            Found::Complete(profiles) => candidates_of(&authorized(&profiles, &requester), &services),
        })
    }

    /// Forget what was found of NFs of `nf_type`, or including `nf_instance_id`:
    /// one of them changed.
    fn forget(&self, nf_type: Option<&str>, nf_instance_id: &str) {
        self.discovered().retain(|_, d| {
            let names = match &d.found {
                Found::Producers(c) => c.iter().any(|c| c.nf_instance_id == nf_instance_id),
                Found::Complete(p) => p.iter().any(|p| p["nfInstanceId"] == nf_instance_id),
            };
            !names && nf_type.is_none_or(|t| d.nf_type != t)
        });
    }

    /// The NF instance at `api_root`, among those discovered.
    fn producer_at(&self, api_root: &str, service: Option<&str>) -> Option<String> {
        let same = |root: Option<String>| root.is_some_and(|r| r.trim_end_matches('/').eq_ignore_ascii_case(api_root));
        for d in self.discovered().values() {
            match &d.found {
                Found::Producers(c) => {
                    if let Some(c) = c.iter().find(|c| same(Some(c.api_root.clone()))) {
                        return Some(c.nf_instance_id.clone());
                    }
                }
                Found::Complete(profiles) => {
                    for p in profiles {
                        let root = service
                            .and_then(|s| service_api_root(p, s))
                            .or_else(|| corus_sbi::nrf::nf_api_root(p));
                        if same(root) {
                            return p["nfInstanceId"].as_str().map(str::to_string);
                        }
                    }
                }
            }
        }
        None
    }

    fn discovered(&self) -> std::sync::MutexGuard<'_, HashMap<String, Discovered>> {
        self.discovered.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// This SCP's token in `Via` (TS 29.500 §5.2.2.2: `2.0 SCP-{id}`).
    fn via(&self) -> String {
        format!("2.0 SCP-{}", self.nf_instance_id)
    }
}

/// Send the request to `api_root`, the producer `producer`: the answer, or
/// `None` if the producer could not be reached. Counted for event
/// exposure.
#[allow(clippy::too_many_arguments)]
async fn send(
    scp: &Scp,
    producer: &events::Target,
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
    let started = Instant::now();
    let result = scp.client.send_raw(method.clone(), &url, body, headers).await;
    let outcome = match &result {
        Ok((status, ..)) => events::Outcome::Answered {
            status: *status,
            took: started.elapsed(),
        },
        Err(e) => events::Outcome::Unreachable {
            timeout: matches!(e, corus_sbi::client::ClientError::Transport(t) if t.is_timeout()),
        },
    };
    scp.events.sent(producer.clone(), outcome);
    match result {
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
    client: corus_sbi::server::ClientIdentity,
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
    // Where to go should the target be gone (TS 29.500 §6.12.3).
    let routing = headers
        .get(ROUTING_BINDING)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| Binding::parse(v).ok());
    let service = path
        .trim_start_matches('/')
        .split(['/', '?'])
        .next()
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let corus_sbi::server::ClientIdentity::Certificate(identity) = &client
        && !identity.is_scp()
        && let Some(id) = identity.nf_instance_id
    {
        scp.events.received(events::Target {
            nf_instance_id: Some(id.to_string()),
            nf_type: identity.nf_types.first().cloned(),
            ..Default::default()
        });
    }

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
        if HOP_BY_HOP.contains(&n)
            || n == TARGET_API_ROOT
            || n.starts_with(DISCOVERY_PREFIX)
            || n == "content-type"
            || n == ROUTING_BINDING
        {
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
        let producer = events::Target {
            nf_instance_id: scp.producer_at(&target, service.as_deref()),
            service_instance_id: None,
            nf_type: service
                .as_deref()
                .and_then(corus_sbi::oauth::producer_nf_type)
                .map(str::to_string),
            service_name: service.clone(),
        };
        let Some((status, headers, body)) = send(
            &scp,
            &producer,
            &target,
            &method,
            &path,
            &out,
            &body,
            content_type.as_deref(),
        )
        .await
        else {
            // Another NF of the set the resource is bound to (ADR 0024).
            if let Some(routing) = &routing {
                let request = Outgoing {
                    method: &method,
                    path: &path,
                    headers: &out,
                    body: &body,
                    content_type: content_type.as_deref(),
                };
                if let Some(response) = reselect(&scp, &client, routing, &target, service.as_deref(), &request).await {
                    scp.events.reselected(producer);
                    return Ok(response);
                }
            }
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
    // The consumer is the requester it says, as its certificate names it:
    // the SCP authorizes by it (TS 29.510 §5.3.2.1).
    if let corus_sbi::server::ClientIdentity::Certificate(identity) = &client
        && !identity.is_scp()
        && let Some((_, requester)) = discovery.iter().find(|(k, _)| k == "requester-nf-type")
        && !identity.has_type(requester)
    {
        return Err(SbiError::without_cause(
            StatusCode::FORBIDDEN,
            format!(
                "requester-nf-type {requester} is not among the NF types the client's certificate names, {:?}",
                identity.nf_types
            ),
        ));
    }
    // Model D: the producers in turn, from the next one.
    let candidates = scp.discover(&discovery).await?;
    if candidates.is_empty() {
        return Err(unreachable(format!("no producer found for {discovery:?}")));
    }
    let start = scp.next.fetch_add(1, Ordering::Relaxed);
    let nf_type = discovery
        .iter()
        .find(|(k, _)| k == "target-nf-type")
        .map(|(_, v)| v.clone());
    for i in 0..candidates.len() {
        let c = &candidates[(start + i) % candidates.len()];
        tracing::debug!(%method, %path, target = %c.api_root, producer = %c.nf_instance_id, "forwarding (delegated discovery)");
        let producer = events::Target {
            nf_instance_id: Some(c.nf_instance_id.clone()),
            service_instance_id: c.service_instance_id.clone(),
            service_name: service.clone(),
            nf_type: nf_type.clone(),
        };
        if let Some((status, headers, body)) = send(
            &scp,
            &producer,
            &c.api_root,
            &method,
            &path,
            &out,
            &body,
            content_type.as_deref(),
        )
        .await
        {
            scp.forwarded.fetch_add(1, Ordering::Relaxed);
            return Ok(answer(status, headers, body, Some(&c.nf_instance_id)));
        }
        if i + 1 < candidates.len() {
            scp.events.reselected(producer);
        }
    }
    Err(unreachable(format!(
        "none of the {} producers is reachable",
        candidates.len()
    )))
}

/// A request to forward.
struct Outgoing<'a> {
    method: &'a Method,
    path: &'a str,
    headers: &'a [(HeaderName, String)],
    body: &'a Bytes,
    content_type: Option<&'a str>,
}

/// The target of a request with a routing binding cannot be reached: the
/// request goes to another NF of the set it names (TS 29.500 §6.12.3; TS
/// 23.501 §6.3.1.0), discovered on the consumer's behalf, with the same
/// path. The answer, with the NF that gave it in `3gpp-Sbi-Producer-Id`;
/// `None` if there is no set or no other NF of it answers.
async fn reselect(
    scp: &Arc<Scp>,
    client: &corus_sbi::server::ClientIdentity,
    routing: &Binding,
    target: &str,
    service: Option<&str>,
    request: &Outgoing<'_>,
) -> Option<Response> {
    let set = routing.nf_set()?;
    let nf_type = corus_sbi::sets::nf_type_of(set)?;
    let requester = match client {
        corus_sbi::server::ClientIdentity::Certificate(identity) if !identity.is_scp() => {
            identity.nf_types.first().cloned()
        }
        _ => None,
    }
    .unwrap_or_else(|| "SCP".into());
    let mut query = vec![
        ("requester-nf-type".to_string(), requester),
        ("target-nf-set-id".to_string(), set.to_string()),
        ("target-nf-type".to_string(), nf_type.clone()),
    ];
    // A service of the set's NFs, or else a callback: its path at the NF.
    let service = service.filter(|s| corus_sbi::oauth::producer_nf_type(s) == Some(nf_type.as_str()));
    if let Some(service) = service {
        query.push(("service-names".to_string(), service.to_string()));
    }
    let candidates = match scp.discover(&query).await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(set, error = %e, "discovering the NF set failed");
            return None;
        }
    };
    let gone = routing.nf_instance().map(|id| id.to_string());
    for c in &candidates {
        if gone.as_deref() == Some(c.nf_instance_id.as_str())
            || c.api_root.trim_end_matches('/').eq_ignore_ascii_case(target)
        {
            continue;
        }
        let producer = events::Target {
            nf_instance_id: Some(c.nf_instance_id.clone()),
            service_instance_id: c.service_instance_id.clone(),
            service_name: service.map(str::to_string),
            nf_type: Some(nf_type.clone()),
        };
        if let Some((status, headers, body)) = send(
            scp,
            &producer,
            &c.api_root,
            request.method,
            request.path,
            request.headers,
            request.body,
            request.content_type,
        )
        .await
        {
            tracing::info!(%target, producer = %c.nf_instance_id, set, "reselected within the NF set");
            scp.forwarded.fetch_add(1, Ordering::Relaxed);
            return Some(answer(status, headers, body, Some(&c.nf_instance_id)));
        }
    }
    None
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
    // The SCP itself sends directly, but to other PLMNs through a SEPP
    // (TS 29.500 §6.1.4.3.3).
    let client = SbiClient::for_nf("SCP", config.nrf.as_ref())?.with_scp(None);
    let registration = config.nrf.as_ref().map(|nrf_config| {
        let nrf = NrfClient::new(client.clone(), &nrf_config.api_root);
        let profile = nf_profile(
            nf_instance_id,
            "SCP",
            advertised(nrf_config, local),
            &[corus_sbi::nrf::Service {
                name: events::SERVICE,
                api_version_in_uri: "v1",
                api_full_version: events::API_VERSION,
            }],
        );
        Registration::start(nrf, profile)
    });
    // By its FQDN over "https" (TS 33.310 §6.1.3c.3 NOTE 2).
    let api_root = config
        .nrf
        .as_ref()
        .map_or_else(|| Endpoint::from(local), |n| advertised(n, local))
        .api_root();
    let scp = Arc::new(Scp {
        config,
        nf_instance_id,
        client,
        api_root,
        discovered: Mutex::default(),
        status: status::Subscriptions::default(),
        next: AtomicUsize::new(0),
        forwarded: AtomicUsize::new(0),
        targets: Mutex::default(),
        events: events::Events::default(),
    });
    started(scp.clone());
    tracing::info!(addr = %local, %nf_instance_id, "SCP serving SBI");
    let renewal = tokio::spawn(status::keep(scp.clone()));
    let reports = tokio::spawn(events::report(scp.clone()));
    let result = corus_sbi::server::serve_as_is(listener, router(scp.clone()), shutdown).await;
    renewal.abort();
    reports.abort();
    scp.status.remove_all(&scp).await;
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
