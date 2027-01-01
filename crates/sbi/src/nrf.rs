//! Using the NRF (TS 29.510): registering this NF and keeping it registered
//! with heartbeats, and discovering other NFs.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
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
#[derive(Debug, Clone, Default, Deserialize)]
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
    /// This NF's FQDN (`sBIFqdn`, TS 28.541): in its profile, and over
    /// "https" in the URIs other NFs reach it by, which name the FQDN
    /// rather than an address (TS 29.510 §6.1.6.2.2; TS 33.310 §6.1.3c.3
    /// NOTE 2). Its certificate names it.
    #[serde(default)]
    pub fqdn: Option<String>,
    /// This NF's PLMNs, the first its own as others see it, besides those
    /// its FQDN and the NRF's name. Requests to FQDNs of other PLMNs go to
    /// a SEPP (TS 29.500 §6.1.4.3).
    #[serde(default)]
    pub plmns: Vec<crate::interconnect::Plmn>,
}

/// Whether `name` is an FQDN as TS 29.571 `Fqdn` has it: two or more
/// labels of letters, digits and inner hyphens, the last of 2 to 63
/// letters.
pub fn is_fqdn(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    let labels: Vec<&str> = name.split('.').collect();
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    let last = labels.last().copied().unwrap_or("");
    name.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| label(l))
        && (2..=63).contains(&last.len())
        && last.chars().all(|c| c.is_ascii_alphabetic())
}

/// Where other NFs reach this NF: an address and port, and its FQDN if it
/// has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub addr: SocketAddr,
    pub fqdn: Option<String>,
}

impl From<SocketAddr> for Endpoint {
    fn from(addr: SocketAddr) -> Self {
        Endpoint { addr, fqdn: None }
    }
}

impl Endpoint {
    /// The host in this NF's URIs: over "https" its FQDN, if it has one;
    /// else its address.
    pub fn host(&self) -> String {
        match (&self.fqdn, crate::tls::scheme()) {
            (Some(fqdn), "https") => fqdn.clone(),
            _ => match self.addr.ip() {
                IpAddr::V6(ip) => format!("[{ip}]"),
                ip => ip.to_string(),
            },
        }
    }

    /// `{scheme}://{host}:{port}`: this NF's apiRoot.
    pub fn api_root(&self) -> String {
        format!("{}://{}:{}", crate::tls::scheme(), self.host(), self.addr.port())
    }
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

/// Build this NF's profile: `REGISTERED`, reachable at `at` for each of
/// `services`, over "https" with this process's TLS identity, else "http"
/// ([`crate::tls::scheme`]). With an FQDN, the profile and each service
/// name it: consumers reach an "https" service by it (TS 29.510
/// §6.1.6.2.3), at the address of its `ipEndPoints` or by DNS.
pub fn nf_profile(nf_instance_id: Uuid, nf_type: &str, at: impl Into<Endpoint>, services: &[Service]) -> NfProfile {
    let mut at = at.into();
    if at.fqdn.as_deref().is_some_and(|f| !is_fqdn(f)) {
        // A configuration's, unchecked: leave it out rather than fail.
        tracing::warn!(fqdn = ?at.fqdn, "not an FQDN: the profile has none");
        at.fqdn = None;
    }
    let addr = at.addr;
    let ip = addr.ip().to_string();
    // The FQDN other PLMNs' NFs reach it by names its PLMN (TS 29.510
    // §6.1.6.2.2; TS 23.003 §28.5).
    let inter_plmn = at
        .fqdn
        .as_ref()
        .filter(|f| crate::interconnect::PlmnDomain::of_fqdn(f).is_some());
    let services: Vec<Value> = services
        .iter()
        .map(|s| {
            let mut service = json!({
                "serviceInstanceId": s.name,
                "serviceName": s.name,
                "versions": [{ "apiVersionInUri": s.api_version_in_uri, "apiFullVersion": s.api_full_version }],
                "scheme": crate::tls::scheme(),
                "nfServiceStatus": "REGISTERED",
                "ipEndPoints": [{ "ipv4Address": ip, "transport": "TCP", "port": addr.port() }],
            });
            if let Some(fqdn) = &at.fqdn {
                service["fqdn"] = json!(fqdn);
            }
            if let Some(fqdn) = inter_plmn {
                service["interPlmnFqdn"] = json!(fqdn);
            }
            service
        })
        .collect();
    let mut profile = json!({
        "nfInstanceId": nf_instance_id,
        "nfType": nf_type,
        "nfStatus": "REGISTERED",
        "ipv4Addresses": [ip],
        "nfServices": services,
    });
    if let Some(fqdn) = &at.fqdn {
        profile["fqdn"] = json!(fqdn);
    }
    if let Some(fqdn) = inter_plmn {
        profile["interPlmnFqdn"] = json!(fqdn);
        // An SNPN's NF says so (TS 29.510 §6.1.6.2.2); a PLMN's has the
        // NRF's PLMNs if it does not.
        if let Some(snpn) = crate::interconnect::PlmnDomain::of_fqdn(fqdn).filter(|p| p.nid().is_some()) {
            profile["snpnList"] = json!([snpn.to_json()]);
        }
    }
    let profile = serde_json::from_value(profile).expect("the profile fits the NFProfile model");
    with_policy(&profile)
}

/// `profile` with the authorization policy as it is now
/// ([`crate::authz`]): who may discover and use the NF and each service
/// (`allowedNfTypes`, TS 29.510 §6.1.6.2.2, §6.1.6.2.3).
pub fn with_policy(profile: &NfProfile) -> NfProfile {
    let mut doc = serde_json::to_value(profile).expect("a profile serializes");
    apply_policy(&mut doc);
    serde_json::from_value(doc).expect("the profile fits the NFProfile model")
}

/// Set a profile's (JSON) authorization attributes from this process's
/// policy: `allowedNfTypes` and `allowedSnpns`, its and each service's, and
/// `oauth2Required` and allowed operations.
pub fn apply_policy(doc: &mut Value) {
    /// Sets `name`, or without a value removes it.
    fn set(doc: &mut Value, name: &str, value: Option<Value>) {
        match (value, doc.as_object_mut()) {
            (Some(value), Some(o)) => drop(o.insert(name.into(), value)),
            (None, Some(o)) => drop(o.remove(name)),
            (_, None) => {}
        }
    }
    let policy = crate::authz::policy();
    set(doc, "allowedNfTypes", policy.nf.map(|types| json!(types)));
    set(doc, "allowedSnpns", policy.snpns.map(|snpns| json!(snpns)));
    let services = doc.get_mut("nfServices").and_then(Value::as_array_mut);
    for service in services.into_iter().flatten() {
        let name = service["serviceName"].as_str().unwrap_or_default().to_string();
        match policy.operations.get(&name) {
            Some(rules) => rules.to_service(service),
            None => crate::scopes::OperationRules::default().to_service(service),
        }
        let oauth2 = policy.oauth2.contains(&name).then_some(json!(true));
        set(service, "oauth2Required", oauth2);
        let types = crate::authz::service_allowed_nf_types(&name);
        set(service, "allowedNfTypes", types.map(|types| json!(types)));
        let snpns = policy.service_snpns.get(&name);
        set(service, "allowedSnpns", snpns.map(|snpns| json!(snpns)));
    }
}

/// The address to advertise for an NF bound to `bind`.
pub fn advertised_addr(config: &NrfConfig, bind: SocketAddr) -> SocketAddr {
    let ip = config.advertise.unwrap_or(match bind.ip() {
        ip if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        ip => ip,
    });
    SocketAddr::new(ip, bind.port())
}

/// Where other NFs reach an NF bound to `bind`: the advertised address and
/// the NF's FQDN.
pub fn advertised(config: &NrfConfig, bind: SocketAddr) -> Endpoint {
    Endpoint {
        addr: advertised_addr(config, bind),
        fqdn: config.fqdn.clone(),
    }
}

/// A client of the NRF's NF management and discovery services.
#[derive(Debug, Clone)]
pub struct NrfClient {
    client: SbiClient,
    api_root: String,
    cache: Arc<crate::nfstatus::Cache>,
}

impl NrfClient {
    pub fn new(client: SbiClient, api_root: &str) -> Self {
        crate::oauth::default_authorization_server(api_root);
        let cache = Arc::default();
        // Kept current by NF status notifications.
        crate::nfstatus::track(&cache);
        NrfClient {
            // The NRF directly, not through an SCP.
            client: client.direct(),
            api_root: api_root.trim_end_matches('/').to_string(),
            cache,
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
        self.discover_with(target_nf_type, requester_nf_type, service_names, &[])
            .await
    }

    /// Discover NF instances with further query parameters, such as
    /// `snssais` or `dnn` (TS 29.510 §6.2.3.2.3.1): name and value, which
    /// is percent-encoded here (a JSON one as it is).
    pub async fn discover_with(
        &self,
        target_nf_type: &str,
        requester_nf_type: &str,
        service_names: &[&str],
        params: &[(&str, String)],
    ) -> Result<SearchResult, ClientError> {
        let mut query = format!("target-nf-type={target_nf_type}&requester-nf-type={requester_nf_type}");
        if !service_names.is_empty() {
            query.push_str(&format!("&service-names={}", service_names.join(",")));
        }
        for (name, value) in params {
            query.push_str(&format!("&{name}={}", percent(value)));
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
        // Only non-empty results are cached, so a newly started NF is found
        // soon; and the NFs of the type are watched, so that a change drops
        // the result (crate::nfstatus).
        if !result.nf_instances.is_empty() {
            self.cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(query, (Instant::now() + validity, result.clone()));
            crate::nfstatus::watch(&self.client, &self.api_root, target_nf_type, requester_nf_type);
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
        let profile = self.instance_profile(nf_instance_id).await?;
        Ok(service_api_root(&profile, service_name))
    }

    /// A known NF instance's profile (TS 29.510 §5.2.2.4), as JSON.
    pub async fn instance_profile(&self, nf_instance_id: &str) -> Result<Value, ClientError> {
        let url = format!("{}/nnrf-nfm/v1/nf-instances/{nf_instance_id}", self.api_root);
        Ok(self.client.get::<Value>(&url).await?.body.unwrap_or_default())
    }

    /// The apiRoot of the first discovered NF offering `service_name`.
    pub async fn discover_api_root(
        &self,
        target_nf_type: &str,
        requester_nf_type: &str,
        service_name: &str,
    ) -> Result<Option<String>, ClientError> {
        self.discover_api_root_with(target_nf_type, requester_nf_type, service_name, &[])
            .await
    }

    /// The apiRoot of the first NF offering `service_name` that the NRF
    /// finds with further query parameters ([`Self::discover_with`]).
    pub async fn discover_api_root_with(
        &self,
        target_nf_type: &str,
        requester_nf_type: &str,
        service_name: &str,
        params: &[(&str, String)],
    ) -> Result<Option<String>, ClientError> {
        Ok(self
            .discover_instance_with(target_nf_type, requester_nf_type, service_name, params)
            .await?
            .map(|(_, root)| root))
    }

    /// [`Self::discover_api_root_with`], with the NF instance's ID before
    /// the apiRoot.
    pub async fn discover_instance_with(
        &self,
        target_nf_type: &str,
        requester_nf_type: &str,
        service_name: &str,
        params: &[(&str, String)],
    ) -> Result<Option<(String, String)>, ClientError> {
        let result = self
            .discover_with(target_nf_type, requester_nf_type, &[service_name], params)
            .await?;
        Ok(result.nf_instances.iter().find_map(|profile| {
            let profile = serde_json::to_value(profile).ok()?;
            let id = profile["nfInstanceId"].as_str()?.to_string();
            Some((id, service_api_root(&profile, service_name)?))
        }))
    }

    /// Send a request about a resource bound to an NF instance (TS 29.500
    /// §6.12; ADR 0024): to the instance while the NRF knows it, and,
    /// should it be gone or unreachable, to another instance of its NF set
    /// (TS 23.501 §6.3.1.0), which serves the resource from the set's
    /// storage. `send` sends to an apiRoot of `service`. The answer comes
    /// with the NF instance that gave it.
    pub async fn send_bound<T, F, Fut>(&self, to: &Bound<'_>, mut send: F) -> Result<(String, T), ClientError>
    where
        F: FnMut(String) -> Fut,
        Fut: std::future::Future<Output = Result<T, ClientError>>,
    {
        let mut last = None;
        match self.instance_api_root(to.nf_instance_id, to.service).await {
            Ok(Some(root)) => match send(root).await {
                Err(e) if unreachable(&e) && to.nf_set.is_some() => {
                    tracing::info!(nf = %to.nf_instance_id, error = %e, "unreachable; trying another of its set");
                    last = Some(e);
                }
                other => return other.map(|answer| (to.nf_instance_id.to_string(), answer)),
            },
            Ok(None) => {}
            Err(e) => tracing::debug!(nf = %to.nf_instance_id, error = %e, "not at the NRF"),
        }
        if let Some(set) = to.nf_set {
            let found = self
                .discover_with(
                    to.target_nf_type,
                    to.requester_nf_type,
                    &[to.service],
                    &[("target-nf-set-id", set.to_string())],
                )
                .await?;
            for profile in &found.nf_instances {
                let Ok(profile) = serde_json::to_value(profile) else {
                    continue;
                };
                let Some(id) = profile["nfInstanceId"].as_str().filter(|id| *id != to.nf_instance_id) else {
                    continue;
                };
                let Some(root) = service_api_root(&profile, to.service) else {
                    continue;
                };
                match send(root).await {
                    Err(e) if unreachable(&e) => {
                        tracing::info!(nf = %id, error = %e, "unreachable; trying another of the set");
                        last = Some(e);
                    }
                    other => {
                        tracing::info!(from = %to.nf_instance_id, to = %id, set, "reselected within the NF set");
                        return other.map(|answer| (id.to_string(), answer));
                    }
                }
            }
        }
        Err(last.unwrap_or_else(|| {
            ClientError::Problem(crate::SbiError::new(
                crate::Cause::Other(StatusCode::GATEWAY_TIMEOUT, "TARGET_NF_NOT_REACHABLE".into()),
                format!("{} {} and its set not found", to.target_nf_type, to.nf_instance_id),
            ))
        }))
    }
}

impl NrfClient {
    /// Send a notification to a callback URI that an NF bound to itself
    /// within an NF set (scope `callback`, TS 29.500 §6.12.4): to the URI,
    /// and, should its NF be unreachable, to the same path at another NF of
    /// the set, whose type the NF Set ID names. `send` sends to a URI.
    pub async fn send_callback<T, F, Fut>(
        &self,
        uri: &str,
        bound: Option<(&str, &str)>,
        requester_nf_type: &str,
        mut send: F,
    ) -> Result<T, ClientError>
    where
        F: FnMut(String) -> Fut,
        Fut: std::future::Future<Output = Result<T, ClientError>>,
    {
        let first = send(uri.to_string()).await;
        let (nf_instance_id, set) = match (&first, bound) {
            (Err(e), Some(bound)) if unreachable(e) => bound,
            _ => return first,
        };
        let (Some(target), Ok(url)) = (crate::sets::nf_type_of(set), reqwest::Url::parse(uri)) else {
            return first;
        };
        let mut path = url.path().to_string();
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        tracing::info!(nf = %nf_instance_id, %uri, "callback unreachable; trying another of its set");
        let found = match self
            .discover_with(
                &target,
                requester_nf_type,
                &[],
                &[("target-nf-set-id", set.to_string())],
            )
            .await
        {
            Ok(found) => found,
            Err(e) => {
                tracing::warn!(set, error = %e, "discovering the NF set failed");
                return first;
            }
        };
        let mut last = first;
        for profile in &found.nf_instances {
            let Ok(profile) = serde_json::to_value(profile) else {
                continue;
            };
            if profile["nfInstanceId"].as_str() == Some(nf_instance_id) {
                continue;
            }
            let Some(root) = profile_api_root(&profile) else {
                continue;
            };
            match send(format!("{root}{path}")).await {
                Err(e) if unreachable(&e) => last = Err(e),
                other => {
                    tracing::info!(from = %nf_instance_id, to = %profile["nfInstanceId"], set, "callback reselected within the NF set");
                    return other;
                }
            }
        }
        last
    }
}

/// Where a request about a bound resource goes ([`NrfClient::send_bound`]):
/// the NF instance and NF set it is bound to, the service, and the types
/// to discover the set's instances with.
#[derive(Debug, Clone, Copy)]
pub struct Bound<'a> {
    pub nf_instance_id: &'a str,
    pub nf_set: Option<&'a str>,
    pub target_nf_type: &'a str,
    pub requester_nf_type: &'a str,
    pub service: &'a str,
}

/// Whether a request failed for want of its target: no connection, no
/// answer in time, or an SCP that could not reach it (TS 29.500 §5.2.7.2,
/// `TARGET_NF_NOT_REACHABLE`).
pub fn unreachable(e: &ClientError) -> bool {
    match e {
        ClientError::Transport(e) => e.is_connect() || e.is_timeout(),
        ClientError::Problem(p) | ClientError::ProblemWithParts { problem: p, .. } => {
            p.problem.cause.as_deref() == Some("TARGET_NF_NOT_REACHABLE")
        }
        ClientError::InvalidBody { .. } => false,
    }
}

/// Discovery parameters for an NF serving a subscriber (TS 29.510
/// §6.2.3.2.3.1; selection of UDM, AUSF and others by subscriber, TS 23.501
/// §6.3): the routing indicator of a SUCI (the one given, else the SUCI's
/// own), the SUPI itself, and the NF group if given.
pub fn subscriber_params(
    supi_or_suci: &str,
    routing_indicator: Option<&str>,
    group_id: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut params = Vec::new();
    if supi_or_suci.starts_with("suci-") {
        if let Some(ri) = routing_indicator
            .map(str::to_string)
            .or_else(|| Some(crate::suci::Suci::parse(supi_or_suci)?.routing_indicator.to_string()))
        {
            params.push(("routing-indicator", ri));
        }
    } else {
        params.push(("supi", supi_or_suci.to_string()));
    }
    if let Some(group) = group_id {
        params.push(("group-id-list", group.to_string()));
    }
    params
}

/// The discovery parameter for NFs in `plmn` (TS 29.510 §6.2.3.2.3.1), as
/// of a subscriber's home PLMN ([`SbiClient::home_plmn`]).
pub fn in_plmn(plmn: &crate::interconnect::PlmnDomain) -> (&'static str, String) {
    match plmn.nid() {
        Some(_) => ("target-snpn", plmn.to_json().to_string()),
        None => ("target-plmn-list", serde_json::json!([plmn.to_json()]).to_string()),
    }
}

/// A query parameter value, percent-encoded (RFC 3986 unreserved
/// characters kept).
pub fn percent(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// The apiRoot (`{scheme}://{host}:{port}{apiPrefix}`) of a service in an NF
/// profile (as JSON). The host: for "https", the service's or else the NF's
/// FQDN, which the target URI is built with (TS 29.510 §6.1.6.2.3; TS
/// 33.310 §6.1.3c.3 NOTE 2); otherwise, or without one, the service's
/// endpoint address, else its or the NF's FQDN, else the NF's address.
pub fn service_api_root(profile: &Value, service_name: &str) -> Option<String> {
    let services = profile["nfServices"].as_array().into_iter().flatten().chain(
        profile["nfServiceList"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.values()),
    );
    let service = services.into_iter().find(|s| s["serviceName"] == service_name)?;
    if service["oauth2Required"] == true {
        crate::oauth::learn_required(service_name);
    }
    let scheme = service["scheme"].as_str().unwrap_or("http");
    let endpoint = &service["ipEndPoints"][0];
    let fqdn = service["fqdn"].as_str().or_else(|| profile["fqdn"].as_str());
    let address = endpoint["ipv4Address"]
        .as_str()
        .or_else(|| endpoint["ipv6Address"].as_str())
        .or_else(|| profile["ipv4Addresses"][0].as_str())
        .and_then(|a| a.parse().ok());
    let host = fqdn
        .filter(|_| scheme == "https")
        .map(|fqdn| {
            if let Some(ip) = address {
                crate::client::learn(fqdn, ip);
            }
            fqdn.to_string()
        })
        .or_else(|| endpoint["ipv4Address"].as_str().map(str::to_string))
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

/// An NF's apiRoot from its profile (as JSON), for a request to none of its
/// services: over "https" by its FQDN, if it has one; else its address, on
/// the scheme's default port.
pub fn nf_api_root(profile: &Value) -> Option<String> {
    let scheme = crate::tls::scheme();
    let address = profile["ipv4Addresses"][0].as_str();
    let host = match profile["fqdn"].as_str().filter(|_| scheme == "https") {
        Some(fqdn) => {
            if let Some(ip) = address.and_then(|a| a.parse().ok()) {
                crate::client::learn(fqdn, ip);
            }
            fqdn
        }
        None => address?,
    };
    Some(format!("{scheme}://{host}"))
}

/// The NRF's API root for a PLMN, self-constructed as TS 23.003
/// §28.3.2.3.2 specifies: `nrf.5gc.mnc<MNC>.mcc<MCC>.3gppnetwork.org`.
/// The three-digit MNC is zero-padded.
///
/// TS 23.003 §28.3.2.3.3 has the "https" scheme on its default port, 443:
/// so it is with the SBI's TLS identity installed. Without one (a lab or
/// test core in cleartext) it is "http" on port 80.
pub fn nrf_api_root(mcc: &str, mnc: &str) -> String {
    nrf_api_root_in(&format!("mnc{mnc:0>3}.mcc{mcc}"))
}

/// The same in a PLMN's or SNPN's domain (TS 23.003 §28.2).
pub fn nrf_api_root_in(domain: &str) -> String {
    format!("{}://nrf.5gc.{domain}.3gppnetwork.org", crate::tls::scheme())
}

/// A SEPP's apiRoot, toward its PLMN's NFs, from its profile (TS 29.510
/// `SeppInfo`): on its port for this process's scheme, else the scheme's
/// default.
pub fn sepp_api_root(profile: &Value) -> Option<String> {
    let info = &profile["seppInfo"];
    let port = info["seppPorts"][crate::tls::scheme()]
        .as_u64()
        .map(|p| format!(":{p}"))
        .unwrap_or_default();
    let prefix = info["seppPrefix"].as_str().unwrap_or("").trim_end_matches('/');
    Some(format!("{}{port}{prefix}", nf_api_root(profile)?))
}

/// An NF's own apiRoot, from its profile: its first service's (without the
/// `apiPrefix`), else the NF's.
fn own_api_root(profile: &NfProfile) -> Option<String> {
    profile_api_root(&serde_json::to_value(profile).ok()?)
}

/// An NF's apiRoot from its profile (as JSON), for its callbacks and other
/// resources outside its services: its first service's (without the
/// `apiPrefix`), else the NF's.
pub fn profile_api_root(doc: &Value) -> Option<String> {
    let doc = doc.clone();
    let first = doc["nfServices"].as_array().and_then(|s| s.first());
    first
        .and_then(|s| {
            let root = service_api_root(&doc, s["serviceName"].as_str()?)?;
            let prefix = s["apiPrefix"].as_str().unwrap_or("");
            Some(root.strip_suffix(prefix).unwrap_or(&root).to_string())
        })
        .or_else(|| nf_api_root(&doc))
}

/// When this process started: the `recoveryTime` of its profile. An NF
/// keeps no contexts across a restart (ADR 0006 §6), so every start loses
/// them, and a consumer that sees the time change knows (TS 23.527
/// §6.2.3). Taken on first use; the NF host takes it as it starts.
pub fn recovery_time() -> chrono::DateTime<chrono::Utc> {
    static STARTED: OnceLock<chrono::DateTime<chrono::Utc>> = OnceLock::new();
    *STARTED.get_or_init(chrono::Utc::now)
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
/// How often a registration looks for a changed authorization policy or
/// changed sets.
const POLICY_CHECK: Duration = Duration::from_secs(1);

impl Registration {
    /// Register `profile`, with this process's [`recovery_time`] unless it
    /// has one.
    pub fn start(client: NrfClient, mut profile: NfProfile) -> Self {
        profile.recovery_time.get_or_insert_with(recovery_time);
        // The NRF it registers with issues its tokens (TS 33.501 §13.4.1).
        crate::oauth::set_authorization_server(&client.api_root);
        // Its own apiRoot, for the NRF's notifications (crate::nfstatus).
        if let Some(root) = own_api_root(&profile) {
            crate::nfstatus::default_callback_root(&root);
        }
        let id = profile.nf_instance_id.0;
        let task = tokio::spawn(keep_registered(client.clone(), profile));
        Registration { client, id, task }
    }

    pub fn nf_instance_id(&self) -> Uuid {
        self.id
    }

    /// Stop heartbeats and deregister.
    pub async fn stop(self) {
        self.task.abort();
        // Deregistered first: peers stop selecting it however long
        // removing its subscriptions takes.
        match self.client.deregister(self.id).await {
            Ok(()) => tracing::info!(nf_instance_id = %self.id, "deregistered from the NRF"),
            Err(e) => tracing::warn!(nf_instance_id = %self.id, error = %e, "deregistering from the NRF failed"),
        }
        crate::nfstatus::remove_all(&self.client.client).await;
    }
}

/// `profile` with its NF's sets as they are now ([`crate::sets`]): its
/// `own`, and those its managed objects name.
fn with_sets(profile: &NfProfile, own: &[String]) -> NfProfile {
    let mut doc = serde_json::to_value(profile).expect("a profile serializes");
    crate::sets::apply(&mut doc, own);
    serde_json::from_value(doc).expect("the profile fits the NFProfile model")
}

/// What a registration announces that may change while it runs: the
/// authorization policy and the NF's sets.
fn generation() -> (u64, u64) {
    (crate::authz::generation(), crate::sets::generation())
}

async fn keep_registered(client: NrfClient, mut profile: NfProfile) {
    let id = profile.nf_instance_id.0;
    // The sets the NF gave its profile itself (an AMF's, from its GUAMI).
    let own: Vec<String> = serde_json::to_value(&profile)
        .ok()
        .and_then(|d| serde_json::from_value(d["nfSetIdList"].clone()).ok())
        .unwrap_or_default();
    'register: loop {
        // The authorization policy and the sets as they are now (they may
        // have changed).
        let generation = generation();
        profile = with_sets(&with_policy(&profile), &own);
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
            // Until the next heartbeat; sooner if the policy changes.
            let due = Instant::now() + timer;
            while Instant::now() < due {
                tokio::time::sleep(POLICY_CHECK.min(due - Instant::now())).await;
                if self::generation() != generation {
                    tracing::info!(nf_instance_id = %id, "the authorization policy or the NF's sets changed; registering again");
                    continue 'register;
                }
            }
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
    fn a_profile_without_services_takes_the_policy_again() {
        let at: SocketAddr = "10.0.0.7:443".parse().unwrap();
        let profile = nf_profile(Uuid::new_v4(), "NEF", at, &[]);
        // As a registration does, each time it registers.
        let again = with_policy(&with_policy(&profile));
        assert!(
            serde_json::to_value(again)
                .unwrap()
                .get("nfServices")
                .is_none_or(|s| !s.is_null())
        );
    }

    #[test]
    fn fqdns_are_checked() {
        for good in ["amf.5gc.mnc001.mcc001.3gppnetwork.org", "ausf.lab", "a-1.example.org."] {
            assert!(is_fqdn(good), "{good}");
        }
        for bad in [
            "localhost",
            "10.0.0.1",
            "-a.example.org",
            "a..org",
            "a.b1",
            "a_b.org",
            "",
        ] {
            assert!(!is_fqdn(bad), "{bad}");
        }
    }

    #[test]
    fn a_profile_has_the_fqdn_and_the_address() {
        let at = Endpoint {
            addr: "10.0.0.7:443".parse().unwrap(),
            fqdn: Some("udm.5gc.mnc001.mcc001.3gppnetwork.org".into()),
        };
        let service = Service {
            name: "nudm-ueau",
            api_version_in_uri: "v1",
            api_full_version: "1.0.0",
        };
        let profile = serde_json::to_value(nf_profile(Uuid::new_v4(), "UDM", at, &[service])).unwrap();
        assert_eq!(profile["fqdn"], "udm.5gc.mnc001.mcc001.3gppnetwork.org");
        assert_eq!(
            profile["nfServices"][0]["fqdn"],
            "udm.5gc.mnc001.mcc001.3gppnetwork.org"
        );
        assert_eq!(profile["ipv4Addresses"][0], "10.0.0.7");
        // Its consumers, from the local policy (TS 23.502 table 5.2.3.1-1,
        // and the HSS of TS 23.632).
        assert_eq!(profile["nfServices"][0]["allowedNfTypes"], json!(["AUSF", "HSS"]));
        // In cleartext (no TLS identity in this test binary), the address.
        assert_eq!(
            service_api_root(&profile, "nudm-ueau").as_deref(),
            Some("http://10.0.0.7:443")
        );
        // Over "https", the FQDN, connected to at the address.
        let mut https = profile.clone();
        https["nfServices"][0]["scheme"] = json!("https");
        assert_eq!(
            service_api_root(&https, "nudm-ueau").as_deref(),
            Some("https://udm.5gc.mnc001.mcc001.3gppnetwork.org:443")
        );
        assert_eq!(
            crate::client::learned("udm.5gc.mnc001.mcc001.3gppnetwork.org"),
            Some("10.0.0.7".parse().unwrap())
        );
        // Not an FQDN: left out.
        let at = Endpoint {
            addr: "10.0.0.7:443".parse().unwrap(),
            fqdn: Some("udm".into()),
        };
        let profile = serde_json::to_value(nf_profile(Uuid::new_v4(), "UDM", at, &[])).unwrap();
        assert!(profile.get("fqdn").is_none());
    }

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
            fqdn: None,
            ..Default::default()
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
