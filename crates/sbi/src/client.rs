//! Call other NFs' SBI APIs.

use std::sync::Arc;
use std::time::Duration;

use corus_sbi_models::ProblemDetails;
use http::{HeaderMap, Method, StatusCode, header};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::interconnect::{INTERPLMN_PURPOSE, ORIGINATING_NETWORK_ID, Outside};
use crate::multipart::{self, Multipart, Part};
use crate::{APPLICATION_JSON, APPLICATION_PROBLEM_JSON, SbiError};

/// Default time to wait for a response.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a client waits to connect, at most `timeout`. Kept below
/// [`DEFAULT_TIMEOUT`] so a consumer or the SCP that cannot reach an NF
/// instance has time to reselect another of its set within the
/// consumer's request budget (TS 29.500 §6.12).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// An HTTP/2 client for SBI requests. Cheap to clone; clones share connections.
#[derive(Debug, Clone)]
pub struct SbiClient {
    http: reqwest::Client,
    /// An SCP's apiRoot, to send requests through (Model C).
    scp: Option<String>,
    /// The way to other PLMNs, for an NF that knows its own.
    outside: Option<Arc<Outside>>,
    /// Headers every request carries ([`SbiClient::with_header`]).
    extra: Vec<(header::HeaderName, String)>,
}

/// Names the target of a request sent to an SCP: its apiRoot (TS 29.500
/// §5.2.3.2.4).
pub const TARGET_API_ROOT: &str = "3gpp-sbi-target-apiroot";

/// Says that a request is a callback, and which (TS 29.500 §5.2.3.2.3).
pub const CALLBACK: &str = "3gpp-sbi-callback";

/// A successful response: status, headers, and the decoded body if there was one.
#[derive(Debug)]
pub struct SbiResponse<T> {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Option<T>,
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The request did not complete: connection, timeout or protocol failure.
    #[error("SBI request failed: {0}")]
    Transport(#[from] reqwest::Error),
    /// The peer answered with an error status.
    #[error("SBI peer returned {0}")]
    Problem(SbiError),
    /// The peer answered with an error status and binary parts, such as an
    /// SmContextCreateError with the 5GSM reject for the UE (TS 29.502).
    #[error("SBI peer returned {problem}")]
    ProblemWithParts { problem: SbiError, parts: Vec<Part> },
    /// The peer answered with a success status and a body that does not parse.
    #[error("SBI response body from {status} does not parse: {source}")]
    InvalidBody { status: StatusCode, source: SbiError },
}

/// FQDNs learned from NF profiles, with the address their services listen
/// on ([`learn`]).
static LEARNED: std::sync::LazyLock<std::sync::RwLock<std::collections::HashMap<String, std::net::IpAddr>>> =
    std::sync::LazyLock::new(Default::default);

/// Remember that `fqdn` is at `ip`: an NF profile names both, the FQDN for
/// the target URI and TLS, the address in its `ipEndPoints` (TS 29.510
/// §6.1.6.2.3). [`SbiClient`]s then connect to the FQDN there; other names
/// they look up in DNS.
pub fn learn(fqdn: &str, ip: std::net::IpAddr) {
    LEARNED
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .insert(fqdn.trim_end_matches('.').to_ascii_lowercase(), ip);
}

pub(crate) fn learned(name: &str) -> Option<std::net::IpAddr> {
    LEARNED
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&name.trim_end_matches('.').to_ascii_lowercase())
        .copied()
}

/// Where `host` is: as learned from NF profiles ([`learn`]), else from DNS.
/// For connections of one's own; an [`SbiClient`] does this itself.
pub async fn resolve(host: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
    match learned(host) {
        Some(ip) => Ok(vec![std::net::SocketAddr::new(ip, port)]),
        None => Ok(tokio::net::lookup_host((host, port)).await?.collect()),
    }
}

/// Names learned from NF profiles first ([`learn`]), then DNS.
struct ProfileResolver;

impl reqwest::dns::Resolve for ProfileResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: reqwest::dns::Addrs = Box::new(resolve(&host, 0).await?.into_iter());
            Ok(addrs)
        })
    }
}

impl SbiClient {
    pub fn new() -> Result<Self, ClientError> {
        Self::with_timeout(DEFAULT_TIMEOUT)
    }

    /// A client presenting this process's TLS identity, if one is
    /// installed ([`crate::tls::install`]).
    pub fn with_timeout(timeout: Duration) -> Result<Self, ClientError> {
        Self::with_tls(timeout, crate::tls::installed())
    }

    /// A client presenting `tls` to servers that ask for a client
    /// certificate, and accepting servers whose certificates chain to its
    /// trust anchors (TS 33.501 §13.1.0). It still reaches "http" apiRoots
    /// in cleartext.
    pub fn with_tls(timeout: Duration, tls: Option<&crate::tls::Tls>) -> Result<Self, ClientError> {
        crate::tls::crypto_provider();
        let mut builder = reqwest::Client::builder()
            .http2_prior_knowledge()
            .timeout(timeout)
            .connect_timeout(CONNECT_TIMEOUT.min(timeout))
            .dns_resolver(ProfileResolver)
            // Followed here (`exchange`), keeping the access token: reqwest
            // drops it when the host changes.
            .redirect(reqwest::redirect::Policy::none());
        if let Some(tls) = tls {
            builder = builder.tls_backend_preconfigured(tls.client_config());
        }
        Ok(SbiClient {
            http: builder.build()?,
            scp: None,
            outside: None,
            extra: Vec::new(),
        })
    }

    /// The client an NF of `nf_type` uses for its SBI requests: through the
    /// SCP if its NRF configuration names one; else those to other PLMNs
    /// through a SEPP, which the NRF finds (TS 29.500 §6.1.4.3.3).
    pub fn for_nf(nf_type: &str, nrf: Option<&crate::nrf::NrfConfig>) -> Result<Self, ClientError> {
        Self::new()?.with_nrf(nf_type, nrf)
    }

    /// This client, sending as [`Self::for_nf`]'s does.
    pub fn with_nrf(self, nf_type: &str, nrf: Option<&crate::nrf::NrfConfig>) -> Result<Self, ClientError> {
        let mut client = self.with_scp(nrf.and_then(|n| n.scp.as_deref()));
        client.outside = match nrf {
            Some(nrf) => Outside::new(nf_type, nrf)?.map(Arc::new),
            None => None,
        };
        Ok(client)
    }

    /// Send requests through the SCP at `scp` (its apiRoot), or directly.
    pub fn with_scp(mut self, scp: Option<&str>) -> Self {
        self.scp = scp.map(|s| s.trim_end_matches('/').to_string());
        self
    }

    /// This client, sending directly, whatever the target (sharing its
    /// connections).
    pub fn direct(&self) -> Self {
        SbiClient {
            http: self.http.clone(),
            scp: None,
            outside: None,
            extra: self.extra.clone(),
        }
    }

    /// This client, telling the SCP its requests go through where a
    /// resource is bound (`3gpp-Sbi-Routing-Binding`, TS 29.500 §6.12.3),
    /// so that it can reselect should the target be gone; as it is without
    /// an SCP or a binding.
    pub fn routed(&self, binding: Option<&crate::binding::Binding>) -> Self {
        match binding.filter(|_| self.scp.is_some()) {
            Some(b) => self.with_header(
                header::HeaderName::from_static(crate::binding::ROUTING_BINDING),
                b.to_routing(),
            ),
            None => self.clone(),
        }
    }

    /// This client, with `name: value` on every request (sharing its
    /// connections): such as a `3gpp-Sbi-Binding` ([`crate::binding`]).
    pub fn with_header(&self, name: header::HeaderName, value: String) -> Self {
        let mut client = self.clone();
        client.extra.push((name, value));
        client
    }

    /// This client, for a notification or callback of type `name` (TS
    /// 29.500 Annex B) of an API of major version `version`: SCPs, and the
    /// SEPPs between PLMNs, know it by that.
    pub fn callback(&self, name: &str, version: u8) -> Self {
        let value = match version {
            1 => name.to_string(),
            v => format!("{name}; apiversion={v}"),
        };
        self.with_header(header::HeaderName::from_static(CALLBACK), value)
    }

    /// The home PLMN of a subscriber (a SUPI or SUCI), if it is another
    /// than this NF's that a SEPP reaches: its UDM and AUSF are there (TS
    /// 23.501 §6.3.4, §6.3.8). A subscriber of a PLMN no SEPP reaches is
    /// taken as this network's.
    pub async fn home_plmn(&self, supi_or_suci: &str) -> Option<crate::interconnect::PlmnDomain> {
        self.outside.as_ref()?.home(supi_or_suci).await
    }

    /// This NF's PLMN, if it knows one: the serving PLMN of the UEs it
    /// serves from others.
    pub fn plmn(&self) -> Option<&crate::interconnect::Plmn> {
        self.outside.as_ref().map(|outside| &outside.plmn)
    }

    /// The SCP requests go through, if any.
    pub fn scp(&self) -> Option<&str> {
        self.scp.as_deref()
    }

    /// A request to `url` with `headers`: directly, or to the SCP, or for a
    /// target of another PLMN to a SEPP, with the target's apiRoot in
    /// `3gpp-Sbi-Target-apiRoot` and its path and query kept. One to another
    /// PLMN says which it comes from, if `headers` do not (TS 29.500
    /// §5.2.3.2.15).
    async fn request<'a>(
        &self,
        method: Method,
        url: &str,
        headers: impl Iterator<Item = &'a (header::HeaderName, String)> + Send,
    ) -> reqwest::RequestBuilder {
        let target = reqwest::Url::parse(url).ok().filter(|t| t.host_str().is_some());
        let host = target.as_ref().and_then(|t| t.host_str()).unwrap_or_default();
        let other = self
            .outside
            .as_ref()
            .and_then(|outside| Some((outside, outside.other(host)?)));
        let via = match (&self.scp, &other) {
            (Some(scp), _) => Some(scp.clone()),
            (None, Some((outside, plmn))) => {
                let sepp = outside.sepp(plmn).await;
                if sepp.is_none() {
                    tracing::warn!(%plmn, %host, "no SEPP reaches the target's PLMN: sending directly");
                }
                sepp
            }
            (None, None) => None,
        };
        let mut request = match (via, &target) {
            (Some(via), Some(target)) => {
                let port = target.port().map(|p| format!(":{p}")).unwrap_or_default();
                let query = target.query().map(|q| format!("?{q}")).unwrap_or_default();
                self.http
                    .request(method, format!("{via}{}{query}", target.path()))
                    .header(TARGET_API_ROOT, format!("{}://{host}{port}", target.scheme()))
            }
            _ => self.http.request(method, url),
        };
        let (mut named, mut purposeful) = (false, false);
        for (name, value) in headers {
            named |= name == ORIGINATING_NETWORK_ID;
            purposeful |= name == INTERPLMN_PURPOSE;
            request = request.header(name, value);
        }
        if let Some((outside, plmn)) = other {
            if !named {
                request = request.header(ORIGINATING_NETWORK_ID, outside.origin());
            }
            if let Some(purpose) = outside.purpose(&plmn).filter(|_| !purposeful) {
                request = request.header(INTERPLMN_PURPOSE, purpose);
            }
        }
        request
    }

    pub async fn get<T: DeserializeOwned>(&self, url: &str) -> Result<SbiResponse<T>, ClientError> {
        self.send::<(), T>(Method::GET, url, None).await
    }

    pub async fn delete<T: DeserializeOwned>(&self, url: &str) -> Result<SbiResponse<T>, ClientError> {
        self.send::<(), T>(Method::DELETE, url, None).await
    }

    pub async fn put<B: Serialize, T: DeserializeOwned>(
        &self,
        url: &str,
        body: &B,
    ) -> Result<SbiResponse<T>, ClientError> {
        self.send(Method::PUT, url, Some((APPLICATION_JSON, body))).await
    }

    pub async fn post<B: Serialize, T: DeserializeOwned>(
        &self,
        url: &str,
        body: &B,
    ) -> Result<SbiResponse<T>, ClientError> {
        self.send(Method::POST, url, Some((APPLICATION_JSON, body))).await
    }

    /// PATCH with a JSON Patch (RFC 6902) document.
    pub async fn patch<B: Serialize, T: DeserializeOwned>(
        &self,
        url: &str,
        patch: &B,
    ) -> Result<SbiResponse<T>, ClientError> {
        self.send(Method::PATCH, url, Some((crate::APPLICATION_JSON_PATCH, patch)))
            .await
    }

    /// PATCH with a JSON Merge Patch (RFC 7396) document.
    pub async fn merge_patch<B: Serialize, T: DeserializeOwned>(
        &self,
        url: &str,
        patch: &B,
    ) -> Result<SbiResponse<T>, ClientError> {
        self.send(Method::PATCH, url, Some((crate::APPLICATION_MERGE_PATCH, patch)))
            .await
    }

    /// Send a JSON body with binary parts as multipart/related (JSON alone
    /// if there are none), and read a JSON or multipart/related answer.
    pub async fn send_multipart<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        url: &str,
        json: &B,
        parts: &[Part],
    ) -> Result<SbiResponse<Multipart<T>>, ClientError> {
        let json = serde_json::to_vec(json).expect("SBI request bodies serialize");
        let body = if parts.is_empty() {
            (APPLICATION_JSON.to_string(), json)
        } else {
            multipart::encode(&json, parts)
        };
        let response = self.exchange(method, url, Some(body), &[]).await?;
        let status = response.status();
        let headers = response.headers().clone();
        let content_type = content_type_of(&headers);
        let bytes = response.bytes().await?;
        let (root, parts) = if multipart::is_multipart(&content_type) {
            multipart::decode(&content_type, &bytes).map_err(|source| ClientError::InvalidBody { status, source })?
        } else {
            (bytes.to_vec(), Vec::new())
        };
        if !status.is_success() {
            // A multipart error's root may wrap the ProblemDetails in "error"
            // (such as SmContextCreateError, TS 29.502).
            let value: serde_json::Value = serde_json::from_slice(&root).unwrap_or_default();
            let problem = serde_json::from_value(value.get("error").cloned().unwrap_or(value)).unwrap_or_else(|_| {
                ProblemDetails {
                    status: Some(i64::from(status.as_u16())),
                    ..Default::default()
                }
            });
            let problem = SbiError {
                status,
                problem: Box::new(problem),
            };
            return Err(if parts.is_empty() {
                ClientError::Problem(problem)
            } else {
                ClientError::ProblemWithParts { problem, parts }
            });
        }
        let body = if root.is_empty() {
            None
        } else {
            let json = crate::parse_json(&root).map_err(|source| ClientError::InvalidBody { status, source })?;
            Some(Multipart { json, parts })
        };
        Ok(SbiResponse { status, headers, body })
    }

    /// Send a request with a body of any media type, with `headers`, and
    /// take the answer as it is: status, headers and octets, whatever the
    /// status. Only a request that does not complete is an error.
    pub async fn send_raw(
        &self,
        method: Method,
        url: &str,
        body: Option<(&str, Vec<u8>)>,
        headers: &[(header::HeaderName, String)],
    ) -> Result<(StatusCode, HeaderMap, Vec<u8>), ClientError> {
        let mut request = self.request(method, url, headers.iter()).await;
        if let Some((content_type, bytes)) = body {
            request = request.header(header::CONTENT_TYPE, content_type).body(bytes);
        }
        let response = request.send().await?;
        let (status, headers) = (response.status(), response.headers().clone());
        Ok((status, headers, response.bytes().await?.to_vec()))
    }

    /// [`Self::send_raw`] as a consumer of a service: with an access token
    /// where the service requires one, following redirects (as
    /// [`Self::send`] does). `send_raw` sends the request as it is, for
    /// relaying (the SCP) and for the token request itself.
    pub async fn send_bytes(
        &self,
        method: Method,
        url: &str,
        body: Option<(&str, Vec<u8>)>,
        headers: &[(header::HeaderName, String)],
    ) -> Result<(StatusCode, HeaderMap, Vec<u8>), ClientError> {
        let body = body.map(|(content_type, bytes)| (content_type.to_string(), bytes));
        let response = self.exchange(method, url, body, headers).await?;
        let (status, headers) = (response.status(), response.headers().clone());
        Ok((status, headers, response.bytes().await?.to_vec()))
    }

    /// Send a request with an optional JSON body of the given media type.
    pub async fn send<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        url: &str,
        body: Option<(&str, &B)>,
    ) -> Result<SbiResponse<T>, ClientError> {
        let body = body.map(|(content_type, body)| {
            (
                content_type.to_string(),
                serde_json::to_vec(body).expect("SBI request bodies serialize"),
            )
        });
        let response = self.exchange(method, url, body, &[]).await?;
        let status = response.status();
        let headers = response.headers().clone();
        let content_type = content_type_of(&headers);
        let bytes = response.bytes().await?;

        if !status.is_success() {
            let problem = if content_type.starts_with(APPLICATION_PROBLEM_JSON) {
                serde_json::from_slice(&bytes).unwrap_or_default()
            } else {
                ProblemDetails {
                    status: Some(i64::from(status.as_u16())),
                    ..Default::default()
                }
            };
            return Err(ClientError::Problem(SbiError {
                status,
                problem: Box::new(problem),
            }));
        }

        let body = if bytes.is_empty() {
            None
        } else {
            Some(crate::parse_json(&bytes).map_err(|source| ClientError::InvalidBody { status, source })?)
        };
        Ok(SbiResponse { status, headers, body })
    }
}

impl SbiClient {
    /// Send a request and take its answer:
    ///
    /// - with an access token where the producer's profile requires one, and
    ///   once with a new one if the producer challenges it (401 with
    ///   `WWW-Authenticate: Bearer`, TS 29.500 §6.7.3);
    /// - following a redirect (307 or 308, TS 29.500 §6.10.9) with the same
    ///   request, token and all.
    async fn exchange(
        &self,
        method: Method,
        url: &str,
        body: Option<(String, Vec<u8>)>,
        headers: &[(header::HeaderName, String)],
    ) -> Result<reqwest::Response, ClientError> {
        let service = reqwest::Url::parse(url)
            .ok()
            .and_then(|u| u.path_segments().and_then(|mut s| s.next()).map(str::to_string))
            .unwrap_or_default();
        // For a producer of another PLMN, a token of its NRF.
        let inter_plmn = self.outside.as_ref().and_then(|outside| {
            let target = outside.other(reqwest::Url::parse(url).ok()?.host_str()?)?;
            Some(crate::oauth::InterPlmn {
                requester: outside.plmn.clone(),
                target,
            })
        });
        let inter_plmn = inter_plmn.as_ref();
        let mut token = if crate::oauth::required(&service, inter_plmn) {
            match crate::oauth::token_for(&service, inter_plmn, false).await {
                Ok(t) => Some(t),
                Err(e) => {
                    tracing::warn!(error = %e, "sending without an access token");
                    None
                }
            }
        } else {
            None
        };
        let mut url = url.to_string();
        let mut renewed = false;
        let mut hops = 0;
        loop {
            let mut request = self
                .request(method.clone(), &url, self.extra.iter().chain(headers))
                .await;
            if let Some((content_type, bytes)) = &body {
                request = request.header(header::CONTENT_TYPE, content_type).body(bytes.clone());
            }
            if let Some(token) = &token {
                request = request.bearer_auth(token);
            }
            let response = request.send().await?;
            let status = response.status();
            if matches!(status, StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT) && hops < 10 {
                let next = response
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|l| l.to_str().ok())
                    .and_then(|l| reqwest::Url::parse(&url).ok()?.join(l).ok());
                if let Some(next) = next {
                    hops += 1;
                    url = next.to_string();
                    continue;
                }
            }
            // 401 for a missing or invalid token; 403 `insufficient_scope`
            // for one without the operation's scopes, which a new token
            // may have (the operator may have changed them) (TS 29.500
            // §6.7.3).
            let bearer = response
                .headers()
                .get(header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .filter(|v| v.starts_with("Bearer"));
            let challenged = match status {
                StatusCode::UNAUTHORIZED => bearer.is_some(),
                StatusCode::FORBIDDEN => token.is_some() && bearer.is_some_and(|v| v.contains("insufficient_scope")),
                _ => false,
            };
            if challenged && !renewed && crate::tls::installed().is_some() {
                renewed = true;
                match crate::oauth::token_for(&service, inter_plmn, true).await {
                    Ok(t) => {
                        crate::oauth::learn_required_in(&service, inter_plmn);
                        token = Some(t);
                        continue;
                    }
                    Err(e) => tracing::warn!(error = %e, "the producer wants an access token"),
                }
            }
            return Ok(response);
        }
    }
}

fn content_type_of(headers: &HeaderMap) -> String {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}
