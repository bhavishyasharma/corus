//! The NFs' requests over N32-f, after the checks TS 33.501 §5.9.3.2 has a
//! SEPP make (ADR 0025 lists them): with TLS as they are, each with its
//! target in `3gpp-Sbi-Target-apiRoot` (TS 29.573 §5.3.3; TS 29.500
//! §6.1.4.3.3, §6.1.4.3.4), or protected with PRINS ([`crate::n32f`]).

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::extract::rejection::BytesRejection;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use corus_sbi::client::{ClientError, TARGET_API_ROOT};
pub use corus_sbi::interconnect::INTERPLMN_PURPOSE;
use corus_sbi::interconnect::{ORIGINATING_NETWORK_ID, PlmnDomain, originating_plmn};
use corus_sbi::oauth::network_claim;
use corus_sbi::server::ClientIdentity;
use corus_sbi::{Cause, SbiError};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use crate::config::{DEFAULT_PURPOSES, Plmn};
use crate::handshake::{self, N32Context, unreachable};
use crate::hiding::{self, Hiding};
use crate::n32f;
use crate::reformat::{Line, Message};
use crate::rename::{self, Names, Root};
use crate::ri::NoAnswer;
use crate::telescopic::Telescope;
use crate::{PeerState, Sepp};

/// The N32-c context of an N32-f request (TS 29.573 §5.3.3.3).
pub const HANDSHAKE_ID: &str = "3gpp-sbi-n32-handshake-id";

/// Headers of one hop, not passed on (RFC 9110 §7.6.1), with those set
/// again for the next.
pub(crate) const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
];

fn forbidden(cause: &str, detail: impl Into<String>) -> SbiError {
    SbiError::new(Cause::Other(StatusCode::FORBIDDEN, cause.into()), detail)
}

fn bad_target(why: impl Into<String>) -> SbiError {
    let why = why.into();
    SbiError::new(Cause::MandatoryIeIncorrect, format!("3gpp-Sbi-Target-apiRoot: {why}"))
        .with_invalid_param("3gpp-Sbi-Target-apiRoot", why)
}

fn text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

/// Where a request goes: its target's apiRoot, and the PLMN of its FQDN.
#[derive(Debug, PartialEq, Eq)]
struct Target {
    api_root: String,
    host: String,
    plmn: PlmnDomain,
}

impl Target {
    /// Of `scheme://fqdn[:port]`. One with a path is refused: the path
    /// could hide which service the request is for.
    fn parse(api_root: &str) -> Result<Self, SbiError> {
        let url = reqwest::Url::parse(api_root).map_err(|e| bad_target(e.to_string()))?;
        // "x.org." is "x.org".
        let host = url.host_str().unwrap_or_default().trim_end_matches('.').to_string();
        if !matches!(url.scheme(), "http" | "https")
            || !matches!(url.path(), "" | "/")
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(bad_target(format!("{api_root:?} is not scheme://fqdn[:port]")));
        }
        let plmn = PlmnDomain::of_fqdn(&host)
            .ok_or_else(|| bad_target(format!("{host:?} is not an FQDN that names its PLMN")))?;
        let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
        Ok(Target {
            api_root: format!("{}://{host}{port}", url.scheme()),
            host,
            plmn,
        })
    }

    /// Of a request from this PLMN's NFs, and whether it is by a telescopic
    /// FQDN. That is its authority, whatever `3gpp-Sbi-Target-apiRoot` says
    /// (TS 29.500 §6.1.4.3.3), or in that header (TS 33.501 §13.1.1.1);
    /// else the target is the header's, or, without TLS to the SEPP, the
    /// request's own authority.
    fn of_request(
        client: &ClientIdentity,
        telescope: Option<&Telescope>,
        headers: &HeaderMap,
        uri: &Uri,
    ) -> Result<(Self, bool), SbiError> {
        let authority = uri.authority().map(|a| a.as_str()).or_else(|| text(headers, "host"));
        let host = authority.map(|a| a.split(':').next().unwrap_or(a));
        if let (Some(telescope), Some(host)) = (telescope, host)
            && telescope.is_under(host)
        {
            return Target::of_telescopic(telescope, host).map(|t| (t, true));
        }
        if let Some(target) = headers.get(TARGET_API_ROOT) {
            let target = Target::parse(target.to_str().map_err(|e| bad_target(e.to_string()))?)?;
            return match telescope {
                Some(t) if t.is_under(&target.host) => Target::of_telescopic(t, &target.host).map(|t| (t, true)),
                _ => Ok((target, false)),
            };
        }
        let authority = authority.filter(|_| {
            matches!(client, ClientIdentity::Cleartext) && host.is_some_and(|h| PlmnDomain::of_fqdn(h).is_some())
        });
        match authority {
            Some(authority) => Ok((Target::parse(&format!("http://{authority}"))?, false)),
            None => Err(SbiError::new(
                Cause::MandatoryIeMissing,
                "3gpp-Sbi-Target-apiRoot is missing",
            )),
        }
    }
}

impl Target {
    /// The NF of a partner's request where names are hidden: by its hidden
    /// name, or its own if that is visible. Any other is refused as one
    /// that is not there.
    fn opened(self, hiding: &Hiding) -> Result<Self, SbiError> {
        let https = self.api_root.starts_with("https:");
        match hiding.open(&Root::new(https, &self.host, None)) {
            Some(root) => Target::parse(&root.to_string()),
            None if hiding.is_visible(&self.host.to_ascii_lowercase()) => Ok(self),
            None => Err(bad_target(format!("{} is not an NF of this PLMN", self.host))),
        }
    }

    fn of_telescopic(telescope: &Telescope, host: &str) -> Result<Self, SbiError> {
        let root = telescope.original(host).ok_or_else(|| {
            SbiError::new(
                Cause::Other(StatusCode::GATEWAY_TIMEOUT, "TARGET_NF_NOT_REACHABLE".into()),
                format!("{host} is no telescopic FQDN of this SEPP's"),
            )
        })?;
        Target::parse(&root.to_string())
    }
}

/// Looks for a member named `encBlockIndex` anywhere in a JSON text, as it
/// is read, so that neither escapes nor repeated members hide it.
struct EncBlockIndex(bool);

impl<'de> Deserialize<'de> for EncBlockIndex {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Look;
        impl<'de> Visitor<'de> for Look {
            type Value = EncBlockIndex;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON")
            }
            fn visit_bool<E>(self, _: bool) -> Result<EncBlockIndex, E> {
                Ok(EncBlockIndex(false))
            }
            fn visit_i64<E>(self, _: i64) -> Result<EncBlockIndex, E> {
                Ok(EncBlockIndex(false))
            }
            fn visit_u64<E>(self, _: u64) -> Result<EncBlockIndex, E> {
                Ok(EncBlockIndex(false))
            }
            fn visit_f64<E>(self, _: f64) -> Result<EncBlockIndex, E> {
                Ok(EncBlockIndex(false))
            }
            fn visit_str<E>(self, _: &str) -> Result<EncBlockIndex, E> {
                Ok(EncBlockIndex(false))
            }
            fn visit_unit<E>(self) -> Result<EncBlockIndex, E> {
                Ok(EncBlockIndex(false))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<EncBlockIndex, A::Error> {
                let mut found = false;
                while let Some(EncBlockIndex(f)) = seq.next_element()? {
                    found |= f;
                }
                Ok(EncBlockIndex(found))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<EncBlockIndex, A::Error> {
                let mut found = false;
                while let Some(name) = map.next_key::<String>()? {
                    found |= name == "encBlockIndex";
                    found |= map.next_value::<EncBlockIndex>()?.0;
                }
                Ok(EncBlockIndex(found))
            }
        }
        d.deserialize_any(Look)
    }
}

/// "The SEPP shall discard malformed N32 signaling messages", and a sending
/// SEPP "messages received from the NF … with JSON including
/// encBlockIndex" (TS 33.501 §5.9.3.2).
fn check_body(content_type: Option<&str>, body: &[u8]) -> Result<(), SbiError> {
    let malformed = |why: String| SbiError::new(Cause::InvalidMsgFormat, why);
    let Some(content_type) = content_type.filter(|_| !body.is_empty()) else {
        return Ok(());
    };
    let root;
    let json = if rename::is_json(content_type) {
        body
    } else if corus_sbi::multipart::is_multipart(content_type) {
        root = corus_sbi::multipart::decode(content_type, body)?.0;
        &root
    } else {
        return Ok(());
    };
    match serde_json::from_slice::<EncBlockIndex>(json) {
        Ok(EncBlockIndex(false)) => Ok(()),
        Ok(EncBlockIndex(true)) => Err(malformed("the body has an encBlockIndex".into())),
        Err(e) => Err(malformed(format!("the body is not JSON: {e}"))),
    }
}

/// The request's origin must be one of `plmns` (TS 33.501 §5.9.3.2);
/// whether the request names it.
fn check_origin(headers: &HeaderMap, plmns: &[PlmnDomain]) -> Result<bool, SbiError> {
    let mut named = false;
    for value in headers.get_all(ORIGINATING_NETWORK_ID) {
        let plmn = value.to_str().ok().and_then(originating_plmn);
        if !plmn.is_some_and(|p| plmns.contains(&p)) {
            return Err(forbidden(
                "ORIGINATING_NETWORK_ID_MISMATCH",
                format!("{value:?} is not the sending SEPP's PLMN"),
            ));
        }
        named = true;
    }
    Ok(named)
}

/// The origin header for a request that has none: `plmns`' first, saying
/// that `fqdn` chose it if there are several.
fn origin(plmns: &[Plmn], fqdn: &str) -> Option<String> {
    let first = plmns.first()?;
    Some(if plmns.len() == 1 {
        first.to_string()
    } else {
        format!("{first}; src: SEPP-{fqdn}")
    })
}

/// The request's purpose must be among `allowed` (TS 29.500 §6.14.3).
fn check_purpose(headers: &HeaderMap, allowed: &[String]) -> Result<(), SbiError> {
    let is_allowed = |p: &str| allowed.iter().any(|a| a == p);
    let ok = match headers.get(INTERPLMN_PURPOSE) {
        Some(value) => value
            .to_str()
            .is_ok_and(|v| is_allowed(v.split(':').next().unwrap_or_default().trim())),
        None => DEFAULT_PURPOSES.iter().any(|p| is_allowed(p)),
    };
    if ok {
        return Ok(());
    }
    Err(forbidden(
        "REQUESTED_PURPOSE_NOT_ALLOWED",
        format!("allowed: {allowed:?}"),
    ))
}

/// The consumer's PLMN or SNPN in the access token, if it names one, must be
/// the partner's (TS 33.501 §13.4.1.2.2). The producer verifies the token.
fn check_token(headers: &HeaderMap, plmns: &[PlmnDomain]) -> Result<(), SbiError> {
    let claims = text(headers, "authorization")
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .and_then(|(_, token)| token.trim().split('.').nth(1))
        .and_then(|payload| URL_SAFE_NO_PAD.decode(payload).ok())
        .and_then(|payload| serde_json::from_slice::<Value>(&payload).ok())
        .unwrap_or_default();
    match network_claim(&claims, "consumer") {
        Ok(None) => return Ok(()),
        Ok(Some(network)) if plmns.contains(&network) => return Ok(()),
        _ => {}
    }
    let (cause, id) = match &claims["consumerSnpnId"] {
        Value::Null => ("PLMNID_MISMATCH", &claims["consumerPlmnId"]),
        id => ("SNPNID_MISMATCH", id),
    };
    Err(forbidden(
        cause,
        format!("the access token's consumer is of {id}, not the sending SEPP's network"),
    ))
}

/// The body, or why it was not read.
pub(crate) fn read(body: Result<Bytes, BytesRejection>) -> Result<Bytes, SbiError> {
    body.map_err(|e| SbiError::without_cause(e.status(), e.body_text()))
}

/// A request to pass on.
struct Relayed {
    method: Method,
    path: String,
    headers: Vec<(HeaderName, String)>,
    content_type: Option<String>,
    body: Bytes,
}

/// A response: its status, headers and body.
pub(crate) type Answer = (StatusCode, HeaderMap, Vec<u8>);

/// `answer` with NFs renamed.
fn rename_answer(answer: &mut Answer, names: &dyn Names) {
    let (_, headers, body) = answer;
    if let Some((content_type, renamed)) =
        text(headers, "content-type").and_then(|content_type| rename::body(content_type, body, names))
    {
        *body = renamed;
        if let Ok(content_type) = content_type.parse() {
            headers.insert(header::CONTENT_TYPE, content_type);
        }
    }
    for (name, value) in headers.iter_mut() {
        let renamed = value
            .to_str()
            .ok()
            .and_then(|v| rename::header(name.as_str(), v, names));
        if let Some(renamed) = renamed.and_then(|v| v.parse().ok()) {
            *value = renamed;
        }
    }
}

/// `answer` as a partner may see it.
fn hide_answer(answer: &mut Answer, hiding: &Hiding) {
    rename_answer(answer, &hiding.hider());
    let (_, headers, body) = answer;
    hiding::headers(headers);
    if let Some(problem) = text(headers, "content-type").and_then(|t| hiding::problem(t, body)) {
        *body = problem;
    }
}

impl Relayed {
    /// As a partner may see it.
    fn hide(&mut self, hiding: &Hiding) {
        self.rename(&hiding.hider());
        self.headers = std::mem::take(&mut self.headers)
            .into_iter()
            .filter_map(|(name, value)| {
                let value = hiding::header(name.as_str(), &value)?;
                Some((name, value))
            })
            .collect();
    }

    /// With NFs renamed.
    fn rename(&mut self, names: &dyn Names) {
        if let Some(path) = rename::path_and_query(&self.path, names) {
            self.path = path;
        }
        for (name, value) in &mut self.headers {
            if let Some(renamed) = rename::header(name.as_str(), value, names) {
                *value = renamed;
            }
        }
        let content_type = self.content_type.as_deref().unwrap_or_default();
        if let Some((content_type, body)) = rename::body(content_type, &self.body, names) {
            (self.content_type, self.body) = (Some(content_type), body.into());
        }
    }

    /// As one for `api_root`'s NF, to be protected.
    fn message(&self, api_root: &str) -> Message {
        let mut headers = HeaderMap::new();
        let content_type = self.content_type.iter().map(|t| (header::CONTENT_TYPE, t));
        for (name, value) in self.headers.iter().map(|(n, v)| (n.clone(), v)).chain(content_type) {
            if let Ok(value) = value.parse() {
                headers.append(name, value);
            }
        }
        Message {
            line: Line::Request {
                method: self.method.clone(),
                api_root: api_root.into(),
                path: self.path.clone(),
            },
            headers,
            body: self.body.clone(),
        }
    }

    async fn send(
        &self,
        client: &corus_sbi::client::SbiClient,
        api_root: &str,
        more: &[(&'static str, &str)],
    ) -> Result<Answer, ClientError> {
        let mut headers = self.headers.clone();
        headers.extend(
            more.iter()
                .map(|(name, value)| (HeaderName::from_static(name), value.to_string())),
        );
        let body = (!self.body.is_empty()).then(|| {
            let content_type = self.content_type.as_deref().unwrap_or("application/octet-stream");
            (content_type, self.body.to_vec())
        });
        client
            .send_raw(self.method.clone(), &format!("{api_root}{}", self.path), body, &headers)
            .await
    }
}

impl Sepp {
    /// This SEPP in `Via` and `Server` (TS 29.500 §5.2.2.2).
    fn name(&self) -> String {
        format!("SEPP-{}", self.config.fqdn)
    }

    /// An error of this SEPP's own: `Server` says so.
    pub(crate) fn refusal(&self, error: SbiError) -> Response {
        let mut response = error.into_response();
        if let Ok(name) = HeaderValue::from_str(&self.name()) {
            response.headers_mut().insert(header::SERVER, name);
        }
        response
    }

    /// The request to pass on: its headers but this hop's and those of the
    /// interface it came by, and this SEPP in `Via`; refused if it has
    /// been here.
    fn relay(&self, method: Method, uri: &Uri, headers: &HeaderMap, body: Bytes) -> Result<Relayed, SbiError> {
        let name = self.name();
        let mut via: Vec<String> = Vec::new();
        let mut out = Vec::new();
        for (header, value) in headers {
            let h = header.as_str();
            if HOP_BY_HOP.contains(&h) || [TARGET_API_ROOT, HANDSHAKE_ID, "content-type"].contains(&h) {
                continue;
            }
            let Ok(value) = value.to_str() else { continue };
            if h == "via" {
                via.push(value.to_string());
            } else {
                out.push((header.clone(), value.to_string()));
            }
        }
        let been = via.iter().flat_map(|v| v.split(',')).any(|hop| {
            hop.split_whitespace()
                .nth(1)
                .is_some_and(|by| by.eq_ignore_ascii_case(&name))
        });
        if been {
            return Err(SbiError::new(
                Cause::Other(StatusCode::BAD_REQUEST, "MSG_LOOP_DETECTED".into()),
                format!("{name} is in Via"),
            ));
        }
        via.push(format!("2.0 {name}"));
        out.push((header::VIA, via.join(", ")));
        Ok(Relayed {
            method,
            path: uri.path_and_query().map_or("/", |p| p.as_str()).to_string(),
            headers: out,
            content_type: text(headers, "content-type").map(str::to_string),
            body,
        })
    }

    /// The answer as it came but for its hop's headers, with this SEPP in
    /// `Via` (TS 29.500 §6.10.8.3).
    pub(crate) fn passed(&self, (status, mut headers, body): Answer) -> Answer {
        for name in HOP_BY_HOP {
            headers.remove(*name);
        }
        if let Ok(via) = HeaderValue::from_str(&format!("2.0 {}", self.name())) {
            headers.append(header::VIA, via);
        }
        (status, headers, body)
    }

    fn answer(&self, answer: Answer) -> Response {
        let (status, headers, body) = self.passed(answer);
        let mut response = (status, body).into_response();
        *response.headers_mut() = headers;
        response
    }
}

/// A request of one of this PLMN's NFs, to an NF of a partner's.
pub(crate) async fn outbound(
    State(sepp): State<Arc<Sepp>>,
    client: ClientIdentity,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    match send_out(&sepp, &client, method, &uri, &headers, body).await {
        Ok(response) => response,
        Err(e) => {
            tracing::info!(path = uri.path(), error = %e, detail = e.problem.detail.as_deref(), "request to a partner refused");
            sepp.refusal(e)
        }
    }
}

async fn send_out(
    sepp: &Arc<Sepp>,
    client: &ClientIdentity,
    method: Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, SbiError> {
    let telescope = sepp.telescope.as_ref();
    let (target, telescopic) = Target::of_request(client, telescope, headers, uri)?;
    if sepp.plmns.contains(&target.plmn) {
        return Err(bad_target(format!("{} is in this PLMN", target.host)));
    }
    let named = check_origin(headers, &sepp.plmns)?;
    let body = read(body)?;
    check_body(text(headers, "content-type"), &body)?;
    let mut request = sepp.relay(method, uri, headers, body)?;
    if let (false, Some(origin)) = (named, origin(&sepp.config.plmns, &sepp.config.fqdn)) {
        request
            .headers
            .push((HeaderName::from_static(ORIGINATING_NETWORK_ID), origin));
    }

    // The partner knows its NFs by their own names. This PLMN's NF gets
    // telescopic ones if it uses them (TS 29.500 §6.1.4.3.1).
    if let Some(telescope) = telescope {
        request.rename(&telescope.collapse());
    }
    if let Some(hiding) = &sepp.hiding {
        request.hide(hiding);
    }
    let extend = telescope.filter(|_| telescopic).map(Telescope::extend);

    let mut last = unreachable(format!("no SEPP of {} is a partner", target.plmn));
    for peer in sepp.peers.iter().filter(|p| p.plmns.contains(&target.plmn)) {
        match to_peer(sepp, peer, &target, headers, &request).await? {
            Ok(mut answer) => {
                if let Some(hiding) = &sepp.hiding {
                    rename_answer(&mut answer, &hiding.opener());
                }
                if let Some(names) = &extend {
                    rename_answer(&mut answer, names);
                }
                return Ok(sepp.answer(answer));
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Send to one of the target PLMN's SEPPs. The inner error: this SEPP did
/// not take the request, and another may.
async fn to_peer(
    sepp: &Arc<Sepp>,
    peer: &PeerState,
    target: &Target,
    headers: &HeaderMap,
    request: &Relayed,
) -> Result<Result<Answer, SbiError>, SbiError> {
    // Once more if the peer has lost the context.
    for again in [true, false] {
        let context = match handshake::context(sepp, peer).await {
            Ok(context) => context,
            Err(e) => return Ok(Err(e)),
        };
        if !context.plmns.contains(&target.plmn) {
            return Ok(Err(unreachable(format!(
                "{} does not stand for {}",
                peer.config.fqdn, target.plmn
            ))));
        }
        check_purpose(headers, &context.purposes)?;
        let mut lost = false;
        let sent = if context.prins.is_some() {
            let message = request.message(&target.api_root);
            match n32f::send(sepp, peer, &context, &message).await {
                Err(n32f::Failed::Refused(e)) => return Err(e),
                Err(n32f::Failed::NoAnswer(e)) => Err(e),
                Err(n32f::Failed::NoContext(answer)) => {
                    lost = true;
                    Ok(*answer)
                }
                Ok(answer) => Ok(answer),
            }
        } else {
            let mut more = vec![(TARGET_API_ROOT, target.api_root.as_str())];
            if let Some(id) = &context.their_id {
                more.push((HANDSHAKE_ID, id));
            }
            let sent = request.send(&context.client, &context.api_root, &more).await;
            lost = sent.as_ref().is_ok_and(|answer| lost_context(answer, peer));
            sent.map_err(no_answer)
        };
        match sent {
            Ok(answer) => {
                if again && lost {
                    tracing::info!(peer = %peer.config.fqdn, "the peer has no N32 context: negotiating again");
                    peer.forget(&context);
                    continue;
                }
                tracing::debug!(target = %target.api_root, status = %answer.0, "forwarded over N32");
                return Ok(Ok(answer));
            }
            Err(e) => {
                let why = format!("{} over N32: {}", peer.config.fqdn, e.why);
                // Only one that was not sent may go elsewhere.
                return if e.unsent {
                    Ok(Err(unreachable(why)))
                } else {
                    Err(unreachable(why))
                };
            }
        }
    }
    unreachable!("the second round returns")
}

pub(crate) fn no_answer(e: ClientError) -> NoAnswer {
    NoAnswer {
        unsent: matches!(&e, ClientError::Transport(t) if t.is_connect()),
        why: handshake::describe(&e),
    }
}

/// Whether the peer SEPP itself, not the producer behind it, answered that
/// it has no context for the connection (TS 29.573 §5.3.3.4).
fn lost_context((status, headers, body): &Answer, peer: &PeerState) -> bool {
    *status == StatusCode::FORBIDDEN
        && text(headers, "server").is_some_and(|s| s.eq_ignore_ascii_case(&format!("SEPP-{}", peer.config.fqdn)))
        && serde_json::from_slice::<Value>(body).is_ok_and(|p| p["cause"] == "CONTEXT_NOT_FOUND")
}

/// A request from a partner's SEPP, to an NF of this PLMN's.
pub(crate) async fn inbound(
    State(sepp): State<Arc<Sepp>>,
    client: ClientIdentity,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    match take_in(&sepp, &client, method, &uri, &headers, body).await {
        Ok(response) => response,
        Err(e) => {
            let from = client.certificate().map(|c| c.dns_names.clone()).unwrap_or_default();
            tracing::warn!(?from, path = uri.path(), error = %e, detail = e.problem.detail.as_deref(), "request over N32 refused");
            sepp.refusal(e)
        }
    }
}

/// The peer and context of an N32-f connection (TS 29.573 §5.3.3.2; TS
/// 33.501 §13.1.2): by its certificate, or that of the roaming intermediary
/// before it, and the context's ID in the message.
pub(crate) async fn correlate<'a>(
    sepp: &'a Sepp,
    client: &ClientIdentity,
    is_its: impl Fn(&N32Context) -> bool,
) -> Result<(&'a PeerState, Arc<N32Context>), SbiError> {
    let none = |why: &str| forbidden("CONTEXT_NOT_FOUND", why);
    let identity = client.certificate().ok_or_else(|| none("N32-f needs a certificate"))?;
    let find = || {
        sepp.peers
            .iter()
            .filter_map(|p| Some((p, p.context()?)))
            .find(|(p, c)| p.is_reached_by(identity, &c.fqdns) && is_its(c))
    };
    let mut found = find();
    // The answer to this SEPP's own handshake may be on its way.
    let its = |p: &&PeerState| p.is_reached_by(identity, std::slice::from_ref(&p.config.fqdn));
    for peer in sepp.peers.iter().filter(its) {
        if found.is_none() && peer.negotiating.try_lock().is_err() {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), peer.negotiating.lock()).await;
            found = find();
        }
    }
    let (peer, context) = found.ok_or_else(no_context)?;
    if let Some(other) = identity.plmns().iter().find(|p| !context.certificate_plmns.contains(p)) {
        return Err(none(&format!("the certificate on N32-c did not name {other}")));
    }
    Ok((peer, context))
}

pub(crate) fn no_context() -> SbiError {
    forbidden("CONTEXT_NOT_FOUND", "no N32-c context for this connection")
}

/// Refuse a request beyond the partner's rate.
pub(crate) fn admit(peer: &PeerState) -> Result<(), SbiError> {
    if peer.admit() {
        return Ok(());
    }
    Err(SbiError::new(
        Cause::Other(StatusCode::TOO_MANY_REQUESTS, "NF_CONGESTION_RISK".into()),
        "more requests than agreed",
    ))
}

/// A service in `path` that is not among those `allowed`, if there is one.
/// It may be anywhere: a producer may have its services under a prefix (TS
/// 29.501 §4.4.1), and take percent-encoded names for the same (RFC 3986
/// §6.2.2.2). An NF's callback (`nsmf-callback`) is no service.
fn service_not_for_partners(path: &str, allowed: impl Fn(&str) -> bool) -> Option<String> {
    let path = percent_encoding::percent_decode_str(path).decode_utf8_lossy();
    let is_service = |s: &str| {
        let name = s.split(';').next().unwrap_or_default();
        name == "oauth2" || (corus_sbi::oauth::producer_nf_type(name).is_some() && !name.ends_with("-callback"))
    };
    path.split('/')
        .find(|s| is_service(s) && !allowed(s))
        .map(str::to_string)
}

/// Whether partners may send a request with `path`: to a service they may
/// use, or to no service at all but an NF's callback.
fn check_service(sepp: &Sepp, target: &Target, path: &str) -> Result<(), SbiError> {
    // The path as the producer gets it: a client resolves dot segments.
    let sent = reqwest::Url::parse(&format!("{}{path}", target.api_root)).map_err(|e| bad_target(e.to_string()))?;
    if sent.path() != path {
        return Err(SbiError::new(Cause::InvalidMsgFormat, "the path is not normalized"));
    }
    if let Some(service) = service_not_for_partners(path, |s| sepp.config.allows(s)) {
        return Err(SbiError::without_cause(
            StatusCode::FORBIDDEN,
            format!("{service} is not for partners"),
        ));
    }
    Ok(())
}

async fn take_in(
    sepp: &Sepp,
    client: &ClientIdentity,
    method: Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, SbiError> {
    let id = headers.get(HANDSHAKE_ID).map(|v| v.to_str().unwrap_or_default().trim());
    let is_named = |c: &N32Context| id.is_none_or(|id| id.eq_ignore_ascii_case(&c.our_id));
    let (peer, context) = correlate(sepp, client, is_named).await?;
    if context.prins.is_some() {
        return Err(forbidden(
            "CONTEXT_NOT_FOUND",
            "PRINS, not TLS, is agreed on with this partner",
        ));
    }
    admit(peer)?;
    let answer = pass_in(sepp, &context, method, uri, headers, read(body)?).await?;
    Ok(sepp.answer(answer))
}

/// A partner's request that came by either way, to the NF it is for if it
/// may be sent: the NF's answer as the partner may see it.
pub(crate) async fn pass_in(
    sepp: &Sepp,
    context: &N32Context,
    method: Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: Bytes,
) -> Result<Answer, SbiError> {
    let target = text(headers, TARGET_API_ROOT)
        .ok_or_else(|| SbiError::new(Cause::MandatoryIeMissing, "3gpp-Sbi-Target-apiRoot is missing"))?;
    let target = Target::parse(target)?;
    // A telescopic FQDN would lead to another partner.
    let is_sepp = target.host == sepp.config.fqdn.to_ascii_lowercase()
        || target
            .host
            .ends_with(&format!(".{}", sepp.config.fqdn.to_ascii_lowercase()));
    if !sepp.plmns.contains(&target.plmn) || is_sepp {
        return Err(bad_target(format!("{} is not an NF of this PLMN", target.host)));
    }
    let name = target.host.clone();
    let target = match &sepp.hiding {
        Some(hiding) => target.opened(hiding)?,
        None => target,
    };
    check_service(sepp, &target, uri.path())?;
    let named = check_origin(headers, &context.plmns)?;
    check_purpose(headers, &context.purposes)?;
    check_token(headers, &context.plmns)?;
    check_body(text(headers, "content-type"), &body)?;
    let mut request = sepp.relay(method, uri, headers, body)?;
    if let (false, Some(origin)) = (named, origin(&context.plmn_ids, &sepp.config.fqdn)) {
        request
            .headers
            .push((HeaderName::from_static(ORIGINATING_NETWORK_ID), origin));
    }
    let telescope = sepp.telescope.as_ref();
    if let Some(hiding) = &sepp.hiding {
        request.rename(&hiding.opener());
    }
    if let Some(telescope) = telescope.filter(|t| t.is_for(&target.host)) {
        request.rename(&telescope.extend());
    }
    match request.send(&sepp.client, &target.api_root, &[]).await {
        Ok(mut answer) => {
            if let Some(telescope) = telescope {
                rename_answer(&mut answer, &telescope.collapse());
            }
            if let Some(hiding) = &sepp.hiding {
                hide_answer(&mut answer, hiding);
            }
            Ok(answer)
        }
        Err(e) => {
            tracing::warn!(target = %target.api_root, error = %handshake::describe(&e), "producer not reachable");
            // Without the reason, which is this PLMN's own business.
            Err(SbiError::new(
                Cause::Other(StatusCode::GATEWAY_TIMEOUT, "TARGET_NF_NOT_REACHABLE".into()),
                format!("{name} is not reachable"),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cause(r: Result<impl std::fmt::Debug, SbiError>) -> String {
        r.unwrap_err().cause().unwrap_or_default().to_string()
    }

    #[test]
    fn targets_name_their_plmn_and_nothing_else() {
        let t = Target::parse("https://NRF.5gc.mnc070.mcc999.3gppnetwork.org:8443/").unwrap();
        assert_eq!(t.api_root, "https://nrf.5gc.mnc070.mcc999.3gppnetwork.org:8443");
        assert_eq!(t.plmn.to_string(), "mnc070.mcc999");
        let t = Target::parse("https://nrf.5gc.mnc070.mcc999.3gppnetwork.org.").unwrap();
        assert_eq!(t.host, "nrf.5gc.mnc070.mcc999.3gppnetwork.org");
        for bad in [
            "https://10.0.0.1",
            "https://udm.example.org",
            "https://udr.5gc.mnc070.mcc999.3gppnetwork.org/nudr-dr/v2",
            "https://a@udr.5gc.mnc070.mcc999.3gppnetwork.org",
            "https://udr.5gc.mnc070.mcc999.3gppnetwork.org?x",
            "ftp://udr.5gc.mnc070.mcc999.3gppnetwork.org",
            "nrf",
        ] {
            assert_eq!(cause(Target::parse(bad)), "MANDATORY_IE_INCORRECT", "{bad}");
        }
    }

    #[test]
    fn enc_block_index_is_found_however_written() {
        let json = Some("application/json");
        for ok in [&br#"{"a":[1,2.5,null,true,{"b":"encBlockIndex"}]}"#[..], b"", b"-1"] {
            check_body(json, ok).unwrap();
        }
        for bad in [
            &br#"{"a":[{"encBlockIndex":0}]}"#[..],
            br#"{"a":{"encBlock\u0049ndex":0}}"#,
            br#"{"a":{"encBlockIndex":0},"a":1}"#,
            b"{",
        ] {
            assert_eq!(cause(check_body(json, bad)), "INVALID_MSG_FORMAT");
            assert!(check_body(Some("application/json-patch+json; charset=utf-8"), bad).is_err());
        }
        let (multipart, body) = corus_sbi::multipart::encode(
            br#"{"encBlockIndex":0}"#,
            &[corus_sbi::multipart::Part::new(
                "n1",
                "application/vnd.3gpp.5gnas",
                vec![1],
            )],
        );
        assert!(check_body(Some(&multipart), &body).is_err());
        check_body(Some("application/vnd.3gpp.5gnas"), b"{").unwrap();
    }

    fn headers(list: &[(&'static str, &str)]) -> HeaderMap {
        list.iter()
            .map(|(n, v)| (HeaderName::from_static(n), v.parse().unwrap()))
            .collect()
    }

    #[test]
    fn services_not_for_partners_are_found_however_written() {
        let refused = |path: &str| service_not_for_partners(path, |s| s == "nudm-sdm" || s == "oauth2");
        for ok in [
            "/nudm-sdm/v2/imsi-999700000000001/am-data",
            "/nsmf-callback/v1/n1n2-failure/1",
            "/nudm-sdm-callback/v2/data-change",
            "/callbacks/1",
            "/oauth2/token",
            "/",
        ] {
            assert_eq!(refused(ok), None, "{ok}");
        }
        for bad in [
            "/nudr-dr/v2/x",
            "//nudr-dr/v2/x",
            "/nudr%2Ddr/v2/x",
            "/%6eudr-dr/v2/x",
            "/prefix/nudr-dr/v2/x",
            "/x%2Fnudr-dr/v2/x",
            "/nudr-dr;a=-callback/v2/x",
            "/nudm-sdm;a/v2/x",
        ] {
            assert!(refused(bad).is_some(), "{bad}");
        }
    }

    #[test]
    fn origins() {
        let plmns = [PlmnDomain::new("999", "70").unwrap()];
        let check = |v: &str| check_origin(&headers(&[(ORIGINATING_NETWORK_ID, v)]), &plmns);
        assert!(!check_origin(&HeaderMap::new(), &plmns).unwrap());
        assert!(check("999-70").unwrap());
        assert!(check("999-070; src: SEPP-sepp.example.org").unwrap());
        for bad in ["001-01", "999-70-000007ed9d5", "999", ""] {
            assert_eq!(cause(check(bad)), "ORIGINATING_NETWORK_ID_MISMATCH", "{bad}");
        }
        let plmn = |mnc: &str| Plmn {
            mcc: "999".into(),
            mnc: mnc.into(),
            nid: None,
        };
        assert_eq!(origin(&[plmn("70")], "s").unwrap(), "999-70");
        let snpn = Plmn {
            nid: Some("000007ed9d5".into()),
            ..plmn("70")
        };
        assert_eq!(origin(&[snpn], "s").unwrap(), "999-70-000007ed9d5");
        assert_eq!(origin(&[plmn("70"), plmn("71")], "s").unwrap(), "999-70; src: SEPP-s");
    }

    #[test]
    fn purposes() {
        let check = |v: Option<&str>, allowed: &str| {
            let h = v.map(|v| headers(&[(INTERPLMN_PURPOSE, v)])).unwrap_or_default();
            check_purpose(&h, &[allowed.to_string()])
        };
        check(Some("ROAMING: usecaseA"), "ROAMING").unwrap();
        check(None, "INTER_PLMN_MOBILITY").unwrap();
        for (v, allowed) in [(Some("SMS_INTERCONNECT: x"), "ROAMING"), (None, "SMS_INTERCONNECT")] {
            assert_eq!(cause(check(v, allowed)), "REQUESTED_PURPOSE_NOT_ALLOWED");
        }
    }

    #[test]
    fn a_tokens_consumer_is_the_partners() {
        let plmns = [PlmnDomain::new("999", "70").unwrap()];
        let check = |claims: &str| {
            let token = format!("Bearer x.{}.y", URL_SAFE_NO_PAD.encode(claims));
            check_token(&headers(&[("authorization", &token)]), &plmns)
        };
        check(r#"{"consumerPlmnId":{"mcc":"999","mnc":"70"}}"#).unwrap();
        check("{}").unwrap();
        assert_eq!(
            cause(check(r#"{"consumerPlmnId":{"mcc":"001","mnc":"01"}}"#)),
            "PLMNID_MISMATCH"
        );
        assert_eq!(cause(check(r#"{"consumerSnpnId":{}}"#)), "SNPNID_MISMATCH");
        assert_eq!(cause(check(r#"{"consumerPlmnId":{}}"#)), "PLMNID_MISMATCH");
        let of_snpn = r#"{"consumerSnpnId":{"mcc":"999","mnc":"70","nid":"000007ED9D5"}}"#;
        assert_eq!(cause(check(of_snpn)), "SNPNID_MISMATCH", "the PLMN with its ID");
        let both = r#"{"consumerPlmnId":{"mcc":"999","mnc":"70"},"consumerSnpnId":{"mcc":"999","mnc":"70","nid":"000007ED9D5"}}"#;
        assert_eq!(cause(check(both)), "SNPNID_MISMATCH");
    }
}
