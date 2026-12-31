//! N32-f with PRINS (TS 29.573 §5.3.2, §6.2; ADR 0026): each request of an
//! NF's, reformatted and protected ([`crate::reformat`], [`crate::jwe`]),
//! is the body of a `POST …/n32f-process`, and the response to it that of
//! the answer.
//!
//! A message that is not the peer's, or that has in the clear what the
//! policy has encrypted, is not processed: the peer is told on N32-c
//! (§5.2.5), and gets an error here. A refusal of a request that came well
//! is an error here only.
//!
//! With a roaming intermediary (RI) next to this SEPP, messages come and go
//! by way of it ([`crate::ri`]), and have what RIs changed appended
//! ([`crate::modify`]). An RI may also answer itself, with an error, and
//! report errors (§5.5.3).

use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::body::Bytes;
use axum::extract::State;
use axum::extract::rejection::BytesRejection;
use axum::response::{IntoResponse, Response};
use corus_sbi::interconnect::is_under;
use corus_sbi::server::ClientIdentity;
use corus_sbi::{APPLICATION_JSON, Cause, SbiError};
use corus_sbi_models::{
    AdditionInfoMsgForwarding, FlatJwsJson, N32fErrorInfo, N32fReformattedReqMsg, N32fReformattedRspMsg,
};
use http::{HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::config::Mismatch;
use crate::forward::{self, Answer};
use crate::handshake::{self, N32Context, Told, new_id};
use crate::jwe::{self, Received};
use crate::modify::{self, Asked, Right};
use crate::placement::{Placement, Policy};
use crate::prins::{Kind, N32fContext, NotOpened};
use crate::reformat::{self, Block, Line, Message, MetaData};
use crate::ri::{NoAnswer, Ri};
use crate::{PeerState, Sepp};

pub const PROCESS: &str = "/n32f-forward/v1/n32f-process";

/// The largest message taken: one of the largest that NFs send, encoded.
pub const LARGEST: usize = 8 * 1024 * 1024;

const PRIORITY: &str = "3gpp-sbi-message-priority";

/// The most that RIs' patches may add to a message by copying.
const MOST_COPIED: usize = LARGEST;

/// No RI may change the message (TS 29.573 Table 6.2.5.2.9-1).
const NO_RI: &str = "NULL";

/// Why a peer's message is not processed (TS 29.573 `N32fErrorInfo`).
#[derive(Debug)]
struct Unprocessed {
    kind: &'static str,
    message_id: String,
    details: Value,
}

impl Unprocessed {
    /// The answer to a request (TS 29.573 Table 6.2.4.2.2-2).
    fn refusal(self) -> SbiError {
        let mismatches = self.details["policyMismatchList"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        if mismatches.is_empty() {
            return unspecified(StatusCode::FORBIDDEN, self.kind);
        }
        let cause = Cause::Other(StatusCode::FORBIDDEN, self.kind.into());
        let error = SbiError::new(cause, "the message is not protected as the policy says");
        mismatches.iter().fold(error, |error, m| {
            let text = |name: &str| m[name].as_str().unwrap_or_default().to_string();
            error.with_invalid_param(text("param"), text("reason"))
        })
    }
}

impl std::fmt::Display for Unprocessed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.kind, self.details)
    }
}

fn unspecified(status: StatusCode, detail: impl Into<String>) -> SbiError {
    SbiError::new(Cause::Other(status, "UNSPECIFIED".into()), detail)
}

/// Tell the peer of its message that was not processed, one at a time: a
/// flood of them is not to become one on N32-c.
fn tell(sepp: &Arc<Sepp>, peer: &PeerState, keys: &N32fContext, error: &Unprocessed) {
    tracing::warn!(peer = %peer.config.fqdn, message = error.message_id, %error, "an N32-f message was not processed");
    let mut info = json!({
        "n32fMessageId": error.message_id,
        "n32fErrorType": error.kind,
        "n32fContextId": keys.their_id,
    });
    if let (Some(info), Some(details)) = (info.as_object_mut(), error.details.as_object()) {
        info.extend(details.clone());
    }
    let Ok(info) = serde_json::from_value(info) else { return };
    let Some(n) = sepp.peers.iter().position(|p| std::ptr::eq(p, peer)) else {
        return;
    };
    if peer.telling.swap(true, Ordering::AcqRel) {
        return;
    }
    let sepp = sepp.clone();
    tokio::spawn(async move {
        handshake::report(&sepp, &sepp.peers[n], &info).await;
        sepp.peers[n].telling.store(false, Ordering::Release);
    });
}

/// The block with what RIs changed in it: first the partner's, if it has
/// one, whose rights the partner's SEPP told or this one knows, then this
/// SEPP's own.
fn modified(
    received: &Received,
    entries: &[FlatJwsJson],
    kind: Kind,
    peer: &PeerState,
    told: &Told,
    asked: Option<&Asked>,
) -> Result<Block, Unprocessed> {
    let block = &received.block;
    let theirs = Some(&*block.meta_data.authorized_ipx_id).filter(|id| *id != NO_RI);
    if entries.is_empty() && theirs.is_none() {
        return Ok(block.clone());
    }
    let mut rights = Vec::new();
    let ours = peer.ri.as_ref();
    if let Some(domain) = theirs {
        let is_told = told.keys.iter().any(|(node, _)| is_under(node, domain));
        let same = ours.filter(|ri| !is_told && ri.domain().eq_ignore_ascii_case(domain));
        rights.push(Right {
            domain,
            always: true,
            keys: same.map_or(&told.keys, |ri| &ri.keys),
            rules: peer.partner_rules.as_ref().unwrap_or(&told.rules),
        });
    }
    if let Some(ri) = ours {
        rights.push(Right {
            domain: ri.domain(),
            always: false,
            keys: &ri.keys,
            rules: &peer.rules,
        });
    }
    let of_block = Asked::of_block(block);
    let result = match asked.or(of_block.as_ref()) {
        Some(asked) => {
            let clear = received.clear.clone();
            modify::modified(clear, &received.tag(), entries, &rights, asked, kind, MOST_COPIED)
        }
        None => Ok(block.clone()),
    };
    result.map_err(|e| {
        tracing::warn!(peer = %peer.config.fqdn, ri = e.ri, why = e.why, "what a roaming intermediary changed is refused");
        let mut details = json!({});
        if corus_sbi::nrf::is_fqdn(&e.ri) {
            details["failedModificationList"] = json!([{ "ipxId": e.ri, "n32fErrorType": e.kind }]);
        }
        Unprocessed {
            kind: e.kind,
            message_id: block.meta_data.message_id.clone(),
            details,
        }
    })
}

/// The message that `received` is, if it is the peer's and as protected as
/// the policy has it, with what RIs changed. What was `asked` for, and where
/// it has what (its placement), is known of a response; a request says.
fn open(
    received: Received,
    entries: &[FlatJwsJson],
    keys: &N32fContext,
    kind: Kind,
    peer: &PeerState,
    (told, asked): (&Told, Option<&Asked>),
    placement: impl FnOnce(&Message) -> Option<Placement>,
) -> Result<Message, Unprocessed> {
    let message_id = received.block.meta_data.message_id.clone();
    let failed = |kind, details| Unprocessed {
        kind,
        message_id: message_id.clone(),
        details,
    };
    // Only what is authentic is looked at.
    let as_sent = received.clone();
    let (_, secret) = received.open(keys, kind).map_err(|e| match e {
        NotOpened::Forged => failed("INTEGRITY_CHECK_FAILED", json!({})),
        NotOpened::Replayed => {
            tracing::warn!(peer = %peer.config.fqdn, "an N32-f message came twice, or much too late");
            failed("INTEGRITY_CHECK_FAILED", json!({}))
        }
    })?;
    let block = modified(&as_sent, entries, kind, peer, told, asked)?;
    let (message, encrypted) = reformat::restore(block, secret).map_err(|e| {
        let detail = json!({ "attribute": e.attribute, "msgReconstructFailReason": e.reason });
        failed("MESSAGE_RECONSTRUCTION_FAILED", json!({ "errorDetailsList": [detail] }))
    })?;
    // Of what is not known, nothing can be said; it is refused.
    let Some(placement) = placement(&message) else {
        return Ok(message);
    };
    let exposed = reformat::exposed(&message, &encrypted, &placement, peer.config.policy())
        .map_err(|_| failed("MESSAGE_RECONSTRUCTION_FAILED", json!({})))?;
    if !exposed.is_empty() {
        let params = exposed
            .iter()
            .map(|at| json!({ "param": at, "reason": "Parameter shall be encrypted" }));
        let mismatch = failed(
            "POLICY_MISMATCH",
            json!({ "policyMismatchList": params.collect::<Vec<_>>() }),
        );
        if peer.config.policy_mismatch == Mismatch::Refuse {
            return Err(mismatch);
        }
        tracing::warn!(peer = %peer.config.fqdn, %mismatch, "an N32-f message is not protected as the policy says");
    }
    Ok(message)
}

fn placement_of(message: &Message) -> Option<Placement> {
    let Line::Request { method, path, .. } = &message.line else {
        return None;
    };
    let callback = message.headers.get(corus_sbi::client::CALLBACK);
    let path = path.split('?').next().unwrap_or_default();
    Placement::of(method.as_str(), path, callback.and_then(|v| v.to_str().ok()))
}

/// A message's `reformattedData`, for the peer.
fn seal(
    keys: &N32fContext,
    kind: Kind,
    message: &Message,
    placement: &Placement,
    policy: Policy,
    message_id: &str,
    peer: &PeerState,
) -> Result<Vec<u8>, String> {
    let meta_data = MetaData {
        n32f_context_id: keys.their_id.clone(),
        message_id: message_id.into(),
        authorized_ipx_id: peer.ri.as_ref().map_or(NO_RI, |ri| ri.domain()).into(),
    };
    let (block, secret) = reformat::protect(message, placement, policy, meta_data)?;
    let data = jwe::seal(keys, kind, &block, &secret).map_err(|_| "the keys are used up")?;
    Ok(json!({ "reformattedData": data }).to_string().into_bytes())
}

/// Why a request had no answer.
pub(crate) enum Failed {
    /// It was not sent, or its answer did not come.
    NoAnswer(NoAnswer),
    /// The peer's SEPP has not the context: it answered with this.
    NoContext(Box<Answer>),
    /// It cannot be protected, or its answer was not processed.
    Refused(SbiError),
}

/// Send an NF's request to `peer`, protected: the producer's answer, or the
/// peer SEPP's own if it refused it.
pub(crate) async fn send(
    sepp: &Arc<Sepp>,
    peer: &PeerState,
    context: &N32Context,
    request: &Message,
) -> Result<Answer, Failed> {
    let refused = |status, why: String| Failed::Refused(unspecified(status, why));
    let keys = context.prins.as_ref().and_then(|p| p.current());
    let keys = &*keys.ok_or_else(|| Failed::Refused(handshake::unreachable("no N32-f context")))?;
    let placement = placement_of(request).ok_or_else(|| {
        let why = "what this request has that must be encrypted is not known: it is no service operation, nor a callback that 3gpp-Sbi-Callback names";
        refused(StatusCode::FORBIDDEN, why.into())
    })?;
    let id = new_id();
    let policy = peer.config.policy();
    let body = seal(keys, Kind::Request, request, &placement, policy, &id, peer)
        .map_err(|why| refused(StatusCode::FORBIDDEN, format!("the request cannot be protected: {why}")))?;
    let url = format!("{}{PROCESS}", context.api_root);
    let mut headers = vec![(header::ACCEPT, "application/json, application/problem+json".to_string())];
    if let Some(priority) = request.headers.get(PRIORITY).and_then(|v| v.to_str().ok()) {
        headers.push((HeaderName::from_static(PRIORITY), priority.to_string()));
    }
    let answer = match &peer.ri {
        None => {
            let body = Some((APPLICATION_JSON, body));
            let sent = context.client.send_raw(Method::POST, &url, body, &headers).await;
            sent.map_err(forward::no_answer)
        }
        Some(ri) => {
            let mut post = http::Request::post(&url).header(header::CONTENT_TYPE, APPLICATION_JSON);
            for (name, value) in headers {
                post = post.header(name, value);
            }
            let post = post.body(body.into()).map_err(|e| malformed_request(&e))?;
            ri.send(sepp, post).await
        }
    };
    let (status, headers, body) = answer.map_err(Failed::NoAnswer)?;
    if status != StatusCode::OK {
        // An NF's answer would be protected, so it is the SEPP's, or an
        // RI's, whether `Server` says so or not.
        let problem: Value = serde_json::from_slice(&body).unwrap_or_default();
        if status == StatusCode::FORBIDDEN && problem["cause"] == "CONTEXT_NOT_FOUND" {
            return Err(Failed::NoContext(Box::new((status, headers, body))));
        }
        return Ok(match &peer.ri {
            Some(ri) => refused_on_the_way(sepp, peer, ri, (status, headers, body)),
            None => (status, headers, body),
        });
    }

    let malformed = || {
        refused(
            StatusCode::BAD_GATEWAY,
            format!("{}'s answer is malformed", peer.config.fqdn),
        )
    };
    let answer: N32fReformattedRspMsg = serde_json::from_slice(&body).map_err(|_| malformed())?;
    if let Some(ri) = &peer.ri
        && let Some(clear) = jwe::made_by_an_intermediary(&answer.reformatted_data)
    {
        return an_intermediarys(ri, clear, &answer.modifications_block, &id, keys).map_err(|why| {
            tracing::warn!(peer = %peer.config.fqdn, ri = %ri.config.fqdn, why, "an intermediary's answer is refused");
            refused(
                StatusCode::BAD_GATEWAY,
                format!("the roaming intermediary's answer: {why}"),
            )
        });
    }
    let received = Received::parse(&answer.reformatted_data).ok_or_else(malformed)?;
    let meta = &received.block.meta_data;
    let is_for_this = meta.message_id == id && meta.n32f_context_id.eq_ignore_ascii_case(&keys.our_id);
    if !is_for_this {
        return Err(malformed());
    }
    let (told, asked) = (context.told(), Asked::of(request));
    let entries = &answer.modifications_block;
    let of = (&*told, asked.as_ref());
    let message = open(received, entries, keys, Kind::Response, peer, of, |_| Some(placement));
    let message = message.map_err(|e| {
        tell(sepp, peer, keys, &e);
        refused(
            StatusCode::BAD_GATEWAY,
            format!("{}'s answer: {}", peer.config.fqdn, e.kind),
        )
    })?;
    match message.line {
        Line::Response(status) => Ok((status, message.headers, message.body.into())),
        Line::Request { .. } => Err(malformed()),
    }
}

fn malformed_request(e: &dyn std::fmt::Display) -> Failed {
    Failed::Refused(SbiError::new(Cause::SystemFailure, e.to_string()))
}

/// The answer to an NF, when an RI or the partner's SEPP refused the
/// message (TS 29.573 §5.5.3.2): what it suggests, or else its own.
fn refused_on_the_way(sepp: &Arc<Sepp>, peer: &PeerState, ri: &Ri, (status, headers, body): Answer) -> Answer {
    let Ok(mut problem) = serde_json::from_slice::<Value>(&body) else {
        return (status, headers, body);
    };
    let more: AdditionInfoMsgForwarding = serde_json::from_value(problem.clone()).unwrap_or_default();
    tracing::warn!(
        peer = %peer.config.fqdn, ri = %ri.config.fqdn, %status, cause = %problem["cause"],
        detail = %problem["detail"], server = ?headers.get(header::SERVER), "a message was refused on N32-f"
    );
    if let Some(info) = &more.ri_error_information {
        handshake::instructed(sepp, peer, ri, info);
    }
    let suggested = more.suggested_status_code.and_then(|s| u16::try_from(s).ok());
    let suggested = suggested
        .and_then(|s| StatusCode::from_u16(s).ok())
        .filter(|s| s.is_client_error() || s.is_server_error());
    if let Some(p) = problem.get("suggestedProblemDetails").filter(|p| p.is_object()) {
        problem = p.clone();
    }
    if let Some(problem) = problem.as_object_mut() {
        for name in ["suggestedStatusCode", "suggestedProblemDetails", "riErrorInformation"] {
            problem.remove(name);
        }
        if let Some(status) = suggested {
            problem.insert("status".into(), status.as_u16().into());
        }
    }
    let mut headers = headers;
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(corus_sbi::APPLICATION_PROBLEM_JSON),
    );
    headers.remove(header::CONTENT_LENGTH);
    (suggested.unwrap_or(status), headers, problem.to_string().into_bytes())
}

/// The error that the RI next to this SEPP answers an NF with, in place of
/// the partner's NF (TS 29.573 §5.5.3.4).
fn an_intermediarys(
    ri: &Ri,
    clear: Value,
    entries: &[FlatJwsJson],
    message_id: &str,
    keys: &N32fContext,
) -> Result<Answer, String> {
    let block = modify::originated(clear, entries, ri.domain(), &ri.keys, MOST_COPIED).map_err(|e| e.why)?;
    // The ID may be the request's, or the one that an answer has.
    let id = &block.meta_data.n32f_context_id;
    if block.meta_data.message_id != message_id || ![&keys.our_id, &keys.their_id].contains(&id) {
        return Err("it is the answer to another message".into());
    }
    let (message, _) = reformat::restore(block, Vec::new()).map_err(|e| format!("{} {}", e.attribute, e.reason))?;
    match message.line {
        // It may refuse for the partner, not say yes.
        Line::Response(status) if status.is_client_error() || status.is_server_error() => {
            tracing::info!(ri = %ri.config.fqdn, %status, "a roaming intermediary refused a request");
            Ok((status, message.headers, message.body.into()))
        }
        _ => Err("it is not an error".into()),
    }
}

/// An RI's report of an error, as a request for this SEPP's N32-c in a
/// message of its own (TS 29.573 §5.5.3.3, §5.5.4.2): the answer.
fn an_intermediarys_report(
    sepp: &Arc<Sepp>,
    peer: &PeerState,
    clear: Value,
    entries: &[FlatJwsJson],
) -> Result<Response, SbiError> {
    let forbidden = |cause: &str, why: String| SbiError::new(Cause::Other(StatusCode::FORBIDDEN, cause.into()), why);
    let ri = peer
        .ri
        .as_ref()
        .ok_or_else(|| forbidden("UNSPECIFIED", "it is no roaming intermediary's".into()))?;
    let block = modify::originated(clear, entries, ri.domain(), &ri.keys, MOST_COPIED).map_err(|e| {
        let cause = if e.kind == modify::NOT_AUTHENTIC {
            "INVALID_RI_JWS_SIGNATURE"
        } else {
            "UNSPECIFIED"
        };
        forbidden(cause, e.why)
    })?;
    let mut answer = block.clone();
    let malformed = |why: &str| SbiError::new(Cause::InvalidMsgFormat, why);
    let (message, _) = reformat::restore(block, Vec::new()).map_err(|e| malformed(e.reason))?;
    match &message.line {
        Line::Request { method, path, .. } if *method == Method::POST && path == handshake::N32F_ERROR => {}
        // One for an NF would be in the partner's name (TS 29.573
        // §5.5.3.5), which only its SEPP speaks in.
        _ => {
            return Err(forbidden(
                "UNSPECIFIED",
                "a roaming intermediary may only report errors".into(),
            ));
        }
    }
    let error: N32fErrorInfo = corus_sbi::parse_json(&message.body)?;
    tracing::warn!(
        peer = %peer.config.fqdn, ri = %ri.config.fqdn, message = ?error.n32f_message_id,
        error = ?error.n32f_error_type, policy = ?error.policy_mismatch_list,
        "a roaming intermediary reports an error"
    );
    if let Some(info) = &error.ri_error_information {
        handshake::instructed(sepp, peer, ri, info);
    }
    (answer.request_line, answer.headers, answer.payload) = (None, Vec::new(), Vec::new());
    answer.status_line = Some("HTTP/2 204".into());
    let answer = json!({ "reformattedData": jwe::for_an_intermediary(&answer) });
    Ok(([(header::CONTENT_TYPE, APPLICATION_JSON)], answer.to_string()).into_response())
}

/// `OPTIONS …/n32f-process` (TS 29.573 §6.2.4.3): requests are taken
/// without compression.
pub(crate) async fn options() -> Response {
    let none = [(header::ACCEPT_ENCODING, "identity")];
    (StatusCode::NO_CONTENT, none).into_response()
}

/// `POST …/n32f-process`: a request from a partner's SEPP.
pub(crate) async fn process(
    State(sepp): State<Arc<Sepp>>,
    client: ClientIdentity,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    match take_in(&sepp, &client, body).await {
        Ok(response) => response,
        Err(e) => {
            let from = client.certificate().map(|c| c.dns_names.clone()).unwrap_or_default();
            tracing::warn!(?from, error = %e, detail = e.problem.detail.as_deref(), "protected request over N32 refused");
            sepp.refusal(e)
        }
    }
}

async fn take_in(
    sepp: &Arc<Sepp>,
    client: &ClientIdentity,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, SbiError> {
    let request: N32fReformattedReqMsg = corus_sbi::parse_json(&forward::read(body)?)?;
    if let Some(clear) = jwe::made_by_an_intermediary(&request.reformatted_data) {
        let id = clear["metaData"]["n32fContextId"].as_str().unwrap_or_default();
        // The ID may be that of the answer that the report is of.
        let is_its = |c: &N32Context| {
            let keys = c.prins.as_ref();
            let theirs = keys
                .and_then(|p| p.current())
                .is_some_and(|k| k.their_id.eq_ignore_ascii_case(id));
            theirs || keys.is_some_and(|p| p.named(id).is_some())
        };
        let (peer, _) = forward::correlate(sepp, client, is_its).await?;
        forward::admit(peer)?;
        return an_intermediarys_report(sepp, peer, clear, &request.modifications_block);
    }
    let received = Received::parse(&request.reformatted_data)
        .ok_or_else(|| SbiError::new(Cause::InvalidMsgFormat, "reformattedData is not a JWE of a message"))?;
    let meta = received.block.meta_data.clone();
    let keys = |c: &N32Context| c.prins.as_ref()?.named(&meta.n32f_context_id);
    let (peer, context) = forward::correlate(sepp, client, |c| keys(c).is_some()).await?;
    let keys = keys(&context).ok_or_else(forward::no_context)?;
    forward::admit(peer)?;
    let told = context.told();
    let entries = &request.modifications_block;
    let message = open(
        received,
        entries,
        &keys,
        Kind::Request,
        peer,
        (&told, None),
        placement_of,
    );
    let message = message.map_err(|e| {
        tell(sepp, peer, &keys, &e);
        e.refusal()
    })?;
    // It is needed for the answer.
    let placement = placement_of(&message).ok_or_else(|| {
        unspecified(
            StatusCode::FORBIDDEN,
            "what the answer has that must be encrypted is not known",
        )
    })?;
    let Line::Request { method, api_root, path } = message.line else {
        return Err(SbiError::new(Cause::InvalidMsgFormat, "a response, not a request"));
    };
    let uri: Uri = path
        .parse()
        .map_err(|_| SbiError::new(Cause::InvalidMsgFormat, "the path is malformed"))?;
    let mut headers = message.headers;
    let target = HeaderValue::from_str(&api_root)
        .map_err(|_| SbiError::new(Cause::InvalidMsgFormat, "the authority is malformed"))?;
    headers.insert(corus_sbi::client::TARGET_API_ROOT, target);
    let answer = forward::pass_in(sepp, &context, method, &uri, &headers, message.body).await?;
    let (status, headers, body) = sepp.passed(answer);
    let answer = Message {
        line: Line::Response(status),
        headers,
        body: body.into(),
    };
    let policy = peer.config.policy();
    let id = &meta.message_id;
    let body = seal(&keys, Kind::Response, &answer, &placement, policy, id, peer).map_err(|why| {
        tracing::warn!(peer = %peer.config.fqdn, why, "an answer cannot be protected");
        SbiError::new(Cause::SystemFailure, "the answer cannot be protected")
    })?;
    Ok(([(header::CONTENT_TYPE, APPLICATION_JSON)], body).into_response())
}
