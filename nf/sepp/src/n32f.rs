//! N32-f with PRINS (TS 29.573 §5.3.2, §6.2; ADR 0026): each request of an
//! NF's, reformatted and protected ([`crate::reformat`], [`crate::jwe`]),
//! is the body of a `POST …/n32f-process`, and the response to it that of
//! the answer.
//!
//! A message that is not the peer's, or that has in the clear what the
//! policy has encrypted, is not processed: the peer is told on N32-c
//! (§5.2.5), and gets an error here. A refusal of a request that came well
//! is an error here only.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::body::Bytes;
use axum::extract::State;
use axum::extract::rejection::BytesRejection;
use axum::response::{IntoResponse, Response};
use corus_sbi::client::ClientError;
use corus_sbi::server::ClientIdentity;
use corus_sbi::{APPLICATION_JSON, Cause, SbiError};
use corus_sbi_models::{N32fReformattedReqMsg, N32fReformattedRspMsg};
use http::{HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::config::Mismatch;
use crate::forward::{self, Answer};
use crate::handshake::{self, N32Context, new_id};
use crate::jwe::{self, Received};
use crate::placement::{Placement, Policy};
use crate::prins::{Kind, N32fContext, NotOpened};
use crate::reformat::{self, Line, Message, MetaData};
use crate::{PeerState, Sepp};

pub const PROCESS: &str = "/n32f-forward/v1/n32f-process";

/// The largest message taken: one of the largest that NFs send, encoded.
pub const LARGEST: usize = 8 * 1024 * 1024;

const PRIORITY: &str = "3gpp-sbi-message-priority";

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

/// The message that `received` is, if it is the peer's and as protected as
/// the policy has it. Where it has what (its placement) is known of a
/// response; a request says.
fn open(
    received: Received,
    keys: &N32fContext,
    kind: Kind,
    peer: &PeerState,
    placement: impl FnOnce(&Message) -> Option<Placement>,
) -> Result<Message, Unprocessed> {
    let message_id = received.block.meta_data.message_id.clone();
    let failed = |kind, details| Unprocessed {
        kind,
        message_id: message_id.clone(),
        details,
    };
    let (block, secret) = received.open(keys, kind).map_err(|e| match e {
        NotOpened::Forged => failed("INTEGRITY_CHECK_FAILED", json!({})),
        NotOpened::Replayed => {
            tracing::warn!(peer = %peer.config.fqdn, "an N32-f message came twice, or much too late");
            failed("INTEGRITY_CHECK_FAILED", json!({}))
        }
    })?;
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
) -> Result<Vec<u8>, String> {
    let meta_data = MetaData {
        n32f_context_id: keys.their_id.clone(),
        message_id: message_id.into(),
        authorized_ipx_id: NO_RI.into(),
    };
    let (block, secret) = reformat::protect(message, placement, policy, meta_data)?;
    let data = jwe::seal(keys, kind, &block, &secret).map_err(|_| "the keys are used up")?;
    Ok(json!({ "reformattedData": data }).to_string().into_bytes())
}

/// Why a request had no answer.
pub(crate) enum Failed {
    /// It was not sent, or its answer did not come.
    Transport(ClientError),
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
    let body = seal(keys, Kind::Request, request, &placement, policy, &id)
        .map_err(|why| refused(StatusCode::FORBIDDEN, format!("the request cannot be protected: {why}")))?;
    let url = format!("{}{PROCESS}", context.api_root);
    let mut headers = vec![(header::ACCEPT, "application/json, application/problem+json".to_string())];
    if let Some(priority) = request.headers.get(PRIORITY).and_then(|v| v.to_str().ok()) {
        headers.push((HeaderName::from_static(PRIORITY), priority.to_string()));
    }
    let (status, headers, body) = context
        .client
        .send_raw(Method::POST, &url, Some((APPLICATION_JSON, body)), &headers)
        .await
        .map_err(Failed::Transport)?;
    if status != StatusCode::OK {
        return Ok((status, headers, body));
    }

    let malformed = || {
        refused(
            StatusCode::BAD_GATEWAY,
            format!("{}'s answer is malformed", peer.config.fqdn),
        )
    };
    let answer: N32fReformattedRspMsg = serde_json::from_slice(&body).map_err(|_| malformed())?;
    let received = Received::parse(&answer.reformatted_data).ok_or_else(malformed)?;
    let meta = &received.block.meta_data;
    let is_for_this = meta.message_id == id && meta.n32f_context_id.eq_ignore_ascii_case(&keys.our_id);
    let message = if !answer.modifications_block.is_empty() {
        Err(modified(&received))
    } else if is_for_this {
        open(received, keys, Kind::Response, peer, |_| Some(placement))
    } else {
        return Err(malformed());
    };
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

/// No RI is agreed on with any partner yet, so none may change a message.
fn modified(received: &Received) -> Unprocessed {
    Unprocessed {
        kind: "INTEGRITY_CHECK_ON_MODIFICATIONS_FAILED",
        message_id: received.block.meta_data.message_id.clone(),
        details: json!({}),
    }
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
    let received = Received::parse(&request.reformatted_data)
        .ok_or_else(|| SbiError::new(Cause::InvalidMsgFormat, "reformattedData is not a JWE of a message"))?;
    let meta = received.block.meta_data.clone();
    let keys = |c: &N32Context| c.prins.as_ref()?.named(&meta.n32f_context_id);
    let (peer, context) = forward::correlate(sepp, client, |c| keys(c).is_some()).await?;
    let keys = keys(&context).ok_or_else(forward::no_context)?;
    forward::admit(peer)?;
    let message = if request.modifications_block.is_empty() {
        open(received, &keys, Kind::Request, peer, placement_of)
    } else {
        Err(modified(&received))
    };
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
    let body = seal(&keys, Kind::Response, &answer, &placement, policy, &meta.message_id).map_err(|why| {
        tracing::warn!(peer = %peer.config.fqdn, why, "an answer cannot be protected");
        SbiError::new(Cause::SystemFailure, "the answer cannot be protected")
    })?;
    Ok(([(header::CONTENT_TYPE, APPLICATION_JSON)], body).into_response())
}
