//! N32-c, the handshake between SEPPs (TS 29.573 §5.2.2): which protection
//! N32-f has (here TLS), which PLMNs each SEPP stands for, and what the
//! connection may be used for. It also tears N32-f down (feature NFTLST).
//!
//! Each side of a context has an ID (`n32HandshakeId`) that the other puts
//! in its N32-f requests (`3gpp-Sbi-N32-Handshake-Id`, §5.3.3.2).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use corus_sbi::client::{ClientError, DEFAULT_TIMEOUT, SbiClient};
use corus_sbi::features::Features;
use corus_sbi::interconnect::PlmnDomain;
use corus_sbi::server::ClientIdentity;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{IntendedN32Purpose, SecNegotiateReqData, SecNegotiateRspData};
use http::StatusCode;
use serde_json::{Value, json};

use crate::config::{DEFAULT_PURPOSES, Plmn, domains};
use crate::{PeerState, Sepp};

pub const EXCHANGE_CAPABILITY: &str = "/n32c-handshake/v1/exchange-capability";

/// The features this SEPP supports (TS 29.573 §6.1.7): tearing down N32-f
/// (NFTLST) and the peer's N32-f FQDN and port (SNDN32F).
const NFTLST: u32 = 1;
const SNDN32F: u32 = 4;
const FEATURES: Features = Features::of(&[NFTLST, SNDN32F]);

/// How long a stopping SEPP waits to tell its peers.
const FAREWELL: Duration = Duration::from_secs(2);

/// What two SEPPs agreed on (TS 33.501 §13.1.2): the correlated N32-f
/// connections' context.
#[derive(Debug)]
pub struct N32Context {
    /// The ID the peer puts in its requests, and the one this SEPP does.
    pub our_id: String,
    pub their_id: Option<String>,
    /// The PLMN IDs the peer stands for.
    pub plmn_ids: Vec<Plmn>,
    pub plmns: Vec<PlmnDomain>,
    /// The PLMNs its certificate on N32-c named: that on N32-f names no
    /// others.
    pub certificate_plmns: Vec<PlmnDomain>,
    /// What N32-f may be used for.
    pub purposes: Vec<String>,
    /// The peer's names, in its certificate on N32-f.
    pub fqdns: Vec<String>,
    /// The peer can tear N32-f down.
    terminates: bool,
    /// Where N32-f goes.
    pub api_root: String,
    /// The N32-f connections: closed with the context.
    pub(crate) client: SbiClient,
}

fn new_id() -> String {
    let mut id = [0u8; 8];
    getrandom::fill(&mut id).expect("randomness");
    id.iter().map(|b| format!("{b:02X}")).collect()
}

fn not_allowed(detail: impl Into<String>) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::FORBIDDEN, "NEGOTIATION_NOT_ALLOWED".into()),
        detail,
    )
}

/// The peer cannot be reached over N32 (TS 29.500 Table 5.2.7.4-1).
pub(crate) fn unreachable(detail: impl Into<String>) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::GATEWAY_TIMEOUT, "TARGET_PLMN_NOT_REACHABLE".into()),
        detail,
    )
}

fn purpose(p: &IntendedN32Purpose) -> String {
    serde_json::to_value(&p.usage_purpose)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

fn plmn_ids(list: &[corus_sbi_models::PlmnId]) -> Vec<Plmn> {
    list.iter()
        .filter_map(|p| serde_json::from_value(serde_json::to_value(p).ok()?).ok())
        .collect()
}

/// What a peer said of itself in either message.
struct Said {
    plmn_ids: Vec<Plmn>,
    features: Features,
    /// `senderN32fFqdn` and port.
    n32f: (Option<String>, Option<u64>),
    id: Option<String>,
    purposes: Vec<String>,
    certificate_plmns: Vec<PlmnDomain>,
}

impl Sepp {
    /// The context of what `peer` said, if it may say so.
    fn context_with(&self, peer: &PeerState, said: Said, our_id: String) -> Result<N32Context, SbiError> {
        let plmn_ids = if said.plmn_ids.is_empty() {
            peer.config.plmns.clone()
        } else {
            said.plmn_ids
        };
        let plmns = domains(&plmn_ids).map_err(|e| not_allowed(e.to_string()))?;
        // "The receiving SEPP shall be able to verify whether the sending
        // SEPP is authorized to use the PLMN ID" (TS 33.501 §5.9.3.2).
        if let Some(other) = plmns.iter().find(|p| !peer.plmns.contains(p)) {
            return Err(not_allowed(format!("{} does not stand for {other}", peer.config.fqdn)));
        }
        let mut fqdns = vec![peer.config.fqdn.clone()];
        let (mut host, mut port) = (peer.config.fqdn.clone(), u64::from(peer.config.port));
        if said.features.has(SNDN32F) {
            if let Some(fqdn) = said.n32f.0 {
                if !PlmnDomain::of_fqdn(&fqdn).is_some_and(|p| peer.plmns.contains(&p)) {
                    return Err(not_allowed(format!("the N32-f FQDN {fqdn} is not of the peer's PLMN")));
                }
                fqdns.push(fqdn.clone());
                host = fqdn;
            }
            port = said.n32f.1.unwrap_or(port);
        }
        if !(1..=u64::from(u16::MAX)).contains(&port) {
            return Err(not_allowed(format!("{port} is not a port")));
        }
        let client = SbiClient::with_tls(DEFAULT_TIMEOUT, Some(&self.tls))
            .map_err(|e| SbiError::new(Cause::SystemFailure, e.to_string()))?;
        Ok(N32Context {
            our_id,
            their_id: said.id,
            plmn_ids,
            plmns,
            certificate_plmns: said.certificate_plmns,
            purposes: said.purposes,
            fqdns,
            terminates: said.features.has(NFTLST),
            api_root: format!("https://{host}:{port}"),
            client,
        })
    }

    fn established(&self, peer: &PeerState, context: N32Context) -> Arc<N32Context> {
        tracing::info!(
            peer = %peer.config.fqdn, plmns = ?context.plmns, purposes = ?context.purposes,
            n32f = %context.api_root, "N32 context established (TLS)"
        );
        let context = Arc::new(context);
        peer.set_context(Some(context.clone()));
        context
    }
}

/// The context with `peer`: the one there is, or a new one, if this SEPP
/// starts handshakes with it.
pub async fn context(sepp: &Sepp, peer: &PeerState) -> Result<Arc<N32Context>, SbiError> {
    if let Some(context) = peer.context() {
        return Ok(context);
    }
    if !peer.config.initiate {
        return Err(unreachable(format!(
            "{} has not started a handshake, and this SEPP does not with it",
            peer.config.fqdn
        )));
    }
    let _negotiating = peer.negotiating.lock().await;
    if let Some(context) = peer.context() {
        return Ok(context);
    }
    peer.awaiting.store(true, Ordering::Release);
    let negotiated = negotiate(sepp, peer).await;
    peer.awaiting.store(false, Ordering::Release);
    match negotiated {
        Ok(context) => Ok(sepp.established(peer, context)),
        // Both started: the peer goes on with its own request (§5.2.2),
        // which may have been answered already.
        Err(e) => peer.context().ok_or(e),
    }
}

/// POST `body` to the peer on a connection of its own, which N32-c is
/// (TS 29.573 §4.3.2.4): closed when done.
async fn post(sepp: &Sepp, peer: &PeerState, body: &Value) -> Result<SecNegotiateRspData, String> {
    let client = SbiClient::with_tls(DEFAULT_TIMEOUT, Some(&sepp.tls)).map_err(|e| e.to_string())?;
    let url = format!("https://{}:{}{EXCHANGE_CAPABILITY}", peer.config.fqdn, peer.config.port);
    let body = serde_json::to_vec(body).expect("JSON serializes");
    let (status, _, answer) = client
        .send_raw(http::Method::POST, &url, Some((corus_sbi::APPLICATION_JSON, body)), &[])
        .await
        .map_err(|e| describe(&e))?;
    if status != StatusCode::OK {
        let problem: Value = serde_json::from_slice(&answer).unwrap_or_default();
        return Err(format!("{status} {}", problem["cause"].as_str().unwrap_or_default()));
    }
    let answer: SecNegotiateRspData = corus_sbi::parse_json(&answer).map_err(|e| format!("a malformed answer: {e}"))?;
    if !answer.sender.eq_ignore_ascii_case(&peer.config.fqdn) {
        return Err(format!("the answer is from {}", *answer.sender));
    }
    Ok(answer)
}

/// An error with its causes: TLS's reasons are among them.
pub(crate) fn describe(error: &ClientError) -> String {
    let mut text = error.to_string();
    let mut source = std::error::Error::source(error);
    while let Some(e) = source {
        let e_text = e.to_string();
        if !text.contains(&e_text) {
            text = format!("{text}: {e_text}");
        }
        source = e.source();
    }
    text
}

fn capability(c: &corus_sbi_models::SecurityCapability) -> String {
    c.to_string()
}

/// Security capability negotiation, as the initiating SEPP.
async fn negotiate(sepp: &Sepp, peer: &PeerState) -> Result<N32Context, SbiError> {
    let fqdn = &peer.config.fqdn;
    let our_id = new_id();
    let purposes: Vec<Value> = peer
        .config
        .purposes
        .iter()
        .map(|p| json!({ "usagePurpose": p }))
        .collect();
    let mut request = json!({
        "sender": sepp.config.fqdn,
        "supportedSecCapabilityList": ["TLS"],
        "3GppSbiTargetApiRootSupported": true,
        "n32HandshakeId": our_id,
        "plmnIdList": sepp.config.plmns,
        "targetPlmnId": peer.config.plmns[0],
        "intendedUsagePurpose": purposes,
        "supportedFeatures": FEATURES,
    });
    if let Some(port) = sepp.config.n32.port {
        request["senderN32fPortList"] = json!([port]);
    }
    let answer = post(sepp, peer, &request)
        .await
        .map_err(|e| unreachable(format!("the handshake with {fqdn}: {e}")))?;
    let refuse = |why: &str| unreachable(format!("the handshake with {fqdn}: {why}"));
    if capability(&answer.selected_sec_capability) != "TLS" {
        return Err(refuse("it did not select TLS"));
    }
    if answer.x3gpp_sbi_target_api_root_supported != Some(true) {
        return Err(refuse("it does not support 3gpp-Sbi-Target-apiRoot"));
    }
    // Without purposes in the answer, those that need no naming.
    let allowed: Vec<String> = if answer.allowed_usage_purpose.is_empty() {
        DEFAULT_PURPOSES.map(str::to_string).to_vec()
    } else {
        answer.allowed_usage_purpose.iter().map(purpose).collect()
    };
    let purposes: Vec<String> = peer
        .config
        .purposes
        .iter()
        .filter(|p| allowed.contains(p))
        .cloned()
        .collect();
    if purposes.is_empty() {
        return Err(refuse("it allows no purpose"));
    }
    let said = Said {
        plmn_ids: plmn_ids(&answer.plmn_id_list),
        features: Features::parse(answer.supported_features.as_ref().map_or("", |f| f.as_str())),
        n32f: (
            answer.sender_n32f_fqdn.as_ref().map(|f| f.to_string()),
            answer
                .sender_n32f_port
                .as_ref()
                .and_then(|p| p.to_string().parse().ok()),
        ),
        id: answer.n32_handshake_id.as_ref().map(|i| i.to_string()),
        purposes,
        certificate_plmns: sepp.anchors.server_plmns(fqdn),
    };
    sepp.context_with(peer, said, our_id)
        .map_err(|e| refuse(e.problem.detail.as_deref().unwrap_or_default()))
}

/// `POST /exchange-capability`: the responding SEPP's side, and tearing
/// down.
pub(crate) async fn exchange_capability(
    State(sepp): State<Arc<Sepp>>,
    client: ClientIdentity,
    Json(request): Json<SecNegotiateReqData>,
) -> Response {
    match respond(&sepp, &client, &request) {
        Ok(answer) => Json(answer).into_response(),
        Err(e) => {
            tracing::warn!(
                sender = %*request.sender, cause = e.cause().unwrap_or_default(),
                detail = e.problem.detail.as_deref().unwrap_or_default(), "N32 handshake refused"
            );
            sepp.refusal(e)
        }
    }
}

fn respond(sepp: &Sepp, client: &ClientIdentity, request: &SecNegotiateReqData) -> Result<Value, SbiError> {
    let sender: &str = &request.sender;
    let identity = client
        .certificate()
        .ok_or_else(|| not_allowed("N32-c needs a certificate"))?;
    let peer = sepp
        .peers
        .iter()
        .find(|p| p.config.fqdn.eq_ignore_ascii_case(sender))
        .ok_or_else(|| not_allowed(format!("{sender} is not a partner's SEPP")))?;
    if !identity.has_dns_name(sender) {
        return Err(not_allowed(format!("the client's certificate is not {sender}'s")));
    }
    if let Some(target) = plmn_ids(request.target_plmn_id.as_slice()).first()
        && !target.domain().is_some_and(|t| sepp.plmns.contains(&t))
    {
        return Err(not_allowed(format!(
            "{}-{} is not this SEPP's PLMN",
            target.mcc, target.mnc
        )));
    }
    let offered: Vec<String> = request.supported_sec_capability_list.iter().map(capability).collect();
    let id = request.n32_handshake_id.as_ref().map(|i| i.to_string());

    if offered.iter().any(|c| c == "NONE") {
        // Tear down: the context the request's ID names, if it names one.
        // One already gone needs nothing.
        if let Some(context) = peer.context()
            && id.as_ref().is_none_or(|id| id.eq_ignore_ascii_case(&context.our_id))
        {
            peer.forget(&context);
            tracing::info!(peer = sender, "N32 context terminated by the peer");
        }
        return Ok(json!({
            "sender": sepp.config.fqdn,
            "selectedSecCapability": "NONE",
            "supportedFeatures": FEATURES,
        }));
    }

    // Both started: the one whose FQDN comes first goes on.
    if peer.awaiting() && precedes(&sepp.config.fqdn, sender) {
        return Err(SbiError::new(
            Cause::Other(StatusCode::CONFLICT, "N32C_EXCHANGE_CAPABILITY_ONGOING".into()),
            "this SEPP's own request is under way",
        ));
    }
    let Some(tls) = offered.iter().position(|c| c == "TLS") else {
        return Err(not_allowed(format!("this SEPP supports TLS, not {offered:?}")));
    };
    if request.x3gpp_sbi_target_api_root_supported != Some(true) {
        return Err(not_allowed("this SEPP needs 3gpp-Sbi-Target-apiRoot"));
    }
    let requested: Vec<String> = if request.intended_usage_purpose.is_empty() {
        DEFAULT_PURPOSES.map(str::to_string).to_vec()
    } else {
        request.intended_usage_purpose.iter().map(purpose).collect()
    };
    let (allowed, rejected): (Vec<String>, Vec<String>) =
        requested.into_iter().partition(|p| peer.config.purposes.contains(p));
    if allowed.is_empty() {
        return Err(SbiError::new(
            Cause::Other(StatusCode::FORBIDDEN, "REQUESTED_PURPOSE_NOT_ALLOWED".into()),
            format!("none of {rejected:?} is allowed"),
        ));
    }
    let our_id = new_id();
    let said = Said {
        plmn_ids: plmn_ids(&request.plmn_id_list),
        features: Features::parse(request.supported_features.as_ref().map_or("", |f| f.as_str())),
        n32f: (
            request.sender_n32f_fqdn.as_ref().map(|f| f.to_string()),
            // One port for each capability offered, in their order.
            request
                .sender_n32f_port_list
                .get(tls)
                .and_then(|p| p.to_string().parse().ok()),
        ),
        id: id.clone(),
        purposes: allowed.clone(),
        certificate_plmns: identity.plmns(),
    };
    let sends_port = said.features.has(SNDN32F);
    let context = sepp.context_with(peer, said, our_id.clone())?;
    sepp.established(peer, context);

    let mut answer = json!({
        "sender": sepp.config.fqdn,
        "selectedSecCapability": "TLS",
        "3GppSbiTargetApiRootSupported": true,
        "plmnIdList": sepp.config.plmns,
        "allowedUsagePurpose": allowed.iter().map(|p| json!({ "usagePurpose": p })).collect::<Vec<_>>(),
        "supportedFeatures": FEATURES,
    });
    if !rejected.is_empty() {
        answer["rejectedUsagePurpose"] = rejected.iter().map(|p| json!({ "usagePurpose": p })).collect();
    }
    if id.is_some() {
        answer["n32HandshakeId"] = json!(our_id);
    }
    if let Some(port) = sepp.config.n32.port.filter(|_| sends_port) {
        answer["senderN32fPort"] = json!(port);
    }
    Ok(answer)
}

/// Whether FQDN `a` lexicographically precedes `b`.
fn precedes(a: &str, b: &str) -> bool {
    a.to_ascii_lowercase() < b.to_ascii_lowercase()
}

/// Tear down every context whose peer can (§5.2.2): this SEPP stops.
pub(crate) async fn terminate_all(sepp: &Arc<Sepp>) {
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..sepp.peers.len() {
        let Some(context) = sepp.peers[i].context() else {
            continue;
        };
        sepp.peers[i].forget(&context);
        if !context.terminates {
            continue;
        }
        let sepp = sepp.clone();
        tasks.spawn(async move {
            let peer = &sepp.peers[i];
            let mut request = json!({
                "sender": sepp.config.fqdn,
                "supportedSecCapabilityList": ["NONE"],
                "supportedFeatures": FEATURES,
            });
            if let Some(id) = &context.their_id {
                request["n32HandshakeId"] = json!(id);
            }
            match tokio::time::timeout(FAREWELL, post(&sepp, peer, &request)).await {
                Ok(Ok(_)) => tracing::info!(peer = %peer.config.fqdn, "N32 context terminated"),
                Ok(Err(why)) => tracing::warn!(peer = %peer.config.fqdn, %why, "terminating the N32 context failed"),
                Err(_) => tracing::warn!(peer = %peer.config.fqdn, "terminating the N32 context timed out"),
            }
        });
    }
    while tasks.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TS 29.573 §5.2.2's example.
    #[test]
    fn the_first_fqdn_goes_on() {
        let (a, b) = (
            "sepp.5gc.mnc345.mcc012.3gppnetwork.org",
            "SEPP.5gc.mnc346.mcc012.3gppnetwork.org",
        );
        assert!(precedes(a, b) && !precedes(b, a) && !precedes(a, a));
    }

    #[test]
    fn ids_are_16_hexadecimal_digits() {
        let (a, b) = (new_id(), new_id());
        assert!(a.len() == 16 && a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }
}
