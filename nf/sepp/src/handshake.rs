//! N32-c, the handshake between SEPPs (TS 29.573 §5.2.2): which protection
//! N32-f has (here TLS), which PLMNs each SEPP stands for, and what the
//! connection may be used for. It also tears N32-f down (feature NFTLST).
//!
//! With PRINS, the SEPPs then agree on keys ([`crate::prins`]) with the
//! parameter exchange (§5.2.3), which is done again before the keys are
//! used up. A context is ended with §5.2.4's procedure, and a message that
//! could not be processed is told of with §5.2.5's.
//!
//! Each side of a context has an ID (`n32HandshakeId`) that the other puts
//! in its N32-f requests (`3gpp-Sbi-N32-Handshake-Id`, §5.3.3.2).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use corus_sbi::client::{DEFAULT_TIMEOUT, SbiClient};
use corus_sbi::features::Features;
use corus_sbi::interconnect::PlmnDomain;
use corus_sbi::server::{ClientIdentity, ConnectionKey, Exported};
use corus_sbi::tls::Identity;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{
    IntendedN32Purpose, IpxProviderSecInfo, N32fContextInfo, N32fErrorInfo, ProtectionPolicy, RiErrorInformation,
    SecNegotiateReqData, SecNegotiateRspData, SecParamExchReqData, SecParamExchRspData,
};
use http::StatusCode;
use serde_json::{Value, json};

use crate::config::{DEFAULT_PURPOSES, Mismatch, Plmn, domains};
use crate::modify::{self, Keys, Rules};
use crate::n32c::{Connection, Failure};
use crate::placement;
use crate::prins::{self, N32fContext, Role, Suite};
use crate::ri::Ri;
use crate::{PeerState, Sepp};

pub const EXCHANGE_CAPABILITY: &str = "/n32c-handshake/v1/exchange-capability";
pub const EXCHANGE_PARAMS: &str = "/n32c-handshake/v1/exchange-params";
pub const N32F_TERMINATE: &str = "/n32c-handshake/v1/n32f-terminate";
pub const N32F_ERROR: &str = "/n32c-handshake/v1/n32f-error";

/// Both SEPPs started; the other's request goes on (TS 29.573 §6.1.6.3).
const ONGOING: &str = "N32C_EXCHANGE_CAPABILITY_ONGOING";
const COLLISION: &str = "SECURITY_PARAM_EXCHANGE_COLLISION";

/// The features this SEPP supports (TS 29.573 §6.1.7): tearing down N32-f
/// (NFTLST), encrypted parts of URIs (PSIU), and the peer's N32-f FQDN and
/// port (SNDN32F).
const NFTLST: u32 = 1;
const PSIU: u32 = 3;
const SNDN32F: u32 = 4;
const FEATURES: Features = Features::of(&[NFTLST, PSIU, SNDN32F]);

/// How long a stopping SEPP waits to tell its peers.
const FAREWELL: Duration = Duration::from_secs(2);

/// How long to wait for the peer's own handshake to complete, when it is
/// the one to go on.
const THEIRS: Duration = Duration::from_secs(3);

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
    /// With PRINS, the keys.
    pub prins: Option<prins::Contexts>,
    /// And what the peer said of the roaming intermediaries on its side.
    told: Mutex<Arc<Told>>,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct Told {
    pub keys: Keys,
    /// What they may change.
    pub rules: Arc<Rules>,
}

impl N32Context {
    pub(crate) fn told(&self) -> Arc<Told> {
        self.told.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Of a parameter exchange. When only the keys of the messages are
    /// renewed, what was said before goes on.
    fn learn(&self, policy: Option<&ProtectionPolicy>, intermediaries: &[IpxProviderSecInfo]) {
        let mut told = self.told.lock().unwrap_or_else(|e| e.into_inner());
        let mut new = Told::clone(&told);
        if let Some(policy) = policy {
            new.rules = Arc::new(Rules::told(policy));
        }
        if policy.is_some() || !intermediaries.is_empty() {
            new.keys = modify::keys(intermediaries);
        }
        *told = Arc::new(new);
    }
}

/// The protection agreed with a peer, by its name in the negotiation: the
/// configured one, and never the other instead (TS 33.501 §13.1.2).
fn protection(peer: &PeerState) -> &'static str {
    if peer.config.prins { "PRINS" } else { "TLS" }
}

pub(crate) fn new_id() -> String {
    let mut id = [0u8; 8];
    getrandom::fill(&mut id).expect("randomness");
    id.iter().map(|b| format!("{b:02X}")).collect()
}

const NOT_ALLOWED: &str = "NEGOTIATION_NOT_ALLOWED";

fn not_allowed(detail: impl Into<String>) -> SbiError {
    SbiError::new(Cause::Other(StatusCode::FORBIDDEN, NOT_ALLOWED.into()), detail)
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

/// The IDs of a PLMN and of an SNPN, in a message: `plmnIdList` and
/// `snpnIdList`.
fn network_ids<'a>(
    plmns: impl IntoIterator<Item = &'a corus_sbi_models::PlmnId>,
    snpns: impl IntoIterator<Item = &'a corus_sbi_models::PlmnIdNid>,
) -> Vec<Plmn> {
    let plmns = plmns.into_iter().map(serde_json::to_value);
    let snpns = snpns.into_iter().map(serde_json::to_value);
    plmns
        .chain(snpns)
        .filter_map(|id| serde_json::from_value(id.ok()?).ok())
        .collect()
}

/// The name of the parameter with the IDs of a network, by whether it is an
/// SNPN.
fn network_id_list(network: &[Plmn]) -> &'static str {
    if network.iter().any(|p| p.nid.is_some()) {
        "snpnIdList"
    } else {
        "plmnIdList"
    }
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
        if peer.config.prins && !said.features.has(PSIU) {
            return Err(not_allowed(format!(
                "{} does not support encrypted parts of URIs, which PRINS needs",
                peer.config.fqdn
            )));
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
            // To a proxy, so not for TLS end to end (TS 29.573 §6.2.1).
            api_root: format!("{}://{host}:{port}", if peer.ri.is_some() { "http" } else { "https" }),
            client,
            told: Mutex::default(),
            prins: peer.config.prins.then(prins::Contexts::default),
        })
    }

    fn established(&self, peer: &PeerState, context: N32Context) -> Arc<N32Context> {
        tracing::info!(
            peer = %peer.config.fqdn, plmns = ?context.plmns, purposes = ?context.purposes,
            n32f = %context.api_root, "N32 context established ({})", protection(peer)
        );
        let context = Arc::new(context);
        peer.barred.store(false, Ordering::Release);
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
    if peer.barred.load(Ordering::Acquire) {
        return Err(unreachable(format!(
            "a roaming intermediary has told not to connect to {}",
            peer.config.fqdn
        )));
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
    match negotiate(sepp, peer).await {
        Ok(context) => Ok(context),
        Err(e) => {
            // Both started: the peer goes on with its own request (§5.2.2,
            // §5.2.3.2).
            let theirs = if collided(&e) {
                peer.context_within(THEIRS).await
            } else {
                peer.context()
            };
            theirs.ok_or_else(|| unreachable(format!("the handshake with {}: {}", peer.config.fqdn, e.why)))
        }
    }
}

fn collided(failure: &Failure) -> bool {
    matches!(failure.cause.as_deref(), Some(ONGOING | COLLISION))
}

/// `POST /exchange-capability` on `link`.
async fn say(link: &mut Connection, peer: &PeerState, body: &Value) -> Result<SecNegotiateRspData, Failure> {
    let answer = link.post(EXCHANGE_CAPABILITY, body).await?;
    let answer: SecNegotiateRspData = parse(&answer)?;
    if !answer.sender.eq_ignore_ascii_case(&peer.config.fqdn) {
        return Err(format!("the answer is from {}", *answer.sender).into());
    }
    Ok(answer)
}

fn parse<T: serde::de::DeserializeOwned>(answer: &[u8]) -> Result<T, Failure> {
    corus_sbi::parse_json(answer).map_err(|e| format!("a malformed answer: {e}").into())
}

/// Set while a request of this SEPP's awaits its answer.
struct Awaiting<'a>(&'a AtomicBool);

impl<'a> Awaiting<'a> {
    fn new(flag: &'a AtomicBool) -> Self {
        flag.store(true, Ordering::Release);
        Awaiting(flag)
    }
}

impl Drop for Awaiting<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// An error with its causes: TLS's reasons are among them.
pub(crate) fn describe(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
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
async fn negotiate(sepp: &Sepp, peer: &PeerState) -> Result<Arc<N32Context>, Failure> {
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
        "supportedSecCapabilityList": [protection(peer)],
        "n32HandshakeId": our_id,
        network_id_list(&sepp.config.plmns): sepp.config.plmns,
        "intendedUsagePurpose": purposes,
        "supportedFeatures": FEATURES,
    });
    let target = &peer.config.plmns[0];
    request[if target.nid.is_some() {
        "targetSnpnId"
    } else {
        "targetPlmnId"
    }] = json!(target);
    if !peer.config.prins {
        request["3GppSbiTargetApiRootSupported"] = json!(true);
    }
    if let Some(port) = sepp.config.n32.port {
        request["senderN32fPortList"] = json!([port]);
    }
    let mut link = Connection::open(sepp, peer).await?;
    let answer = {
        let _awaiting = Awaiting::new(&peer.awaiting);
        say(&mut link, peer, &request).await?
    };
    if capability(&answer.selected_sec_capability) != protection(peer) {
        return Err(format!("it did not select {}", protection(peer)).into());
    }
    if !peer.config.prins && answer.x3gpp_sbi_target_api_root_supported != Some(true) {
        return Err("it does not support 3gpp-Sbi-Target-apiRoot".into());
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
        .filter(|p| allowed.contains(p) && link.purposes.as_ref().is_none_or(|ri| ri.contains(p)))
        .cloned()
        .collect();
    if purposes.is_empty() {
        return Err("it allows no purpose".into());
    }
    let said = Said {
        plmn_ids: network_ids(&answer.plmn_id_list, &answer.snpn_id_list),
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
    let context = sepp
        .context_with(peer, said, our_id)
        .map_err(|e| e.problem.detail.unwrap_or_default())?;
    if context.prins.is_none() {
        return Ok(sepp.established(peer, context));
    }
    let install = |new, answer: &SecParamExchRspData| {
        context.learn(
            answer.sel_protection_policy_info.as_ref(),
            &answer.ipx_provider_sec_info_list,
        );
        if let Some(keys) = &context.prins {
            keys.renew(new);
        }
        sepp.established(peer, context)
    };
    let policy = protection_policy(sepp, peer);
    agree_on_keys(sepp, peer, &mut link, Some(policy), install).await
}

/// `protectionPolicyInfo` for `peer`.
fn protection_policy<'a>(sepp: &Sepp, peer: &'a PeerState) -> &'a Value {
    let new = || {
        let mut policy = placement::protection_policy(peer.config.policy(), |s| sepp.config.allows(s));
        if let Some(ri) = &peer.ri {
            peer.rules.tell(ri.domain(), &mut policy);
        }
        policy
    };
    peer.protection_policy.get_or_init(new)
}

/// Whether the peer encrypts what this SEPP does, and its intermediaries may
/// change what was agreed, if it says so; and else whether this SEPP does
/// without (TS 33.501 §13.2.3.6).
fn check_policy(peer: &PeerState, theirs: Option<&ProtectionPolicy>) -> Result<(), String> {
    let modifiable = theirs.map(Rules::told);
    let theirs: Vec<String> = theirs
        .iter()
        .flat_map(|p| p.data_type_enc_policy.iter().map(|t| t.to_string()))
        .collect();
    let ours = peer.config.policy();
    let agreed = peer.partner_rules.as_ref().zip(modifiable.as_ref());
    let why = if !theirs.is_empty() && !ours.is(&theirs) {
        format!("one SEPP encrypts {theirs:?}, the other {:?}", ours.types())
    } else if agreed.is_some_and(|(agreed, told)| !agreed.same(told)) {
        "the partner's roaming intermediary may change other things than agreed".to_string()
    } else {
        return Ok(());
    };
    match peer.config.policy_mismatch {
        Mismatch::Refuse => Err(why),
        Mismatch::Warn => {
            tracing::warn!(peer = %peer.config.fqdn, "the policies differ: {why}");
            Ok(())
        }
    }
}

/// The state of the parameter exchange with a peer, under one lock: both
/// SEPPs must end up with the same keys, whatever crosses on the way.
#[derive(Debug, Default)]
pub(crate) struct Exchange {
    /// What the peer's `exchange-capability` agreed on, until its
    /// `exchange-params`.
    agreed: Option<N32Context>,
    /// Whether this SEPP's request awaits its answer.
    awaiting: bool,
    /// Whether the peer's was taken meanwhile.
    crossed: bool,
}

/// This SEPP's request awaits its answer, until this is dropped.
struct Exchanging<'a>(&'a PeerState);

impl<'a> Exchanging<'a> {
    fn new(peer: &'a PeerState) -> Self {
        let mut exchange = peer.exchange();
        (exchange.awaiting, exchange.crossed) = (true, false);
        Exchanging(peer)
    }
}

impl Drop for Exchanging<'_> {
    fn drop(&mut self) {
        self.0.exchange().awaiting = false;
    }
}

/// How often the parameters are exchanged again, when both SEPPs' requests
/// were taken.
const ATTEMPTS: usize = 3;

/// The parameter exchange, as the initiating SEPP: `install`s a new N32-f
/// context, with keys from `link`.
async fn agree_on_keys<T>(
    sepp: &Sepp,
    peer: &PeerState,
    link: &mut Connection,
    policy: Option<&Value>,
    install: impl FnOnce(N32fContext, &SecParamExchRspData) -> T,
) -> Result<T, Failure> {
    let master = link.key.clone().ok_or("PRINS needs TLS 1.3 on N32-c")?;
    for _ in 0..ATTEMPTS {
        let our_id = new_id();
        let mut request = json!({
            "n32fContextId": our_id,
            "jweCipherSuiteList": Suite::ALL.map(Suite::name),
            "jwsCipherSuiteList": [prins::SIGNATURE],
            "sender": sepp.config.fqdn,
        });
        if let Some(policy) = policy {
            request["protectionPolicyInfo"] = policy.clone();
        }
        if let Some(ri) = &peer.ri {
            request["ipxProviderSecInfoList"] = json!(ri.security);
        }
        let _exchanging = Exchanging::new(peer);
        let answer: SecParamExchRspData = parse(&link.post(EXCHANGE_PARAMS, &request).await?)?;
        if let Some(sender) = &answer.sender
            && !sender.eq_ignore_ascii_case(&peer.config.fqdn)
        {
            return Err(format!("the answer is from {}", **sender).into());
        }
        let suite = Suite::select(answer.selected_jwe_cipher_suite.as_slice())
            .ok_or("it selected no JWE cipher suite that was offered")?;
        if answer.selected_jws_cipher_suite.as_deref() != Some(prins::SIGNATURE) {
            return Err(format!("it did not select {}", prins::SIGNATURE).into());
        }
        check_policy(peer, answer.sel_protection_policy_info.as_ref())?;
        let their_id = answer.n32f_context_id.to_string();
        let new = N32fContext::new(Role::Initiator, suite, &master, our_id, their_id);
        // Installed before the peer's next request is looked at.
        let mut exchange = peer.exchange();
        if !exchange.crossed {
            exchange.agreed = None;
            return Ok(install(new, &answer));
        }
        // Each SEPP took the other's request, the peer when it was not
        // awaiting its answer: before it sent its own, or after. Which one
        // it took last is not known here, so once more: now the peer either
        // refuses, awaiting its answer, and its request stands, or it takes
        // this one last.
    }
    Err("its requests keep crossing this SEPP's".into())
}

/// New keys with `peer`, on a new connection: the old ones are nearly used
/// up. Without them the context goes on as it is, unless the peer has none.
pub async fn renew(sepp: &Sepp, peer: &PeerState) {
    let _negotiating = peer.negotiating.lock().await;
    let Some(context) = peer.context() else { return };
    let Some(keys) = &context.prins else { return };
    let renewed = async {
        let mut link = Connection::open(sepp, peer).await?;
        // The policy is as it was.
        let install = |new, answer: &SecParamExchRspData| {
            context.learn(None, &answer.ipx_provider_sec_info_list);
            keys.renew(new);
        };
        agree_on_keys(sepp, peer, &mut link, None, install).await
    };
    match renewed.await {
        Ok(()) => tracing::info!(peer = %peer.config.fqdn, "N32-f context renewed"),
        // The peer renews it.
        Err(e) if collided(&e) => {}
        Err(e) => {
            tracing::warn!(peer = %peer.config.fqdn, why = %e.why, "renewing the N32-f context failed");
            if e.cause.as_deref() == Some(NOT_ALLOWED) {
                peer.forget(&context);
            }
        }
    }
}

/// The answer to a request on N32-c, an error in this SEPP's name.
fn reply(sepp: &Sepp, client: &ClientIdentity, what: &str, result: Result<Response, SbiError>) -> Response {
    result.unwrap_or_else(|e| {
        let from = client.certificate().map(|c| c.dns_names.clone()).unwrap_or_default();
        tracing::warn!(
            ?from,
            cause = e.cause().unwrap_or_default(),
            detail = e.problem.detail.as_deref().unwrap_or_default(),
            "{what} refused"
        );
        sepp.refusal(e)
    })
}

/// The partner's SEPP that sent a request, by its certificate, and its name
/// if it gave one.
fn sender_of<'a>(
    sepp: &'a Sepp,
    client: &'a ClientIdentity,
    named: Option<&str>,
) -> Result<(&'a PeerState, &'a Identity), SbiError> {
    let identity = client
        .certificate()
        .ok_or_else(|| not_allowed("N32-c needs a certificate"))?;
    let peer = sepp.peers.iter().find(|p| {
        let fqdn = &p.config.fqdn;
        named.is_none_or(|n| n.eq_ignore_ascii_case(fqdn)) && identity.has_dns_name(fqdn)
    });
    let peer = peer.ok_or_else(|| not_allowed("the client's certificate is not that of a partner's SEPP it names"))?;
    Ok((peer, identity))
}

/// `POST /exchange-params`: the responding SEPP's side.
pub(crate) async fn exchange_params(
    State(sepp): State<Arc<Sepp>>,
    client: ClientIdentity,
    ConnectionKey(key): ConnectionKey,
    Json(request): Json<SecParamExchReqData>,
) -> Response {
    let answer = respond_params(&sepp, &client, key.as_deref(), &request);
    reply(
        &sepp,
        &client,
        "N32 parameter exchange",
        answer.map(|a| Json(a).into_response()),
    )
}

fn respond_params(
    sepp: &Sepp,
    client: &ClientIdentity,
    key: Option<&Exported>,
    request: &SecParamExchReqData,
) -> Result<Value, SbiError> {
    let conflict = |cause: &str, why: &str| SbiError::new(Cause::Other(StatusCode::CONFLICT, cause.into()), why);
    let mismatch = |why: &str| conflict("REQUESTED_PARAM_MISMATCH", why);
    let (peer, identity) = sender_of(sepp, client, request.sender.as_ref().map(|s| s.as_str()))?;
    check_policy(peer, request.protection_policy_info.as_ref()).map_err(|why| mismatch(&why))?;
    let policy = request
        .protection_policy_info
        .is_some()
        .then(|| protection_policy(sepp, peer).clone());
    if request.jwe_cipher_suite_list.is_empty() && request.jws_cipher_suite_list.is_empty() && policy.is_some() {
        return policy_only(peer, request, policy);
    }
    // Both started: the one whose FQDN comes first goes on.
    let mut exchange = peer.exchange();
    if exchange.awaiting && precedes(&sepp.config.fqdn, &peer.config.fqdn) {
        return Err(conflict(COLLISION, "this SEPP's own request is under way"));
    }
    let suite =
        Suite::select(&request.jwe_cipher_suite_list).ok_or_else(|| mismatch("no JWE cipher suite in common"))?;
    if !request.jws_cipher_suite_list.iter().any(|s| s == prins::SIGNATURE) {
        return Err(mismatch("the JWS cipher suite is ES256"));
    }
    let master = key.ok_or_else(|| mismatch("PRINS needs TLS 1.3 on N32-c"))?;
    let our_id = new_id();
    let their_id = request.n32f_context_id.to_string();
    let new = N32fContext::new(Role::Responder, suite, master, our_id.clone(), their_id);

    // What `exchange-capability` just agreed on, or new keys for the
    // context there is.
    let current = peer.context();
    let context = exchange.agreed.as_ref().or(current.as_deref());
    let (context, keys) = context
        .and_then(|c| Some((c, c.prins.as_ref()?)))
        .ok_or_else(|| not_allowed("PRINS has not been agreed on with exchange-capability"))?;
    if let Some(other) = identity.plmns().iter().find(|p| !context.certificate_plmns.contains(p)) {
        return Err(not_allowed(format!("the certificate did not name {other} before")));
    }
    context.learn(
        request.protection_policy_info.as_ref(),
        &request.ipx_provider_sec_info_list,
    );
    keys.renew(new);
    exchange.crossed = exchange.awaiting;
    match exchange.agreed.take() {
        Some(context) => drop(sepp.established(peer, context)),
        None => tracing::info!(peer = %peer.config.fqdn, "N32-f context renewed by the peer"),
    }
    let mut answer = json!({
        "n32fContextId": our_id,
        "selectedJweCipherSuite": suite.name(),
        "selectedJwsCipherSuite": prins::SIGNATURE,
        "sender": sepp.config.fqdn,
    });
    if let Some(policy) = policy {
        answer["selProtectionPolicyInfo"] = policy;
    }
    if let Some(ri) = &peer.ri {
        answer["ipxProviderSecInfoList"] = json!(ri.security);
    }
    Ok(answer)
}

/// The exchange of the policies apart from that of the keys (TS 29.573
/// §5.2.3.3), which came before.
fn policy_only(peer: &PeerState, request: &SecParamExchReqData, policy: Option<Value>) -> Result<Value, SbiError> {
    let context = peer.context();
    let found = context.as_ref().and_then(|c| Some((c, c.prins.as_ref()?.current()?)));
    let (context, keys) = found
        .filter(|(_, k)| k.their_id.eq_ignore_ascii_case(&request.n32f_context_id))
        .ok_or_else(|| not_allowed("no cipher suite has been agreed on for this context"))?;
    context.learn(
        request.protection_policy_info.as_ref(),
        &request.ipx_provider_sec_info_list,
    );
    let mut answer = json!({ "n32fContextId": keys.our_id, "selProtectionPolicyInfo": policy });
    if let Some(ri) = &peer.ri {
        answer["ipxProviderSecInfoList"] = json!(ri.security);
    }
    Ok(answer)
}

/// `POST /n32f-terminate`: the peer ends a context (TS 29.573 §5.2.4).
/// Messages under way still have it.
pub(crate) async fn n32f_terminate(
    State(sepp): State<Arc<Sepp>>,
    client: ClientIdentity,
    Json(request): Json<N32fContextInfo>,
) -> Response {
    let end = || {
        let (peer, _) = sender_of(&sepp, &client, None)?;
        let context = peer.context();
        let named = context
            .as_ref()
            .and_then(|c| Some((c, c.prins.as_ref()?.named(&request.n32f_context_id)?)));
        let (context, ended) = named.ok_or_else(|| {
            SbiError::new(
                Cause::Other(StatusCode::FORBIDDEN, "CONTEXT_NOT_FOUND".into()),
                "no such N32-f context",
            )
        })?;
        if !context.prins.as_ref().is_some_and(|keys| keys.drop_previous(&ended)) {
            peer.forget(context);
            tracing::info!(peer = %peer.config.fqdn, "N32 context terminated by the peer");
        }
        Ok(Json(json!({ "n32fContextId": ended.their_id })).into_response())
    };
    reply(&sepp, &client, "N32-f context termination", end())
}

/// `POST /n32f-error`: the peer could not process a message (TS 29.573
/// §5.2.5).
pub(crate) async fn n32f_error(
    State(sepp): State<Arc<Sepp>>,
    client: ClientIdentity,
    Json(error): Json<N32fErrorInfo>,
) -> Response {
    let taken = sender_of(&sepp, &client, None).map(|(peer, _)| {
        tracing::warn!(
            peer = %peer.config.fqdn, message = ?error.n32f_message_id, context = ?error.n32f_context_id,
            error = ?error.n32f_error_type, details = ?error.error_details_list,
            policy = ?error.policy_mismatch_list, modifications = ?error.failed_modification_list,
            "the peer could not process an N32-f message"
        );
        StatusCode::NO_CONTENT.into_response()
    });
    reply(&sepp, &client, "N32-f error report", taken)
}

/// Tell the peer of a message of its that could not be processed.
pub async fn report(sepp: &Sepp, peer: &PeerState, error: &N32fErrorInfo) {
    let error = serde_json::to_value(error).expect("JSON serializes");
    let told = async { Connection::open(sepp, peer).await?.post(N32F_ERROR, &error).await };
    if let Err(e) = told.await {
        tracing::warn!(peer = %peer.config.fqdn, why = %e.why, "reporting an N32-f error failed");
    }
}

/// `POST /exchange-capability`: the responding SEPP's side, and tearing
/// down.
pub(crate) async fn exchange_capability(
    State(sepp): State<Arc<Sepp>>,
    client: ClientIdentity,
    Json(request): Json<SecNegotiateReqData>,
) -> Response {
    let answer = respond(&sepp, &client, &request);
    reply(&sepp, &client, "N32 handshake", answer.map(|a| Json(a).into_response()))
}

fn respond(sepp: &Sepp, client: &ClientIdentity, request: &SecNegotiateReqData) -> Result<Value, SbiError> {
    let sender: &str = &request.sender;
    let (peer, identity) = sender_of(sepp, client, Some(sender))?;
    let targets = network_ids(&request.target_plmn_id, &request.target_snpn_id);
    let is_own = |target: &Plmn| target.domain().is_some_and(|t| sepp.plmns.contains(&t));
    if let Some(other) = targets.iter().find(|t| !is_own(t)) {
        return Err(not_allowed(format!("{other} is not this SEPP's network")));
    }
    let offered: Vec<String> = request.supported_sec_capability_list.iter().map(capability).collect();
    let id = request.n32_handshake_id.as_ref().map(|i| i.to_string());

    if offered.iter().any(|c| c == "NONE") {
        peer.exchange().agreed = None;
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
            Cause::Other(StatusCode::CONFLICT, ONGOING.into()),
            "this SEPP's own request is under way",
        ));
    }
    let protection = protection(peer);
    let Some(place) = offered.iter().position(|c| c == protection) else {
        return Err(not_allowed(format!("this SEPP supports {protection}, not {offered:?}")));
    };
    if !peer.config.prins && request.x3gpp_sbi_target_api_root_supported != Some(true) {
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
        plmn_ids: network_ids(&request.plmn_id_list, &request.snpn_id_list),
        features: Features::parse(request.supported_features.as_ref().map_or("", |f| f.as_str())),
        n32f: (
            request.sender_n32f_fqdn.as_ref().map(|f| f.to_string()),
            // One port for each capability offered, in their order.
            request
                .sender_n32f_port_list
                .get(place)
                .and_then(|p| p.to_string().parse().ok()),
        ),
        id: id.clone(),
        purposes: allowed.clone(),
        certificate_plmns: identity.plmns(),
    };
    let sends_port = said.features.has(SNDN32F);
    let context = sepp.context_with(peer, said, our_id.clone())?;
    if peer.config.prins {
        // Until the peer has exchanged the parameters, what there was stays.
        peer.exchange().agreed = Some(context);
    } else {
        sepp.established(peer, context);
    }

    let mut answer = json!({
        "sender": sepp.config.fqdn,
        "selectedSecCapability": protection,
        network_id_list(&sepp.config.plmns): sepp.config.plmns,
        "allowedUsagePurpose": allowed.iter().map(|p| json!({ "usagePurpose": p })).collect::<Vec<_>>(),
        "supportedFeatures": FEATURES,
    });
    if !peer.config.prins {
        answer["3GppSbiTargetApiRootSupported"] = json!(true);
    }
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

/// Do as a roaming intermediary, `by`, says about N32-f with the peer `n`
/// (TS 29.573 §5.5.4, `RiErrorInformation`): end the connection to it, or
/// the context too, and begin again or not.
pub(crate) fn instructed(sepp: &Arc<Sepp>, peer: &PeerState, by: &Ri, info: &RiErrorInformation) {
    let text = |i: &Option<_>| {
        i.as_ref()
            .map(|i: &corus_sbi_models::N32ReleaseIndication| i.to_string())
    };
    let (connection, context) = (text(&info.n32f_connection_rel_ind), text(&info.n32f_context_rel_ind));
    let Some(what) = context.as_ref().or(connection.as_ref()) else {
        return;
    };
    tracing::warn!(
        peer = %peer.config.fqdn, ri = %by.config.fqdn, ?connection, ?context,
        alternative = ?info.alternative_ri, "a roaming intermediary ends N32-f"
    );
    by.disconnect();
    let is_final = what == "RELEASE_REESTABLISHMENT_NOT_ALLOWED";
    if context.is_none() && !is_final {
        return;
    }
    if is_final {
        peer.barred.store(true, Ordering::Release);
    }
    let again = what == "REESTABLISH";
    let (Some(n), Some(ended)) = (sepp.peers.iter().position(|p| std::ptr::eq(p, peer)), peer.context()) else {
        return;
    };
    peer.forget(&ended);
    let sepp = sepp.clone();
    tokio::spawn(async move {
        let peer = &sepp.peers[n];
        end(&sepp, peer, &ended).await;
        if again && let Err(e) = context_again(&sepp, peer).await {
            tracing::warn!(peer = %peer.config.fqdn, why = e.problem.detail, "no N32 context");
        }
    });
}

/// [`context`], boxed: a request within one.
fn context_again<'a>(
    sepp: &'a Sepp,
    peer: &'a PeerState,
) -> std::pin::Pin<Box<dyn Future<Output = Result<Arc<N32Context>, SbiError>> + Send + 'a>> {
    Box::pin(context(sepp, peer))
}

/// Tell the peer that `context`, which is forgotten, has ended.
async fn end(sepp: &Sepp, peer: &PeerState, context: &N32Context) {
    let keys = context.prins.as_ref().and_then(|keys| keys.current());
    if !context.terminates && keys.is_none() {
        return;
    }
    let end = async {
        let mut link = Connection::open(sepp, peer).await?;
        if let Some(keys) = keys {
            let ended = json!({ "n32fContextId": keys.their_id });
            return link.post(N32F_TERMINATE, &ended).await.map(drop);
        }
        let mut request = json!({
            "sender": sepp.config.fqdn,
            "supportedSecCapabilityList": ["NONE"],
            "supportedFeatures": FEATURES,
        });
        if let Some(id) = &context.their_id {
            request["n32HandshakeId"] = json!(id);
        }
        say(&mut link, peer, &request).await.map(drop)
    };
    match tokio::time::timeout(FAREWELL, end).await {
        Ok(Ok(())) => tracing::info!(peer = %peer.config.fqdn, "N32 context terminated"),
        Ok(Err(e)) => {
            tracing::warn!(peer = %peer.config.fqdn, why = %e.why, "terminating the N32 context failed");
        }
        Err(_) => tracing::warn!(peer = %peer.config.fqdn, "terminating the N32 context timed out"),
    }
}

/// Tear down every context whose peer can (§5.2.2): this SEPP stops.
pub(crate) async fn terminate_all(sepp: &Arc<Sepp>) {
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..sepp.peers.len() {
        let Some(context) = sepp.peers[i].context() else {
            continue;
        };
        sepp.peers[i].forget(&context);
        let sepp = sepp.clone();
        tasks.spawn(async move { end(&sepp, &sepp.peers[i], &context).await });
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
