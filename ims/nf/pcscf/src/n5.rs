//! The P-CSCF as AF on N5 (TS 24.229 annex X.3, TS 29.514; TS 23.228
//! §6.3): QoS for the media of its UEs' sessions from the PCF of their
//! PDU sessions.
//!
//! - Each session of a served UE (an INVITE dialog, by Call-ID and the
//!   UE's flow) keeps its last SDP offer and answer. When an answer comes
//!   (in a 18x or 2xx, to an INVITE or UPDATE), the media components
//!   derived from them ([`crate::media`]) go to the PCF: in a new
//!   application session context the first time, in a merge patch of it
//!   after, when they changed. The PCF is the one the BSF binds to the
//!   UE's address and the IMS DNN (Nbsf_Management), or a configured one.
//! - A BYE, or a final failure to the initial INVITE, deletes the context.
//! - The PCF's notifications come to `{callback}/pcscf-n5/v1/sessions/
//!   {id}`. When it terminates the context (the PDU session or its
//!   resources are gone), the P-CSCF releases the dialog (TS 24.229
//!   §5.2.8.1.2): a BYE towards the other party, from the dialog's stored
//!   INVITE and 2xx, with `Reason: SIP;cause=503`; later requests on the
//!   dialog are answered 481 (§5.2.8.1.3). Resource allocation events
//!   are logged.
//!
//! A request with `Restoration-Info` for a UE without a binding here has
//! the PCF restore the UE's P-CSCF ([`N5::restore`]).
//!
//! Not yet: an answer in an ACK (to an offer in a 2xx), cancelling a
//! session being established (§5.2.8.1.1), rejecting a session the PCF
//! refuses, and forked dialogs (one per Call-ID and UE).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use axum::Router;
use axum::extract::{Path, State};
use axum::routing::post;
use corus_sbi::Json;
use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::nrf::NrfClient;
use corus_sip::sdp::SessionDescription;
use corus_sip::{ClientEvent, Method, NameAddr, Request, Response, Uri};
use http::{StatusCode, header};
use serde_json::{Value, json};

use crate::Pcscf;
use crate::config::N5Config;
use crate::media::{Negotiation, media_components};

pub const CALLBACK_PATH: &str = "/pcscf-n5/v1/sessions";

/// How long a released dialog is remembered, to answer 481: 64*T1.
const RELEASED_FOR: std::time::Duration = std::time::Duration::from_secs(32);

/// A session: its Call-ID and the served UE's flow (both ends of a call
/// between two of its UEs are two sessions).
pub type Key = (String, SocketAddr);

#[derive(Debug, Default)]
struct Session {
    /// The UE's address, by which the BSF knows its PDU session.
    ue: Option<IpAddr>,
    /// Whether the served UE called.
    calling: bool,
    offer: Option<(SessionDescription, bool)>,
    answer: Option<SessionDescription>,
    /// For the release: the initial INVITE and its 2xx, and the last CSeq
    /// each way.
    invite: Option<Request>,
    ok: Option<Response>,
    caller_cseq: u32,
    callee_cseq: u32,
    /// The application session context, once created, and the components
    /// last sent; serialised by its lock.
    context: Arc<tokio::sync::Mutex<Context>>,
    /// Its notification ID.
    id: String,
    released: bool,
}

#[derive(Debug, Default)]
struct Context {
    uri: Option<String>,
    sent: Option<Value>,
}

#[derive(Debug)]
pub struct N5 {
    config: N5Config,
    client: SbiClient,
    nrf: Option<NrfClient>,
    sessions: Mutex<HashMap<Key, Session>>,
    /// Notification ID → session.
    ids: Mutex<HashMap<String, Key>>,
    /// Where the PCF's notifications reach this P-CSCF.
    callback: OnceLock<String>,
}

/// The SDP of a message, if its body is one.
pub fn sdp(headers: &corus_sip::Headers, body: &[u8]) -> Option<SessionDescription> {
    let content_type = headers.get("Content-Type")?;
    let media = content_type.split(';').next()?.trim();
    if !media.eq_ignore_ascii_case("application/sdp") || body.is_empty() {
        return None;
    }
    SessionDescription::parse(std::str::from_utf8(body).ok()?)
        .inspect_err(|e| tracing::debug!(error = %e, "SDP not understood"))
        .ok()
}

impl N5 {
    pub fn new(config: N5Config, client: SbiClient, nrf: Option<NrfClient>) -> N5 {
        N5 {
            config,
            client,
            nrf,
            sessions: Mutex::default(),
            ids: Mutex::default(),
            callback: OnceLock::new(),
        }
    }

    pub fn config(&self) -> &N5Config {
        &self.config
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Key, Session>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Where notifications are sent: set once the callback server listens.
    pub fn set_callback(&self, root: String) {
        let _ = self.callback.set(root);
    }

    /// How many sessions are kept.
    pub fn count(&self) -> usize {
        self.lock().len()
    }

    /// The application session context of a session, once created.
    pub async fn context(&self, key: &Key) -> Option<String> {
        let context = self.lock().get(key)?.context.clone();
        context.lock().await.uri.clone()
    }

    /// Whether the P-CSCF released this dialog: requests on it are
    /// answered 481.
    pub fn released(&self, key: &Key) -> bool {
        self.lock().get(key).is_some_and(|s| s.released)
    }

    /// A request on a served UE's session, as forwarded: `from_ue` if the
    /// UE sent it. An initial INVITE starts the session; an offer is kept.
    pub fn request(&self, key: &Key, ue: IpAddr, request: &Request, from_ue: bool) {
        let Ok(cseq) = request.cseq() else { return };
        let initial = request.method == Method::Invite && request.to().is_ok_and(|t| t.tag().is_none());
        let mut sessions = self.lock();
        if initial && !sessions.contains_key(key) {
            let id = uuid::Uuid::new_v4().to_string();
            self.ids
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(id.clone(), key.clone());
            sessions.insert(
                key.clone(),
                Session {
                    ue: Some(ue),
                    calling: from_ue,
                    invite: Some(request.clone()),
                    id,
                    ..Default::default()
                },
            );
        }
        let Some(session) = sessions.get_mut(key) else { return };
        // The caller's requests and the callee's.
        if from_ue == session.calling {
            session.caller_cseq = session.caller_cseq.max(cseq.seq);
        } else {
            session.callee_cseq = session.callee_cseq.max(cseq.seq);
        }
        if matches!(request.method, Method::Invite | Method::Update)
            && let Some(offer) = sdp(&request.headers, &request.body)
        {
            session.offer = Some((offer, from_ue));
            session.answer = None;
        }
    }

    /// A response on a served UE's session, as received (before this
    /// P-CSCF changes it): `from_ue` if the UE sent it.
    pub fn response(self: &Arc<Self>, key: &Key, response: &Response, from_ue: bool) {
        let Ok(cseq) = response.cseq() else { return };
        let mut authorise = false;
        let mut delete = false;
        {
            let mut sessions = self.lock();
            let Some(session) = sessions.get_mut(key) else { return };
            let initial = cseq.method == Method::Invite && session.ok.is_none();
            if matches!(cseq.method, Method::Invite | Method::Update)
                && (101..300).contains(&response.status)
                && let Some(body) = sdp(&response.headers, &response.body)
            {
                match &session.offer {
                    Some(_) if session.answer.is_none() || session.answer.as_ref() != Some(&body) => {
                        session.answer = Some(body);
                        authorise = true;
                    }
                    Some(_) => {}
                    // An offer in a response: its answer comes in the ACK.
                    None => session.offer = Some((body, from_ue)),
                }
            }
            if initial && (200..300).contains(&response.status) {
                session.ok = Some(response.clone());
            }
            if initial && response.status >= 300 {
                delete = true;
            }
        }
        if authorise {
            let (n5, key) = (self.clone(), key.clone());
            tokio::spawn(async move { n5.authorise(&key).await });
        }
        if delete {
            self.end(key);
        }
    }

    /// The session is over (a BYE, a failed INVITE, the UE gone): its
    /// context is deleted.
    pub fn end(self: &Arc<Self>, key: &Key) {
        let Some(session) = self.lock().remove(key) else { return };
        self.ids.lock().unwrap_or_else(|e| e.into_inner()).remove(&session.id);
        let n5 = self.clone();
        tokio::spawn(async move {
            let uri = session.context.lock().await.uri.take();
            if let Some(uri) = uri {
                n5.delete(&uri).await;
            }
        });
    }

    /// The sessions of a UE that is gone: discarded, without SIP (TS
    /// 24.229 §5.2.8.1.4), their contexts deleted.
    pub fn forget(self: &Arc<Self>, flow: SocketAddr) {
        let keys: Vec<Key> = self.lock().keys().filter(|(_, f)| *f == flow).cloned().collect();
        for key in keys {
            self.end(&key);
        }
    }

    async fn delete(&self, uri: &str) {
        match self.client.post::<_, Value>(&format!("{uri}/delete"), &json!({})).await {
            Ok(_) => tracing::info!(app_session = uri, "application session deleted"),
            Err(ClientError::Problem(p)) if p.status == StatusCode::NOT_FOUND => {}
            Err(e) => tracing::warn!(app_session = uri, error = %e, "deleting the application session failed"),
        }
    }

    /// Sends the session's media components to the PCF: a new context, or
    /// a change to it.
    async fn authorise(&self, key: &Key) {
        let (context, ue, id, components) = {
            let sessions = self.lock();
            let Some(s) = sessions.get(key) else { return };
            let (Some((offer, offer_from_ue)), Some(answer), Some(ue)) = (&s.offer, &s.answer, s.ue) else {
                return;
            };
            let negotiation = Negotiation {
                offer,
                answer: Some(answer),
                offer_from_ue: *offer_from_ue,
            };
            let components = serde_json::to_value(media_components(&negotiation)).unwrap_or_default();
            (s.context.clone(), ue, s.id.clone(), components)
        };
        let mut context = context.lock().await;
        if context.sent.as_ref() == Some(&components) {
            return;
        }
        let result = match &context.uri {
            Some(uri) => {
                let patch = json!({ "ascReqData": { "medComponents": components } });
                self.client
                    .merge_patch::<_, Value>(uri, &patch)
                    .await
                    .map(|_| uri.clone())
                    .map_err(|e| e.to_string())
            }
            None => self.create(ue, &id, &components).await,
        };
        match result {
            Ok(uri) => {
                tracing::info!(call_id = key.0, app_session = uri, "media authorised");
                context.uri = Some(uri);
                context.sent = Some(components);
            }
            Err(e) => tracing::warn!(call_id = key.0, error = %e, "authorising the media failed"),
        }
    }

    /// `Npcf_PolicyAuthorization_Create`: the context's URI.
    async fn create(&self, ue: IpAddr, id: &str, components: &Value) -> Result<String, String> {
        let pcf = self.pcf(ue).await?;
        let callback = self.callback.get().ok_or("no notification server")?;
        let notif_uri = format!("{callback}{CALLBACK_PATH}/{id}");
        let mut req = json!({
            "notifUri": notif_uri,
            "dnn": self.dnn(),
            "suppFeat": "0",
            "medComponents": components,
            "evSubsc": {
                "events": [
                    { "event": "SUCCESSFUL_RESOURCES_ALLOCATION" },
                    { "event": "FAILED_RESOURCES_ALLOCATION" },
                ],
                "notifUri": notif_uri,
            },
        });
        match ue {
            IpAddr::V4(a) => req["ueIpv4"] = json!(a.to_string()),
            IpAddr::V6(a) => req["ueIpv6"] = json!(a.to_string()),
        }
        let url = format!("{pcf}/npcf-policyauthorization/v1/app-sessions");
        let response = self
            .client
            .post::<_, Value>(&url, &json!({ "ascReqData": req }))
            .await
            .map_err(|e| e.to_string())?;
        let location = response
            .headers
            .get(header::LOCATION)
            .and_then(|l| l.to_str().ok())
            .ok_or("no Location")?;
        Ok(location.to_string())
    }

    /// PCF based P-CSCF restoration (TS 23.380 §5.8.5.2 step 3): the PCF
    /// of the UE's PDU session is told, by `Npcf_PolicyAuthorization`
    /// `PcscfRestoration`, to have the SMF give the UE another P-CSCF.
    pub async fn restore(&self, ue: IpAddr, imsi: &str) -> Result<(), String> {
        let pcf = self.pcf(ue).await?;
        let mut req = json!({ "dnn": self.dnn(), "supi": format!("imsi-{imsi}") });
        match ue {
            IpAddr::V4(a) => req["ueIpv4"] = json!(a.to_string()),
            IpAddr::V6(a) => req["ueIpv6"] = json!(a.to_string()),
        }
        let url = format!("{pcf}/npcf-policyauthorization/v1/app-sessions/pcscf-restoration");
        self.client
            .post::<_, Value>(&url, &req)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn dnn(&self) -> &str {
        self.config.dnn.as_deref().unwrap_or("ims")
    }

    /// The apiRoot of the PCF of the UE's PDU session: configured, or the
    /// one the BSF binds to its address and the DNN.
    async fn pcf(&self, ue: IpAddr) -> Result<String, String> {
        if let Some(pcf) = &self.config.pcf {
            return Ok(pcf.trim_end_matches('/').to_string());
        }
        let bsf = match &self.config.bsf {
            Some(bsf) => bsf.trim_end_matches('/').to_string(),
            None => self
                .nrf
                .as_ref()
                .ok_or("no BSF configured and no NRF")?
                .discover_api_root("BSF", "PCSCF", "nbsf-management")
                .await
                .map_err(|e| e.to_string())?
                .ok_or("no BSF found through the NRF")?,
        };
        let address = match ue {
            IpAddr::V4(a) => format!("ipv4Addr={a}"),
            IpAddr::V6(a) => format!("ipv6Prefix={}", corus_sbi::nrf::percent(&format!("{a}/128"))),
        };
        let url = format!("{bsf}/nbsf-management/v1/pcfBindings?{address}&dnn={}", self.dnn());
        let binding = self
            .client
            .get::<Value>(&url)
            .await
            .map_err(|e| e.to_string())?
            .body
            .ok_or_else(|| format!("no PCF binding for {ue}"))?;
        pcf_root(&binding, self.nrf.as_ref())
            .await
            .ok_or_else(|| format!("the PCF binding for {ue} names no PCF"))
    }

    fn by_id(&self, id: &str) -> Option<Key> {
        self.ids.lock().unwrap_or_else(|e| e.into_inner()).get(id).cloned()
    }
}

/// The PCF's apiRoot from a `PcfBinding`: by its FQDN or address, else
/// its profile at the NRF.
async fn pcf_root(binding: &Value, nrf: Option<&NrfClient>) -> Option<String> {
    let scheme = corus_sbi::tls::scheme();
    let end = binding["pcfIpEndPoints"].as_array().and_then(|e| e.first());
    let ip = end.and_then(|e| e["ipv4Address"].as_str().or(e["ipv6Address"].as_str()));
    let port = end
        .and_then(|e| e["port"].as_u64())
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    match (binding["pcfFqdn"].as_str(), ip) {
        (Some(fqdn), ip) if scheme == "https" || ip.is_none() => {
            if let Some(ip) = ip.and_then(|ip| ip.parse().ok()) {
                corus_sbi::client::learn(fqdn, ip);
            }
            return Some(format!("{scheme}://{fqdn}:{port}"));
        }
        (_, Some(ip)) if ip.contains(':') => return Some(format!("{scheme}://[{ip}]:{port}")),
        (_, Some(ip)) => return Some(format!("{scheme}://{ip}:{port}")),
        _ => {}
    }
    nrf?.instance_api_root(binding["pcfId"].as_str()?, "npcf-policyauthorization")
        .await
        .ok()
        .flatten()
}

/// The routes from this P-CSCF towards the other party of a dialog: the
/// 2xx's Record-Route after this P-CSCF's own entry, in the order the
/// requests take (reversed for the caller's P-CSCF, §12.1.2).
fn routes_onward(ok: &Response, calling: bool, is_me: impl Fn(&Uri) -> bool) -> Vec<NameAddr> {
    let mut rr = ok.name_addrs("Record-Route").unwrap_or_default();
    if calling {
        rr.reverse();
    }
    match rr.iter().position(|r| is_me(&r.uri)) {
        Some(mine) => rr.split_off(mine + 1),
        None => rr,
    }
}

/// The BYE that releases an established dialog towards the other party
/// (TS 24.229 §5.2.8.1.2 steps 1 and 3).
fn release_bye(session: &Session, is_me: impl Fn(&Uri) -> bool) -> Option<Request> {
    let (invite, ok) = (session.invite.as_ref()?, session.ok.as_ref()?);
    let contact = |c: corus_sip::Result<Option<corus_sip::Contacts>>| match c.ok().flatten()? {
        corus_sip::Contacts::List(list) => list.into_iter().next().map(|c| c.uri),
        _ => None,
    };
    let (target, from, to, seq) = if session.calling {
        (
            contact(ok.contacts())?,
            invite.from().ok()?,
            ok.to().ok()?,
            session.caller_cseq,
        )
    } else {
        (
            contact(invite.contacts())?,
            ok.to().ok()?,
            invite.from().ok()?,
            session.callee_cseq,
        )
    };
    let mut headers = corus_sip::Headers::default();
    headers.push("Max-Forwards", "70");
    for r in routes_onward(ok, session.calling, is_me) {
        headers.push("Route", r.to_string());
    }
    headers.push("From", from.to_string());
    headers.push("To", to.to_string());
    headers.push("Call-ID", invite.call_id().ok()?.to_string());
    headers.push("CSeq", format!("{} BYE", seq + 1));
    headers.push("Reason", "SIP;cause=503;text=\"Service Unavailable\"");
    headers.push("Content-Length", "0");
    Some(Request {
        method: Method::Bye,
        uri: target,
        headers,
        body: Vec::new(),
    })
}

impl Pcscf {
    /// The PCF terminated a session's context (TS 29.514 §4.2.5.3): the
    /// dialog released, the context deleted.
    async fn terminated(self: Arc<Self>, key: Key) {
        let Some(n5) = &self.n5 else { return };
        let bye = {
            let mut sessions = n5.lock();
            let Some(session) = sessions.get_mut(&key) else { return };
            session.released = true;
            release_bye(session, |u| self.proxy.is_me(u))
        };
        let context = n5.lock().get(&key).map(|s| s.context.clone());
        if let Some(context) = context {
            let uri = context.lock().await.uri.take();
            if let Some(uri) = uri {
                n5.delete(&uri).await;
            }
        }
        let Some(bye) = bye else {
            tracing::info!(call_id = key.0, "context terminated before the session was established");
            n5.end(&key);
            return;
        };
        let next = bye
            .headers
            .get("Route")
            .and_then(|r| NameAddr::parse(r).ok())
            .map_or(bye.uri.clone(), |r| r.uri);
        let peer = match next.as_sip() {
            Some(sip) => self
                .proxy
                .locator()
                .locate(sip)
                .await
                .ok()
                .and_then(|p| p.into_iter().next()),
            None => None,
        };
        let Some(peer) = peer else {
            tracing::warn!(call_id = key.0, %next, "releasing the session: next hop not found");
            return;
        };
        tracing::info!(call_id = key.0, "releasing the session: its resources are gone");
        let mut handle = self.proxy.endpoint().send_request(bye, peer);
        loop {
            match handle.next().await {
                Some(ClientEvent::Response(r)) if r.status < 200 => continue,
                Some(ClientEvent::Response(r)) => {
                    tracing::info!(call_id = key.0, status = r.status, "session released");
                    break;
                }
                _ => {
                    tracing::info!(call_id = key.0, "session release: no answer to the BYE");
                    break;
                }
            }
        }
        // The dialog's information goes (§5.2.8.1.2); requests still on
        // their way get 481 for 64*T1 more.
        n5.lock().entry(key.clone()).and_modify(|s| {
            s.invite = None;
            s.ok = None;
        });
        tokio::time::sleep(RELEASED_FOR).await;
        n5.end(&key);
    }
}

/// The notification server: the PCF's `TerminationInfo` and
/// `EventsNotification`.
pub fn router(pcscf: Weak<Pcscf>) -> Router {
    Router::new()
        .route(&format!("{CALLBACK_PATH}/{{id}}/terminate"), post(terminate))
        .route(&format!("{CALLBACK_PATH}/{{id}}/notify"), post(notify))
        .with_state(pcscf)
}

async fn terminate(State(pcscf): State<Weak<Pcscf>>, Path(id): Path<String>, Json(info): Json<Value>) -> StatusCode {
    let Some(pcscf) = pcscf.upgrade() else {
        return StatusCode::SERVICE_UNAVAILABLE;
    };
    let Some(key) = pcscf.n5.as_ref().and_then(|n5| n5.by_id(&id)) else {
        return StatusCode::NOT_FOUND;
    };
    tracing::info!(call_id = key.0, cause = %info["termCause"], "the PCF terminated the session's context");
    tokio::spawn(pcscf.terminated(key));
    StatusCode::NO_CONTENT
}

async fn notify(State(pcscf): State<Weak<Pcscf>>, Path(id): Path<String>, Json(events): Json<Value>) -> StatusCode {
    let Some(key) = pcscf.upgrade().and_then(|p| p.n5.as_ref().and_then(|n5| n5.by_id(&id))) else {
        return StatusCode::NOT_FOUND;
    };
    tracing::info!(call_id = key.0, events = %events["evNotifs"], "PCF events");
    StatusCode::NO_CONTENT
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(text: &str) -> corus_sip::Message {
        corus_sip::Message::parse_datagram(text.replace('\n', "\r\n").as_bytes()).unwrap()
    }

    #[test]
    fn release_towards_the_other_party() {
        let corus_sip::Message::Request(invite) = message(
            "INVITE sip:bob@b.example SIP/2.0
Via: SIP/2.0/UDP 10.0.0.2:5060;branch=z9hG4bK1
From: <sip:alice@a.example>;tag=a1
To: <sip:bob@b.example>
Call-ID: c1
CSeq: 1 INVITE
Contact: <sip:alice@10.0.0.2:5060>
Content-Length: 0

",
        ) else {
            unreachable!()
        };
        let corus_sip::Message::Response(ok) = message(
            "SIP/2.0 200 OK
Via: SIP/2.0/UDP 10.0.0.2:5060;branch=z9hG4bK1
Record-Route: <sip:pcscf-b;lr>, <sip:scscf-b;lr>, <sip:scscf-a;lr>
Record-Route: <sip:pcscf-a;lr>
From: <sip:alice@a.example>;tag=a1
To: <sip:bob@b.example>;tag=b1
Call-ID: c1
CSeq: 1 INVITE
Contact: <sip:bob@10.0.0.3:5060>
Content-Length: 0

",
        ) else {
            unreachable!()
        };
        let mut session = Session {
            calling: true,
            invite: Some(invite),
            ok: Some(ok),
            caller_cseq: 1,
            callee_cseq: 4,
            ..Default::default()
        };
        // Alice's P-CSCF: towards Bob.
        let is = |name: &'static str| move |u: &Uri| u.as_sip().is_some_and(|s| s.host.to_string() == name);
        let bye = release_bye(&session, is("pcscf-a")).unwrap();
        assert_eq!(bye.uri.to_string(), "sip:bob@10.0.0.3:5060");
        assert_eq!(
            bye.headers.get_all("Route").collect::<Vec<_>>(),
            ["<sip:scscf-a;lr>", "<sip:scscf-b;lr>", "<sip:pcscf-b;lr>"]
        );
        assert_eq!(bye.headers.get("From"), Some("<sip:alice@a.example>;tag=a1"));
        assert_eq!(bye.headers.get("To"), Some("<sip:bob@b.example>;tag=b1"));
        assert_eq!(bye.headers.get("CSeq"), Some("2 BYE"));
        assert_eq!(
            bye.headers.get("Reason"),
            Some("SIP;cause=503;text=\"Service Unavailable\"")
        );

        // Bob's P-CSCF: towards Alice.
        session.calling = false;
        let bye = release_bye(&session, is("pcscf-b")).unwrap();
        assert_eq!(bye.uri.to_string(), "sip:alice@10.0.0.2:5060");
        assert_eq!(
            bye.headers.get_all("Route").collect::<Vec<_>>(),
            ["<sip:scscf-b;lr>", "<sip:scscf-a;lr>", "<sip:pcscf-a;lr>"]
        );
        assert_eq!(bye.headers.get("From"), Some("<sip:bob@b.example>;tag=b1"));
        assert_eq!(bye.headers.get("To"), Some("<sip:alice@a.example>;tag=a1"));
        assert_eq!(bye.headers.get("CSeq"), Some("5 BYE"));

        session.ok = None;
        assert!(release_bye(&session, is("pcscf-b")).is_none(), "not established");
    }

    #[test]
    fn sdp_bodies() {
        let mut headers = corus_sip::Headers::default();
        let body = b"v=0\r\no=- 1 1 IN IP4 10.0.0.2\r\ns=-\r\nt=0 0\r\n";
        assert!(sdp(&headers, body).is_none(), "no Content-Type");
        headers.push("Content-Type", "Application/SDP; charset=utf-8");
        assert!(sdp(&headers, body).is_some());
        assert!(sdp(&headers, b"").is_none());
        headers.set("Content-Type", "application/reginfo+xml");
        assert!(sdp(&headers, body).is_none());
    }
}
