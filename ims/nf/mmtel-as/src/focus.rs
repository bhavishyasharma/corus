//! Conferencing (TS 24.605, after TS 24.147): the AS is the focus, a
//! back-to-back UA between each participant and the MRF, which mixes.
//!
//! - **Creating.** An INVITE to the conference factory URI,
//!   `sip:<factory-user>@<AS>`, a PSI at the AS's own host (so routed to
//!   it by its host), creates a conference. Its URI is
//!   `sip:conf-<id>@<AS>`: the Contact of the 200, with `isfocus`.
//! - **Joining.** An INVITE to a conference URI joins it. Each
//!   participant's offer goes to the MRF (`sip:conf=<id>@<mrf>`, RFC
//!   4240) in a call of the focus's own, and the MRF's answer comes back
//!   in the 200.
//! - **Inviting and removing** (RFC 4579): a REFER to the conference URI
//!   whose Refer-To names a user brings it in: the focus sends it an
//!   INVITE without an offer (through `outbound`, the I-CSCF), takes the
//!   offer of its 200 to the MRF, and puts the MRF's answer in the ACK.
//!   A Refer-To with `method=BYE` takes that participant out. The REFER's
//!   implicit subscription is told how it went (RFC 3515, `message/sipfrag`).
//! - **Who is in** (RFC 4575): a SUBSCRIBE to the conference URI for the
//!   `conference` event gets a NOTIFY of the full state at once and at
//!   each change.
//! - **Leaving.** A participant's BYE ends its call to the MRF; the
//!   conference ends with its last participant, and its subscriptions
//!   with it.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use corus_cscf::{new_tag, public_identity, reply};
use corus_sip::ims::{P_ASSERTED_IDENTITY, expires};
use corus_sip::{
    ClientEvent, Dialog, Headers, Message, Method, NameAddr, Request, Response, ServerHandle, SipUri, Uri,
};
use tokio::time::timeout;

use crate::MmtelAs;

/// How long a request the focus sends has for its final response.
const ANSWER_WAIT: Duration = Duration::from_secs(32);
/// How long an invited participant may ring.
const RING_WAIT: Duration = Duration::from_secs(60);
/// The longest a conference subscription lasts, and its default.
const MAX_EXPIRES: u32 = 3600;
const ALLOW: &str = "INVITE, ACK, BYE, CANCEL, OPTIONS, REFER, SUBSCRIBE";
const CONFERENCE_INFO: &str = "application/conference-info+xml";

/// What a Request-URI of the AS's names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Addressed {
    Factory,
    Conference(String),
}

/// The conferences.
#[derive(Debug, Default)]
pub struct Focus {
    conferences: Mutex<HashMap<String, Conference>>,
}

#[derive(Debug, Default)]
struct Conference {
    participants: Vec<Participant>,
    subscriptions: Vec<Subscription>,
}

#[derive(Debug)]
struct Participant {
    /// Its identity: P-Asserted-Identity, else From.
    entity: String,
    /// The Call-ID of its call with the focus.
    call_id: String,
    connected: bool,
    /// Its call; None while it is being invited.
    call: Option<Dialog>,
    /// The focus's call to the MRF for it.
    mrf: Option<Dialog>,
    /// The SDP the focus gave it, for a re-INVITE.
    answer: String,
}

#[derive(Debug)]
struct Subscription {
    dialog: Dialog,
    until: Instant,
    version: u32,
}

impl Focus {
    /// The conferences in progress.
    pub fn conferences(&self) -> Vec<String> {
        self.lock().keys().cloned().collect()
    }

    /// The participants of a conference, by identity, and whether each
    /// is connected (else being invited).
    pub fn participants(&self, id: &str) -> Option<Vec<(String, bool)>> {
        self.lock()
            .get(id)
            .map(|c| c.participants.iter().map(|p| (p.entity.clone(), p.connected)).collect())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Conference>> {
        self.conferences.lock().expect("conferences")
    }

    /// A participant's dialog: a request in it, made under the lock so
    /// that its CSeq numbers stay in order.
    fn in_call(&self, id: &str, call_id: &str, method: Method) -> Option<Request> {
        let mut conferences = self.lock();
        let p = conferences
            .get_mut(id)?
            .participants
            .iter_mut()
            .find(|p| p.call_id == call_id)?;
        p.call.as_mut().map(|d| d.request(method))
    }
}

/// Whether a Request-URI names the conference factory or a conference
/// of this AS's, with conferencing configured.
pub fn addressed(mmtel: &MmtelAs, request: &Request) -> Option<Addressed> {
    let config = &mmtel.config.conference;
    config.mrf.as_ref()?;
    let Uri::Sip(u) = &request.uri else {
        return None;
    };
    if !mmtel.proxy.is_me(&request.uri) {
        return None;
    }
    let user = u.user.as_deref()?;
    if user.eq_ignore_ascii_case(&config.factory_user) {
        return Some(Addressed::Factory);
    }
    user.strip_prefix("conf-")
        .filter(|id| !id.is_empty())
        .map(|id| Addressed::Conference(id.to_owned()))
}

/// Whether an ACK is for one of the focus's calls (it ends there).
pub fn takes_ack(mmtel: &MmtelAs, ack: &Request) -> bool {
    addressed(mmtel, ack).is_some()
        && ack
            .name_addrs("Route")
            .is_ok_and(|routes| routes.iter().all(|r| mmtel.proxy.is_me(&r.uri)))
}

/// The URI of a conference.
fn conference_uri(mmtel: &MmtelAs, id: &str) -> String {
    let mut u = mmtel.proxy.config().uri.clone();
    u.user = Some(format!("conf-{id}"));
    u.params = Default::default();
    u.headers.clear();
    Uri::Sip(u).to_string()
}

/// A response to a request that may create a dialog: with its
/// Record-Route (RFC 3261 §12.1.1).
fn answer(request: &Request, status: u16, reason: &str) -> Response {
    let mut r = reply(request, status, reason);
    for v in request.headers.get_all("Record-Route") {
        r.headers.push("Record-Route", v);
    }
    r
}

/// Who sent a request: its P-Asserted-Identity, else its From.
fn entity(request: &Request) -> String {
    request
        .name_addrs(P_ASSERTED_IDENTITY)
        .ok()
        .and_then(|ids| ids.into_iter().next())
        .map(|id| public_identity(&id.uri))
        .or_else(|| request.from().ok().map(|f| public_identity(&f.uri)))
        .unwrap_or_default()
}

fn in_dialog(request: &Request) -> bool {
    request.to().ok().is_some_and(|t| t.tag().is_some())
}

/// Serves a request to the factory or to a conference.
pub async fn serve(mmtel: &MmtelAs, server: ServerHandle, request: Request, addressed: Addressed) {
    match (&request.method, addressed) {
        (Method::Invite, Addressed::Conference(id)) if in_dialog(&request) => reinvite(mmtel, server, &request, &id),
        (Method::Invite, Addressed::Factory) => {
            let id = new_tag();
            join(mmtel, server, request, id, true).await;
        }
        (Method::Invite, Addressed::Conference(id)) => join(mmtel, server, request, id, false).await,
        (Method::Bye, Addressed::Conference(id)) => bye(mmtel, server, &request, &id).await,
        (Method::Refer, Addressed::Conference(id)) => refer(mmtel, server, request, id).await,
        (Method::Subscribe, Addressed::Conference(id)) => subscribe(mmtel, server, &request, &id).await,
        (Method::Options, _) => {
            let mut ok = reply(&request, 200, "OK");
            ok.headers.push("Allow", ALLOW);
            server.respond(ok);
        }
        _ => {
            let mut r = reply(&request, 405, "Method Not Allowed");
            r.headers.push("Allow", ALLOW);
            server.respond(r);
        }
    }
}

/// An INVITE that creates (`new`) or joins conference `id`.
async fn join(mmtel: &MmtelAs, server: ServerHandle, request: Request, id: String, new: bool) {
    if !new && !mmtel.focus.lock().contains_key(&id) {
        server.respond(reply(&request, 404, "Not Found"));
        return;
    }
    // The MRF takes an offer in the INVITE only.
    if request.body.is_empty() {
        server.respond(reply(&request, 488, "Not Acceptable Here"));
        return;
    }
    let (mrf, sdp) = match to_mrf(mmtel, &id, &request.body).await {
        Ok(leg) => leg,
        Err(refused) => {
            server.respond(reply(&request, refused.status, &refused.reason));
            return;
        }
    };
    let uri = conference_uri(mmtel, &id);
    let mut ok = answer(&request, 200, "OK");
    ok.headers.push("Contact", format!("<{uri}>;isfocus"));
    ok.headers.push("Allow", ALLOW);
    ok.set_body(Some("application/sdp"), sdp.clone().into_bytes());
    let Ok(call) = Dialog::as_uas(&request, &ok) else {
        server.respond(reply(&request, 400, "Bad Request"));
        hang_up(mmtel, mrf).await;
        return;
    };
    let who = entity(&request);
    if new {
        tracing::info!(conference = %uri, by = who, "conference created");
    }
    mmtel
        .focus
        .lock()
        .entry(id.clone())
        .or_default()
        .participants
        .push(Participant {
            entity: who.clone(),
            call_id: call.call_id.clone(),
            connected: true,
            call: Some(call),
            mrf: Some(mrf),
            answer: sdp,
        });
    server.respond(ok);
    tracing::info!(conference = %uri, participant = who, "joined");
    notify(mmtel, &id, None).await;
}

/// A re-INVITE: the first answer again.
fn reinvite(mmtel: &MmtelAs, server: ServerHandle, request: &Request, id: &str) {
    let call_id = request.call_id().unwrap_or_default();
    let sdp = mmtel
        .focus
        .lock()
        .get(id)
        .and_then(|c| c.participants.iter().find(|p| p.call_id == call_id))
        .map(|p| p.answer.clone());
    let Some(sdp) = sdp else {
        server.respond(reply(request, 481, "Call/Transaction Does Not Exist"));
        return;
    };
    let mut ok = reply(request, 200, "OK");
    ok.headers
        .push("Contact", format!("<{}>;isfocus", conference_uri(mmtel, id)));
    ok.set_body(Some("application/sdp"), sdp.into_bytes());
    server.respond(ok);
}

/// A participant hangs up.
async fn bye(mmtel: &MmtelAs, server: ServerHandle, request: &Request, id: &str) {
    let call_id = request.call_id().unwrap_or_default();
    let gone = {
        let mut conferences = mmtel.focus.lock();
        conferences.get_mut(id).and_then(|c| {
            let i = c.participants.iter().position(|p| p.call_id == call_id)?;
            Some(c.participants.remove(i))
        })
    };
    let Some(gone) = gone else {
        server.respond(reply(request, 481, "Call/Transaction Does Not Exist"));
        return;
    };
    server.respond(reply(request, 200, "OK"));
    tracing::info!(conference = id, participant = gone.entity, "left");
    if let Some(mrf) = gone.mrf {
        hang_up(mmtel, mrf).await;
    }
    notify(mmtel, id, None).await;
}

/// A REFER: invite the user Refer-To names, or with `method=BYE` take it
/// out.
async fn refer(mmtel: &MmtelAs, server: ServerHandle, request: Request, id: String) {
    if !mmtel.focus.lock().contains_key(&id) {
        let status = if in_dialog(&request) { 481 } else { 404 };
        server.respond(reply(&request, status, "Not Found"));
        return;
    }
    let Some(Ok(target)) = request.headers.get("Refer-To").map(NameAddr::parse) else {
        server.respond(reply(&request, 400, "Bad Refer-To"));
        return;
    };
    let uri = conference_uri(mmtel, &id);
    let mut accepted = answer(&request, 202, "Accepted");
    accepted.headers.push("Contact", format!("<{uri}>;isfocus"));
    // The implicit subscription: in the participant's call, or a dialog
    // of its own.
    let mut subscription = if in_dialog(&request) {
        Implicit::InCall(request.call_id().unwrap_or_default().to_owned())
    } else {
        match Dialog::as_uas(&request, &accepted) {
            Ok(d) => Implicit::Own(Box::new(d)),
            Err(_) => {
                server.respond(reply(&request, 400, "Bad Request"));
                return;
            }
        }
    };
    server.respond(accepted);
    let removing = target
        .uri
        .as_sip()
        .and_then(|u| u.params.value("method"))
        .is_some_and(|m| m.eq_ignore_ascii_case("BYE"));
    let mut target_uri = target.uri.clone();
    if let Uri::Sip(u) = &mut target_uri {
        u.params.remove("method");
        u.headers.clear();
    }
    sipfrag(mmtel, &id, &mut subscription, "SIP/2.0 100 Trying", false).await;
    let (status, reason) = if removing {
        remove(mmtel, &id, &public_identity(&target_uri)).await
    } else {
        dial(mmtel, &id, target_uri).await
    };
    sipfrag(
        mmtel,
        &id,
        &mut subscription,
        &format!("SIP/2.0 {status} {reason}"),
        true,
    )
    .await;
}

/// A REFER's implicit subscription (RFC 3515 §2.4.4).
enum Implicit {
    /// In the referrer's call with the focus, by its Call-ID.
    InCall(String),
    Own(Box<Dialog>),
}

/// Tells a REFER's subscription how the request it asked for went.
async fn sipfrag(mmtel: &MmtelAs, id: &str, subscription: &mut Implicit, line: &str, last: bool) {
    let notify = match subscription {
        Implicit::InCall(call_id) => mmtel.focus.in_call(id, call_id, Method::Notify),
        Implicit::Own(dialog) => Some(dialog.request(Method::Notify)),
    };
    let Some(mut notify) = notify else {
        return;
    };
    notify.headers.push("Event", "refer");
    let state = if last {
        "terminated;reason=noresource"
    } else {
        "active;expires=60"
    };
    notify.headers.push("Subscription-State", state);
    notify
        .headers
        .push("Contact", format!("<{}>;isfocus", conference_uri(mmtel, id)));
    notify.set_body(Some("message/sipfrag;version=2.0"), format!("{line}\r\n").into_bytes());
    send(mmtel, notify, ANSWER_WAIT).await;
}

/// Invites `target` into conference `id`: the final status of its
/// INVITE, or of the MRF's.
async fn dial(mmtel: &MmtelAs, id: &str, target: Uri) -> (u16, String) {
    let uri = conference_uri(mmtel, id);
    let call_id = format!("{}@focus", new_tag());
    let who = public_identity(&target);
    {
        let mut conferences = mmtel.focus.lock();
        let Some(c) = conferences.get_mut(id) else {
            return (404, "Not Found".into());
        };
        c.participants.push(Participant {
            entity: who.clone(),
            call_id: call_id.clone(),
            connected: false,
            call: None,
            mrf: None,
            answer: String::new(),
        });
    }
    notify(mmtel, id, None).await;
    let mut headers = Headers::default();
    if let Some(outbound) = mmtel
        .config
        .conference
        .outbound
        .as_deref()
        .and_then(|o| Uri::parse(o).ok())
    {
        let mut route = NameAddr::new(outbound);
        if let Uri::Sip(u) = &mut route.uri {
            u.params.set("lr", None);
        }
        headers.push("Route", route.to_string());
    }
    headers.push("Max-Forwards", "70");
    headers.push("From", format!("<{uri}>;tag={}", new_tag()));
    headers.push("To", format!("<{target}>"));
    headers.push("Call-ID", call_id.clone());
    headers.push("CSeq", "1 INVITE");
    headers.push("Contact", format!("<{uri}>;isfocus"));
    headers.push(P_ASSERTED_IDENTITY, format!("<{uri}>"));
    headers.push("Allow", ALLOW);
    headers.push("Content-Length", "0");
    let invite = Request {
        method: Method::Invite,
        uri: target,
        headers,
        body: Vec::new(),
    };
    let outcome = match send(mmtel, invite.clone(), RING_WAIT).await {
        Some(ok) if (200..300).contains(&ok.status) => connect(mmtel, id, &invite, &ok).await,
        Some(r) => Err((r.status, r.reason)),
        None => Err((408, "Request Timeout".into())),
    };
    let result = match outcome {
        Ok((call, mrf, sdp)) => {
            let unplaced = {
                let mut conferences = mmtel.focus.lock();
                let p = conferences
                    .get_mut(id)
                    .and_then(|c| c.participants.iter_mut().find(|p| p.call_id == call_id));
                match p {
                    Some(p) => {
                        p.connected = true;
                        p.call = Some(call);
                        p.mrf = Some(mrf);
                        p.answer = sdp;
                        None
                    }
                    None => Some((call, mrf)),
                }
            };
            match unplaced {
                None => {
                    tracing::info!(conference = %uri, participant = who, "invited in");
                    (200, "OK".to_string())
                }
                // The conference ended meanwhile.
                Some((call, mrf)) => {
                    hang_up(mmtel, call).await;
                    hang_up(mmtel, mrf).await;
                    (487, "Request Terminated".to_string())
                }
            }
        }
        Err((status, reason)) => {
            tracing::info!(conference = %uri, participant = who, status, "not invited in");
            if let Some(c) = mmtel.focus.lock().get_mut(id) {
                c.participants.retain(|p| p.call_id != call_id);
            }
            (status, reason)
        }
    };
    notify(mmtel, id, None).await;
    result
}

/// An invited participant answered: its offer to the MRF, the MRF's
/// answer in the ACK.
async fn connect(
    mmtel: &MmtelAs,
    id: &str,
    invite: &Request,
    ok: &Response,
) -> Result<(Dialog, Dialog, String), (u16, String)> {
    let Ok(mut call) = Dialog::as_uac(invite, ok) else {
        return Err((502, "Bad Gateway".into()));
    };
    if ok.body.is_empty() {
        ack(mmtel, &mut call, None).await;
        hang_up(mmtel, call).await;
        return Err((488, "Not Acceptable Here".into()));
    }
    match to_mrf(mmtel, id, &ok.body).await {
        Ok((mrf, sdp)) => {
            ack(mmtel, &mut call, Some(&sdp)).await;
            Ok((call, mrf, sdp))
        }
        Err(refused) => {
            ack(mmtel, &mut call, None).await;
            hang_up(mmtel, call).await;
            Err((refused.status, refused.reason))
        }
    }
}

/// Takes the participant `entity` out of conference `id`.
async fn remove(mmtel: &MmtelAs, id: &str, entity: &str) -> (u16, String) {
    let gone = {
        let mut conferences = mmtel.focus.lock();
        conferences.get_mut(id).and_then(|c| {
            let i = c.participants.iter().position(|p| p.entity == entity && p.connected)?;
            Some(c.participants.remove(i))
        })
    };
    let Some(gone) = gone else {
        return (404, "Not Found".into());
    };
    tracing::info!(conference = id, participant = gone.entity, "taken out");
    if let Some(call) = gone.call {
        hang_up(mmtel, call).await;
    }
    if let Some(mrf) = gone.mrf {
        hang_up(mmtel, mrf).await;
    }
    notify(mmtel, id, None).await;
    (200, "OK".into())
}

/// A SUBSCRIBE to the conference event package.
async fn subscribe(mmtel: &MmtelAs, server: ServerHandle, request: &Request, id: &str) {
    let event = request.headers.get("Event").unwrap_or_default();
    if !event
        .split(';')
        .next()
        .is_some_and(|e| e.trim().eq_ignore_ascii_case("conference"))
    {
        let mut r = reply(request, 489, "Bad Event");
        r.headers.push("Allow-Events", "conference");
        server.respond(r);
        return;
    }
    let seconds = expires(&request.headers)
        .ok()
        .flatten()
        .unwrap_or(MAX_EXPIRES)
        .min(MAX_EXPIRES);
    let until = Instant::now() + Duration::from_secs(seconds.into());
    let call_id = request.call_id().unwrap_or_default().to_owned();
    let uri = conference_uri(mmtel, id);
    let mut ok = answer(request, 200, "OK");
    ok.headers.set("Expires", seconds.to_string());
    ok.headers.push("Contact", format!("<{uri}>;isfocus"));
    let known = {
        let mut conferences = mmtel.focus.lock();
        match conferences.get_mut(id) {
            None => None,
            Some(c) if in_dialog(request) => {
                let s = c.subscriptions.iter_mut().find(|s| s.dialog.call_id == call_id);
                s.map(|s| s.until = until)
            }
            Some(c) => match Dialog::as_uas(request, &ok) {
                Ok(dialog) => {
                    c.subscriptions.push(Subscription {
                        dialog,
                        until,
                        version: 0,
                    });
                    Some(())
                }
                Err(_) => None,
            },
        }
    };
    if known.is_none() {
        let status = if in_dialog(request) { 481 } else { 404 };
        server.respond(reply(request, status, "Not Found"));
        return;
    }
    server.respond(ok);
    notify(mmtel, id, Some(&call_id)).await;
}

/// Sends the conference's state to its subscribers (or to the one of
/// Call-ID `only`). A subscription past its end is told it ended, and
/// dropped; with no participant left, the conference ends.
async fn notify(mmtel: &MmtelAs, id: &str, only: Option<&str>) {
    let uri = conference_uri(mmtel, id);
    let notifies: Vec<Request> = {
        let mut conferences = mmtel.focus.lock();
        let Some(c) = conferences.get_mut(id) else {
            return;
        };
        let ended = c.participants.is_empty();
        let now = Instant::now();
        let mut out = Vec::new();
        for s in c.subscriptions.iter_mut() {
            if only.is_some_and(|o| o != s.dialog.call_id) {
                continue;
            }
            let left = s.until.saturating_duration_since(now).as_secs();
            let state = if ended {
                "terminated;reason=noresource".to_string()
            } else if left == 0 {
                "terminated;reason=timeout".to_string()
            } else {
                format!("active;expires={left}")
            };
            s.version += 1;
            let mut n = s.dialog.request(Method::Notify);
            n.headers.push("Event", "conference");
            n.headers.push("Subscription-State", state);
            n.headers.push("Contact", format!("<{uri}>;isfocus"));
            n.set_body(
                Some(CONFERENCE_INFO),
                conference_info(&uri, s.version, &c.participants, !ended).into_bytes(),
            );
            out.push(n);
        }
        c.subscriptions.retain(|s| s.until > now);
        if ended {
            conferences.remove(id);
            tracing::info!(conference = %uri, "conference ended");
        }
        out
    };
    for n in notifies {
        send(mmtel, n, ANSWER_WAIT).await;
    }
}

/// The conference's full state (RFC 4575 §5).
fn conference_info(uri: &str, version: u32, participants: &[Participant], active: bool) -> String {
    let users: String = participants
        .iter()
        .map(|p| {
            let status = if p.connected { "connected" } else { "dialing-out" };
            format!(
                "<user entity=\"{e}\" state=\"full\"><endpoint entity=\"{e}\"><status>{status}</status></endpoint></user>",
                e = escape(&p.entity)
            )
        })
        .collect();
    let count = participants.iter().filter(|p| p.connected).count();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <conference-info xmlns=\"urn:ietf:params:xml:ns:conference-info\" entity=\"{uri}\" state=\"full\" version=\"{version}\">\
         <conference-state><user-count>{count}</user-count><active>{active}</active></conference-state>\
         <users>{users}</users></conference-info>",
        uri = escape(uri),
    )
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Why the MRF did not take a participant.
struct Refused {
    status: u16,
    reason: String,
}

/// The focus's call to the MRF for one participant: the offer goes in
/// its INVITE; the dialog and the MRF's answer come back.
async fn to_mrf(mmtel: &MmtelAs, id: &str, offer: &[u8]) -> Result<(Dialog, String), Refused> {
    let unavailable = || Refused {
        status: 503,
        reason: "Service Unavailable".into(),
    };
    let Some(Ok(Uri::Sip(mrf))) = mmtel.config.conference.mrf.as_deref().map(Uri::parse) else {
        return Err(unavailable());
    };
    let target = SipUri {
        user: Some(format!("conf={id}")),
        params: Default::default(),
        headers: Vec::new(),
        ..mrf
    };
    let uri = conference_uri(mmtel, id);
    let mut headers = Headers::default();
    headers.push("Max-Forwards", "70");
    headers.push("From", format!("<{uri}>;tag={}", new_tag()));
    headers.push("To", format!("<{target}>"));
    headers.push("Call-ID", format!("{}@focus", new_tag()));
    headers.push("CSeq", "1 INVITE");
    headers.push("Contact", format!("<{uri}>"));
    headers.push("Content-Length", "0");
    let mut invite = Request {
        method: Method::Invite,
        uri: Uri::Sip(target),
        headers,
        body: Vec::new(),
    };
    invite.set_body(Some("application/sdp"), offer.to_vec());
    match send(mmtel, invite.clone(), ANSWER_WAIT).await {
        Some(ok) if (200..300).contains(&ok.status) => {
            let Ok(mut dialog) = Dialog::as_uac(&invite, &ok) else {
                return Err(unavailable());
            };
            ack(mmtel, &mut dialog, None).await;
            Ok((dialog, String::from_utf8_lossy(&ok.body).into_owned()))
        }
        Some(r) => Err(Refused {
            status: r.status,
            reason: r.reason,
        }),
        None => Err(unavailable()),
    }
}

/// Where a request goes first: its first Route, else its Request-URI.
async fn next_hop(mmtel: &MmtelAs, request: &Request) -> Option<corus_sip::Peer> {
    let first = request
        .name_addrs("Route")
        .ok()
        .and_then(|r| r.into_iter().next())
        .map_or_else(|| request.uri.clone(), |r| r.uri);
    let Uri::Sip(first) = first else {
        return None;
    };
    mmtel.proxy.locator().locate(&first).await.ok()?.into_iter().next()
}

/// Sends a request the focus makes and waits up to `wait` for its final
/// response.
async fn send(mmtel: &MmtelAs, request: Request, wait: Duration) -> Option<Response> {
    let method = request.method.clone();
    let Some(peer) = next_hop(mmtel, &request).await else {
        tracing::info!(%method, to = %request.uri, "no address for a request of the focus");
        return None;
    };
    tracing::debug!(%method, to = %request.uri, ?peer, "focus sends");
    let mut handle = mmtel.proxy.endpoint().send_request(request, peer);
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match timeout(
            deadline.saturating_duration_since(tokio::time::Instant::now()),
            handle.next(),
        )
        .await
        {
            Ok(Some(ClientEvent::Response(r))) if r.status >= 200 => {
                tracing::debug!(%method, status = r.status, "answered");
                return Some(r);
            }
            Ok(Some(ClientEvent::Response(_))) => {}
            _ => {
                tracing::info!(%method, "no answer to a request of the focus");
                return None;
            }
        }
    }
}

/// ACKs a 2xx in `dialog`, with an SDP answer.
async fn ack(mmtel: &MmtelAs, dialog: &mut Dialog, sdp: Option<&str>) {
    let mut ack = dialog.request(Method::Ack);
    if let Some(sdp) = sdp {
        ack.set_body(Some("application/sdp"), sdp.as_bytes().to_vec());
    }
    let Some(peer) = next_hop(mmtel, &ack).await else {
        return;
    };
    ack.headers.push_front("Via", mmtel.proxy.endpoint().via_to(&peer));
    if let Err(e) = mmtel.proxy.endpoint().send(&Message::Request(ack), &peer).await {
        tracing::debug!(error = %e, "ACK not sent");
    }
}

/// Ends a call of the focus's with a BYE.
async fn hang_up(mmtel: &MmtelAs, mut dialog: Dialog) {
    let bye = dialog.request(Method::Bye);
    send(mmtel, bye, ANSWER_WAIT).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conference_state() {
        let p = |entity: &str, connected| Participant {
            entity: entity.into(),
            call_id: "c".into(),
            connected,
            call: None,
            mrf: None,
            answer: String::new(),
        };
        let xml = conference_info(
            "sip:conf-1@as",
            3,
            &[p("sip:alice@ims", true), p("tel:+1555&x", false)],
            true,
        );
        assert!(xml.contains("entity=\"sip:conf-1@as\" state=\"full\" version=\"3\""));
        assert!(xml.contains("<user-count>1</user-count><active>true</active>"));
        assert!(xml.contains("<user entity=\"sip:alice@ims\" state=\"full\"><endpoint entity=\"sip:alice@ims\"><status>connected</status>"));
        assert!(xml.contains("tel:+1555&amp;x"));
        assert!(xml.contains("<status>dialing-out</status>"));
    }
}
