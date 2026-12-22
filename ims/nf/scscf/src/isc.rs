//! ISC: the application servers a served user's iFCs name ([`crate::ifc`]).
//!
//! - **Sessions** (TS 24.229 §5.4.3.2, §5.4.3.3). An initial request is
//!   checked against the iFCs in order. The first that matches sends it
//!   to its AS, with a Route back to this S-CSCF that carries a token
//!   (`odi`) for where the checking stopped, and P-Served-User (RFC
//!   5502). The request that comes back along that Route is checked
//!   against the iFCs after it, and when none is left it goes on as
//!   it would have without ASs. An AS that changes the Request-URI of a
//!   terminating request diverts it: the rest is checked as originating
//!   for the diverting user (`ORIGINATING_CDIV`) and the request goes out
//!   as an originating one.
//! - **Default handling.** An AS that sends nothing back, not even 100
//!   (for INVITE within [`crate::config::IscConfig::no_answer_ms`]), is
//!   passed over when its iFC says `sessionContinue` (the default, as
//!   SESSION_CONTINUED is in TS 29.228); otherwise the request fails.
//! - **Third-party registration** (§5.4.1.7). Each AS whose iFC matches
//!   the REGISTER, or a de-registration, hears of it in a REGISTER of
//!   this S-CSCF's, with the REGISTER and its response in the body if the
//!   iFC asks (`serviceInfoList`). If one fails and its iFC does not say
//!   `sessionContinue`, the user is deregistered (§5.4.1.5).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use corus_cscf::{Target, public_identity, reply};
use corus_sbi_models::{Ifc, ServiceInformation, ServiceInformationKnown};
use corus_sip::ims::P_SERVED_USER;
use corus_sip::{ClientEvent, Message, NameAddr, Request, Response, ServerHandle, Uri};
use serde_json::json;

use crate::ifc::{self, Case, RegisterType, SessionCase};
use crate::registrar::Registration;
use crate::{Scscf, regevent, session};

/// The Route parameter that names the request's place in the iFCs.
pub const ODI: &str = "odi";

/// How long a request may be at an AS before its token is forgotten.
const AT_AS: Duration = Duration::from_secs(600);

/// Where the iFC checking of one request stands.
#[derive(Debug, Clone)]
pub struct Checking {
    pub case: SessionCase,
    /// The served user's public identity.
    pub served: String,
    pub filters: Arc<Vec<Ifc>>,
    /// The next iFC to check.
    pub next: usize,
    /// The Request-URI as a public identity, as it went to the AS.
    pub uri: String,
}

impl Checking {
    pub fn new(case: SessionCase, served: String, filters: Vec<Ifc>, request: &Request) -> Checking {
        Checking {
            case,
            served,
            filters: Arc::new(filters),
            next: 0,
            uri: public_identity(&request.uri),
        }
    }
}

/// The requests at ASs, by token.
#[derive(Debug, Default)]
pub struct AtAs(Mutex<HashMap<String, (Checking, Instant)>>);

impl AtAs {
    fn insert(&self, token: String, checking: Checking) {
        self.0
            .lock()
            .expect("at AS")
            .insert(token, (checking, Instant::now() + AT_AS));
    }

    fn get(&self, token: &str) -> Option<Checking> {
        self.0.lock().expect("at AS").get(token).map(|(c, _)| c.clone())
    }

    fn remove(&self, token: &str) {
        self.0.lock().expect("at AS").remove(token);
    }

    pub fn expire(&self, now: Instant) {
        self.0.lock().expect("at AS").retain(|_, (_, until)| *until > now);
    }
}

/// The token of a Route of this S-CSCF's, if it has one.
pub fn token(route: &NameAddr) -> Option<String> {
    route.uri.as_sip()?.params.value(ODI).map(str::to_owned)
}

/// Whether the AS sent nothing back: the request goes on without it.
fn not_answered(_: &Response, answered: bool) -> bool {
    !answered
}

/// Checks the iFCs from where `checking` stands and sends the request to
/// the AS of the first that matches. Gives the request back when no iFC
/// is left to match, to go on as it would without ASs; None when an AS
/// has it or it failed.
pub async fn services(
    scscf: &Scscf,
    mut server: ServerHandle,
    request: Request,
    mut checking: Checking,
) -> Option<(ServerHandle, Request)> {
    while checking.next < checking.filters.len() {
        let filters = checking.filters.clone();
        let ifc = &filters[checking.next];
        checking.next += 1;
        if !ifc::matches(ifc, &request, Case::Session(checking.case)) {
            continue;
        }
        let Ok(Uri::Sip(mut uri)) = Uri::parse(&ifc.app_server.as_uri) else {
            tracing::warn!(as_uri = ifc.app_server.as_uri, "an iFC's AS is not a SIP URI; skipped");
            continue;
        };
        uri.params.set("lr", None);
        let token = corus_cscf::new_tag() + &corus_cscf::new_tag();
        let mut back = scscf.proxy.record_route();
        if let Uri::Sip(u) = &mut back.uri {
            u.params.set(ODI, Some(&token));
        }
        scscf.isc.insert(token.clone(), checking.clone());
        let mut to_as = request.clone();
        to_as.headers.set(
            P_SERVED_USER,
            format!("<{}>{}", checking.served, checking.case.served_user_params()),
        );
        let target = Target::as_is().via_routes(vec![NameAddr::new(Uri::Sip(uri)), back]);
        let mut options = session::options(scscf, &to_as);
        options.answer_timeout = Some(Duration::from_millis(scscf.config.isc.no_answer_ms));
        tracing::debug!(served = checking.served, case = ?checking.case, as_uri = ifc.app_server.as_uri, method = %request.method, "to the AS");
        match scscf
            .proxy
            .forward_or_return(server, to_as, vec![target], &options, not_answered)
            .await
        {
            Ok(_) => return None,
            Err(returned) => {
                scscf.isc.remove(&token);
                let goes_on = ifc.app_server.session_continue.unwrap_or(true);
                tracing::warn!(as_uri = ifc.app_server.as_uri, goes_on, "the AS did not answer");
                if !goes_on {
                    returned.server.respond(returned.response);
                    return None;
                }
                server = returned.server;
            }
        }
    }
    Some((server, request))
}

/// A request an AS sent back along the Route with `token`.
pub async fn returned(scscf: &Scscf, server: ServerHandle, mut request: Request, token: &str) {
    let Some(mut checking) = scscf.isc.get(token) else {
        tracing::info!(method = %request.method, "a request back from an AS with an unknown token");
        server.respond(reply(&request, 404, "Not Found"));
        return;
    };
    request.headers.remove_all(P_SERVED_USER);
    let diverted = !checking.case.originating() && public_identity(&request.uri) != checking.uri;
    if diverted {
        tracing::info!(served = checking.served, to = %request.uri, "diverted by an AS");
        checking = Checking::new(
            SessionCase::OriginatingCdiv,
            checking.served,
            checking.filters.to_vec(),
            &request,
        );
    }
    let originating = checking.case.originating();
    let served = checking.served.clone();
    let (server, request) = match services(scscf, server, request, checking).await {
        Some(next) => next,
        None => return,
    };
    if originating {
        session::route_out(scscf, server, request).await;
    } else if let Some(registration) = scscf.registrar.by_impu(&served) {
        session::deliver(scscf, server, request, registration).await;
    } else {
        server.respond(reply(&request, 480, "Temporarily Unavailable"));
    }
}

/// Third-party registration (§5.4.1.7): `register` is the REGISTER the
/// user sent and `response` its 200, if there was one (none when the
/// registration expired or the network ended it).
pub fn register(
    scscf: &Scscf,
    registration: &Registration,
    kind: RegisterType,
    register: Option<&Request>,
    response: Option<&Response>,
) {
    let impu = register
        .and_then(|r| r.to().ok())
        .map(|to| public_identity(&to.uri))
        .or_else(|| registration.impus.first().cloned());
    let Some(impu) = impu else {
        return;
    };
    let filters = ifc::filters(&registration.profile, &impu, &scscf.ifc_sets);
    if filters.is_empty() {
        return;
    }
    let expires = match kind {
        RegisterType::De => 0,
        _ => {
            let now = Instant::now();
            registration
                .bindings
                .iter()
                .map(|b| b.expires.saturating_duration_since(now).as_secs())
                .max()
                .unwrap_or(0)
        }
    };
    let matched_by = register
        .cloned()
        .unwrap_or_else(|| third_party(scscf, "sip:as.invalid", &impu, 0));
    let wanted: Vec<Ifc> = filters
        .into_iter()
        .filter(|i| ifc::matches(i, &matched_by, Case::Register(kind)))
        .collect();
    if wanted.is_empty() {
        return;
    }
    let me = scscf.self_handle();
    let impi = registration.impi.clone();
    let register = register.cloned();
    let response = response.cloned();
    tokio::spawn(async move {
        for ifc in wanted {
            let Some(scscf) = me.upgrade() else {
                return;
            };
            let mut request = third_party(&scscf, &ifc.app_server.as_uri, &impu, expires);
            body(&mut request, &ifc, register.as_ref(), response.as_ref());
            let ok = send(&scscf, request).await;
            if ok {
                tracing::debug!(%impu, as_uri = ifc.app_server.as_uri, ?kind, "third-party registration");
                continue;
            }
            let goes_on = ifc.app_server.session_continue.unwrap_or(true);
            tracing::warn!(%impu, as_uri = ifc.app_server.as_uri, goes_on, "third-party registration failed");
            if !goes_on && kind != RegisterType::De {
                deregister(&scscf, &impi).await;
                return;
            }
        }
    });
}

/// The REGISTER of §5.4.1.7 to `as_uri` for `impu`.
fn third_party(scscf: &Scscf, as_uri: &str, impu: &str, expires: u64) -> Request {
    let name = &scscf.config.name;
    let call_id = corus_cscf::new_tag() + &corus_cscf::new_tag();
    let text = format!(
        "REGISTER {as_uri} SIP/2.0\r\n\
         Via: SIP/2.0/UDP invalid;branch=z9hG4bKx\r\n\
         Max-Forwards: 70\r\n\
         From: <{name}>;tag={tag}\r\n\
         To: <{impu}>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 REGISTER\r\n\
         Contact: <{name}>\r\n\
         Expires: {expires}\r\n\
         Content-Length: 0\r\n\r\n",
        tag = corus_cscf::new_tag(),
    );
    let Ok(Message::Request(mut r)) = Message::parse_datagram(text.as_bytes()) else {
        unreachable!("a well formed REGISTER");
    };
    r.headers.remove_all("Via");
    r
}

/// The REGISTER or its response in the body (`message/sip`), as the iFC's
/// `serviceInfoList` asks; both in `multipart/mixed`.
fn body(request: &mut Request, ifc: &Ifc, register: Option<&Request>, response: Option<&Response>) {
    let wants = |k: ServiceInformationKnown| {
        ifc.app_server
            .service_info_list
            .iter()
            .any(|s| matches!(s, ServiceInformation::Known(x) if *x == k))
    };
    let mut parts: Vec<Vec<u8>> = Vec::new();
    if wants(ServiceInformationKnown::IncludeRegisterRequest)
        && let Some(r) = register
    {
        parts.push(Message::Request(r.clone()).to_bytes());
    }
    if wants(ServiceInformationKnown::IncludeRegisterResponse)
        && let Some(r) = response
    {
        parts.push(Message::Response(r.clone()).to_bytes());
    }
    match parts.len() {
        0 => {}
        1 => request.set_body(Some("message/sip"), parts.remove(0)),
        _ => {
            let boundary = format!("corus{}", corus_cscf::new_tag());
            let mut b = Vec::new();
            for p in parts {
                b.extend_from_slice(format!("--{boundary}\r\nContent-Type: message/sip\r\n\r\n").as_bytes());
                b.extend_from_slice(&p);
                b.extend_from_slice(b"\r\n");
            }
            b.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
            request.set_body(Some(&format!("multipart/mixed;boundary={boundary}")), b);
        }
    }
}

/// Sends a third-party REGISTER; whether it succeeded. A timeout, 408,
/// 5xx and 6xx fail it (§5.4.1.7).
async fn send(scscf: &Scscf, request: Request) -> bool {
    let Uri::Sip(uri) = &request.uri else {
        return false;
    };
    let peer = match scscf.proxy.locator().locate(uri).await {
        Ok(p) if !p.is_empty() => p[0].clone(),
        _ => return false,
    };
    let mut handle = scscf.proxy.endpoint().send_request(request, peer);
    loop {
        match handle.next().await {
            Some(ClientEvent::Response(r)) if r.status < 200 => continue,
            Some(ClientEvent::Response(r)) => return !(r.status == 408 || r.status >= 500),
            Some(ClientEvent::Timeout | ClientEvent::TransportError) | None => return false,
        }
    }
}

/// The network deregisters the user (§5.4.1.5): an AS that had to hear
/// of the registration did not.
async fn deregister(scscf: &Scscf, impi: &str) {
    let Some(gone) = scscf.registrar.remove(impi) else {
        return;
    };
    tracing::info!(%impi, "deregistered: an AS refused the registration");
    scscf.notifier.ended(scscf, &gone, regevent::Ended::Deactivated);
    let body = json!({
        "imsRegistrationType": "ADMINISTRATIVE_DEREGISTRATION",
        "cscfServerName": scscf.config.name,
    });
    if let Err(e) = scscf.hss.registration(&format!("impi-{impi}"), body).await {
        tracing::warn!(%impi, error = %e, "deregistration not recorded at the HSS");
    }
    register(scscf, &gone, RegisterType::De, None, None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens() {
        let r = NameAddr::parse("<sip:scscf.ims;lr;odi=abc>").unwrap();
        assert_eq!(token(&r).as_deref(), Some("abc"));
        assert_eq!(token(&NameAddr::parse("<sip:scscf.ims;lr;orig>").unwrap()), None);
    }
}
