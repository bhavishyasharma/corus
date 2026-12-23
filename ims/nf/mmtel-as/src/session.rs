//! The services on a session, by the served user's settings
//! ([`crate::simservs`]):
//!
//! - **Originating:** outgoing barring (TS 24.611): 603, after the
//!   barred announcement if there is one ([`barred`]); then OIR (TS
//!   24.607): `Privacy: id` when the user restricts its identity by
//!   default and the request asks nothing itself.
//! - **Originating after a diversion** (`orig-cdiv`): the diverting
//!   user's outgoing barring.
//! - **Terminating:** incoming barring: 603; OIP: without it the user is
//!   not shown P-Asserted-Identity; then CDIV (TS 24.604). Unconditional
//!   and not-registered rules divert at once. Busy, no-answer and
//!   not-reachable rules divert when the user's answer says so: busy is
//!   486 or 600, no answer is ringing past the no-reply timer (the call
//!   is cancelled), not reachable is 480, 503, or no answer at all.
//!
//! A diversion changes the Request-URI to the target and records it in
//! History-Info (RFC 7044) with the RFC 4458 cause; the S-CSCF then
//! serves the call as originating for the diverting user. A call diverted
//! [`crate::config::ServicesConfig::max_diversions`] times is not
//! diverted again. CW (TS 24.615) is left to the UE.

use std::time::Duration;

use corus_cscf::{ForwardOptions, Target, public_identity, reply};
use corus_sip::ims::P_ASSERTED_IDENTITY;
use corus_sip::{Method, Request, Response, ServerHandle, Uri};

use crate::simservs::{self, Condition, Facts, Settings};
use crate::{MmtelAs, Served, SessionCase};

/// RFC 4458 causes.
const CFU: u16 = 302;
const CFB: u16 = 486;
const CFNR: u16 = 408;
const CFNRC: u16 = 503;
const CFNL: u16 = 404;

fn creates_dialog(request: &Request) -> bool {
    matches!(request.method, Method::Invite | Method::Subscribe | Method::Refer)
}

fn options(mmtel: &MmtelAs, request: &Request) -> ForwardOptions {
    ForwardOptions {
        record_route: creates_dialog(request).then(|| mmtel.proxy.record_route()),
        ..Default::default()
    }
}

async fn settings(mmtel: &MmtelAs, impu: &str) -> Settings {
    match mmtel.settings(impu).await {
        Some(data) => Settings::parse(&data.document),
        None => Settings {
            oip: true,
            ..Default::default()
        },
    }
}

/// Serves a request for a user and sends it on.
pub async fn serve(mmtel: &MmtelAs, server: ServerHandle, mut request: Request, served: Served) {
    let settings = settings(mmtel, &served.impu).await;
    match served.case {
        SessionCase::Originating | SessionCase::OriginatingCdiv => {
            if let Some(ocb) = &settings.ocb {
                let target = public_identity(&request.uri);
                let facts = Facts {
                    other: Some(&target),
                    international: international(&request.uri, mmtel.config.services.home_country_code.as_deref()),
                    media: media(&request),
                    ..Default::default()
                };
                if simservs::barred(ocb, &facts) {
                    tracing::info!(served = served.impu, to = %request.uri, "outgoing communication barred");
                    barred(mmtel, server, request).await;
                    return;
                }
            }
            if served.case == SessionCase::Originating
                && settings.oir == Some(true)
                && !request.headers.contains("Privacy")
            {
                request.headers.set("Privacy", "id");
            }
            let options = options(mmtel, &request);
            mmtel
                .proxy
                .forward(server, request, vec![Target::as_is()], &options)
                .await;
        }
        SessionCase::Terminating => terminating(mmtel, server, request, &served, &settings).await,
    }
}

async fn terminating(
    mmtel: &MmtelAs,
    server: ServerHandle,
    mut request: Request,
    served: &Served,
    settings: &Settings,
) {
    let (caller, anonymous) = caller(&request);
    let mut facts = Facts {
        other: caller.as_deref(),
        anonymous,
        not_registered: !served.registered,
        media: media(&request),
        ..Default::default()
    };
    if let Some(icb) = &settings.icb
        && simservs::barred(icb, &facts)
    {
        tracing::info!(served = served.impu, caller = ?caller, "incoming communication barred");
        barred(mmtel, server, request).await;
        return;
    }
    if !settings.oip {
        request.headers.remove_all(P_ASSERTED_IDENTITY);
    }
    let services = &mmtel.config.services;
    let mut options = options(mmtel, &request);
    let Some(cdiv) = &settings.cdiv else {
        mmtel
            .proxy
            .forward(server, request, vec![Target::as_is()], &options)
            .await;
        return;
    };
    let may_divert = diversions(&request) < services.max_diversions;
    // At once: unconditional, or not registered.
    if may_divert && let Some(target) = simservs::diversion(cdiv, &facts) {
        let cause = if facts.not_registered { CFNL } else { CFU };
        if divert(&mut request, target, cause) {
            tracing::info!(served = served.impu, %target, cause, "diverted");
            let options = self::options(mmtel, &request);
            mmtel
                .proxy
                .forward(server, request, vec![Target::as_is()], &options)
                .await;
            return;
        }
    }
    let conditional = |c: &Condition| matches!(c, Condition::Busy | Condition::NoAnswer | Condition::NotReachable);
    let has = |want: &Condition| cdiv.rules.iter().any(|r| r.conditions.contains(want));
    if !may_divert
        || request.method != Method::Invite
        || !cdiv.rules.iter().any(|r| r.conditions.iter().any(conditional))
    {
        mmtel
            .proxy
            .forward(server, request, vec![Target::as_is()], &options)
            .await;
        return;
    }
    if has(&Condition::NoAnswer) {
        let seconds = cdiv.no_reply_timer.unwrap_or(services.no_reply_timer);
        options.ring_timeout = Some(Duration::from_secs(seconds.into()));
    }
    let returned = match mmtel
        .proxy
        .forward_or_return(server, request.clone(), vec![Target::as_is()], &options, divertible)
        .await
    {
        Ok(_) => return,
        Err(returned) => returned,
    };
    let status = returned.response.status;
    facts.busy = matches!(status, 486 | 600);
    facts.no_answer = status == 408 && returned.answered;
    facts.not_reachable = matches!(status, 480 | 503) || (status == 408 && !returned.answered);
    let cause = if facts.busy {
        CFB
    } else if facts.no_answer {
        CFNR
    } else {
        CFNRC
    };
    match simservs::diversion(cdiv, &facts) {
        Some(target) if divert(&mut request, target, cause) => {
            tracing::info!(served = served.impu, %target, cause, "diverted");
            let options = self::options(mmtel, &request);
            mmtel
                .proxy
                .forward(returned.server, request, vec![Target::as_is()], &options)
                .await;
        }
        _ => returned.server.respond(returned.response),
    }
}

/// Refuses a barred request. An INVITE goes to the barred announcement,
/// if the AS has one: straight to the MRF (Mr', TS 23.218), which plays
/// it as early media and refuses the call, its 603 coming back through
/// the AS. Anything else, or with no announcement, is refused with 603.
async fn barred(mmtel: &MmtelAs, server: ServerHandle, mut request: Request) {
    if request.method == Method::Invite
        && let Some(announcement) = &mmtel.config.services.barred_announcement
        && let Ok(uri) = Uri::parse(announcement)
    {
        request.uri = uri;
        request.headers.remove_all("Route");
        mmtel
            .proxy
            .forward(server, request, vec![Target::as_is()], &ForwardOptions::default())
            .await;
        return;
    }
    server.respond(reply(&request, 603, "Decline"));
}

/// The answers a call may be diverted on.
fn divertible(response: &Response, _answered: bool) -> bool {
    matches!(response.status, 408 | 480 | 486 | 503 | 600)
}

/// The caller's identity, and whether it is anonymous (RFC 3323
/// `Privacy`, or an anonymous From without P-Asserted-Identity).
fn caller(request: &Request) -> (Option<String>, bool) {
    let asserted = request
        .name_addrs(P_ASSERTED_IDENTITY)
        .ok()
        .and_then(|l| l.into_iter().next())
        .map(|n| public_identity(&n.uri));
    let private = request.headers.list("Privacy").any(|p| {
        let p = p.trim();
        ["id", "header", "user"].iter().any(|x| p.eq_ignore_ascii_case(x))
    });
    let anonymous_from = request.from().ok().is_some_and(|f| match &f.uri {
        Uri::Sip(u) => {
            u.user.as_deref().is_some_and(|x| x.eq_ignore_ascii_case("anonymous"))
                || u.host.to_string().eq_ignore_ascii_case("anonymous.invalid")
        }
        _ => false,
    });
    let anonymous = private || (asserted.is_none() && anonymous_from);
    (asserted, anonymous)
}

/// Whether a target is a number of another country than `home`: a global
/// tel URI, or a SIP URI with `user=phone`, whose country code differs.
fn international(target: &Uri, home: Option<&str>) -> bool {
    let Some(home) = home else {
        return false;
    };
    let number = match target {
        Uri::Tel(_) => target.to_string().strip_prefix("tel:").map(str::to_owned),
        Uri::Sip(u) if u.params.value("user").is_some_and(|v| v.eq_ignore_ascii_case("phone")) => u.user.clone(),
        _ => None,
    };
    number.is_some_and(|n| {
        let n = n.split(';').next().unwrap_or_default();
        n.starts_with('+') && !n[1..].starts_with(home)
    })
}

/// The media types the SDP offers.
fn media(request: &Request) -> Vec<String> {
    let sdp = request
        .headers
        .get("Content-Type")
        .is_some_and(|t| t.trim().to_ascii_lowercase().starts_with("application/sdp"));
    if !sdp {
        return Vec::new();
    }
    String::from_utf8_lossy(&request.body)
        .lines()
        .filter_map(|l| l.strip_prefix("m="))
        .filter_map(|m| m.split_whitespace().next())
        .map(str::to_ascii_lowercase)
        .collect()
}

/// How many times the request has been diverted: History-Info entries
/// with a cause.
fn diversions(request: &Request) -> usize {
    request
        .headers
        .get_all("History-Info")
        .map(|v| v.matches("cause=").count())
        .sum()
}

/// Retargets the request (RFC 7044 §9.1): History-Info gets the old
/// target, if no entry is there, and the new one with the cause.
fn divert(request: &mut Request, target: &str, cause: u16) -> bool {
    let Ok(uri) = Uri::parse(target) else {
        tracing::warn!(%target, "a diversion target that is not a URI");
        return false;
    };
    let entries: Vec<String> = request
        .headers
        .get_all("History-Info")
        .flat_map(|v| v.split(','))
        .map(str::to_owned)
        .collect();
    let parent = match entries.last() {
        None => {
            request
                .headers
                .push("History-Info", format!("<{}>;index=1", request.uri));
            "1".to_owned()
        }
        Some(last) => last
            .split(';')
            .find_map(|p| p.trim().strip_prefix("index="))
            .unwrap_or("1")
            .to_owned(),
    };
    request.headers.push(
        "History-Info",
        format!("<{target};cause={cause}>;index={parent}.1;mp={parent}"),
    );
    request.uri = uri;
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use corus_sip::Message;

    fn invite(extra: &str) -> Request {
        let text = format!(
            "INVITE sip:bob@ims SIP/2.0\r\n\
             Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKa\r\n\
             From: <sip:alice@ims>;tag=1\r\n\
             To: <sip:bob@ims>\r\n\
             Call-ID: c\r\n\
             CSeq: 1 INVITE\r\n\
             {extra}Content-Length: 0\r\n\r\n"
        );
        match Message::parse_datagram(text.as_bytes()).unwrap() {
            Message::Request(r) => r,
            _ => unreachable!(),
        }
    }

    #[test]
    fn callers() {
        let r = invite("P-Asserted-Identity: <sip:alice@ims>\r\n");
        assert_eq!(caller(&r), (Some("sip:alice@ims".into()), false));
        let r = invite("P-Asserted-Identity: <sip:alice@ims>\r\nPrivacy: id\r\n");
        assert!(caller(&r).1);
    }

    #[test]
    fn international_numbers() {
        let tel = Uri::parse("tel:+442071234567").unwrap();
        assert!(international(&tel, Some("1")));
        assert!(!international(&tel, Some("44")));
        assert!(!international(&tel, None));
        let sip = Uri::parse("sip:+15551234567@ims;user=phone").unwrap();
        assert!(!international(&sip, Some("1")));
    }

    #[test]
    fn diverting_records_history() {
        let mut r = invite("");
        assert!(divert(&mut r, "tel:+15550000003", CFB));
        assert_eq!(r.uri.to_string(), "tel:+15550000003");
        let hi: Vec<&str> = r.headers.get_all("History-Info").collect();
        assert_eq!(
            hi,
            ["<sip:bob@ims>;index=1", "<tel:+15550000003;cause=486>;index=1.1;mp=1"]
        );
        assert_eq!(diversions(&r), 1);
        assert!(divert(&mut r, "sip:carol@ims", CFU));
        assert!(
            r.headers
                .get_all("History-Info")
                .last()
                .unwrap()
                .contains("index=1.1.1;mp=1.1")
        );
        assert_eq!(diversions(&r), 2);
    }
}
