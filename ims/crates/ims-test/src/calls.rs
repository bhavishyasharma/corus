//! Calls between test UEs (RFC 3261 §13): an INVITE with one AMR-WB audio
//! stream, so a P-CSCF with N5 asks the PCF for its QoS (TS 29.514), the
//! ACK, and the BYE. An INVITE without an offer (a conference focus's) is
//! answered with a G.711 offer, whose answer comes in the ACK, and real
//! audio ([`crate::audio`]). Each step is reported through `say`.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use corus_sip::{ClientEvent, Dialog, Inbound, Message, Method, Request, Response};
use tokio::time::timeout;

use crate::Ue;
use crate::audio::{self, Tones};
use corus_media::session::Received;
use corus_media::tone::Tone;

/// The calls this process made.
static CALLS: AtomicU32 = AtomicU32::new(0);

/// One AMR-WB audio stream at the UE's address.
pub fn sdp(ue: &Ue) -> String {
    sdp_at(&ue.endpoint)
}

/// One AMR-WB audio stream at an endpoint's address.
pub fn sdp_at(endpoint: &corus_sip::Endpoint) -> String {
    let ip = endpoint.local_addr(corus_sip::Transport::Udp).map(|a| a.ip());
    let ip = ip.map(|i| i.to_string()).unwrap_or_default();
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio 4000 RTP/AVP 96\r\nb=AS:41\r\na=rtpmap:96 AMR-WB/16000\r\n"
    )
}

/// Answers one call (180, then 200 with SDP) and waits for the caller's
/// BYE.
pub async fn answer(ue: &mut Ue, wait: Duration, say: &(dyn Fn(&str) + Sync)) -> Result<(), String> {
    answer_with(ue, wait, None, say).await
}

/// [`answer`]; to an INVITE without an offer, with G.711 audio, saying
/// and checking `tones` if given.
pub async fn answer_with(
    ue: &mut Ue,
    wait: Duration,
    tones: Option<Tones>,
    say: &(dyn Fn(&str) + Sync),
) -> Result<(), String> {
    let invite = next_request(ue, wait, "an INVITE").await?;
    if invite.request().method != Method::Invite {
        return Err(format!("expected an INVITE, got {}", invite.request().method));
    }
    let got = invite.request().clone();
    say(&format!(
        "ringing: {}",
        got.from().map(|f| f.to_string()).unwrap_or_default()
    ));
    let ringing = response(&got, 180, "Ringing", &ue.contact(), None);
    invite.respond(ringing);
    if got.body.is_empty() {
        return answer_offering(ue, invite, &got, wait, tones, say).await;
    }
    invite.respond(response(&got, 200, "OK", &ue.contact(), Some(sdp(ue))));
    say("answered");
    // The ACK, then the caller's BYE.
    loop {
        match timeout(wait, ue.inbound.recv()).await {
            Ok(Some(Inbound::Ack(..))) => say("call established"),
            Ok(Some(Inbound::Request(bye))) if bye.request().method == Method::Bye => {
                bye.respond(bye.request().response(200, "OK"));
                say("call ended by the caller");
                return Ok(());
            }
            Ok(Some(Inbound::Request(other))) => {
                let method = other.request().method.clone();
                other.respond(other.request().response(200, "OK"));
                say(&format!("{method} answered"));
            }
            Ok(Some(_)) => {}
            Ok(None) => return Err("the endpoint closed".into()),
            Err(_) => return Err("no BYE in time".into()),
        }
    }
}

/// Answers an INVITE without an offer with a G.711 one, takes the answer
/// in the ACK, then says `tones.say` and listens until the BYE.
async fn answer_offering(
    ue: &mut Ue,
    invite: corus_sip::ServerHandle,
    got: &Request,
    wait: Duration,
    tones: Option<Tones>,
    say: &(dyn Fn(&str) + Sync),
) -> Result<(), String> {
    let socket = audio::socket(ue).await?;
    let offer = audio::offer(&socket)?;
    invite.respond(response(got, 200, "OK", &ue.contact(), Some(offer)));
    say("answered with an offer");
    let ack = loop {
        match timeout(wait, ue.inbound.recv()).await {
            Ok(Some(Inbound::Ack(ack, _))) => break ack,
            Ok(Some(_)) => {}
            Ok(None) => return Err("the endpoint closed".into()),
            Err(_) => return Err("no ACK in time".into()),
        }
    };
    let (mut sender, mut receiver) = audio::media(&socket, &ack.body)?;
    say("call established");
    let speaking = tones.map(|t| {
        tokio::spawn(async move {
            let _ = sender.play(&Tone::new(t.say, 0.2).frame(8000 * 120)).await;
        })
    });
    let mut heard = Vec::new();
    let result = loop {
        tokio::select! {
            r = receiver.recv() => if let Ok(Received::Audio(p)) = r {
                heard.extend(receiver.decode(&p));
            },
            item = timeout(wait * 6, ue.inbound.recv()) => match item {
                Ok(Some(Inbound::Request(bye))) if bye.request().method == Method::Bye => {
                    bye.respond(bye.request().response(200, "OK"));
                    say("call ended by the caller");
                    break Ok(());
                }
                Ok(Some(Inbound::Request(other))) => {
                    let method = other.request().method.clone();
                    other.respond(other.request().response(200, "OK"));
                    say(&format!("{method} answered"));
                }
                Ok(Some(_)) => {}
                Ok(None) => break Err("the endpoint closed".to_string()),
                Err(_) => break Err("no BYE in time".to_string()),
            },
        }
    };
    if let Some(s) = speaking {
        s.abort();
    }
    result?;
    match tones {
        Some(t) => audio::check(&heard, t.hear, say),
        None => Ok(()),
    }
}

/// Calls `to` through the P-CSCF at `pcscf`, holds the call for `hold`,
/// and hangs up.
pub async fn call(
    ue: &mut Ue,
    to: &str,
    hold: Duration,
    pcscf: SocketAddr,
    wait: Duration,
    say: &(dyn Fn(&str) + Sync),
) -> Result<(), String> {
    let text = format!(
        "INVITE {to} SIP/2.0\r\nMax-Forwards: 70\r\nRoute: <sip:{pcscf};lr>\r\n\
         From: <{from}>;tag=lab-{tag}\r\nTo: <{to}>\r\nCall-ID: lab-call-{tag}\r\nCSeq: 1 INVITE\r\n\
         Contact: {contact}\r\nContent-Length: 0\r\n\r\n",
        from = ue.subscriber.impu(),
        // A new dialog for each call this process makes.
        tag = format!("{}-{}", std::process::id(), CALLS.fetch_add(1, Ordering::Relaxed)),
        contact = ue.contact(),
    );
    let mut invite = parse(&text)?;
    invite.set_body(Some("application/sdp"), sdp(ue).into_bytes());
    let mut handle = ue.endpoint.send_request(invite, ue.next_hop());
    let ok = loop {
        match timeout(wait, handle.next()).await {
            Ok(Some(ClientEvent::Response(r))) if r.status >= 200 => break r,
            Ok(Some(ClientEvent::Response(r))) => say(&format!("{} {}", r.status, r.reason)),
            Ok(other) => return Err(format!("no answer to the INVITE: {other:?}")),
            Err(_) => return Err("no answer to the INVITE in time".into()),
        }
    };
    if ok.status != 200 {
        return Err(format!("the call was answered {}", ok.status));
    }
    say("call answered");
    let mut dialog = Dialog::as_uac(handle.request(), &ok).map_err(|e| e.to_string())?;
    let mut ack = dialog.request(Method::Ack);
    let peer = ue.next_hop();
    ack.headers.push_front("Via", ue.endpoint.via_to(&peer));
    ue.endpoint
        .send(&Message::Request(ack), &peer)
        .await
        .map_err(|e| e.to_string())?;
    say("call established");
    tokio::time::sleep(hold).await;

    let bye = dialog.request(Method::Bye);
    let mut handle = ue.endpoint.send_request(bye, ue.next_hop());
    loop {
        match timeout(wait, handle.next()).await {
            Ok(Some(ClientEvent::Response(r))) if r.status >= 200 => {
                if r.status != 200 {
                    return Err(format!("the BYE was answered {}", r.status));
                }
                say("call ended");
                return Ok(());
            }
            Ok(Some(ClientEvent::Response(_))) => {}
            Ok(other) => return Err(format!("no answer to the BYE: {other:?}")),
            Err(_) => return Err("no answer to the BYE in time".into()),
        }
    }
}

async fn next_request(ue: &mut Ue, wait: Duration, what: &str) -> Result<corus_sip::ServerHandle, String> {
    loop {
        match timeout(wait, ue.inbound.recv()).await {
            Ok(Some(Inbound::Request(r))) => return Ok(r),
            Ok(Some(_)) => {}
            Ok(None) => return Err("the endpoint closed".into()),
            Err(_) => return Err(format!("no {what} in time")),
        }
    }
}

/// A response to `request` from the UA at `contact`, with the request's
/// Record-Route.
pub(crate) fn response(request: &Request, status: u16, reason: &str, contact: &str, body: Option<String>) -> Response {
    let mut r = request.response(status, reason);
    let mut to = request.to().expect("To");
    to.params.set("tag", Some("lab-callee"));
    r.headers.set("To", to.to_string());
    r.headers.push("Contact", contact);
    for v in request.headers.get_all("Record-Route") {
        r.headers.push("Record-Route", v);
    }
    if let Some(body) = body {
        r.set_body(Some("application/sdp"), body.into_bytes());
    }
    r
}

pub(crate) fn parse(text: &str) -> Result<Request, String> {
    match Message::parse_datagram(text.as_bytes()).map_err(|e| e.to_string())? {
        Message::Request(r) => Ok(r),
        Message::Response(_) => Err("not a request".into()),
    }
}
