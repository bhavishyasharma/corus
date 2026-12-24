//! Calls with G.711 audio (RFC 3551), as the MRF takes: a barred call's
//! announcement heard as early media before its refusal, and a
//! conference where the participants hear each other. Each UE says a
//! tone and checks the tone it hears (Goertzel, [`corus_media::tone`]).
//! Each step is reported through `say`. A conference may ask for SRTP
//! with the P-CSCF's IMS-AGW (e2ae, TS 33.328).

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use corus_media::negotiate;
use corus_media::sdes::{self, Crypto};
use corus_media::session::{Received, RtpReceiver, RtpSender, RtpSocket};
use corus_media::srtp::{MasterKey, Suite};
use corus_media::tone::{Tone, share};
use corus_sip::sdp::{Attribute, Bandwidth, SessionDescription};
use corus_sip::{ClientEvent, Dialog, Inbound, Message, Method, Request, Response};
use tokio::time::{Instant, timeout};

use crate::Ue;
use crate::calls::parse;

/// The share of the signal a tone heard must have, of what is heard.
const HEARD: f32 = 0.2;
/// The level of the tones UEs say.
const LEVEL: f32 = 0.2;

/// What a UE says and expects to hear, in Hz.
#[derive(Debug, Clone, Copy)]
pub struct Tones {
    pub say: f32,
    pub hear: f32,
}

/// An RTP socket at the UE's address.
pub async fn socket(ue: &Ue) -> Result<RtpSocket, String> {
    let ip: IpAddr = ue
        .endpoint
        .local_addr(corus_sip::Transport::Udp)
        .ok_or("no UDP address")?
        .ip();
    RtpSocket::bind(SocketAddr::new(ip, 0), None)
        .await
        .map_err(|e| e.to_string())
}

/// A G.711 offer from `socket`, with its bandwidth (`b=AS`, which the
/// P-CSCF gives the PCF).
pub fn offer(socket: &RtpSocket) -> Result<String, String> {
    secured_offer(socket, None)
}

/// [`offer`], and with `key`, SRTP: `RTP/SAVP` with the key in
/// `a=crypto` (SDES, RFC 4568), asking the IMS-AGW for it
/// (`a=3ge2ae:requested`, TS 33.328).
pub fn secured_offer(socket: &RtpSocket, key: Option<&MasterKey>) -> Result<String, String> {
    let addr = socket.local_addr().map_err(|e| e.to_string())?;
    let mut media = negotiate::offer(addr.port());
    media.bandwidths.push(Bandwidth {
        kind: "AS".into(),
        value: 80,
    });
    let mut sd = SessionDescription::new("-", "1", addr.ip());
    if let Some(key) = key {
        media.proto = "RTP/SAVP".into();
        media.attributes.push(Crypto { tag: 1, key: *key }.attribute());
        sd.attributes.push(Attribute::value("3ge2ae", "requested"));
    }
    sd.media.push(media);
    Ok(sd.to_string())
}

/// The audio an answer to [`offer`] agreed.
pub fn media(socket: &RtpSocket, answer: &[u8]) -> Result<(RtpSender, RtpReceiver), String> {
    secured_media(socket, answer, None)
}

/// The audio an answer to [`secured_offer`] agreed: with `ours`, SRTP
/// with the key the answer gives, which the IMS-AGW applied.
pub fn secured_media(
    socket: &RtpSocket,
    answer: &[u8],
    ours: Option<&MasterKey>,
) -> Result<(RtpSender, RtpReceiver), String> {
    let text = std::str::from_utf8(answer).map_err(|_| "an SDP answer that is not text")?;
    let answer = SessionDescription::parse(text).map_err(|e| format!("the SDP answer: {e}"))?;
    let first = answer.media.first().ok_or("an SDP answer without media")?;
    // The codecs as of RTP/AVP: SRTP is this side's, below.
    let mut plain = first.clone();
    if ours.is_some() {
        plain.proto = plain.proto.replace("RTP/SAVP", "RTP/AVP");
    }
    let negotiated = negotiate::accept(&plain).ok_or("an SDP answer without G.711")?;
    let (remote, remote_rtcp) = negotiate::remote(&answer, 0).ok_or("an SDP answer without an address")?;
    let (mut sender, mut receiver) = socket.split(negotiated, remote, remote_rtcp);
    if let Some(ours) = ours {
        if !first.proto.starts_with("RTP/SAVP") {
            return Err(format!("SRTP asked, {} answered", first.proto));
        }
        if !first
            .attributes
            .iter()
            .any(|a| a.name == "3ge2ae" && a.value.as_deref() == Some("applied"))
        {
            return Err("SRTP asked, the answer has no a=3ge2ae:applied".into());
        }
        let theirs = sdes::offered(first).ok_or("SRTP asked, the answer has no key")?;
        if theirs.tag != 1 {
            return Err(format!("the answer's key has tag {}, not the offer's 1", theirs.tag));
        }
        sender.secure(ours);
        receiver.secure(&theirs.key);
    }
    Ok((sender, receiver))
}

/// A key for SRTP with the IMS-AGW.
pub fn srtp_key() -> MasterKey {
    MasterKey::random(Suite::AesCm128HmacSha1_80)
}

/// An answer to an offer of [`offer`]'s (the UE's answer in an ACK).
pub fn answer_to(socket: &RtpSocket, offer: &[u8]) -> Result<(String, RtpSender, RtpReceiver), String> {
    let text = std::str::from_utf8(offer).map_err(|_| "an SDP offer that is not text")?;
    let offer = SessionDescription::parse(text).map_err(|e| format!("the SDP offer: {e}"))?;
    let addr = socket.local_addr().map_err(|e| e.to_string())?;
    let (negotiated, media) = negotiate::answer(&offer, 0, addr.port()).ok_or("an SDP offer without G.711")?;
    let (remote, remote_rtcp) = negotiate::remote(&offer, 0).ok_or("an SDP offer without an address")?;
    let mut sd = SessionDescription::new("-", "1", addr.ip());
    sd.media.push(media);
    let (sender, receiver) = socket.split(negotiated, remote, remote_rtcp);
    Ok((sd.to_string(), sender, receiver))
}

/// What is heard for `long`.
pub async fn listen(receiver: &mut RtpReceiver, long: Duration) -> Vec<i16> {
    let mut heard = Vec::new();
    let _ = timeout(long, async {
        while let Ok(r) = receiver.recv().await {
            if let Received::Audio(p) = r {
                heard.extend(receiver.decode(&p));
            }
        }
    })
    .await;
    heard
}

/// Whether `heard` (past its first half second) has `freq` in it; reports
/// how much.
pub fn check(heard: &[i16], freq: f32, say: &(dyn Fn(&str) + Sync)) -> Result<(), String> {
    let settled = heard.get(4000..).unwrap_or_default();
    if settled.len() < 4000 {
        return Err(format!("heard {} ms of audio", heard.len() / 8));
    }
    let s = share(settled, freq);
    say(&format!(
        "heard {} ms of audio, {s:.2} of it at {freq} Hz",
        heard.len() / 8
    ));
    if s < HEARD {
        return Err(format!("{freq} Hz is {s:.2} of what was heard"));
    }
    Ok(())
}

/// An INVITE to `to` through the P-CSCF at `pcscf`, with an SDP offer.
fn invite(ue: &Ue, to: &str, pcscf: SocketAddr, sdp: String) -> Result<Request, String> {
    let tag = format!("{}-{}", std::process::id(), crate::rand_hex());
    let text = format!(
        "INVITE {to} SIP/2.0\r\nMax-Forwards: 70\r\nRoute: <sip:{pcscf};lr>\r\n\
         From: <{from}>;tag=lab-{tag}\r\nTo: <{to}>\r\nCall-ID: lab-media-{tag}\r\nCSeq: 1 INVITE\r\n\
         Contact: {contact}\r\nContent-Length: 0\r\n\r\n",
        from = ue.subscriber.impu(),
        contact = ue.contact(),
    );
    let mut r = parse(&text)?;
    r.set_body(Some("application/sdp"), sdp.into_bytes());
    Ok(r)
}

/// Calls `to`, which is barred: hears the announcement as early media
/// (183) and is refused with 603, never answered.
pub async fn barred(
    ue: &mut Ue,
    to: &str,
    hear: f32,
    pcscf: SocketAddr,
    wait: Duration,
    say: &(dyn Fn(&str) + Sync),
) -> Result<(), String> {
    let socket = socket(ue).await?;
    let request = invite(ue, to, pcscf, offer(&socket)?)?;
    let mut handle = ue.endpoint.send_request(request, ue.next_hop());
    let deadline = Instant::now() + wait;
    let mut receiver: Option<(RtpSender, RtpReceiver)> = None;
    let mut heard = Vec::new();
    let last = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let event = match &mut receiver {
            None => timeout(left, handle.next()).await.map(Some),
            Some((_, rx)) => {
                tokio::select! {
                    e = timeout(left, handle.next()) => e.map(Some),
                    r = rx.recv() => {
                        if let Ok(Received::Audio(p)) = r {
                            heard.extend(rx.decode(&p));
                        }
                        Ok(None)
                    }
                }
            }
        };
        match event {
            Ok(None) => {}
            Ok(Some(Some(ClientEvent::Response(r)))) if r.status >= 200 => break r,
            Ok(Some(Some(ClientEvent::Response(r)))) => {
                say(&format!("{} {}", r.status, r.reason));
                if r.status == 183 && !r.body.is_empty() && receiver.is_none() {
                    receiver = Some(media(&socket, &r.body)?);
                    say("early media");
                }
            }
            Ok(Some(other)) => return Err(format!("no answer to the INVITE: {other:?}")),
            Err(_) => return Err("no answer to the INVITE in time".into()),
        }
    };
    if last.status != 603 {
        return Err(format!("the barred call was answered {} {}", last.status, last.reason));
    }
    say(&format!("refused {} {}", last.status, last.reason));
    check(&heard, hear, say)
}

/// A conference a UE creates.
#[derive(Debug, Clone)]
pub struct Conference {
    /// The conference factory URI.
    pub factory: String,
    /// Whom it brings in, with REFERs.
    pub invite: Vec<String>,
    pub tones: Tones,
    /// How long it stays once they are in.
    pub hold: Duration,
    /// SRTP with the IMS-AGW (e2ae).
    pub srtp: bool,
}

/// Creates a conference at the factory URI, brings each one in with a
/// REFER, says and hears its tones for a while, and leaves.
pub async fn conference(
    ue: &mut Ue,
    conference: &Conference,
    pcscf: SocketAddr,
    wait: Duration,
    say: &(dyn Fn(&str) + Sync),
) -> Result<(), String> {
    let Conference {
        factory,
        invite: invite_whom,
        tones,
        hold,
        srtp,
    } = conference;
    let (tones, hold) = (*tones, *hold);
    let key = srtp.then(srtp_key);
    let socket = socket(ue).await?;
    let request = invite(ue, factory, pcscf, secured_offer(&socket, key.as_ref())?)?;
    let mut handle = ue.endpoint.send_request(request, ue.next_hop());
    let ok = final_response(&mut handle, wait, "the INVITE").await?;
    if ok.status != 200 {
        return Err(format!("the conference factory answered {} {}", ok.status, ok.reason));
    }
    let focus = match ok.contacts() {
        Ok(Some(corus_sip::Contacts::List(c))) if c.first().is_some_and(|c| c.params.has("isfocus")) => {
            c[0].uri.to_string()
        }
        _ => return Err("the 200 names no focus (Contact with isfocus)".into()),
    };
    say(&format!("conference created: {focus}"));
    let mut dialog = Dialog::as_uac(handle.request(), &ok).map_err(|e| e.to_string())?;
    let mut ack = dialog.request(Method::Ack);
    let peer = ue.next_hop();
    ack.headers.push_front("Via", ue.endpoint.via_to(&peer));
    ue.endpoint
        .send(&Message::Request(ack), &peer)
        .await
        .map_err(|e| e.to_string())?;
    let (mut sender, mut receiver) = secured_media(&socket, &ok.body, key.as_ref())?;
    if key.is_some() {
        say("SRTP with the IMS-AGW (e2ae applied)");
    }

    for whom in invite_whom {
        refer(ue, &mut dialog, &format!("<{whom}>"), wait).await?;
        say(&format!("{whom} joined"));
    }
    let tone = Tone::new(tones.say, LEVEL).frame((hold.as_millis() as usize) * 8);
    let (played, heard) = tokio::join!(sender.play(&tone), listen(&mut receiver, hold));
    played.map_err(|e| e.to_string())?;
    check(&heard, tones.hear, say)?;
    // Takes them out (RFC 4579 §5.11), then leaves: the conference ends.
    for whom in invite_whom {
        refer(ue, &mut dialog, &format!("<{whom};method=BYE>"), wait).await?;
        say(&format!("{whom} taken out"));
    }

    let bye = dialog.request(Method::Bye);
    let mut h = ue.endpoint.send_request(bye, ue.next_hop());
    let done = final_response(&mut h, wait, "the BYE").await?;
    if done.status != 200 {
        return Err(format!("the BYE was answered {}", done.status));
    }
    say("left the conference");
    Ok(())
}

/// Sends a REFER in the conference call and waits for its outcome, the
/// final NOTIFY of its subscription.
async fn refer(ue: &mut Ue, dialog: &mut Dialog, refer_to: &str, wait: Duration) -> Result<(), String> {
    let mut refer = dialog.request(Method::Refer);
    refer.headers.push("Refer-To", refer_to);
    refer.headers.push("Contact", ue.contact());
    let mut h = ue.endpoint.send_request(refer, ue.next_hop());
    let accepted = final_response(&mut h, wait, "the REFER").await?;
    if accepted.status != 202 {
        return Err(format!("the REFER to {refer_to} was answered {}", accepted.status));
    }
    loop {
        let n = timeout(wait, ue.inbound.recv())
            .await
            .map_err(|_| format!("no word on the REFER to {refer_to} in time"))?;
        let Some(Inbound::Request(server)) = n else {
            continue;
        };
        let r = server.request().clone();
        server.respond(r.response(200, "OK"));
        if r.method != Method::Notify {
            continue;
        }
        let frag = String::from_utf8_lossy(&r.body)
            .lines()
            .next()
            .unwrap_or_default()
            .to_owned();
        if r.headers
            .get("Subscription-State")
            .is_some_and(|s| s.starts_with("terminated"))
        {
            return if frag.starts_with("SIP/2.0 2") {
                Ok(())
            } else {
                Err(format!("the REFER to {refer_to}: {frag}"))
            };
        }
    }
}

async fn final_response(handle: &mut corus_sip::ClientHandle, wait: Duration, what: &str) -> Result<Response, String> {
    loop {
        match timeout(wait, handle.next()).await {
            Ok(Some(ClientEvent::Response(r))) if r.status >= 200 => return Ok(r),
            Ok(Some(ClientEvent::Response(_))) => {}
            Ok(other) => return Err(format!("no answer to {what}: {other:?}")),
            Err(_) => return Err(format!("no answer to {what} in time")),
        }
    }
}
