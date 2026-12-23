//! The MRF over real SIP and RTP on loopback: an announcement heard and
//! hung up by the MRF; a conference where each hears the others; offers
//! and URIs it refuses.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use corus_media::negotiate;
use corus_media::session::{Received, RtpReceiver, RtpSender, RtpSocket};
use corus_media::tone::{Tone, share};
use corus_mrf::config::{Announcement, Config, MediaConfig};
use corus_mrf::{Mrf, serve};
use corus_sip::sdp::SessionDescription;
use corus_sip::{ClientEvent, ClientHandle, Dialog, Endpoint, Inbound, Message, Method, Peer, Request, Response};
use tokio::sync::mpsc;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(10);

async fn start(port_min: u16) -> (SocketAddr, std::sync::Arc<Mrf>) {
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (endpoint, inbound) = Endpoint::bind(corus_sip::Config::new(any)).await.unwrap();
    let sip = endpoint.local_addr(corus_sip::Transport::Udp).unwrap();
    let mut announcements = BTreeMap::new();
    announcements.insert("beep".to_string(), Announcement::tone(1000.0, 400));
    announcements.insert("barred".to_string(), Announcement::tone(700.0, 400).rejecting(603));
    let config = Config {
        name: format!("sip:{sip}"),
        media: MediaConfig {
            port_min,
            port_max: port_min + 99,
            ..Default::default()
        },
        announcements,
        ..Default::default()
    };
    let mrf = Mrf::new(endpoint, config).unwrap();
    tokio::spawn(serve(mrf.clone(), inbound, std::future::pending()));
    (sip, mrf)
}

/// A caller: its SIP endpoint and its RTP socket.
struct Caller {
    endpoint: Endpoint,
    inbound: mpsc::Receiver<Inbound>,
    rtp: RtpSocket,
    mrf: Peer,
}

impl Caller {
    async fn new(mrf: SocketAddr) -> Caller {
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (endpoint, inbound) = Endpoint::bind(corus_sip::Config::new(any)).await.unwrap();
        Caller {
            endpoint,
            inbound,
            rtp: RtpSocket::bind(any, None).await.unwrap(),
            mrf: Peer::udp(mrf),
        }
    }

    fn invite(&self, to: &str, sdp: &str) -> Request {
        let me = self.endpoint.local_addr(corus_sip::Transport::Udp).unwrap();
        let n = self.rtp.local_addr().unwrap().port();
        let text = format!(
            "INVITE {to} SIP/2.0\r\nMax-Forwards: 70\r\nFrom: <sip:caller@{me}>;tag=t{n}\r\nTo: <{to}>\r\n\
             Call-ID: call-{n}\r\nCSeq: 1 INVITE\r\nContact: <sip:caller@{me}>\r\nContent-Length: 0\r\n\r\n"
        );
        let Message::Request(mut r) = Message::parse_datagram(text.as_bytes()).unwrap() else {
            unreachable!()
        };
        if !sdp.is_empty() {
            r.set_body(Some("application/sdp"), sdp.as_bytes().to_vec());
        }
        r
    }

    /// Our offer: every codec the media crate has.
    fn offer(&self) -> String {
        let addr = self.rtp.local_addr().unwrap();
        let mut sd = SessionDescription::new("-", "1", addr.ip());
        sd.media.push(negotiate::offer(addr.port()));
        sd.to_string()
    }

    /// The final response to an INVITE of `sdp` to `to`.
    async fn call(&self, to: &str, sdp: &str) -> (Request, Response) {
        let mut handle = self.endpoint.send_request(self.invite(to, sdp), self.mrf.clone());
        loop {
            match timeout(WAIT, handle.next()).await.unwrap() {
                Some(ClientEvent::Response(r)) if r.status >= 200 => return (handle.request().clone(), r),
                Some(ClientEvent::Response(_)) => {}
                other => panic!("no answer: {other:?}"),
            }
        }
    }

    /// Calls `to`, ACKs the 200, and sets up the media it answered.
    async fn connect(&self, to: &str) -> (Dialog, RtpSender, RtpReceiver) {
        let (invite, ok) = self.call(to, &self.offer()).await;
        assert_eq!(ok.status, 200, "{ok:?}");
        let answer = SessionDescription::parse(std::str::from_utf8(&ok.body).unwrap()).unwrap();
        let negotiated = negotiate::accept(&answer.media[0]).unwrap();
        let (remote, remote_rtcp) = negotiate::remote(&answer, 0).unwrap();
        let mut dialog = Dialog::as_uac(&invite, &ok).unwrap();
        let mut ack = dialog.request(Method::Ack);
        ack.headers.push_front("Via", self.endpoint.via_to(&self.mrf));
        self.endpoint.send(&Message::Request(ack), &self.mrf).await.unwrap();
        let (sender, receiver) = self.rtp.split(negotiated, remote, remote_rtcp);
        (dialog, sender, receiver)
    }

    /// Calls `to` and waits for a 183, then sets up the early media it
    /// answered.
    async fn early(&self, to: &str) -> (ClientHandle, Response, RtpReceiver) {
        let mut handle = self
            .endpoint
            .send_request(self.invite(to, &self.offer()), self.mrf.clone());
        let progress = loop {
            match timeout(WAIT, handle.next()).await.unwrap() {
                Some(ClientEvent::Response(r)) if r.status == 183 => break r,
                Some(ClientEvent::Response(r)) if r.status < 200 => {}
                other => panic!("no 183: {other:?}"),
            }
        };
        let answer = SessionDescription::parse(std::str::from_utf8(&progress.body).unwrap()).unwrap();
        let negotiated = negotiate::accept(&answer.media[0]).unwrap();
        let (remote, remote_rtcp) = negotiate::remote(&answer, 0).unwrap();
        let (_sender, receiver) = self.rtp.split(negotiated, remote, remote_rtcp);
        (handle, progress, receiver)
    }

    async fn hang_up(&self, dialog: &mut Dialog) -> u16 {
        let mut handle = self
            .endpoint
            .send_request(dialog.request(Method::Bye), self.mrf.clone());
        loop {
            match timeout(WAIT, handle.next()).await.unwrap() {
                Some(ClientEvent::Response(r)) if r.status >= 200 => return r.status,
                Some(ClientEvent::Response(_)) => {}
                other => panic!("no answer to the BYE: {other:?}"),
            }
        }
    }
}

/// The final response of `handle`.
async fn last(handle: &mut ClientHandle) -> Response {
    loop {
        match timeout(WAIT, handle.next()).await.unwrap() {
            Some(ClientEvent::Response(r)) if r.status >= 200 => return r,
            Some(ClientEvent::Response(_)) => {}
            other => panic!("no final answer: {other:?}"),
        }
    }
}

/// The audio heard for `long`.
async fn listen(receiver: &mut RtpReceiver, long: Duration) -> Vec<i16> {
    let mut heard = Vec::new();
    let _ = timeout(long, async {
        loop {
            if let Received::Audio(p) = receiver.recv().await.unwrap() {
                heard.extend(receiver.decode(&p));
            }
        }
    })
    .await;
    heard
}

#[tokio::test]
async fn an_announcement_is_heard_then_hung_up() {
    let (mrf, _) = start(42000).await;
    let mut caller = Caller::new(mrf).await;
    let to = format!("sip:annc@{mrf};play=beep;repeat=2;delay=100");
    let (_dialog, _sender, mut receiver) = caller.connect(&to).await;
    let heard = listen(&mut receiver, Duration::from_millis(1500)).await;
    // Twice 400 ms, 100 ms apart: 900 ms, in 20 ms packets.
    assert_eq!(heard.len(), 7200, "{} samples", heard.len());
    assert!(share(&heard[..3200], 1000.0) > 0.9, "{}", share(&heard[..3200], 1000.0));
    // Then the MRF hangs up.
    let bye = match timeout(WAIT, caller.inbound.recv()).await.unwrap().unwrap() {
        Inbound::Request(server) => server,
        other => panic!("{other:?}"),
    };
    assert_eq!(bye.request().method, Method::Bye);
    assert_eq!(bye.request().call_id().unwrap(), _dialog.call_id);
    bye.respond(bye.request().response(200, "OK"));
}

#[tokio::test]
async fn a_caller_who_hangs_up_first() {
    let (mrf, _) = start(42200).await;
    let caller = Caller::new(mrf).await;
    let to = format!("sip:annc@{mrf};play=beep;repeat=forever");
    let (mut dialog, _sender, mut receiver) = caller.connect(&to).await;
    assert!(!listen(&mut receiver, Duration::from_millis(200)).await.is_empty());
    assert_eq!(caller.hang_up(&mut dialog).await, 200);
    // Once the BYE is answered, the playing stops: past what was already
    // on its way, nothing comes.
    listen(&mut receiver, Duration::from_millis(100)).await;
    let after = listen(&mut receiver, Duration::from_millis(300)).await;
    assert!(after.is_empty(), "{} samples after the BYE", after.len());
    assert_eq!(caller.hang_up(&mut dialog).await, 481);
}

#[tokio::test]
async fn three_in_a_conference_hear_each_other() {
    let (mrf, rooms) = start(42400).await;
    let to = format!("sip:conf=room1@{mrf}");
    let frequencies = [400.0f32, 700.0, 1000.0];
    let mut callers = Vec::new();
    for _ in frequencies {
        let c = Caller::new(mrf).await;
        let call = c.connect(&to).await;
        callers.push((c, call));
    }
    assert_eq!(rooms.rooms.members("room1").await, Some(3));
    let mut tasks = Vec::new();
    for ((c, (dialog, mut sender, mut receiver)), f) in callers.into_iter().zip(frequencies) {
        tasks.push(tokio::spawn(async move {
            let speaking = tokio::spawn(async move {
                sender.play(&Tone::new(f, 0.2).frame(8000 * 2)).await.unwrap();
                sender
            });
            let heard = listen(&mut receiver, Duration::from_millis(1800)).await;
            let _sender = speaking.await.unwrap();
            (c, dialog, f, heard)
        }));
    }
    let mut results = Vec::new();
    for t in tasks {
        results.push(t.await.unwrap());
    }
    for (_, _, own, heard) in &results {
        // Past the first half second, while everyone speaks.
        let middle = &heard[4000..heard.len().min(12000)];
        assert!(
            share(middle, *own) < 0.05,
            "{own} Hz hears itself: {}",
            share(middle, *own)
        );
        for other in frequencies.iter().filter(|f| *f != own) {
            let s = share(middle, *other);
            assert!(s > 0.3, "{own} Hz hears {other} Hz at {s}");
        }
    }
    for (c, mut dialog, _, _) in results {
        assert_eq!(c.hang_up(&mut dialog).await, 200);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(rooms.rooms.members("room1").await, None, "the last to leave closes it");
}

#[tokio::test]
async fn a_refusal_is_heard_as_early_media() {
    let (mrf, _) = start(42800).await;
    let caller = Caller::new(mrf).await;
    let (mut handle, progress, mut receiver) = caller.early(&format!("sip:annc@{mrf};play=barred")).await;
    let heard = listen(&mut receiver, Duration::from_millis(800)).await;
    assert_eq!(heard.len(), 3200, "{} samples", heard.len());
    assert!(share(&heard, 700.0) > 0.9, "{}", share(&heard, 700.0));
    // Then the refusal, in the 183's early dialog: never answered.
    let refused = last(&mut handle).await;
    assert_eq!((refused.status, refused.reason.as_str()), (603, "Decline"));
    assert_eq!(refused.to().unwrap().tag(), progress.to().unwrap().tag(), "one To tag");
}

#[tokio::test]
async fn a_refusal_cancelled() {
    let (mrf, _) = start(43000).await;
    let caller = Caller::new(mrf).await;
    let to = format!("sip:annc@{mrf};play=barred;repeat=forever");
    let (mut handle, _, mut receiver) = caller.early(&to).await;
    assert!(!listen(&mut receiver, Duration::from_millis(200)).await.is_empty());
    let mut cancel = caller.endpoint.cancel(&handle);
    assert_eq!(last(&mut cancel).await.status, 200);
    assert_eq!(last(&mut handle).await.status, 487);
}

#[tokio::test]
async fn refusals() {
    let (mrf, _) = start(42600).await;
    let caller = Caller::new(mrf).await;
    let offer = caller.offer();
    let status = |to: String, sdp: String| {
        let c = &caller;
        async move { c.call(&to, &sdp).await.1.status }
    };
    assert_eq!(status(format!("sip:annc@{mrf};play=nothing"), offer.clone()).await, 404);
    assert_eq!(status(format!("sip:annc@{mrf}"), offer.clone()).await, 400);
    // A service it does not offer (RFC 4240 §2).
    assert_eq!(status(format!("sip:someone@{mrf}"), offer.clone()).await, 488);
    // No offer, or none it can take.
    assert_eq!(status(format!("sip:annc@{mrf};play=beep"), String::new()).await, 488);
    let amr = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
               m=audio 4000 RTP/AVP 96\r\na=rtpmap:96 AMR-WB/16000\r\n";
    assert_eq!(status(format!("sip:conf=x@{mrf}"), amr.to_string()).await, 488);
}
