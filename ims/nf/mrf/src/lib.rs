//! Multimedia Resource Function (TS 23.228 §4.7): the MRFC and the MRFP
//! in one NF (ADR 0021 §Media), so no H.248 (Mp) between them.
//!
//! Its services are SIP URIs (RFC 4240), which the S-CSCF (Mr) and the
//! ASs (Mr') send INVITEs to:
//!
//! - an announcement, [`announcement`]: answered `sendonly`, played once
//!   the ACK has come, and hung up with a BYE once played. One the
//!   catalogue says refuses the call (a barred call's, TS 24.611) is
//!   early media instead: a 183 with the answer, the announcement, then
//!   the refusal (603), so the call is never answered;
//! - a conference, [`conference`]: answered with the offer's direction
//!   reversed, and mixed until the caller hangs up.
//!
//! It answers an offer in the INVITE, in G.711, and refuses an INVITE
//! without one (488): an offer in the 200 is not supported. A re-INVITE
//! is answered with the first answer again. It registers with the NRF as
//! `MRF` (TS 29.510), with no services.

pub mod announcement;
pub mod conference;
pub mod config;
pub mod managed;
pub mod media;

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use corus_cscf::{Locator, TrustDomain, reply};
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::NrfClient;
use corus_sip::sdp::Direction;
use corus_sip::{ClientEvent, Dialog, Endpoint, Inbound, Method, Request, ServerHandle, SipUri, Uri};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::timeout;
use uuid::Uuid;

pub use config::Config;

use crate::announcement::{Catalogue, Play};
use crate::conference::Rooms;
use crate::media::{Ports, Stream, announcing};

/// How long the caller has to ACK the 200 (RFC 3261 §13.3.1.4: 64 T1).
const ACK_WAIT: Duration = Duration::from_secs(32);
const ALLOW: &str = "INVITE, ACK, BYE, CANCEL, OPTIONS";

/// A call the MRF has answered.
#[derive(Debug)]
struct Call {
    /// Told when the ACK comes.
    acked: Option<oneshot::Sender<()>>,
    /// Set when the caller hangs up.
    hangup: watch::Sender<bool>,
    /// The SDP answer, for a re-INVITE.
    answer: String,
    /// Not answered: early media before a refusal, which a CANCEL or a
    /// BYE ends with 487.
    early: bool,
}

#[derive(Debug)]
pub struct Mrf {
    pub config: Config,
    endpoint: Endpoint,
    locator: Locator,
    name: SipUri,
    trust: Option<TrustDomain>,
    ports: Ports,
    catalogue: Catalogue,
    pub rooms: Rooms,
    calls: Mutex<HashMap<String, Call>>,
    pub nf_instance_id: Uuid,
}

impl Mrf {
    pub fn new(endpoint: Endpoint, config: Config) -> anyhow::Result<Arc<Mrf>> {
        let Uri::Sip(name) = Uri::parse(&config.name).context("the MRF's name must be a SIP URI")? else {
            anyhow::bail!("the MRF's name must be a sip: URI");
        };
        let trust = if config.sip.trusted.is_empty() {
            None
        } else {
            Some(TrustDomain::parse(&config.sip.trusted).map_err(anyhow::Error::msg)?)
        };
        let catalogue = Catalogue::load(&config.announcements)?;
        let nf_instance_id = config
            .nrf
            .as_ref()
            .and_then(|n| n.nf_instance_id)
            .unwrap_or_else(Uuid::new_v4);
        Ok(Arc::new(Mrf {
            locator: Locator::new(config.sip.hosts.clone()),
            ports: Ports::new(&config.media),
            rooms: Rooms::new(config.conferences.max_participants),
            catalogue,
            trust,
            name,
            endpoint,
            calls: Mutex::new(HashMap::new()),
            nf_instance_id,
            config,
        }))
    }

    async fn request(self: Arc<Self>, server: ServerHandle) {
        if let Some(trust) = &self.trust
            && !trust.trusts(server.peer().addr.ip())
        {
            tracing::info!(peer = %server.peer().addr, "a request from outside the trust domain");
            server.respond(reply(server.request(), 403, "Forbidden"));
            return;
        }
        let request = server.request().clone();
        let call_id = request.call_id().map(str::to_owned).unwrap_or_default();
        let in_dialog = request.to().ok().is_some_and(|t| t.tag().is_some());
        match request.method {
            Method::Invite if in_dialog => {
                let answer = self
                    .calls
                    .lock()
                    .expect("calls")
                    .get(&call_id)
                    .map(|c| c.answer.clone());
                match answer {
                    Some(sdp) => {
                        let mut ok = reply(&request, 200, "OK");
                        ok.headers.push("Contact", format!("<{}>", self.config.name));
                        ok.set_body(Some("application/sdp"), sdp.into_bytes());
                        server.respond(ok);
                    }
                    None => server.respond(reply(&request, 481, "Call/Transaction Does Not Exist")),
                }
            }
            Method::Invite => self.invite(server, request, call_id).await,
            Method::Bye => {
                let call = self.calls.lock().expect("calls").remove(&call_id);
                match call {
                    Some(call) => {
                        let _ = call.hangup.send(true);
                        server.respond(reply(&request, 200, "OK"));
                    }
                    None => server.respond(reply(&request, 481, "Call/Transaction Does Not Exist")),
                }
            }
            // The INVITE was answered at once: a CANCEL changes nothing
            // (RFC 3261 §9.2).
            // An early-media refusal still plays: a CANCEL ends it (and the
            // INVITE gets 487).
            Method::Cancel => {
                let known = match self.calls.lock().expect("calls").get(&call_id) {
                    Some(call) => {
                        if call.early {
                            let _ = call.hangup.send(true);
                        }
                        true
                    }
                    None => false,
                };
                let (status, reason) = if known {
                    (200, "OK")
                } else {
                    (481, "Call/Transaction Does Not Exist")
                };
                server.respond(reply(&request, status, reason));
            }
            Method::Options => {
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

    async fn invite(self: Arc<Self>, server: ServerHandle, request: Request, call_id: String) {
        let Uri::Sip(uri) = &request.uri else {
            server.respond(reply(&request, 404, "Not Found"));
            return;
        };
        let user = uri.user.clone().unwrap_or_default();
        let service = if user.eq_ignore_ascii_case("annc") {
            // RFC 4240 §3.2's answers.
            let Some(play) = Play::parse(uri) else {
                server.respond(reply(&request, 400, "Mandatory play parameter missing"));
                return;
            };
            let Some(entry) = self.catalogue.get(&play.name) else {
                tracing::info!(announcement = play.name, "no such announcement");
                server.respond(reply(&request, 404, "Announcement content not found"));
                return;
            };
            Service::Announcement(
                play.program(&entry.samples, self.config.conferences.max_play_seconds),
                entry.reject,
            )
        } else if let Some(room) = user.strip_prefix("conf=").filter(|r| !r.is_empty()) {
            Service::Conference(room.to_string())
        } else {
            // A service indicator it does not know (RFC 4240 §2).
            server.respond(reply(&request, 488, "Not Acceptable Here"));
            return;
        };
        let direction: fn(Direction) -> Direction = match service {
            Service::Announcement(..) => announcing,
            Service::Conference(_) => Direction::reversed,
        };
        let stream = match media::accept(&self.ports, self.config.media.advertised(), &request.body, direction).await {
            Ok(s) => s,
            Err(refused) => {
                let (status, reason) = refused.status();
                tracing::info!(?refused, method = %request.method, "offer not taken");
                server.respond(reply(&request, status, reason));
                return;
            }
        };
        if let Service::Announcement(program, Some(status)) = service {
            self.refuse(server, request, call_id, stream, program, status).await;
            return;
        }
        let mut ok = reply(&request, 200, "OK");
        ok.headers.push("Contact", format!("<{}>", self.config.name));
        ok.set_body(Some("application/sdp"), stream.answer.clone().into_bytes());
        let dialog = match Dialog::as_uas(&request, &ok) {
            Ok(d) => d,
            Err(_) => {
                server.respond(reply(&request, 400, "Bad Request"));
                return;
            }
        };
        let (acked_tx, acked) = oneshot::channel();
        let (hangup_tx, hangup) = watch::channel(false);
        self.calls.lock().expect("calls").insert(
            call_id.clone(),
            Call {
                acked: Some(acked_tx),
                hangup: hangup_tx,
                answer: stream.answer.clone(),
                early: false,
            },
        );
        let membership = match &service {
            Service::Conference(room) => {
                let (sender, receiver) = stream
                    .socket
                    .split(stream.negotiated, stream.remote, stream.remote_rtcp);
                match self.rooms.join(room, sender, receiver).await {
                    Ok(m) => Some(m),
                    Err(conference::Full) => {
                        self.calls.lock().expect("calls").remove(&call_id);
                        server.respond(reply(&request, 486, "Busy Here"));
                        return;
                    }
                }
            }
            Service::Announcement(..) => None,
        };
        server.respond(ok);
        match service {
            Service::Announcement(program, _) => {
                tracing::info!(%call_id, samples = program.len(), "announcement");
                self.announce(call_id, dialog, stream, program, acked, hangup).await;
            }
            Service::Conference(_) => {
                let mut hangup = hangup;
                // Until the caller's BYE.
                let _ = hung_up(&mut hangup).await;
                if let Some(m) = membership {
                    self.rooms.leave(m).await;
                }
            }
        }
    }

    /// Plays `program` once the ACK has come, then hangs up, unless the
    /// caller does first.
    async fn announce(
        &self,
        call_id: String,
        mut dialog: Dialog,
        stream: Stream,
        program: Vec<i16>,
        acked: oneshot::Receiver<()>,
        mut hangup: watch::Receiver<bool>,
    ) {
        let ack = tokio::select! {
            r = timeout(ACK_WAIT, acked) => matches!(r, Ok(Ok(()))),
            _ = hung_up(&mut hangup) => false,
        };
        if !ack {
            self.calls.lock().expect("calls").remove(&call_id);
            return;
        }
        let (mut sender, _receiver) = stream
            .socket
            .split(stream.negotiated, stream.remote, stream.remote_rtcp);
        if stream.direction == Direction::SendOnly {
            tokio::select! {
                r = sender.play(&program) => if let Err(e) = r {
                    tracing::debug!(error = %e, "announcement not sent");
                },
                _ = hung_up(&mut hangup) => {
                    let _ = sender.bye().await;
                    return;
                }
            }
        }
        let _ = sender.bye().await;
        // Played: the MRF hangs up, unless the caller just did.
        if self.calls.lock().expect("calls").remove(&call_id).is_some() {
            self.bye(&mut dialog).await;
        }
    }

    /// Plays `program` as early media, in a 183, then refuses the call with
    /// `status`; with 487 if the caller cancels first.
    async fn refuse(
        &self,
        server: ServerHandle,
        request: Request,
        call_id: String,
        stream: Stream,
        program: Vec<i16>,
        status: u16,
    ) {
        let mut progress = reply(&request, 183, "Session Progress");
        progress.headers.push("Contact", format!("<{}>", self.config.name));
        progress.set_body(Some("application/sdp"), stream.answer.clone().into_bytes());
        // The refusal's To tag is the 183's: the one early dialog.
        let to = progress.headers.get("To").map(str::to_owned);
        let (hangup_tx, mut hangup) = watch::channel(false);
        self.calls.lock().expect("calls").insert(
            call_id.clone(),
            Call {
                acked: None,
                hangup: hangup_tx,
                answer: stream.answer.clone(),
                early: true,
            },
        );
        server.respond(progress);
        tracing::info!(%call_id, samples = program.len(), status, "announcement before a refusal");
        let (mut sender, _receiver) = stream
            .socket
            .split(stream.negotiated, stream.remote, stream.remote_rtcp);
        let mut cancelled = false;
        if stream.direction == Direction::SendOnly {
            tokio::select! {
                r = sender.play(&program) => if let Err(e) = r {
                    tracing::debug!(error = %e, "announcement not sent");
                },
                _ = hung_up(&mut hangup) => cancelled = true,
            }
        }
        let _ = sender.bye().await;
        self.calls.lock().expect("calls").remove(&call_id);
        let mut last = if cancelled {
            reply(&request, 487, "Request Terminated")
        } else {
            reply(&request, status, reason(status))
        };
        if let Some(to) = to {
            last.headers.set("To", to);
        }
        server.respond(last);
    }

    /// Sends a BYE in `dialog` and waits for its answer.
    async fn bye(&self, dialog: &mut Dialog) {
        let request = dialog.request(Method::Bye);
        let Uri::Sip(next) = dialog.next_hop().clone() else {
            return;
        };
        let peer = match self.locator.locate(&next).await {
            Ok(peers) if !peers.is_empty() => peers[0].clone(),
            _ => {
                tracing::info!(next = %next, "no address for the BYE");
                return;
            }
        };
        let mut handle = self.endpoint.send_request(request, peer);
        loop {
            match timeout(ACK_WAIT, handle.next()).await {
                Ok(Some(ClientEvent::Response(r))) if r.status >= 200 => {
                    tracing::info!(status = r.status, "announcement ended");
                    return;
                }
                Ok(Some(ClientEvent::Response(_))) => {}
                _ => {
                    tracing::info!("no answer to the BYE");
                    return;
                }
            }
        }
    }

    fn ack(&self, ack: &Request) {
        let Ok(call_id) = ack.call_id() else {
            return;
        };
        if let Some(call) = self.calls.lock().expect("calls").get_mut(call_id)
            && let Some(acked) = call.acked.take()
        {
            let _ = acked.send(());
        }
    }

    /// Whether `uri` names this MRF.
    pub fn is_me(&self, uri: &SipUri) -> bool {
        uri.host == self.name.host
    }
}

/// Until the caller hangs up.
async fn hung_up(hangup: &mut watch::Receiver<bool>) {
    let _ = hangup.wait_for(|h| *h).await;
}

/// The reason phrase of a refusal (RFC 3261 §21).
fn reason(status: u16) -> &'static str {
    match status {
        403 => "Forbidden",
        404 => "Not Found",
        480 => "Temporarily Unavailable",
        486 => "Busy Here",
        488 => "Not Acceptable Here",
        503 => "Service Unavailable",
        600 => "Busy Everywhere",
        603 => "Decline",
        604 => "Does Not Exist Anywhere",
        _ => "Refused",
    }
}

enum Service {
    /// The program, and the status it refuses the call with after.
    Announcement(Vec<i16>, Option<u16>),
    Conference(String),
}

/// Binds the SIP endpoint and serves until `shutdown` completes.
pub async fn run<F>(config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (endpoint, inbound) = Endpoint::bind(corus_sip::Config::new(config.sip.bind))
        .await
        .with_context(|| format!("binding SIP on {}", config.sip.bind))?;
    let mrf = Mrf::new(endpoint, config)?;
    serve(mrf, inbound, shutdown).await
}

/// Serves until `shutdown` completes, registering with the NRF (if
/// configured) meanwhile.
pub async fn serve<F>(mrf: Arc<Mrf>, mut inbound: mpsc::Receiver<Inbound>, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let sip = mrf
        .endpoint
        .local_addr(corus_sip::Transport::Udp)
        .context("no UDP address")?;
    let registration = match mrf.config.nrf.as_ref() {
        Some(nrf_config) => {
            let client = SbiClient::for_nf("MRF", Some(nrf_config))?;
            let nrf = NrfClient::new(client, &nrf_config.api_root);
            let profile = corus_cscf::nrf::profile(mrf.nf_instance_id, "MRF", nrf_config, sip, &[]);
            Some(corus_cscf::nrf::register(nrf, profile))
        }
        None => None,
    };
    tracing::info!(
        %sip,
        name = mrf.config.name,
        announcements = mrf.catalogue.len(),
        media = %mrf.config.media.advertised(),
        nf_instance_id = %mrf.nf_instance_id,
        "MRF serving"
    );
    let tu = mrf.clone();
    let sip_task = tokio::spawn(async move {
        while let Some(item) = inbound.recv().await {
            let m = tu.clone();
            match item {
                Inbound::Request(server) => {
                    tokio::spawn(m.request(server));
                }
                Inbound::Ack(ack, _) => m.ack(&ack),
                Inbound::Response(..) => {}
            }
        }
    });
    shutdown.await;
    sip_task.abort();
    if let Some(registration) = registration {
        registration.stop().await;
    }
    Ok(())
}
