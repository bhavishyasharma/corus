//! The transaction state machines of RFC 3261 §17, with the INVITE
//! "Accepted" state of RFC 6026.
//!
//! They do no I/O: each takes its inputs with the current time and returns
//! what to send and what to tell the transaction user (TU), and
//! [`deadline`](ClientTransaction::deadline) says when it next needs
//! [`on_timer`](ClientTransaction::on_timer). The endpoint drives
//! them over the transport.

use std::time::{Duration, Instant};

use crate::message::{Method, Request, Response};
use crate::{Error, Result};

/// The timer values of RFC 3261 §17.1.1.1 and Table 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timers {
    /// The RTT estimate: 500 ms.
    pub t1: Duration,
    /// The longest retransmit interval for non-INVITE requests and INVITE
    /// responses: 4 s.
    pub t2: Duration,
    /// How long a message stays in the network: 5 s.
    pub t4: Duration,
}

impl Default for Timers {
    fn default() -> Self {
        Timers {
            t1: Duration::from_millis(500),
            t2: Duration::from_secs(4),
            t4: Duration::from_secs(5),
        }
    }
}

impl Timers {
    /// 64*T1: Timers B, F, H, J, L and M.
    pub(crate) fn t64(&self) -> Duration {
        self.t1 * 64
    }
}

/// How long an INVITE server transaction waits for the TU before sending
/// 100 Trying itself (RFC 3261 §17.2.1).
pub const TRYING_DELAY: Duration = Duration::from_millis(200);

/// Timer D for unreliable transports: at least 32 s (RFC 3261 §17.1.1.2).
const TIMER_D: Duration = Duration::from_secs(32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// INVITE client, request sent.
    Calling,
    /// Non-INVITE client, request sent; non-INVITE server, request received.
    Trying,
    /// A provisional response received or sent.
    Proceeding,
    /// INVITE, a 2xx received or sent (RFC 6026).
    Accepted,
    /// A final response (3xx–6xx for INVITE) received or sent.
    Completed,
    /// INVITE server, ACK received for a 3xx–6xx.
    Confirmed,
    Terminated,
}

/// What a client transaction asks its driver to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientOutput {
    /// Send this request to the transaction's peer (the request or its
    /// retransmission, or an ACK).
    Send(Request),
    /// Pass this response to the TU.
    Response(Response),
    /// Timer B or F fired: no final response came (the TU treats it as
    /// 408).
    Timeout,
}

/// An INVITE or non-INVITE client transaction (RFC 3261 §17.1).
#[derive(Debug)]
pub struct ClientTransaction {
    request: Request,
    invite: bool,
    reliable: bool,
    timers: Timers,
    state: State,
    /// Timer A or E, and its current interval.
    retransmit: Option<(Instant, Duration)>,
    /// Timer B, D, F, K or M.
    timeout: Option<Instant>,
    /// The ACK for a 3xx–6xx, resent for each retransmitted final response.
    ack: Option<Request>,
}

impl ClientTransaction {
    /// Starts a transaction for `request`, which carries its topmost Via
    /// with the branch. Returns the transaction and its first output (the
    /// request to send).
    pub fn new(request: Request, reliable: bool, timers: Timers, now: Instant) -> (Self, Vec<ClientOutput>) {
        let invite = request.method == Method::Invite;
        let state = if invite { State::Calling } else { State::Trying };
        let tx = ClientTransaction {
            retransmit: (!reliable).then_some((now + timers.t1, timers.t1)),
            timeout: Some(now + timers.t64()),
            request: request.clone(),
            invite,
            reliable,
            timers,
            state,
            ack: None,
        };
        (tx, vec![ClientOutput::Send(request)])
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn request(&self) -> &Request {
        &self.request
    }

    /// When [`on_timer`](Self::on_timer) is next due.
    pub fn deadline(&self) -> Option<Instant> {
        [self.retransmit.map(|(at, _)| at), self.timeout]
            .into_iter()
            .flatten()
            .min()
    }

    /// A response matched to this transaction (RFC 3261 §17.1.3).
    pub fn on_response(&mut self, response: Response, now: Instant) -> Vec<ClientOutput> {
        let status = response.status;
        let mut out = Vec::new();
        match self.state {
            State::Calling | State::Trying | State::Proceeding => {
                if status < 200 {
                    self.state = State::Proceeding;
                    if self.invite {
                        // Timer A stops once a provisional response arrives.
                        self.retransmit = None;
                    } else if let Some((_, interval)) = &mut self.retransmit {
                        // Timer E continues at T2 (§17.1.2.2).
                        *interval = self.timers.t2;
                    }
                    out.push(ClientOutput::Response(response));
                } else if self.invite && status < 300 {
                    // RFC 6026: wait 64*T1 (Timer M) for 2xx retransmissions.
                    self.state = State::Accepted;
                    self.retransmit = None;
                    self.timeout = Some(now + self.timers.t64());
                    out.push(ClientOutput::Response(response));
                } else {
                    self.state = State::Completed;
                    self.retransmit = None;
                    if self.invite {
                        let ack = ack_for(&self.request, &response);
                        out.push(ClientOutput::Send(ack.clone()));
                        self.ack = Some(ack);
                    }
                    out.push(ClientOutput::Response(response));
                    // Timer D (INVITE) or K: zero on reliable transports.
                    let wait = match (self.reliable, self.invite) {
                        (true, _) => Duration::ZERO,
                        (false, true) => TIMER_D,
                        (false, false) => self.timers.t4,
                    };
                    self.finish_after(wait, now);
                }
            }
            // 2xx retransmissions go to the TU, which resends its ACK.
            State::Accepted if (200..300).contains(&status) => out.push(ClientOutput::Response(response)),
            // A retransmitted 3xx–6xx gets the ACK again.
            State::Completed if status >= 300 => {
                if let Some(ack) = &self.ack {
                    out.push(ClientOutput::Send(ack.clone()));
                }
            }
            _ => {}
        }
        out
    }

    /// Fires the timers that are due.
    pub fn on_timer(&mut self, now: Instant) -> Vec<ClientOutput> {
        if self.timeout.is_some_and(|at| at <= now) {
            self.timeout = None;
            self.retransmit = None;
            let timed_out = matches!(self.state, State::Calling | State::Trying | State::Proceeding);
            self.state = State::Terminated;
            return if timed_out {
                vec![ClientOutput::Timeout]
            } else {
                Vec::new()
            };
        }
        match self.retransmit {
            Some((at, interval)) if at <= now => {
                // Timer A doubles; Timer E doubles up to T2.
                let next = if self.invite {
                    interval * 2
                } else {
                    (interval * 2).min(self.timers.t2)
                };
                self.retransmit = Some((now + next, next));
                vec![ClientOutput::Send(self.request.clone())]
            }
            _ => Vec::new(),
        }
    }

    /// The transport could not send the request: the transaction ends and
    /// the TU is told (§17.1.4), as with a timeout.
    pub fn on_transport_error(&mut self) -> Vec<ClientOutput> {
        let pending = matches!(self.state, State::Calling | State::Trying | State::Proceeding);
        self.state = State::Terminated;
        self.retransmit = None;
        self.timeout = None;
        if pending {
            vec![ClientOutput::Timeout]
        } else {
            Vec::new()
        }
    }

    fn finish_after(&mut self, wait: Duration, now: Instant) {
        if wait.is_zero() {
            self.state = State::Terminated;
            self.timeout = None;
        } else {
            self.timeout = Some(now + wait);
        }
    }
}

/// The ACK for a 3xx–6xx response to an INVITE (RFC 3261 §17.1.1.3): the
/// INVITE's Request-URI, Call-ID, From, topmost Via and Route headers, the
/// response's To, and the INVITE's CSeq number with method ACK.
pub fn ack_for(invite: &Request, response: &Response) -> Request {
    let mut ack = Request {
        method: Method::Ack,
        uri: invite.uri.clone(),
        headers: Default::default(),
        body: Vec::new(),
    };
    if let Some(via) = invite.headers.get("Via") {
        let top = crate::scan::split_top(via, ',')[0].trim().to_owned();
        ack.headers.push("Via", top);
    }
    if let Some(mf) = invite.headers.get("Max-Forwards") {
        ack.headers.push("Max-Forwards", mf);
    }
    for (name, source) in [
        ("From", &invite.headers),
        ("To", &response.headers),
        ("Call-ID", &invite.headers),
    ] {
        if let Some(v) = source.get(name) {
            ack.headers.push(name, v);
        }
    }
    let seq = invite.cseq().map(|c| c.seq).unwrap_or_default();
    ack.headers.push("CSeq", format!("{seq} ACK"));
    for route in invite.headers.get_all("Route") {
        ack.headers.push("Route", route);
    }
    ack.headers.push("Content-Length", "0");
    ack
}

/// What a server transaction asks its driver to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerOutput {
    /// Send this response to the request's sender.
    Send(Response),
    /// Pass this ACK to the TU: an ACK for a 2xx, received in the Accepted
    /// state (RFC 6026 §8.7).
    Ack(Request),
    /// Timer H fired: no ACK came for a 3xx–6xx.
    Timeout,
}

/// An INVITE or non-INVITE server transaction (RFC 3261 §17.2).
#[derive(Debug)]
pub struct ServerTransaction {
    request: Request,
    invite: bool,
    reliable: bool,
    timers: Timers,
    state: State,
    last_response: Option<Response>,
    /// INVITE: when to send 100 Trying if the TU has not answered.
    trying: Option<Instant>,
    /// Timer G and its interval.
    retransmit: Option<(Instant, Duration)>,
    /// Timer H, I, J or L.
    timeout: Option<Instant>,
}

impl ServerTransaction {
    /// Starts a transaction for a request that matched none. The driver
    /// passes the request to the TU.
    pub fn new(request: Request, reliable: bool, timers: Timers, now: Instant) -> Self {
        let invite = request.method == Method::Invite;
        ServerTransaction {
            trying: invite.then_some(now + TRYING_DELAY),
            state: if invite { State::Proceeding } else { State::Trying },
            request,
            invite,
            reliable,
            timers,
            last_response: None,
            retransmit: None,
            timeout: None,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn request(&self) -> &Request {
        &self.request
    }

    pub fn deadline(&self) -> Option<Instant> {
        [self.trying, self.retransmit.map(|(at, _)| at), self.timeout]
            .into_iter()
            .flatten()
            .min()
    }

    /// A retransmission of the request, or (INVITE) an ACK, matched to this
    /// transaction.
    pub fn on_request(&mut self, request: Request, now: Instant) -> Vec<ServerOutput> {
        if request.method == Method::Ack {
            return match self.state {
                State::Completed => {
                    // Timer I: T4, or zero on reliable transports.
                    self.state = State::Confirmed;
                    self.retransmit = None;
                    if self.reliable {
                        self.state = State::Terminated;
                        self.timeout = None;
                    } else {
                        self.timeout = Some(now + self.timers.t4);
                    }
                    Vec::new()
                }
                State::Accepted => vec![ServerOutput::Ack(request)],
                _ => Vec::new(),
            };
        }
        // A retransmitted request gets the last response again, except in
        // Trying (nothing sent yet) and Accepted (the TU retransmits 2xx).
        match (self.state, &self.last_response) {
            (State::Proceeding | State::Completed, Some(r)) => vec![ServerOutput::Send(r.clone())],
            _ => Vec::new(),
        }
    }

    /// A response from the TU.
    pub fn on_response(&mut self, response: Response, now: Instant) -> Result<Vec<ServerOutput>> {
        let status = response.status;
        let open = matches!(self.state, State::Trying | State::Proceeding);
        let accepted_2xx = self.state == State::Accepted && (200..300).contains(&status);
        if !open && !accepted_2xx {
            return Err(Error::Mismatch("response after the transaction's final response"));
        }
        self.trying = None;
        if status < 200 {
            self.state = State::Proceeding;
        } else if self.invite && status < 300 {
            // RFC 6026: Timer L keeps the transaction to absorb INVITE
            // retransmissions and pass ACKs up.
            if self.state != State::Accepted {
                self.state = State::Accepted;
                self.timeout = Some(now + self.timers.t64());
            }
        } else if self.invite {
            self.state = State::Completed;
            if !self.reliable {
                self.retransmit = Some((now + self.timers.t1, self.timers.t1));
            }
            // Timer H.
            self.timeout = Some(now + self.timers.t64());
        } else {
            self.state = State::Completed;
            // Timer J: 64*T1, or zero on reliable transports.
            if self.reliable {
                self.state = State::Terminated;
            } else {
                self.timeout = Some(now + self.timers.t64());
            }
        }
        self.last_response = Some(response.clone());
        Ok(vec![ServerOutput::Send(response)])
    }

    pub fn on_timer(&mut self, now: Instant) -> Vec<ServerOutput> {
        let mut out = Vec::new();
        if self.trying.is_some_and(|at| at <= now) {
            self.trying = None;
            let trying = self.request.response(100, "Trying");
            self.last_response = Some(trying.clone());
            out.push(ServerOutput::Send(trying));
        }
        if self.timeout.is_some_and(|at| at <= now) {
            self.timeout = None;
            self.retransmit = None;
            if self.state == State::Completed && self.invite {
                out.push(ServerOutput::Timeout);
            }
            self.state = State::Terminated;
            return out;
        }
        if let Some((at, interval)) = self.retransmit
            && at <= now
        {
            // Timer G doubles up to T2.
            let next = (interval * 2).min(self.timers.t2);
            self.retransmit = Some((now + next, next));
            if let Some(r) = &self.last_response {
                out.push(ServerOutput::Send(r.clone()));
            }
        }
        out
    }

    /// The transport could not send a response (§17.2.4): the transaction
    /// ends.
    pub fn on_transport_error(&mut self) {
        self.state = State::Terminated;
        self.trying = None;
        self.retransmit = None;
        self.timeout = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::Message;

    fn request(method: &str) -> Request {
        let text = format!(
            "{method} sip:bob@example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKabc\r\n\
             Max-Forwards: 70\r\n\
             Route: <sip:pcscf.example.com;lr>\r\n\
             From: <sip:alice@example.com>;tag=1\r\n\
             To: <sip:bob@example.com>\r\n\
             Call-ID: c1@192.0.2.1\r\n\
             CSeq: 7 {method}\r\n\
             Content-Length: 0\r\n\r\n"
        );
        match Message::parse_datagram(text.as_bytes()).unwrap() {
            Message::Request(r) => r,
            _ => unreachable!(),
        }
    }

    fn response(req: &Request, status: u16) -> Response {
        let mut r = req.response(status, "x");
        if status > 100 {
            let to = r.headers.get("To").unwrap().to_owned();
            r.headers.set("To", format!("{to};tag=b"));
        }
        r
    }

    fn sends(out: &[ClientOutput]) -> usize {
        out.iter().filter(|o| matches!(o, ClientOutput::Send(_))).count()
    }

    #[test]
    fn invite_client_retransmits_doubling_then_times_out() {
        let t = Timers::default();
        let t0 = Instant::now();
        let (mut tx, out) = ClientTransaction::new(request("INVITE"), false, t, t0);
        assert_eq!(sends(&out), 1);
        // Timer A: 0.5, 1, 2, 4, 8, 16 s ... until Timer B at 32 s.
        let mut at = t0;
        let mut gaps = Vec::new();
        while let Some(next) = tx.deadline() {
            let out = tx.on_timer(next);
            if out.contains(&ClientOutput::Timeout) {
                break;
            }
            gaps.push((next - at).as_millis());
            at = next;
        }
        assert_eq!(gaps, vec![500, 1000, 2000, 4000, 8000, 16000]);
        assert_eq!(tx.state(), State::Terminated);
    }

    #[test]
    fn invite_client_failure_is_acked_and_absorbed() {
        let t0 = Instant::now();
        let inv = request("INVITE");
        let (mut tx, _) = ClientTransaction::new(inv.clone(), false, Timers::default(), t0);
        assert!(matches!(
            tx.on_response(response(&inv, 180), t0)[..],
            [ClientOutput::Response(_)]
        ));
        assert_eq!(
            tx.deadline(),
            Some(t0 + Duration::from_secs(32)),
            "Timer A stopped, B left"
        );

        let out = tx.on_response(response(&inv, 486), t0);
        let ClientOutput::Send(ack) = &out[0] else {
            panic!("{out:?}")
        };
        assert_eq!(ack.method, Method::Ack);
        assert_eq!(ack.headers.get("CSeq"), Some("7 ACK"));
        assert_eq!(ack.headers.get("To"), Some("<sip:bob@example.com>;tag=b"));
        assert_eq!(ack.headers.get("Route"), Some("<sip:pcscf.example.com;lr>"));
        assert!(matches!(out[1], ClientOutput::Response(_)));
        assert_eq!(tx.state(), State::Completed);

        // A retransmitted 486 gets the ACK again, not the TU.
        let again = tx.on_response(response(&inv, 486), t0);
        assert!(matches!(again[..], [ClientOutput::Send(_)]));
        // Timer D.
        assert!(tx.on_timer(t0 + Duration::from_secs(32)).is_empty());
        assert_eq!(tx.state(), State::Terminated);
    }

    #[test]
    fn invite_client_accepted_passes_2xx_retransmissions() {
        let t0 = Instant::now();
        let inv = request("INVITE");
        let (mut tx, _) = ClientTransaction::new(inv.clone(), true, Timers::default(), t0);
        assert_eq!(tx.deadline(), Some(t0 + Duration::from_secs(32)), "no Timer A on TCP");
        tx.on_response(response(&inv, 200), t0);
        assert_eq!(tx.state(), State::Accepted);
        assert!(matches!(
            tx.on_response(response(&inv, 200), t0)[..],
            [ClientOutput::Response(_)]
        ));
        tx.on_timer(t0 + Duration::from_secs(32));
        assert_eq!(tx.state(), State::Terminated);
    }

    #[test]
    fn non_invite_client_caps_at_t2() {
        let t0 = Instant::now();
        let req = request("OPTIONS");
        let (mut tx, _) = ClientTransaction::new(req.clone(), false, Timers::default(), t0);
        let mut at = t0;
        let mut gaps = Vec::new();
        for _ in 0..6 {
            let next = tx.deadline().unwrap();
            tx.on_timer(next);
            gaps.push((next - at).as_millis());
            at = next;
        }
        assert_eq!(gaps, vec![500, 1000, 2000, 4000, 4000, 4000]);

        // A 1xx keeps Timer E at T2; a final response starts Timer K.
        tx.on_response(response(&req, 100), at);
        let out = tx.on_response(response(&req, 200), at);
        assert!(matches!(out[..], [ClientOutput::Response(_)]));
        assert_eq!(tx.deadline(), Some(at + Duration::from_secs(5)));
    }

    #[test]
    fn invite_server_sends_trying_then_retransmits_failure_until_ack() {
        let t0 = Instant::now();
        let inv = request("INVITE");
        let mut tx = ServerTransaction::new(inv.clone(), false, Timers::default(), t0);
        let out = tx.on_timer(t0 + TRYING_DELAY);
        let [ServerOutput::Send(trying)] = &out[..] else {
            panic!("{out:?}")
        };
        assert_eq!(trying.status, 100);
        // A retransmitted INVITE gets the 100 again.
        assert_eq!(tx.on_request(inv.clone(), t0).len(), 1);

        tx.on_response(response(&inv, 486), t0).unwrap();
        assert_eq!(tx.state(), State::Completed);
        // Timer G: 0.5, 1, 2, 4, 4 s.
        let mut at = t0;
        let mut gaps = Vec::new();
        for _ in 0..5 {
            let next = tx.deadline().unwrap();
            assert_eq!(tx.on_timer(next).len(), 1);
            gaps.push((next - at).as_millis());
            at = next;
        }
        assert_eq!(gaps, vec![500, 1000, 2000, 4000, 4000]);

        let mut ack = inv.clone();
        ack.method = Method::Ack;
        assert!(tx.on_request(ack, at).is_empty());
        assert_eq!(tx.state(), State::Confirmed);
        tx.on_timer(at + Duration::from_secs(5));
        assert_eq!(tx.state(), State::Terminated);
    }

    #[test]
    fn invite_server_times_out_without_ack() {
        let t0 = Instant::now();
        let inv = request("INVITE");
        let mut tx = ServerTransaction::new(inv.clone(), true, Timers::default(), t0);
        tx.on_response(response(&inv, 404), t0).unwrap();
        let out = tx.on_timer(t0 + Duration::from_secs(32));
        assert_eq!(out, vec![ServerOutput::Timeout]);
        assert_eq!(tx.state(), State::Terminated);
    }

    #[test]
    fn invite_server_accepted_passes_ack_up() {
        let t0 = Instant::now();
        let inv = request("INVITE");
        let mut tx = ServerTransaction::new(inv.clone(), false, Timers::default(), t0);
        tx.on_response(response(&inv, 200), t0).unwrap();
        assert_eq!(tx.state(), State::Accepted);
        // INVITE retransmissions are absorbed; the TU retransmits the 2xx.
        assert!(tx.on_request(inv.clone(), t0).is_empty());
        assert!(tx.on_response(response(&inv, 200), t0).is_ok());
        let mut ack = inv.clone();
        ack.method = Method::Ack;
        assert!(matches!(tx.on_request(ack, t0)[..], [ServerOutput::Ack(_)]));
        assert!(tx.on_response(response(&inv, 486), t0).is_err());
    }

    #[test]
    fn non_invite_server_on_tcp_ends_with_its_response() {
        let t0 = Instant::now();
        let req = request("REGISTER");
        let mut tx = ServerTransaction::new(req.clone(), true, Timers::default(), t0);
        assert_eq!(tx.deadline(), None, "no 100 Trying for non-INVITE");
        assert!(tx.on_request(req.clone(), t0).is_empty(), "nothing sent yet");
        tx.on_response(response(&req, 200), t0).unwrap();
        assert_eq!(tx.state(), State::Terminated);
    }
}
