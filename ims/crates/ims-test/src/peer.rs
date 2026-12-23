//! Another network at the home network's IBCF (TS 24.229 §5.10): the
//! entry point of a SIP trunk or of another IMS, which answers the calls
//! the IBCF sends it and makes calls into the home network through the
//! IBCF.
//!
//! Everything it receives from the IBCF is checked for the home
//! network's topology: what the home network hides (§5.10.4) may appear
//! in no Via, Record-Route or Route of a request or response it gets.

use std::net::SocketAddr;
use std::time::Duration;

use corus_sip::{ClientEvent, Dialog, Endpoint, Headers, Inbound, Message, Method, Peer as SipPeer, Response};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::calls::{parse, response, sdp_at};

/// The headers topology hiding covers (§5.10.4.1).
const TOPOLOGY: &[&str] = &["Via", "Record-Route", "Route"];

/// The other network's entry point.
pub struct Network {
    pub endpoint: Endpoint,
    pub inbound: mpsc::Receiver<Inbound>,
    /// The home network's IBCF.
    pub ibcf: SocketAddr,
    /// Text that would show the home network's topology: its hosts'
    /// names and addresses, which no Via, Record-Route or Route may hold.
    pub hidden: Vec<String>,
    /// Its own domain, in its users' identities.
    pub domain: String,
}

impl std::fmt::Debug for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Network")
            .field("ibcf", &self.ibcf)
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

impl Network {
    /// Its entry point, listening at `local` (UDP and TCP).
    pub async fn at(local: SocketAddr, ibcf: SocketAddr, hidden: Vec<String>, domain: String) -> Network {
        let config = corus_sip::Config::new(local);
        let (endpoint, inbound) = Endpoint::bind(config).await.expect("peer endpoint");
        Network {
            endpoint,
            inbound,
            ibcf,
            hidden,
            domain,
        }
    }

    fn contact(&self) -> String {
        let addr = self.endpoint.local_addr(corus_sip::Transport::Udp).expect("an address");
        format!("<sip:trunk@{addr}>")
    }

    /// Whether `headers` show the home network's topology; the number of
    /// tokens (entries with `tokenized-by`, whose hosts are opaque) they
    /// hold otherwise. The top Via's `received` and `rport` are left out:
    /// this network's own transport adds them, from the address the
    /// request came from (RFC 3261 §18.2.1, RFC 3581).
    pub fn check(&self, what: &str, headers: &Headers) -> Result<usize, String> {
        let mut tokens = 0;
        for name in TOPOLOGY {
            for (i, entry) in headers.list(name).enumerate() {
                let mut lower = entry.to_ascii_lowercase();
                if i == 0 && *name == "Via" {
                    lower = lower
                        .split(';')
                        .filter(|p| {
                            let key = p.split('=').next().unwrap_or_default().trim();
                            key != "received" && key != "rport"
                        })
                        .collect::<Vec<_>>()
                        .join(";");
                }
                if lower.contains("tokenized-by=") {
                    tokens += 1;
                } else if let Some(h) = self.hidden.iter().find(|h| shows(&lower, &h.to_ascii_lowercase())) {
                    return Err(format!("{what}: {name} shows {h}: {entry}"));
                }
            }
        }
        Ok(tokens)
    }

    /// Answers one call (180, then 200 with SDP) and waits for its BYE;
    /// each request is checked for the home network's topology.
    pub async fn answer(&mut self, wait: Duration, say: &(dyn Fn(&str) + Sync)) -> Result<(), String> {
        let invite = loop {
            match timeout(wait, self.inbound.recv()).await {
                Ok(Some(Inbound::Request(r))) if r.request().method == Method::Invite => break r,
                Ok(Some(Inbound::Request(r))) => {
                    let method = r.request().method.clone();
                    r.respond(r.request().response(405, "Method Not Allowed"));
                    say(&format!("{method} refused"));
                }
                Ok(Some(_)) => {}
                Ok(None) => return Err("the endpoint closed".into()),
                Err(_) => return Err("no INVITE in time".into()),
            }
        };
        let got = invite.request().clone();
        let tokens = self.check("the INVITE", &got.headers)?;
        say(&format!(
            "ringing: {} for {}, {tokens} tokens",
            got.from().map(|f| f.to_string()).unwrap_or_default(),
            got.uri
        ));
        let contact = self.contact();
        invite.respond(response(&got, 180, "Ringing", &contact, None));
        invite.respond(response(&got, 200, "OK", &contact, Some(sdp_at(&self.endpoint))));
        say("answered");
        loop {
            match timeout(wait, self.inbound.recv()).await {
                Ok(Some(Inbound::Ack(ack, _))) => {
                    self.check("the ACK", &ack.headers)?;
                    say("call established");
                }
                Ok(Some(Inbound::Request(bye))) if bye.request().method == Method::Bye => {
                    self.check("the BYE", &bye.request().headers)?;
                    bye.respond(bye.request().response(200, "OK"));
                    say("call ended by the caller");
                    return Ok(());
                }
                Ok(Some(Inbound::Request(other))) => {
                    let method = other.request().method.clone();
                    self.check(&format!("the {method}"), &other.request().headers)?;
                    other.respond(other.request().response(200, "OK"));
                    say(&format!("{method} answered"));
                }
                Ok(Some(_)) => {}
                Ok(None) => return Err("the endpoint closed".into()),
                Err(_) => return Err("no BYE in time".into()),
            }
        }
    }

    /// Calls `to` from `user` through the IBCF, holds the call for `hold`
    /// and hangs up; each response is checked for the home network's
    /// topology, and the BYE goes along the route the call's 200 gave.
    pub async fn call(
        &mut self,
        user: &str,
        to: &str,
        hold: Duration,
        wait: Duration,
        say: &(dyn Fn(&str) + Sync),
    ) -> Result<(), String> {
        let tag = std::process::id();
        let text = format!(
            "INVITE {to} SIP/2.0\r\nMax-Forwards: 70\r\n\
             From: <sip:{user}@{domain};user=phone>;tag=peer-{tag}\r\nTo: <{to}>\r\n\
             Call-ID: peer-call-{tag}@{domain}\r\nCSeq: 1 INVITE\r\n\
             Contact: {contact}\r\nContent-Length: 0\r\n\r\n",
            domain = self.domain,
            contact = self.contact(),
        );
        let mut invite = parse(&text)?;
        invite.set_body(Some("application/sdp"), sdp_at(&self.endpoint).into_bytes());
        let ibcf = SipPeer::udp(self.ibcf);
        let mut handle = self.endpoint.send_request(invite, ibcf.clone());
        let ok = loop {
            match timeout(wait, handle.next()).await {
                Ok(Some(ClientEvent::Response(r))) if r.status >= 200 => break r,
                Ok(Some(ClientEvent::Response(r))) => {
                    self.check(&format!("the {}", r.status), &r.headers)?;
                    say(&format!("{} {}", r.status, r.reason));
                }
                Ok(other) => return Err(format!("no answer to the INVITE: {other:?}")),
                Err(_) => return Err("no answer to the INVITE in time".into()),
            }
        };
        if ok.status != 200 {
            return Err(format!("the call was answered {} {}", ok.status, ok.reason));
        }
        let tokens = self.check("the 200", &ok.headers)?;
        say(&format!("call answered, {tokens} tokens"));
        let mut dialog = Dialog::as_uac(handle.request(), &ok).map_err(|e| e.to_string())?;
        let mut ack = dialog.request(Method::Ack);
        ack.headers.push_front("Via", self.endpoint.via_to(&ibcf));
        self.endpoint
            .send(&Message::Request(ack), &ibcf)
            .await
            .map_err(|e| e.to_string())?;
        say("call established");
        tokio::time::sleep(hold).await;

        let bye = dialog.request(Method::Bye);
        let mut handle = self.endpoint.send_request(bye, ibcf);
        loop {
            match timeout(wait, handle.next()).await {
                Ok(Some(ClientEvent::Response(r))) if r.status >= 200 => return self.ended(&r, say),
                Ok(Some(ClientEvent::Response(_))) => {}
                Ok(other) => return Err(format!("no answer to the BYE: {other:?}")),
                Err(_) => return Err("no answer to the BYE in time".into()),
            }
        }
    }

    fn ended(&self, r: &Response, say: &(dyn Fn(&str) + Sync)) -> Result<(), String> {
        if r.status != 200 {
            return Err(format!("the BYE was answered {} {}", r.status, r.reason));
        }
        self.check("the BYE's 200", &r.headers)?;
        say("call ended");
        Ok(())
    }
}

/// Whether `entry` holds `hidden` as a whole: a host's name or address
/// not part of a longer one (`10.42.0.1` is not in `10.42.0.17`).
fn shows(entry: &str, hidden: &str) -> bool {
    let part = |c: char| c.is_ascii_alphanumeric() || c == '-';
    entry.match_indices(hidden).any(|(at, _)| {
        let before = entry[..at].chars().next_back();
        let after = entry[at + hidden.len()..].chars().next();
        let starts = !hidden.starts_with(part) || !before.is_some_and(|c| part(c) || c == '.');
        let ends = !hidden.ends_with(part) || !after.is_some_and(part);
        starts && ends
    })
}

#[cfg(test)]
mod tests {
    use super::{Headers, Network, shows};

    #[test]
    fn whole_hosts_only() {
        assert!(shows("sip/2.0/udp 10.42.0.1:5060;branch=z9", "10.42.0.1"));
        assert!(!shows("sip/2.0/udp 10.42.0.17:5062;branch=z9", "10.42.0.1"));
        assert!(!shows("sip/2.0/udp 110.42.0.1:5062", "10.42.0.1"));
        assert!(shows("<sip:scscf.ims.example:6060;lr>", "scscf.ims.example"));
        assert!(!shows("<sip:xscscf.ims.example;lr>", "scscf.ims.example"));
        assert!(shows("<sip:127.0.0.1:6060;lr>", ":6060"));
        assert!(!shows("<sip:127.0.0.1:60601;lr>", ":6060"));
    }

    /// The address the top Via's request came from is this network's own
    /// knowledge, not the home network's topology shown; below the top,
    /// it is.
    #[tokio::test]
    async fn where_a_request_came_from_is_no_leak() {
        let n = Network::at(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:5060".parse().unwrap(),
            vec!["10.42.0.15".into()],
            "peer.example.net".into(),
        )
        .await;
        let mut h = Headers::default();
        h.push(
            "Via",
            "SIP/2.0/UDP 0.0.0.0:5060;branch=z9hG4bK1;rport=5060;received=10.42.0.15",
        );
        assert_eq!(n.check("INVITE", &h), Ok(0));
        h.push("Via", "SIP/2.0/UDP 10.42.0.9:5060;branch=z9hG4bK0;received=10.42.0.15");
        assert!(n.check("INVITE", &h).is_err());
    }
}
