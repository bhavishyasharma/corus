//! A RADIUS client for the DN-AAA (TS 29.561; RFC 2865, with EAP as in RFC
//! 3579): Access-Requests carrying the UE's EAP messages, answered with an
//! Access-Challenge (the DN's next EAP message), Access-Accept or
//! Access-Reject; Accounting-Requests (RFC 2866) for the sessions it
//! authenticated; and the Disconnect-Requests it sends (RFC 5176).
//!
//! Every Access-Request carries a Message-Authenticator, and the answer's
//! Response Authenticator and Message-Authenticator are checked. A request
//! is sent again on timeout, from its own socket.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use tokio::net::UdpSocket;

const ACCESS_REQUEST: u8 = 1;
const ACCESS_ACCEPT: u8 = 2;
const ACCESS_REJECT: u8 = 3;
const ACCESS_CHALLENGE: u8 = 11;
const ACCOUNTING_REQUEST: u8 = 4;
const ACCOUNTING_RESPONSE: u8 = 5;
pub const DISCONNECT_REQUEST: u8 = 40;
pub const DISCONNECT_ACK: u8 = 41;
pub const DISCONNECT_NAK: u8 = 42;

/// Acct-Status-Type values (RFC 2866 §5.1).
pub const ACCOUNTING_START: u32 = 1;
pub const ACCOUNTING_STOP: u32 = 2;

/// Attribute types (RFC 2865 §5, RFC 3579 §3).
pub mod attr {
    pub const USER_NAME: u8 = 1;
    pub const FRAMED_IP_ADDRESS: u8 = 8;
    pub const STATE: u8 = 24;
    pub const CALLING_STATION_ID: u8 = 31;
    pub const NAS_IDENTIFIER: u8 = 32;
    pub const EAP_MESSAGE: u8 = 79;
    pub const MESSAGE_AUTHENTICATOR: u8 = 80;
    pub const ACCT_STATUS_TYPE: u8 = 40;
    pub const ACCT_INPUT_OCTETS: u8 = 42;
    pub const ACCT_OUTPUT_OCTETS: u8 = 43;
    pub const ACCT_SESSION_ID: u8 = 44;
    pub const ACCT_SESSION_TIME: u8 = 46;
    pub const ACCT_TERMINATE_CAUSE: u8 = 49;
    pub const ACCT_INPUT_GIGAWORDS: u8 = 52;
    pub const ACCT_OUTPUT_GIGAWORDS: u8 = 53;
    /// RFC 5176 §3.5.
    pub const ERROR_CAUSE: u8 = 101;
}

/// A RADIUS packet: code, identifier, authenticator and attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub code: u8,
    pub id: u8,
    pub authenticator: [u8; 16],
    pub attributes: Vec<(u8, Vec<u8>)>,
}

impl Packet {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.code, self.id, 0, 0];
        out.extend_from_slice(&self.authenticator);
        for (t, v) in &self.attributes {
            out.push(*t);
            out.push(u8::try_from(v.len() + 2).unwrap_or(u8::MAX));
            out.extend_from_slice(v);
        }
        let len = u16::try_from(out.len()).unwrap_or(u16::MAX);
        out[2..4].copy_from_slice(&len.to_be_bytes());
        out
    }

    pub fn decode(b: &[u8]) -> Option<Packet> {
        let len = usize::from(u16::from_be_bytes([*b.get(2)?, *b.get(3)?]));
        let b = b.get(..len)?;
        let mut attributes = Vec::new();
        let mut rest = b.get(20..)?;
        while !rest.is_empty() {
            let n = usize::from(*rest.get(1)?);
            if n < 2 {
                return None;
            }
            attributes.push((rest[0], rest.get(2..n)?.to_vec()));
            rest = &rest[n..];
        }
        Some(Packet {
            code: b[0],
            id: b[1],
            authenticator: b[4..20].try_into().ok()?,
            attributes,
        })
    }

    /// The values of attribute `t`, joined (as EAP-Message is split).
    pub fn joined(&self, t: u8) -> Option<Vec<u8>> {
        let parts: Vec<&Vec<u8>> = self
            .attributes
            .iter()
            .filter(|(a, _)| *a == t)
            .map(|(_, v)| v)
            .collect();
        (!parts.is_empty()).then(|| parts.into_iter().flatten().copied().collect())
    }

    /// Set the Message-Authenticator: HMAC-MD5 of the packet with the
    /// attribute zeroed and `authenticator` in the header (RFC 3579 §3.2).
    fn sign(&mut self, secret: &[u8], authenticator: [u8; 16]) {
        self.attributes.retain(|(t, _)| *t != attr::MESSAGE_AUTHENTICATOR);
        self.attributes.push((attr::MESSAGE_AUTHENTICATOR, vec![0; 16]));
        let mut zeroed = self.clone();
        zeroed.authenticator = authenticator;
        let mut mac = <Hmac<Md5> as Mac>::new_from_slice(secret).expect("any key length");
        mac.update(&zeroed.encode());
        let tag = mac.finalize().into_bytes().to_vec();
        if let Some(a) = self.attributes.last_mut() {
            a.1 = tag;
        }
    }

    /// Whether the Message-Authenticator is right, for `authenticator` in
    /// the header.
    fn signed(&self, secret: &[u8], authenticator: [u8; 16]) -> bool {
        let Some((_, tag)) = self.attributes.iter().find(|(t, _)| *t == attr::MESSAGE_AUTHENTICATOR) else {
            return false;
        };
        let mut zeroed = self.clone();
        zeroed.authenticator = authenticator;
        for a in &mut zeroed.attributes {
            if a.0 == attr::MESSAGE_AUTHENTICATOR {
                a.1 = vec![0; 16];
            }
        }
        let mut mac = <Hmac<Md5> as Mac>::new_from_slice(secret).expect("any key length");
        mac.update(&zeroed.encode());
        mac.verify_slice(tag).is_ok()
    }

    /// The Response Authenticator of an answer to a request with
    /// `request_authenticator` (RFC 2865 §3).
    fn response_authenticator(&self, request_authenticator: [u8; 16], secret: &[u8]) -> [u8; 16] {
        let mut p = self.clone();
        p.authenticator = request_authenticator;
        let mut md5 = Md5::new();
        md5.update(p.encode());
        md5.update(secret);
        md5.finalize().into()
    }

    /// The Request Authenticator of an Accounting-Request (RFC 2866 §3) or
    /// a Disconnect-Request (RFC 5176 §2.3): MD5 of the packet with a zero
    /// authenticator, and the secret.
    pub fn request_authenticator(&self, secret: &[u8]) -> [u8; 16] {
        self.response_authenticator([0; 16], secret)
    }

    /// Whether a Disconnect-Request is from a peer with `secret`: its
    /// Request Authenticator, and its Message-Authenticator if it has one.
    pub fn authentic_request(&self, secret: &[u8]) -> bool {
        let signed =
            !self.attributes.iter().any(|(t, _)| *t == attr::MESSAGE_AUTHENTICATOR) || self.signed(secret, [0; 16]);
        self.authenticator == self.request_authenticator(secret) && signed
    }

    /// An answer as a server sends it to the request with
    /// `request_authenticator`: signed, with its Response Authenticator.
    pub fn answer(mut self, request_authenticator: [u8; 16], secret: &[u8]) -> Vec<u8> {
        self.sign(secret, request_authenticator);
        self.authenticator = self.response_authenticator(request_authenticator, secret);
        self.encode()
    }
}

/// The DN-AAA's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The next EAP message for the UE, and the State to send back.
    Challenge { eap: Vec<u8>, state: Option<Vec<u8>> },
    /// Authenticated: the EAP-Success, and an address for the UE if the
    /// DN-AAA gives one.
    Accept {
        eap: Option<Vec<u8>>,
        framed_ip: Option<std::net::Ipv4Addr>,
    },
    /// Not authenticated: the EAP-Failure.
    Reject { eap: Option<Vec<u8>> },
}

/// The UE's EAP message and what goes with it.
#[derive(Debug, Clone, Default)]
pub struct Request<'a> {
    pub user_name: &'a [u8],
    pub eap: &'a [u8],
    pub state: Option<&'a [u8]>,
    /// The UE's MSISDN, as TS 29.561 has it.
    pub calling_station_id: Option<&'a str>,
}

/// A DN-AAA server.
#[derive(Debug)]
pub struct Client {
    server: SocketAddr,
    secret: Vec<u8>,
    timeout: Duration,
    attempts: u32,
    next_id: AtomicU8,
}

impl Client {
    pub fn new(server: SocketAddr, secret: &str, timeout: Duration) -> Self {
        let mut id = [0u8; 1];
        getrandom::fill(&mut id).expect("randomness");
        Client {
            server,
            secret: secret.as_bytes().to_vec(),
            timeout,
            attempts: 3,
            next_id: AtomicU8::new(id[0]),
        }
    }

    /// An Access-Request with the UE's EAP message: the DN-AAA's answer.
    pub async fn access_request(&self, r: &Request<'_>) -> anyhow::Result<Answer> {
        let mut authenticator = [0u8; 16];
        getrandom::fill(&mut authenticator).expect("randomness");
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut attributes = vec![(attr::USER_NAME, r.user_name.to_vec())];
        if let Some(c) = r.calling_station_id {
            attributes.push((attr::CALLING_STATION_ID, c.as_bytes().to_vec()));
        }
        attributes.push((attr::NAS_IDENTIFIER, b"corus-smf".to_vec()));
        for chunk in r.eap.chunks(253) {
            attributes.push((attr::EAP_MESSAGE, chunk.to_vec()));
        }
        if let Some(s) = r.state {
            attributes.push((attr::STATE, s.to_vec()));
        }
        let mut request = Packet {
            code: ACCESS_REQUEST,
            id,
            authenticator,
            attributes,
        };
        request.sign(&self.secret, authenticator);
        let answer = self.exchange(&request, authenticator, true).await?;
        match answer.code {
            ACCESS_CHALLENGE => Ok(Answer::Challenge {
                eap: answer
                    .joined(attr::EAP_MESSAGE)
                    .ok_or_else(|| anyhow::anyhow!("Access-Challenge without an EAP-Message"))?,
                state: answer.joined(attr::STATE),
            }),
            ACCESS_ACCEPT => Ok(Answer::Accept {
                eap: answer.joined(attr::EAP_MESSAGE),
                framed_ip: answer
                    .joined(attr::FRAMED_IP_ADDRESS)
                    .and_then(|v| <[u8; 4]>::try_from(v).ok())
                    .map(std::net::Ipv4Addr::from),
            }),
            ACCESS_REJECT => Ok(Answer::Reject {
                eap: answer.joined(attr::EAP_MESSAGE),
            }),
            other => Err(anyhow::anyhow!("RADIUS code {other} not expected")),
        }
    }

    /// An Accounting-Request with `attributes` (RFC 2866), answered by an
    /// Accounting-Response.
    pub async fn accounting_request(&self, attributes: Vec<(u8, Vec<u8>)>) -> anyhow::Result<()> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut request = Packet {
            code: ACCOUNTING_REQUEST,
            id,
            authenticator: [0; 16],
            attributes,
        };
        request.attributes.push((attr::NAS_IDENTIFIER, b"corus-smf".to_vec()));
        request.authenticator = request.request_authenticator(&self.secret);
        let answer = self.exchange(&request, request.authenticator, false).await?;
        anyhow::ensure!(
            answer.code == ACCOUNTING_RESPONSE,
            "RADIUS code {} not expected",
            answer.code
        );
        Ok(())
    }

    /// Send `request` (again on timeout) until an answer that authenticates
    /// comes back; with `signed`, it must carry a Message-Authenticator.
    async fn exchange(&self, request: &Packet, authenticator: [u8; 16], signed: bool) -> anyhow::Result<Packet> {
        let (bytes, id) = (request.encode(), request.id);
        let bind: SocketAddr = if self.server.is_ipv4() {
            "0.0.0.0:0".parse()?
        } else {
            "[::]:0".parse()?
        };
        let socket = UdpSocket::bind(bind).await?;
        socket.connect(self.server).await?;
        let mut buf = vec![0u8; 4096];
        for _ in 0..self.attempts {
            socket.send(&bytes).await?;
            let deadline = tokio::time::Instant::now() + self.timeout;
            loop {
                let Ok(received) = tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await else {
                    break;
                };
                let Some(answer) = Packet::decode(&buf[..received?]) else {
                    continue;
                };
                if answer.id != id
                    || answer.authenticator != answer.response_authenticator(authenticator, &self.secret)
                    || (signed && !answer.signed(&self.secret, authenticator))
                {
                    tracing::warn!(server = %self.server, "RADIUS answer that does not authenticate; ignored");
                    continue;
                }
                return Ok(answer);
            }
        }
        Err(anyhow::anyhow!("no answer from the DN-AAA at {}", self.server))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A request signs and decodes; an answer the server signs checks out
    /// against the request.
    #[test]
    fn signing() {
        let secret = b"s3cret";
        let authenticator = [7u8; 16];
        let mut request = Packet {
            code: ACCESS_REQUEST,
            id: 9,
            authenticator,
            attributes: vec![
                (attr::USER_NAME, b"ue".to_vec()),
                (attr::EAP_MESSAGE, vec![2, 1, 0, 7, 1, b'u', b'e']),
            ],
        };
        request.sign(secret, authenticator);
        let back = Packet::decode(&request.encode()).unwrap();
        assert!(back.signed(secret, authenticator));
        assert!(!back.signed(b"other", authenticator));

        let answer = Packet {
            code: ACCESS_ACCEPT,
            id: 9,
            authenticator: [0; 16],
            attributes: vec![(attr::EAP_MESSAGE, vec![3, 2, 0, 4])],
        }
        .answer(authenticator, secret);
        let answer = Packet::decode(&answer).unwrap();
        assert_eq!(
            answer.authenticator,
            answer.response_authenticator(authenticator, secret)
        );
        assert!(answer.signed(secret, authenticator));
        assert_eq!(answer.joined(attr::EAP_MESSAGE), Some(vec![3, 2, 0, 4]));
    }

    #[test]
    fn long_eap_is_split() {
        let eap = vec![0xab; 600];
        let mut p = Packet {
            code: ACCESS_REQUEST,
            id: 1,
            authenticator: [0; 16],
            attributes: eap.chunks(253).map(|c| (attr::EAP_MESSAGE, c.to_vec())).collect(),
        };
        p.sign(b"k", [0; 16]);
        let back = Packet::decode(&p.encode()).unwrap();
        assert_eq!(back.joined(attr::EAP_MESSAGE), Some(eap));
    }
}
