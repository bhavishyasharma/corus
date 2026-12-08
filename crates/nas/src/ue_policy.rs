//! The UE policy delivery service (TS 24.501 Annex D) and URSP (TS 24.526
//! §5.2): what the PCF sends the UE, through the AMF, in a UE policy
//! container (payload container type 5 of DL and UL NAS TRANSPORT).
//!
//! A UE policy delivery message is a PTI and a message type, then its IEs;
//! it has no extended protocol discriminator. MANAGE UE POLICY COMMAND
//! carries a UE policy section management list: per PLMN, instructions
//! that each replace one UE policy section (identified by its UPSC) with
//! UE policy parts, or delete it (no parts). A URSP part is a list of URSP
//! rules: traffic descriptors and the route selection descriptors that
//! traffic takes.

use crate::Error;
use crate::types::{PlmnId, SNssai};

/// Message types (TS 24.501 Table D.6.1.1).
pub mod message_type {
    pub const MANAGE_UE_POLICY_COMMAND: u8 = 0x01;
    pub const MANAGE_UE_POLICY_COMPLETE: u8 = 0x02;
    pub const MANAGE_UE_POLICY_COMMAND_REJECT: u8 = 0x03;
    pub const UE_STATE_INDICATION: u8 = 0x04;
}

/// UE policy part types (TS 24.501 §D.6.2).
pub const PART_URSP: u8 = 0x01;

/// A traffic descriptor component (TS 24.526 Table 5.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Traffic {
    /// All traffic; the only component when present.
    MatchAll,
    /// An application: its OS (a UUID) and the OS's ID for it.
    OsAppId {
        os: [u8; 16],
        app: String,
    },
    Ipv4Remote {
        address: [u8; 4],
        mask: [u8; 4],
    },
    /// An IPv6 remote address and prefix length (type 0x21).
    Ipv6Remote {
        address: [u8; 16],
        prefix_length: u8,
    },
    Protocol(u8),
    RemotePort(u16),
    RemotePortRange(u16, u16),
    Dnn(String),
}

/// A route selection descriptor component (TS 24.526 Table 5.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// SSC mode 1 to 3.
    SscMode(u8),
    Snssai(SNssai),
    Dnn(String),
    /// PDU session type (TS 24.501 §9.11.4.11): 1 IPv4, 2 IPv6, 3 IPv4v6.
    PduSessionType(u8),
}

/// A route selection descriptor: its precedence and components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSelection {
    pub precedence: u8,
    pub components: Vec<Route>,
}

/// A URSP rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrspRule {
    pub precedence: u8,
    pub traffic: Vec<Traffic>,
    pub routes: Vec<RouteSelection>,
}

/// One instruction: the UE policy section `upsc` becomes `parts` (type,
/// contents); with no parts, it is deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    pub upsc: u16,
    pub parts: Vec<(u8, Vec<u8>)>,
}

/// A UE policy delivery message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// MANAGE UE POLICY COMMAND: instructions, per PLMN.
    Command {
        pti: u8,
        sublists: Vec<(PlmnId, Vec<Instruction>)>,
    },
    Complete {
        pti: u8,
    },
    /// MANAGE UE POLICY COMMAND REJECT, with its UE policy section
    /// management result (TS 24.501 §D.6.3) as octets.
    Reject {
        pti: u8,
        result: Vec<u8>,
    },
    /// UE STATE INDICATION, its IEs as octets.
    UeStateIndication {
        pti: u8,
        rest: Vec<u8>,
    },
}

// ---- Encoding -----------------------------------------------------------

fn put_len16(out: &mut Vec<u8>, body: &[u8]) -> Result<(), Error> {
    let len = u16::try_from(body.len()).map_err(|_| Error::TooLong(body.len()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    Ok(())
}

fn put_len8(out: &mut Vec<u8>, body: &[u8]) -> Result<(), Error> {
    let len = u8::try_from(body.len()).map_err(|_| Error::TooLong(body.len()))?;
    out.push(len);
    out.extend_from_slice(body);
    Ok(())
}

/// A DNN as APN labels (TS 23.003 §9.1).
fn apn(dnn: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in dnn.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out
}

fn from_apn(v: &[u8]) -> String {
    let mut labels = Vec::new();
    let mut r = v;
    while let Some((&n, rest)) = r.split_first() {
        let n = usize::from(n).min(rest.len());
        labels.push(String::from_utf8_lossy(&rest[..n]).into_owned());
        r = &rest[n..];
    }
    labels.join(".")
}

fn encode_traffic(t: &Traffic, out: &mut Vec<u8>) -> Result<(), Error> {
    match t {
        Traffic::MatchAll => out.push(0x01),
        Traffic::OsAppId { os, app } => {
            out.push(0x08);
            out.extend_from_slice(os);
            put_len8(out, app.as_bytes())?;
        }
        Traffic::Ipv4Remote { address, mask } => {
            out.push(0x10);
            out.extend_from_slice(address);
            out.extend_from_slice(mask);
        }
        Traffic::Ipv6Remote { address, prefix_length } => {
            out.push(0x21);
            out.extend_from_slice(address);
            out.push(*prefix_length);
        }
        Traffic::Protocol(p) => out.extend_from_slice(&[0x30, *p]),
        Traffic::RemotePort(p) => {
            out.push(0x50);
            out.extend_from_slice(&p.to_be_bytes());
        }
        Traffic::RemotePortRange(l, h) => {
            out.push(0x51);
            out.extend_from_slice(&l.to_be_bytes());
            out.extend_from_slice(&h.to_be_bytes());
        }
        Traffic::Dnn(d) => {
            out.push(0x88);
            put_len8(out, &apn(d))?;
        }
    }
    Ok(())
}

fn encode_route(r: &Route, out: &mut Vec<u8>) -> Result<(), Error> {
    match r {
        Route::SscMode(m) => out.extend_from_slice(&[0x01, m & 0x07]),
        Route::Snssai(s) => {
            out.push(0x02);
            put_len8(out, &s.encode())?;
        }
        Route::Dnn(d) => {
            out.push(0x04);
            put_len8(out, &apn(d))?;
        }
        Route::PduSessionType(t) => out.extend_from_slice(&[0x08, t & 0x07]),
    }
    Ok(())
}

/// A URSP UE policy part's contents (TS 24.526 §5.2).
pub fn encode_ursp(rules: &[UrspRule]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for rule in rules {
        let mut body = vec![rule.precedence];
        let mut td = Vec::new();
        for t in &rule.traffic {
            encode_traffic(t, &mut td)?;
        }
        put_len16(&mut body, &td)?;
        let mut list = Vec::new();
        for rsd in &rule.routes {
            let mut contents = Vec::new();
            for c in &rsd.components {
                encode_route(c, &mut contents)?;
            }
            let mut d = vec![rsd.precedence];
            put_len16(&mut d, &contents)?;
            put_len16(&mut list, &d)?;
        }
        put_len16(&mut body, &list)?;
        put_len16(&mut out, &body)?;
    }
    Ok(out)
}

impl Message {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        use message_type as m;
        Ok(match self {
            Message::Command { pti, sublists } => {
                let mut list = Vec::new();
                for (plmn, instructions) in sublists {
                    let mut sublist = plmn.encode()?.to_vec();
                    for i in instructions {
                        let mut instruction = i.upsc.to_be_bytes().to_vec();
                        for (kind, contents) in &i.parts {
                            let mut part = vec![*kind & 0x0f];
                            part.extend_from_slice(contents);
                            put_len16(&mut instruction, &part)?;
                        }
                        put_len16(&mut sublist, &instruction)?;
                    }
                    put_len16(&mut list, &sublist)?;
                }
                let mut out = vec![*pti, m::MANAGE_UE_POLICY_COMMAND];
                put_len16(&mut out, &list)?;
                out
            }
            Message::Complete { pti } => vec![*pti, m::MANAGE_UE_POLICY_COMPLETE],
            Message::Reject { pti, result } => {
                let mut out = vec![*pti, m::MANAGE_UE_POLICY_COMMAND_REJECT];
                put_len16(&mut out, result)?;
                out
            }
            Message::UeStateIndication { pti, rest } => {
                let mut out = vec![*pti, m::UE_STATE_INDICATION];
                out.extend_from_slice(rest);
                out
            }
        })
    }
}

// ---- Decoding -----------------------------------------------------------

struct Reader<'a> {
    v: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(v: &'a [u8]) -> Self {
        Reader { v, at: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.at + n;
        let s = self.v.get(self.at..end).ok_or(Error::Truncated {
            at: self.at,
            needed: end.saturating_sub(self.v.len()),
        })?;
        self.at = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, Error> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn lv16(&mut self) -> Result<&'a [u8], Error> {
        let n = usize::from(self.u16()?);
        self.take(n)
    }

    fn lv8(&mut self) -> Result<&'a [u8], Error> {
        let n = usize::from(self.u8()?);
        self.take(n)
    }

    fn done(&self) -> bool {
        self.at >= self.v.len()
    }
}

fn decode_traffic(v: &[u8]) -> Result<Vec<Traffic>, Error> {
    let mut r = Reader::new(v);
    let mut out = Vec::new();
    while !r.done() {
        out.push(match r.u8()? {
            0x01 => Traffic::MatchAll,
            0x08 => {
                let os: [u8; 16] = r.take(16)?.try_into().expect("16 octets");
                let app = String::from_utf8_lossy(r.lv8()?).into_owned();
                Traffic::OsAppId { os, app }
            }
            0x10 => Traffic::Ipv4Remote {
                address: r.take(4)?.try_into().expect("4 octets"),
                mask: r.take(4)?.try_into().expect("4 octets"),
            },
            0x21 => Traffic::Ipv6Remote {
                address: r.take(16)?.try_into().expect("16 octets"),
                prefix_length: r.u8()?,
            },
            0x30 => Traffic::Protocol(r.u8()?),
            0x50 => Traffic::RemotePort(r.u16()?),
            0x51 => Traffic::RemotePortRange(r.u16()?, r.u16()?),
            0x88 => Traffic::Dnn(from_apn(r.lv8()?)),
            _ => return Err(Error::Invalid("traffic descriptor component type")),
        });
    }
    Ok(out)
}

fn decode_routes(v: &[u8]) -> Result<Vec<Route>, Error> {
    let mut r = Reader::new(v);
    let mut out = Vec::new();
    while !r.done() {
        out.push(match r.u8()? {
            0x01 => Route::SscMode(r.u8()? & 0x07),
            0x02 => Route::Snssai(SNssai::decode(r.lv8()?)?),
            0x04 => Route::Dnn(from_apn(r.lv8()?)),
            0x08 => Route::PduSessionType(r.u8()? & 0x07),
            _ => return Err(Error::Invalid("route selection descriptor component type")),
        });
    }
    Ok(out)
}

/// The URSP rules of a URSP UE policy part.
pub fn decode_ursp(v: &[u8]) -> Result<Vec<UrspRule>, Error> {
    let mut r = Reader::new(v);
    let mut rules = Vec::new();
    while !r.done() {
        let mut rule = Reader::new(r.lv16()?);
        let precedence = rule.u8()?;
        let traffic = decode_traffic(rule.lv16()?)?;
        let mut list = Reader::new(rule.lv16()?);
        let mut routes = Vec::new();
        while !list.done() {
            let mut d = Reader::new(list.lv16()?);
            let precedence = d.u8()?;
            routes.push(RouteSelection {
                precedence,
                components: decode_routes(d.lv16()?)?,
            });
        }
        rules.push(UrspRule {
            precedence,
            traffic,
            routes,
        });
    }
    Ok(rules)
}

impl Message {
    pub fn decode(v: &[u8]) -> Result<Self, Error> {
        use message_type as m;
        let mut r = Reader::new(v);
        let pti = r.u8()?;
        Ok(match r.u8()? {
            m::MANAGE_UE_POLICY_COMMAND => {
                let mut list = Reader::new(r.lv16()?);
                let mut sublists = Vec::new();
                while !list.done() {
                    let mut sub = Reader::new(list.lv16()?);
                    let plmn = PlmnId::decode(sub.take(3)?.try_into().expect("3 octets"))?;
                    let mut instructions = Vec::new();
                    while !sub.done() {
                        let mut i = Reader::new(sub.lv16()?);
                        let upsc = i.u16()?;
                        let mut parts = Vec::new();
                        while !i.done() {
                            let part = i.lv16()?;
                            let (&kind, contents) = part.split_first().ok_or(Error::Invalid("empty UE policy part"))?;
                            parts.push((kind & 0x0f, contents.to_vec()));
                        }
                        instructions.push(Instruction { upsc, parts });
                    }
                    sublists.push((plmn, instructions));
                }
                Message::Command { pti, sublists }
            }
            m::MANAGE_UE_POLICY_COMPLETE => Message::Complete { pti },
            m::MANAGE_UE_POLICY_COMMAND_REJECT => Message::Reject {
                pti,
                result: r.lv16()?.to_vec(),
            },
            m::UE_STATE_INDICATION => Message::UeStateIndication {
                pti,
                rest: v[2..].to_vec(),
            },
            _ => return Err(Error::Invalid("UE policy delivery message type")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> Vec<UrspRule> {
        vec![
            UrspRule {
                precedence: 10,
                traffic: vec![Traffic::Dnn("ims".into())],
                routes: vec![RouteSelection {
                    precedence: 1,
                    components: vec![
                        Route::Snssai(SNssai::new(1, Some([0, 0, 1]))),
                        Route::Dnn("ims".into()),
                        Route::SscMode(1),
                        Route::PduSessionType(1),
                    ],
                }],
            },
            UrspRule {
                precedence: 255,
                traffic: vec![Traffic::MatchAll],
                routes: vec![RouteSelection {
                    precedence: 1,
                    components: vec![Route::Dnn("internet".into())],
                }],
            },
        ]
    }

    #[test]
    fn ursp_round_trip() {
        let octets = encode_ursp(&rules()).unwrap();
        // The second rule exactly: length 22, precedence 255, a match-all
        // traffic descriptor (length 1), an RSD list (length 16) of one RSD
        // (length 14: precedence 1, contents of length 11: the DNN
        // "internet").
        let second = [
            0x00, 0x16, 0xff, 0x00, 0x01, 0x01, 0x00, 0x10, 0x00, 0x0e, 0x01, 0x00, 0x0b, 0x04, 0x09, 0x08, b'i', b'n',
            b't', b'e', b'r', b'n', b'e', b't',
        ];
        assert!(octets.ends_with(&second), "{octets:02x?}");
        assert_eq!(decode_ursp(&octets).unwrap(), rules());
        let app = vec![UrspRule {
            precedence: 5,
            traffic: vec![
                Traffic::OsAppId {
                    os: [7; 16],
                    app: "com.example.game".into(),
                },
                Traffic::Ipv4Remote {
                    address: [10, 201, 0, 2],
                    mask: [255; 4],
                },
                Traffic::Ipv6Remote {
                    address: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5],
                    prefix_length: 128,
                },
                Traffic::Protocol(17),
                Traffic::RemotePort(5000),
                Traffic::RemotePortRange(6000, 6010),
            ],
            routes: vec![],
        }];
        assert_eq!(decode_ursp(&encode_ursp(&app).unwrap()).unwrap(), app);
    }

    #[test]
    fn command_round_trip() {
        let part = encode_ursp(&rules()).unwrap();
        let command = Message::Command {
            pti: 1,
            sublists: vec![(
                PlmnId::new("001", "01"),
                vec![
                    Instruction {
                        upsc: 1,
                        parts: vec![(PART_URSP, part.clone())],
                    },
                    Instruction { upsc: 2, parts: vec![] },
                ],
            )],
        };
        let octets = command.encode().unwrap();
        assert_eq!(&octets[..2], &[1, message_type::MANAGE_UE_POLICY_COMMAND]);
        let list_len = usize::from(u16::from_be_bytes([octets[2], octets[3]]));
        assert_eq!(list_len, octets.len() - 4);
        // Sublist: its length, the PLMN, then the first instruction's length
        // and UPSC, then its part's length and type.
        assert_eq!(&octets[6..9], &[0x00, 0xf1, 0x10], "PLMN 001/01");
        assert_eq!(&octets[11..13], &[0x00, 0x01], "UPSC 1");
        assert_eq!(octets[15], PART_URSP);
        assert_eq!(Message::decode(&octets).unwrap(), command);

        let complete = Message::Complete { pti: 1 }.encode().unwrap();
        assert_eq!(complete, [1, 2]);
        assert_eq!(Message::decode(&complete).unwrap(), Message::Complete { pti: 1 });
        let reject = Message::Reject {
            pti: 1,
            result: vec![1, 2, 3],
        };
        assert_eq!(Message::decode(&reject.encode().unwrap()).unwrap(), reject);
        assert!(Message::decode(&[1, 9]).is_err());
    }
}
