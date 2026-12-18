//! SDP (RFC 8866): session descriptions, as SIP bodies carry them in the
//! offer/answer model (RFC 3264).
//!
//! [`SessionDescription::parse`] reads a description into its session
//! part and its media descriptions, keeping every line it does not model
//! (`i=`, `u=`, `e=`, `p=`, `t=`, `r=`, `z=`, `k=`) in order, and every
//! attribute as written, so that what is parsed serialises again
//! ([`Display`](std::fmt::Display)) with nothing lost. The same types
//! build a description.
//!
//! On top: the direction attributes (§6.7), bandwidth (§5.8, with `RS`
//! and `RR` of RFC 3556 and `TIAS` of RFC 3890), `a=rtpmap` (§6.6),
//! `a=rtcp` (RFC 3605) and `a=rtcp-mux` (RFC 5761).

use std::fmt;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SdpError {
    #[error("SDP line {line}: {reason}")]
    Line { line: usize, reason: &'static str },
    #[error("SDP: no {0}= line")]
    Missing(char),
}

/// A session description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionDescription {
    pub origin: Origin,
    /// `s=`: the session name; `-` when it has none.
    pub name: String,
    /// The session-level lines this type does not model, in order: `i=`,
    /// `u=`, `e=` and `p=`, then `t=`, `r=` and `z=`, then `k=`.
    pub lines: Vec<(char, String)>,
    pub connection: Option<Connection>,
    pub bandwidths: Vec<Bandwidth>,
    pub attributes: Vec<Attribute>,
    pub media: Vec<Media>,
}

/// `o=` (§5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub username: String,
    pub session_id: String,
    pub session_version: u64,
    pub net_type: String,
    pub addr_type: String,
    pub address: String,
}

/// `c=` (§5.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    pub net_type: String,
    pub addr_type: String,
    /// The address, with any multicast TTL and count (`/ttl/n`).
    pub address: String,
}

impl Connection {
    pub fn new(address: IpAddr) -> Self {
        Connection {
            net_type: "IN".into(),
            addr_type: if address.is_ipv4() { "IP4" } else { "IP6" }.into(),
            address: address.to_string(),
        }
    }

    /// The unicast or multicast address, for `IN` (not, say, `PSTN`).
    pub fn ip(&self) -> Option<IpAddr> {
        if self.net_type != "IN" {
            return None;
        }
        self.address.split('/').next()?.parse().ok()
    }
}

/// `b=<type>:<bandwidth>` (§5.8): kilobits per second for `AS` and `CT`,
/// bits per second for `RS`, `RR` and `TIAS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bandwidth {
    pub kind: String,
    pub value: u64,
}

/// `a=<name>[:<value>]` (§5.13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    pub name: String,
    pub value: Option<String>,
}

impl Attribute {
    pub fn flag(name: &str) -> Self {
        Attribute {
            name: name.into(),
            value: None,
        }
    }

    pub fn value(name: &str, value: impl Into<String>) -> Self {
        Attribute {
            name: name.into(),
            value: Some(value.into()),
        }
    }
}

/// A media description: `m=` and the lines under it (§5.14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Media {
    /// `audio`, `video`, `text`, `application`, `message`, ...
    pub kind: String,
    /// 0 for a stream rejected or removed (RFC 3264 §6, §8.2).
    pub port: u16,
    /// The number of ports (`<port>/<number>`), if given.
    pub port_count: Option<u16>,
    /// The transport: `RTP/AVP`, `RTP/AVPF`, `TCP/MSRP`, `UDP/DTLS/SCTP`...
    pub proto: String,
    /// Formats: RTP payload types for RTP transports.
    pub formats: Vec<String>,
    /// The lines this type does not model: `i=` and `k=`.
    pub lines: Vec<(char, String)>,
    /// `c=` lines; several only for multicast.
    pub connections: Vec<Connection>,
    pub bandwidths: Vec<Bandwidth>,
    pub attributes: Vec<Attribute>,
}

/// The direction attributes (§6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    SendRecv,
    SendOnly,
    RecvOnly,
    Inactive,
}

impl Direction {
    pub fn name(self) -> &'static str {
        match self {
            Direction::SendRecv => "sendrecv",
            Direction::SendOnly => "sendonly",
            Direction::RecvOnly => "recvonly",
            Direction::Inactive => "inactive",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "sendrecv" => Direction::SendRecv,
            "sendonly" => Direction::SendOnly,
            "recvonly" => Direction::RecvOnly,
            "inactive" => Direction::Inactive,
            _ => return None,
        })
    }

    /// The direction the other side answers with (RFC 3264 §6.1).
    pub fn reversed(self) -> Self {
        match self {
            Direction::SendOnly => Direction::RecvOnly,
            Direction::RecvOnly => Direction::SendOnly,
            other => other,
        }
    }
}

/// `a=rtpmap:<payload type> <encoding name>/<clock rate>[/<parameters>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtpMap {
    pub encoding: String,
    pub clock_rate: u32,
    /// For audio, the number of channels.
    pub parameters: Option<String>,
}

fn find<'a>(attributes: &'a [Attribute], name: &str) -> Option<&'a Attribute> {
    attributes.iter().find(|a| a.name == name)
}

fn direction_of(attributes: &[Attribute]) -> Option<Direction> {
    attributes.iter().find_map(|a| Direction::from_name(&a.name))
}

fn bandwidth_of(bandwidths: &[Bandwidth], kind: &str) -> Option<u64> {
    bandwidths
        .iter()
        .find(|b| b.kind.eq_ignore_ascii_case(kind))
        .map(|b| b.value)
}

impl Media {
    pub fn new(kind: &str, port: u16, proto: &str, formats: &[&str]) -> Self {
        Media {
            kind: kind.into(),
            port,
            port_count: None,
            proto: proto.into(),
            formats: formats.iter().map(|f| f.to_string()).collect(),
            lines: Vec::new(),
            connections: Vec::new(),
            bandwidths: Vec::new(),
            attributes: Vec::new(),
        }
    }

    /// The first attribute named `name`.
    pub fn attribute(&self, name: &str) -> Option<&Attribute> {
        find(&self.attributes, name)
    }

    pub fn has(&self, name: &str) -> bool {
        self.attribute(name).is_some()
    }

    /// The media's own direction attribute, if it has one.
    pub fn own_direction(&self) -> Option<Direction> {
        direction_of(&self.attributes)
    }

    /// Replaces the media's direction attribute.
    pub fn set_direction(&mut self, direction: Direction) {
        self.attributes.retain(|a| Direction::from_name(&a.name).is_none());
        self.attributes.push(Attribute::flag(direction.name()));
    }

    pub fn bandwidth(&self, kind: &str) -> Option<u64> {
        bandwidth_of(&self.bandwidths, kind)
    }

    /// Whether the transport is RTP (RFC 3550): `RTP/AVP`, `RTP/SAVPF`,
    /// `UDP/TLS/RTP/SAVP` and the like.
    pub fn is_rtp(&self) -> bool {
        self.proto.split('/').any(|p| p == "RTP")
    }

    /// Whether the transport is over TCP: `TCP`, `TCP/MSRP`,
    /// `TCP/TLS/MSRP`, `TCP/RTP/AVP`...
    pub fn is_tcp(&self) -> bool {
        self.proto.split('/').next() == Some("TCP")
    }

    /// The format's `a=rtpmap`.
    pub fn rtpmap(&self, format: &str) -> Option<RtpMap> {
        self.attributes.iter().filter(|a| a.name == "rtpmap").find_map(|a| {
            let (pt, map) = a.value.as_deref()?.split_once(' ')?;
            if pt != format {
                return None;
            }
            let mut parts = map.trim().splitn(3, '/');
            Some(RtpMap {
                encoding: parts.next()?.to_string(),
                clock_rate: parts.next()?.parse().ok()?,
                parameters: parts.next().map(str::to_string),
            })
        })
    }

    /// The RTCP port and address of `a=rtcp` (RFC 3605), if given.
    pub fn rtcp(&self) -> Option<(u16, Option<IpAddr>)> {
        let value = self.attribute("rtcp")?.value.as_deref()?;
        let mut parts = value.split_whitespace();
        let port = parts.next()?.parse().ok()?;
        let address = match (parts.next(), parts.next(), parts.next()) {
            (Some("IN"), Some(_), Some(a)) => a.parse().ok(),
            _ => None,
        };
        Some((port, address))
    }
}

impl SessionDescription {
    /// A description with no media, from `address`.
    pub fn new(username: &str, session_id: &str, address: IpAddr) -> Self {
        let connection = Connection::new(address);
        SessionDescription {
            origin: Origin {
                username: username.into(),
                session_id: session_id.into(),
                session_version: 1,
                net_type: connection.net_type.clone(),
                addr_type: connection.addr_type.clone(),
                address: connection.address.clone(),
            },
            name: "-".into(),
            lines: vec![('t', "0 0".into())],
            connection: Some(connection),
            bandwidths: Vec::new(),
            attributes: Vec::new(),
            media: Vec::new(),
        }
    }

    pub fn attribute(&self, name: &str) -> Option<&Attribute> {
        find(&self.attributes, name)
    }

    /// The direction of the `index`th media: its own attribute, else the
    /// session's, else `sendrecv` (§6.7).
    pub fn direction(&self, index: usize) -> Direction {
        self.media
            .get(index)
            .and_then(Media::own_direction)
            .or_else(|| direction_of(&self.attributes))
            .unwrap_or(Direction::SendRecv)
    }

    /// The connection of the `index`th media: its own first, else the
    /// session's.
    pub fn connection(&self, index: usize) -> Option<&Connection> {
        self.media
            .get(index)
            .and_then(|m| m.connections.first())
            .or(self.connection.as_ref())
    }

    /// Parses a description; lines may end in CRLF or LF (§5).
    pub fn parse(text: &str) -> Result<Self, SdpError> {
        let mut lines = text
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .enumerate()
            .filter(|(_, l)| !l.is_empty())
            .map(|(n, l)| (n + 1, l));
        let bad = |line, reason| SdpError::Line { line, reason };
        let split = |(n, l): (usize, &str)| -> Result<(usize, char, String), SdpError> {
            let mut chars = l.chars();
            match (chars.next(), chars.next()) {
                (Some(t), Some('=')) if t.is_ascii_lowercase() => Ok((n, t, l[2..].to_string())),
                _ => Err(bad(n, "not <type>=<value>")),
            }
        };

        match lines.next().map(split).transpose()? {
            Some((_, 'v', v)) if v == "0" => {}
            Some((n, 'v', _)) => return Err(bad(n, "version other than 0")),
            Some((n, ..)) => return Err(bad(n, "does not start with v=")),
            None => return Err(SdpError::Missing('v')),
        }
        let mut origin = None;
        let mut name = None;
        let mut session = SessionDescription {
            origin: Origin {
                username: String::new(),
                session_id: String::new(),
                session_version: 0,
                net_type: String::new(),
                addr_type: String::new(),
                address: String::new(),
            },
            name: String::new(),
            lines: Vec::new(),
            connection: None,
            bandwidths: Vec::new(),
            attributes: Vec::new(),
            media: Vec::new(),
        };
        for line in lines {
            let (n, kind, value) = split(line)?;
            match (kind, session.media.last_mut()) {
                ('m', _) => session.media.push(parse_media(&value).ok_or(bad(n, "bad m= line"))?),
                ('o', None) if origin.is_none() => origin = Some(parse_origin(&value).ok_or(bad(n, "bad o= line"))?),
                ('s', None) if name.is_none() => name = Some(value),
                ('c', None) if session.connection.is_none() => {
                    session.connection = Some(parse_connection(&value).ok_or(bad(n, "bad c= line"))?)
                }
                ('c', Some(m)) => m
                    .connections
                    .push(parse_connection(&value).ok_or(bad(n, "bad c= line"))?),
                ('b', None) => session
                    .bandwidths
                    .push(parse_bandwidth(&value).ok_or(bad(n, "bad b= line"))?),
                ('b', Some(m)) => m.bandwidths.push(parse_bandwidth(&value).ok_or(bad(n, "bad b= line"))?),
                ('a', None) => session.attributes.push(parse_attribute(&value)),
                ('a', Some(m)) => m.attributes.push(parse_attribute(&value)),
                ('i' | 'k', Some(m)) => m.lines.push((kind, value)),
                ('i' | 'u' | 'e' | 'p' | 't' | 'r' | 'z' | 'k', None) => session.lines.push((kind, value)),
                _ => return Err(bad(n, "unexpected line")),
            }
        }
        session.origin = origin.ok_or(SdpError::Missing('o'))?;
        session.name = name.ok_or(SdpError::Missing('s'))?;
        Ok(session)
    }
}

fn parse_origin(value: &str) -> Option<Origin> {
    let parts: Vec<&str> = value.split(' ').collect();
    let [username, session_id, version, net_type, addr_type, address] = parts[..] else {
        return None;
    };
    Some(Origin {
        username: username.into(),
        session_id: session_id.into(),
        session_version: version.parse().ok()?,
        net_type: net_type.into(),
        addr_type: addr_type.into(),
        address: address.into(),
    })
}

fn parse_connection(value: &str) -> Option<Connection> {
    let parts: Vec<&str> = value.split(' ').collect();
    let [net_type, addr_type, address] = parts[..] else {
        return None;
    };
    Some(Connection {
        net_type: net_type.into(),
        addr_type: addr_type.into(),
        address: address.into(),
    })
}

fn parse_bandwidth(value: &str) -> Option<Bandwidth> {
    let (kind, value) = value.split_once(':')?;
    Some(Bandwidth {
        kind: kind.into(),
        value: value.trim().parse().ok()?,
    })
}

fn parse_attribute(value: &str) -> Attribute {
    match value.split_once(':') {
        Some((name, value)) => Attribute::value(name, value),
        None => Attribute::flag(value),
    }
}

fn parse_media(value: &str) -> Option<Media> {
    let mut parts = value.split(' ').filter(|p| !p.is_empty());
    let kind = parts.next()?;
    let port = parts.next()?;
    let (port, port_count) = match port.split_once('/') {
        Some((port, count)) => (port.parse().ok()?, Some(count.parse().ok()?)),
        None => (port.parse().ok()?, None),
    };
    let proto = parts.next()?;
    let mut media = Media::new(kind, port, proto, &[]);
    media.port_count = port_count;
    media.formats = parts.map(str::to_string).collect();
    Some(media)
}

impl fmt::Display for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "c={} {} {}\r\n", self.net_type, self.addr_type, self.address)
    }
}

fn write_common(f: &mut fmt::Formatter<'_>, bandwidths: &[Bandwidth], attributes: &[Attribute]) -> fmt::Result {
    for b in bandwidths {
        write!(f, "b={}:{}\r\n", b.kind, b.value)?;
    }
    for a in attributes {
        match &a.value {
            Some(v) => write!(f, "a={}:{v}\r\n", a.name)?,
            None => write!(f, "a={}\r\n", a.name)?,
        }
    }
    Ok(())
}

impl fmt::Display for Media {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "m={} {}", self.kind, self.port)?;
        if let Some(count) = self.port_count {
            write!(f, "/{count}")?;
        }
        write!(f, " {}", self.proto)?;
        for format in &self.formats {
            write!(f, " {format}")?;
        }
        f.write_str("\r\n")?;
        for (kind, value) in self.lines.iter().filter(|(k, _)| *k == 'i') {
            write!(f, "{kind}={value}\r\n")?;
        }
        for c in &self.connections {
            write!(f, "{c}")?;
        }
        write_common(f, &self.bandwidths, &[])?;
        for (kind, value) in self.lines.iter().filter(|(k, _)| *k == 'k') {
            write!(f, "{kind}={value}\r\n")?;
        }
        write_common(f, &[], &self.attributes)
    }
}

impl fmt::Display for SessionDescription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let o = &self.origin;
        write!(
            f,
            "v=0\r\no={} {} {} {} {} {}\r\ns={}\r\n",
            o.username, o.session_id, o.session_version, o.net_type, o.addr_type, o.address, self.name
        )?;
        let lines = |kinds: &'static [char]| self.lines.iter().filter(move |(k, _)| kinds.contains(k));
        for (kind, value) in lines(&['i', 'u', 'e', 'p']) {
            write!(f, "{kind}={value}\r\n")?;
        }
        if let Some(c) = &self.connection {
            write!(f, "{c}")?;
        }
        write_common(f, &self.bandwidths, &[])?;
        for (kind, value) in lines(&['t', 'r', 'z', 'k']) {
            write!(f, "{kind}={value}\r\n")?;
        }
        write_common(f, &[], &self.attributes)?;
        for m in &self.media {
            write!(f, "{m}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 3264 §10.1's offer, with RTCP and bandwidth lines added.
    const OFFER: &str = "v=0\r\n\
        o=alice 2890844526 2890844526 IN IP4 host.atlanta.example.com\r\n\
        s=\r\n\
        c=IN IP4 host.atlanta.example.com\r\n\
        t=0 0\r\n\
        m=audio 49170 RTP/AVP 0 8 97\r\n\
        b=AS:64\r\n\
        b=RS:800\r\n\
        b=RR:2400\r\n\
        a=rtpmap:0 PCMU/8000\r\n\
        a=rtpmap:8 PCMA/8000\r\n\
        a=rtpmap:97 iLBC/8000\r\n\
        a=rtcp:53020 IN IP4 126.16.64.4\r\n\
        m=video 51372 RTP/AVP 31 32\r\n\
        c=IN IP6 2001:db8::5\r\n\
        a=rtpmap:31 H261/90000\r\n\
        a=rtpmap:32 MPV/90000\r\n\
        a=sendonly\r\n";

    #[test]
    fn parses_and_serialises() {
        let sdp = SessionDescription::parse(OFFER).unwrap();
        assert_eq!(sdp.origin.session_version, 2890844526);
        assert_eq!(sdp.name, "");
        assert_eq!(sdp.media.len(), 2);
        let audio = &sdp.media[0];
        assert_eq!(
            (audio.kind.as_str(), audio.port, audio.proto.as_str()),
            ("audio", 49170, "RTP/AVP")
        );
        assert_eq!(audio.formats, ["0", "8", "97"]);
        assert_eq!(
            (audio.bandwidth("as"), audio.bandwidth("RS"), audio.bandwidth("TIAS")),
            (Some(64), Some(800), None)
        );
        assert_eq!(
            audio.rtpmap("97"),
            Some(RtpMap {
                encoding: "iLBC".into(),
                clock_rate: 8000,
                parameters: None
            })
        );
        assert_eq!(audio.rtcp(), Some((53020, Some("126.16.64.4".parse().unwrap()))));
        assert!(audio.is_rtp() && !audio.is_tcp());
        assert_eq!(sdp.direction(0), Direction::SendRecv);
        assert_eq!(sdp.direction(1), Direction::SendOnly);
        assert_eq!(sdp.connection(0).unwrap().ip(), None, "a host name");
        assert_eq!(sdp.connection(1).unwrap().ip(), Some("2001:db8::5".parse().unwrap()));
        assert_eq!(sdp.to_string(), OFFER, "nothing lost");
        assert_eq!(SessionDescription::parse(&OFFER.replace("\r\n", "\n")).unwrap(), sdp);
    }

    #[test]
    fn builds() {
        let mut sdp = SessionDescription::new("-", "1", "10.45.0.2".parse().unwrap());
        sdp.attributes.push(Attribute::flag("recvonly"));
        let mut audio = Media::new("audio", 4000, "RTP/AVP", &["96"]);
        audio.attributes.push(Attribute::value("rtpmap", "96 AMR-WB/16000"));
        audio.set_direction(Direction::Inactive);
        audio.set_direction(Direction::SendRecv);
        sdp.media.push(audio);
        let text = sdp.to_string();
        assert_eq!(
            text,
            "v=0\r\no=- 1 1 IN IP4 10.45.0.2\r\ns=-\r\nc=IN IP4 10.45.0.2\r\nt=0 0\r\na=recvonly\r\n\
             m=audio 4000 RTP/AVP 96\r\na=rtpmap:96 AMR-WB/16000\r\na=sendrecv\r\n"
        );
        let parsed = SessionDescription::parse(&text).unwrap();
        assert_eq!(parsed.direction(0), Direction::SendRecv, "the media's own");
        assert_eq!(parsed, sdp);
        assert_eq!(Direction::SendOnly.reversed(), Direction::RecvOnly);
    }

    #[test]
    fn refuses() {
        for (text, error) in [
            ("", SdpError::Missing('v')),
            (
                "v=1\r\n",
                SdpError::Line {
                    line: 1,
                    reason: "version other than 0",
                },
            ),
            (
                "o=a 1 1 IN IP4 h\r\n",
                SdpError::Line {
                    line: 1,
                    reason: "does not start with v=",
                },
            ),
            ("v=0\r\ns=-\r\n", SdpError::Missing('o')),
            ("v=0\r\no=a 1 1 IN IP4 h\r\n", SdpError::Missing('s')),
            (
                "v=0\r\no=a 1 1 IN IP4 h\r\ns=-\r\nm=audio x RTP/AVP 0\r\n",
                SdpError::Line {
                    line: 4,
                    reason: "bad m= line",
                },
            ),
            (
                "v=0\r\no=a 1 1 IN IP4 h\r\ns=-\r\nbad\r\n",
                SdpError::Line {
                    line: 4,
                    reason: "not <type>=<value>",
                },
            ),
            (
                "v=0\r\no=a 1 1 IN IP4 h\r\ns=-\r\nm=audio 1 RTP/AVP 0\r\nu=http://x\r\n",
                SdpError::Line {
                    line: 5,
                    reason: "unexpected line",
                },
            ),
        ] {
            assert_eq!(SessionDescription::parse(text), Err(error), "{text:?}");
        }
        let counted =
            SessionDescription::parse("v=0\r\no=a 1 1 IN IP4 h\r\ns=-\r\nm=video 4000/2 RTP/AVP 31\r\n").unwrap();
        assert_eq!((counted.media[0].port, counted.media[0].port_count), (4000, Some(2)));
    }
}
