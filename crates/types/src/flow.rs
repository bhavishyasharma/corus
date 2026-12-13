//! Flow descriptions (TS 29.214 §5.4.2, TS 29.512 §5.6.2.14
//! `flowDescription`, TS 29.244 §8.2.5 Flow Description): the IPFilterRule
//! of RFC 6733 §4.3.3, from the network's point of view.
//!
//! ```text
//! permit out <proto> from <remote> [<ports>] to <assigned|any|address> [<ports>]
//! ```
//!
//! `<proto>` is an IP protocol number or `ip` (any); `<remote>` is `any` or
//! an IPv4 or IPv6 address with an optional prefix length; ports are one port or a
//! range `low-high`. The destination is the UE (`assigned`). This subset is
//! what corus reads; [`FlowDescription::datapath_supported`] says what its
//! UPF can match on.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// The direction a flow description's packets go (TS 29.512 §5.6.3.3
/// `FlowDirection`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlowDirection {
    Downlink,
    Uplink,
    Bidirectional,
}

impl FlowDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            FlowDirection::Downlink => "DOWNLINK",
            FlowDirection::Uplink => "UPLINK",
            FlowDirection::Bidirectional => "BIDIRECTIONAL",
        }
    }
}

impl FromStr for FlowDirection {
    type Err = String;

    /// `UNSPECIFIED` is read as bidirectional.
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "DOWNLINK" => Ok(FlowDirection::Downlink),
            "UPLINK" => Ok(FlowDirection::Uplink),
            "BIDIRECTIONAL" | "UNSPECIFIED" => Ok(FlowDirection::Bidirectional),
            other => Err(format!("{other:?} is not a flow direction")),
        }
    }
}

/// An inclusive port range; one port is `(p, p)`.
pub type Ports = (u16, u16);

/// The UE's end of the flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Local {
    /// The UE's address (`assigned`).
    Assigned,
    Any,
    Address(IpAddr),
}

/// A parsed flow description.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowDescription {
    /// IP protocol number; `None` for any.
    pub protocol: Option<u8>,
    /// The remote (network) address and prefix length; `None` for any.
    pub remote: Option<(IpAddr, u8)>,
    pub remote_ports: Option<Ports>,
    pub local: Local,
    pub local_ports: Option<Ports>,
}

impl FlowDescription {
    /// Whether corus's UPF can match this: a single remote address (or
    /// any), a protocol (or any), and a single remote port (or none), with
    /// no UE port.
    pub fn datapath_supported(&self) -> Result<(), String> {
        if let Some((a, len)) = self.remote
            && len != full_length(a)
        {
            return Err("the UPF matches a single remote address (/32 or /128) or any".into());
        }
        if let Some((low, high)) = self.remote_ports
            && low != high
        {
            return Err("the UPF matches a single remote port, not a range".into());
        }
        if self.remote_ports.is_some() && !matches!(self.protocol, Some(6 | 17 | 132)) {
            return Err("a port needs the protocol TCP (6), UDP (17) or SCTP (132)".into());
        }
        if self.local_ports.is_some() {
            return Err("the UPF does not match the UE's port".into());
        }
        Ok(())
    }
}

fn ports(s: &str) -> Option<Ports> {
    match s.split_once('-') {
        Some((low, high)) => {
            let (low, high) = (low.parse().ok()?, high.parse().ok()?);
            (low <= high).then_some((low, high))
        }
        None => s.parse().ok().map(|p| (p, p)),
    }
}

fn is_ports(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_digit() || b == b'-') && ports(s).is_some()
}

/// An address's length in bits: a prefix of it is the address alone.
pub fn full_length(a: IpAddr) -> u8 {
    match a {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn address(s: &str) -> Result<Option<(IpAddr, u8)>, String> {
    if s == "any" {
        return Ok(None);
    }
    let (addr, len) = match s.split_once('/') {
        Some((a, l)) => (
            a,
            Some(l.parse::<u8>().map_err(|_| format!("bad prefix length in {s:?}"))?),
        ),
        None => (s, None),
    };
    let addr: IpAddr = addr.parse().map_err(|_| format!("{s:?} is not an IP address or any"))?;
    let len = len.unwrap_or(full_length(addr));
    if len > full_length(addr) {
        return Err(format!("bad prefix length in {s:?}"));
    }
    Ok(Some((addr, len)))
}

impl FromStr for FlowDescription {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let words: Vec<&str> = s.split_whitespace().collect();
        let mut w = words.iter().copied().peekable();
        let mut expect = |word: &str| match w.next() {
            Some(x) if x == word => Ok(()),
            other => Err(format!("expected {word:?}, found {other:?} in {s:?}")),
        };
        expect("permit")?;
        expect("out")?;
        let mut w = words[2..].iter().copied().peekable();
        let protocol = match w.next() {
            Some("ip") => None,
            Some(p) => Some(
                p.parse::<u8>()
                    .map_err(|_| format!("{p:?} is not a protocol number or ip"))?,
            ),
            None => return Err(format!("no protocol in {s:?}")),
        };
        if w.next() != Some("from") {
            return Err(format!("expected \"from\" in {s:?}"));
        }
        let remote = address(w.next().ok_or_else(|| format!("no source in {s:?}"))?)?;
        let remote_ports = match w.peek() {
            Some(p) if is_ports(p) => {
                let p = ports(p);
                w.next();
                p
            }
            _ => None,
        };
        if w.next() != Some("to") {
            return Err(format!("expected \"to\" in {s:?}"));
        }
        let local = match w.next() {
            Some("assigned") => Local::Assigned,
            Some(other) => match address(other)? {
                None => Local::Any,
                Some((a, len)) if len == full_length(a) => Local::Address(a),
                Some(_) => return Err(format!("the destination of {s:?} must be one address")),
            },
            None => return Err(format!("no destination in {s:?}")),
        };
        let local_ports = match w.next() {
            Some(p) => Some(ports(p).ok_or_else(|| format!("{p:?} is not a port or port range"))?),
            None => None,
        };
        if let Some(extra) = w.next() {
            return Err(format!("unexpected {extra:?} in {s:?}"));
        }
        Ok(FlowDescription {
            protocol,
            remote,
            remote_ports,
            local,
            local_ports,
        })
    }
}

impl fmt::Display for FlowDescription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ports = |p: Option<Ports>| match p {
            Some((l, h)) if l == h => format!(" {l}"),
            Some((l, h)) => format!(" {l}-{h}"),
            None => String::new(),
        };
        write!(f, "permit out ")?;
        match self.protocol {
            Some(p) => write!(f, "{p}")?,
            None => write!(f, "ip")?,
        }
        match self.remote {
            Some((a, l)) if l == full_length(a) => write!(f, " from {a}")?,
            Some((a, l)) => write!(f, " from {a}/{l}")?,
            None => write!(f, " from any")?,
        }
        write!(f, "{} to ", ports(self.remote_ports))?;
        match self.local {
            Local::Assigned => write!(f, "assigned")?,
            Local::Any => write!(f, "any")?,
            Local::Address(a) => write!(f, "{a}")?,
        }
        write!(f, "{}", ports(self.local_ports))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn ipv6() {
        let f: FlowDescription = "permit out 17 from 2001:db8::5 5000 to assigned".parse().unwrap();
        assert_eq!(f.remote, Some(("2001:db8::5".parse().unwrap(), 128)));
        assert_eq!(f.to_string(), "permit out 17 from 2001:db8::5 5000 to assigned");
        assert!(f.datapath_supported().is_ok());
        let net: FlowDescription = "permit out ip from 2001:db8::/32 to fd00:45:0:1::2".parse().unwrap();
        assert_eq!(net.to_string(), "permit out ip from 2001:db8::/32 to fd00:45:0:1::2");
        assert!(net.datapath_supported().is_err());
        assert!(
            "permit out ip from 2001:db8::/129 to assigned"
                .parse::<FlowDescription>()
                .is_err()
        );
    }

    #[test]
    fn parses_and_prints() {
        let f: FlowDescription = "permit out 17 from 10.201.0.2 5000 to assigned".parse().unwrap();
        assert_eq!(
            f,
            FlowDescription {
                protocol: Some(17),
                remote: Some((Ipv4Addr::new(10, 201, 0, 2).into(), 32)),
                remote_ports: Some((5000, 5000)),
                local: Local::Assigned,
                local_ports: None,
            }
        );
        assert_eq!(f.to_string(), "permit out 17 from 10.201.0.2 5000 to assigned");
        assert!(f.datapath_supported().is_ok());

        let any: FlowDescription = "permit out ip from any to assigned".parse().unwrap();
        assert_eq!((any.protocol, any.remote), (None, None));
        assert!(any.datapath_supported().is_ok());

        let wide: FlowDescription = "permit out 6 from 10.0.0.0/8 80-90 to assigned 1000".parse().unwrap();
        assert_eq!(wide.remote, Some((Ipv4Addr::new(10, 0, 0, 0).into(), 8)));
        assert_eq!(wide.remote_ports, Some((80, 90)));
        assert_eq!(wide.local_ports, Some((1000, 1000)));
        assert_eq!(wide.to_string(), "permit out 6 from 10.0.0.0/8 80-90 to assigned 1000");
        assert!(wide.datapath_supported().is_err());
        assert!(
            "permit out 1 from any 5 to assigned"
                .parse::<FlowDescription>()
                .unwrap()
                .datapath_supported()
                .is_err(),
            "ports need TCP, UDP or SCTP"
        );
    }

    #[test]
    fn rejects() {
        for bad in [
            "deny out 17 from any to assigned",
            "permit in 17 from any to assigned",
            "permit out udp from any to assigned",
            "permit out 17 from 10.0.0.300 to assigned",
            "permit out 17 from any to assigned 5 6",
            "permit out 17 any to assigned",
            "permit out 17 from 1.2.3.4/33 to assigned",
        ] {
            assert!(bad.parse::<FlowDescription>().is_err(), "{bad}");
        }
    }
}
