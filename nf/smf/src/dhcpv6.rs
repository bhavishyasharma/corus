//! IPv6 prefix delegation over DHCPv6 (TS 23.501 §5.8.2.2.4, RFC 8415):
//! a UE with an IPv6 or IPv4v6 PDU session may ask for a prefix for the
//! network behind it. The SMF is the DHCPv6 server. The UE's messages
//! reach it over the user plane, as its Router Solicitations do (ADR 0007):
//! the UPF tunnels them to the SMF, and the SMF answers through the UPF
//! down the UE's tunnel.
//!
//! One prefix per session, from the DNN's delegation pool, for as long as
//! the session lasts (infinite lifetimes, as the Router Advertisements'
//! /64). It goes to the UPF as a framed route of the session, and to the
//! PCF (UE_IP_CH). Releasing it (Release) frees it. Addresses (IA_NA,
//! IA_TA) are not given: the UE forms them from its /64. DNS servers go
//! to a UE that asks (Information-request, or the Option Request option).
//!
//! This module reads and writes the messages; [`crate::Smf`] keeps the
//! bindings.

use std::net::Ipv6Addr;
use std::sync::Arc;

use serde_json::json;

use crate::Smf;
use crate::n4::N4Error;
use crate::session::{self, SmContext};

/// The ports of DHCPv6 (RFC 8415 §7.2).
pub const CLIENT_PORT: u16 = 546;
pub const SERVER_PORT: u16 = 547;

/// Message types (RFC 8415 §7.3).
pub mod message {
    pub const SOLICIT: u8 = 1;
    pub const ADVERTISE: u8 = 2;
    pub const REQUEST: u8 = 3;
    pub const CONFIRM: u8 = 4;
    pub const RENEW: u8 = 5;
    pub const REBIND: u8 = 6;
    pub const REPLY: u8 = 7;
    pub const RELEASE: u8 = 8;
    pub const DECLINE: u8 = 9;
    pub const INFORMATION_REQUEST: u8 = 11;
}

/// Option codes (RFC 8415 §21, RFC 3646).
mod option {
    pub const CLIENTID: u16 = 1;
    pub const SERVERID: u16 = 2;
    pub const IA_NA: u16 = 3;
    pub const IA_TA: u16 = 4;
    pub const ORO: u16 = 6;
    pub const STATUS_CODE: u16 = 13;
    pub const RAPID_COMMIT: u16 = 14;
    pub const DNS_SERVERS: u16 = 23;
    pub const IA_PD: u16 = 25;
    pub const IAPREFIX: u16 = 26;
}

/// Status codes (RFC 8415 §21.13).
pub mod status {
    pub const SUCCESS: u16 = 0;
    pub const NO_ADDRS_AVAIL: u16 = 2;
    pub const NO_BINDING: u16 = 3;
    pub const NO_PREFIX_AVAIL: u16 = 6;
}

/// A client's message, from the IPv6 packet it came in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The packet's source, where the answer goes.
    pub source: Ipv6Addr,
    pub kind: u8,
    pub transaction: [u8; 3],
    pub client_id: Option<Vec<u8>>,
    pub server_id: Option<Vec<u8>>,
    /// The IAIDs of its IA_PD options.
    pub ia_pd: Vec<u32>,
    /// The IAIDs of its IA_NA options, and of its IA_TA ones.
    pub ia_na: Vec<u32>,
    pub ia_ta: Vec<u32>,
    pub rapid_commit: bool,
    /// The options it asks for (the Option Request option).
    pub requested: Vec<u16>,
}

/// The options of a message or an option, as (code, data); `None` if they
/// overrun.
fn options(mut data: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let code = u16::from_be_bytes([*data.first()?, *data.get(1)?]);
        let len = usize::from(u16::from_be_bytes([*data.get(2)?, *data.get(3)?]));
        out.push((code, data.get(4..4 + len)?));
        data = &data[4 + len..];
    }
    Some(out)
}

/// A DHCPv6 client message in `packet`, an IPv6 packet (UDP, with no
/// extension headers, to the server port); `None` if it is not one.
pub fn parse(packet: &[u8]) -> Option<Request> {
    if packet.first()? >> 4 != 6 || *packet.get(6)? != 17 {
        return None;
    }
    let source = Ipv6Addr::from(<[u8; 16]>::try_from(packet.get(8..24)?).ok()?);
    let udp = packet.get(40..)?;
    if u16::from_be_bytes([*udp.get(2)?, *udp.get(3)?]) != SERVER_PORT {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([*udp.get(4)?, *udp.get(5)?]));
    let dhcp = udp.get(8..length.max(8))?;
    let kind = *dhcp.first()?;
    let transaction = <[u8; 3]>::try_from(dhcp.get(1..4)?).ok()?;
    let mut request = Request {
        source,
        kind,
        transaction,
        client_id: None,
        server_id: None,
        ia_pd: Vec::new(),
        ia_na: Vec::new(),
        ia_ta: Vec::new(),
        rapid_commit: false,
        requested: Vec::new(),
    };
    let iaid = |d: &[u8]| Some(u32::from_be_bytes(d.get(..4)?.try_into().ok()?));
    for (code, data) in options(&dhcp[4..])? {
        match code {
            option::CLIENTID => request.client_id = Some(data.to_vec()),
            option::SERVERID => request.server_id = Some(data.to_vec()),
            option::IA_PD => request.ia_pd.push(iaid(data)?),
            option::IA_NA => request.ia_na.push(iaid(data)?),
            option::IA_TA => request.ia_ta.push(iaid(data)?),
            option::RAPID_COMMIT => request.rapid_commit = true,
            option::ORO => request
                .requested
                .extend(data.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c))),
            _ => {}
        }
    }
    Some(request)
}

/// The server's DUID: DUID-UUID (RFC 6355), of the SMF's NF instance ID.
pub fn server_duid(instance: &uuid::Uuid) -> Vec<u8> {
    let mut duid = vec![0, 4];
    duid.extend_from_slice(instance.as_bytes());
    duid
}

/// Whether the server should answer `request` at all (RFC 8415 §16): with
/// the identifiers its type needs, and the server's where it names one.
pub fn acceptable(request: &Request, server: &[u8]) -> bool {
    use message::*;
    let ours = request.server_id.as_deref() == Some(server);
    match request.kind {
        SOLICIT | REBIND => request.client_id.is_some() && request.server_id.is_none(),
        REQUEST | RENEW | RELEASE => request.client_id.is_some() && ours,
        INFORMATION_REQUEST => request.server_id.is_none() || ours,
        _ => false,
    }
}

/// What the server gives: the prefix delegated to the first IA_PD (or why
/// not), and DNS servers.
#[derive(Debug, Clone, Copy)]
pub enum Delegation {
    /// `(prefix, length)`.
    Prefix(Ipv6Addr, u8),
    /// None: the status for the IA_PD.
    Refused(u16),
    /// The binding released (Release): Success.
    Released,
}

fn push(out: &mut Vec<u8>, code: u16, data: &[u8]) {
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn status_code(code: u16, message: &str) -> Vec<u8> {
    let mut s = code.to_be_bytes().to_vec();
    s.extend_from_slice(message.as_bytes());
    s
}

/// An IA (IA_NA or IA_PD) with `iaid`, T1 and T2 `t`, and `options`.
fn ia(iaid: u32, t: u32, options: &[u8]) -> Vec<u8> {
    let mut ia = iaid.to_be_bytes().to_vec();
    ia.extend_from_slice(&t.to_be_bytes());
    ia.extend_from_slice(&t.to_be_bytes());
    ia.extend_from_slice(options);
    ia
}

/// The server's answer to `request` (an Advertise, or a Reply), as an IPv6
/// packet from `from` (the router's link-local address) to the client.
pub fn answer(request: &Request, from: Ipv6Addr, server: &[u8], delegation: Delegation, dns: &[Ipv6Addr]) -> Vec<u8> {
    let kind = match request.kind {
        message::SOLICIT if !request.rapid_commit => message::ADVERTISE,
        _ => message::REPLY,
    };
    let mut dhcp = vec![kind];
    dhcp.extend_from_slice(&request.transaction);
    if let Some(client) = &request.client_id {
        push(&mut dhcp, option::CLIENTID, client);
    }
    push(&mut dhcp, option::SERVERID, server);
    if kind == message::REPLY && request.kind == message::SOLICIT {
        push(&mut dhcp, option::RAPID_COMMIT, &[]);
    }
    let infinite = u32::MAX;
    for (i, iaid) in request.ia_pd.iter().enumerate() {
        let mut inner = Vec::new();
        let t = match delegation {
            Delegation::Prefix(prefix, length) if i == 0 => {
                let mut p = infinite.to_be_bytes().to_vec(); // preferred
                p.extend_from_slice(&infinite.to_be_bytes()); // valid
                p.push(length);
                p.extend_from_slice(&prefix.octets());
                push(&mut inner, option::IAPREFIX, &p);
                infinite
            }
            Delegation::Released => continue,
            Delegation::Refused(code) if i == 0 => {
                push(&mut inner, option::STATUS_CODE, &status_code(code, "no prefix"));
                0
            }
            _ => {
                let code = status_code(status::NO_PREFIX_AVAIL, "one prefix per session");
                push(&mut inner, option::STATUS_CODE, &code);
                0
            }
        };
        push(&mut dhcp, option::IA_PD, &ia(*iaid, t, &inner));
    }
    // Addresses come from the /64, not DHCPv6.
    for (code, iaids) in [(option::IA_NA, &request.ia_na), (option::IA_TA, &request.ia_ta)] {
        for iaid in iaids {
            let mut inner = Vec::new();
            let status = status_code(status::NO_ADDRS_AVAIL, "addresses by SLAAC");
            push(&mut inner, option::STATUS_CODE, &status);
            let ia = if code == option::IA_TA {
                let mut ta = iaid.to_be_bytes().to_vec();
                ta.extend_from_slice(&inner);
                ta
            } else {
                ia(*iaid, 0, &inner)
            };
            push(&mut dhcp, code, &ia);
        }
    }
    if matches!(delegation, Delegation::Released) {
        push(
            &mut dhcp,
            option::STATUS_CODE,
            &status_code(status::SUCCESS, "released"),
        );
    }
    let asked_dns = request.kind == message::INFORMATION_REQUEST || request.requested.contains(&option::DNS_SERVERS);
    if asked_dns && !dns.is_empty() {
        let servers: Vec<u8> = dns.iter().flat_map(|a| a.octets()).collect();
        push(&mut dhcp, option::DNS_SERVERS, &servers);
    }
    udp_packet(from, SERVER_PORT, request.source, CLIENT_PORT, &dhcp)
}

/// A UDP datagram in an IPv6 packet, with its checksum.
fn udp_packet(src: Ipv6Addr, src_port: u16, dst: Ipv6Addr, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let length = (8 + payload.len()) as u16;
    let mut udp = Vec::with_capacity(usize::from(length));
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&length.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let checksum = match crate::ra::checksum(src, dst, 17, &udp) {
        0 => 0xffff,
        c => c,
    };
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());
    let mut packet = Vec::with_capacity(40 + udp.len());
    packet.extend_from_slice(&0x6000_0000u32.to_be_bytes());
    packet.extend_from_slice(&length.to_be_bytes());
    packet.extend_from_slice(&[17, 255]);
    packet.extend_from_slice(&src.octets());
    packet.extend_from_slice(&dst.octets());
    packet.extend_from_slice(&udp);
    packet
}

/// A client's message, as an IPv6 packet from `source` to the servers'
/// multicast address: for tests.
pub fn client_packet(source: Ipv6Addr, kind: u8, options: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut dhcp = vec![kind, 0x12, 0x34, 0x56];
    for (code, data) in options {
        push(&mut dhcp, *code, data);
    }
    let servers = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
    udp_packet(source, CLIENT_PORT, servers, SERVER_PORT, &dhcp)
}

/// An IA_PD option's data asking for nothing in particular: for tests.
pub fn ia_pd_option(iaid: u32) -> (u16, Vec<u8>) {
    (option::IA_PD, ia(iaid, 0, &[]))
}

/// The prefixes in an answer's IA_PDs, and the status codes in them, from
/// its IPv6 packet: for tests.
pub fn delegated_in(packet: &[u8]) -> (u8, Vec<(Ipv6Addr, u8)>, Vec<u16>) {
    let dhcp = &packet[48..];
    let (mut prefixes, mut statuses) = (Vec::new(), Vec::new());
    for (code, data) in options(&dhcp[4..]).unwrap_or_default() {
        if code != option::IA_PD {
            continue;
        }
        for (code, inner) in options(&data[12..]).unwrap_or_default() {
            match code {
                option::IAPREFIX => {
                    prefixes.push((Ipv6Addr::from(<[u8; 16]>::try_from(&inner[9..25]).unwrap()), inner[8]))
                }
                option::STATUS_CODE => statuses.push(u16::from_be_bytes([inner[0], inner[1]])),
                _ => {}
            }
        }
    }
    (dhcp[0], prefixes, statuses)
}

/// The options to name a client: for tests.
pub fn client_id_option(duid: &[u8]) -> (u16, Vec<u8>) {
    (option::CLIENTID, duid.to_vec())
}

/// The option to name the server: for tests.
pub fn server_id_option(duid: &[u8]) -> (u16, Vec<u8>) {
    (option::SERVERID, duid.to_vec())
}

/// A prefix delegated to a session's UE.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Delegated {
    pub prefix: Ipv6Addr,
    pub length: u8,
}

impl Delegated {
    fn route(&self) -> Option<corus_pfcp::ies::FramedRoute> {
        corus_pfcp::ies::FramedRoute::new(std::net::IpAddr::V6(self.prefix), self.length)
    }

    /// As TS 29.571 writes an `Ipv6Prefix`.
    fn text(&self) -> String {
        format!("{}/{}", self.prefix, self.length)
    }
}

impl Smf {
    /// A DHCPv6 message from the UE of the session `reference`: answered
    /// if it should be, through the UPF.
    pub(crate) async fn dhcpv6(self: &Arc<Self>, reference: &str, request: Request) {
        let server = server_duid(&self.nf_instance_id);
        let Ok(context) = self.context(reference) else { return };
        if !acceptable(&request, &server) {
            tracing::debug!(supi = %context.supi, kind = request.kind, "DHCPv6 message not for this server; dropped");
            return;
        }
        let Some(dnn) = self.dnn(&context.dnn, &context.s_nssai) else {
            return;
        };
        let dns = dnn.config.dns6.clone();
        let bound = context
            .delegated
            .as_ref()
            .map(|d| Delegation::Prefix(d.prefix, d.length));
        let delegation = match request.kind {
            message::RELEASE => {
                if let Some(d) = context.delegated.clone() {
                    self.undelegate(reference, d).await;
                }
                Delegation::Released
            }
            message::RENEW | message::REBIND => bound.unwrap_or(Delegation::Refused(status::NO_BINDING)),
            message::SOLICIT | message::REQUEST if !request.ia_pd.is_empty() => match bound {
                Some(b) => b,
                None => self
                    .delegate(reference)
                    .await
                    .map_or(Delegation::Refused(status::NO_PREFIX_AVAIL), |d| {
                        Delegation::Prefix(d.prefix, d.length)
                    }),
            },
            _ => Delegation::Refused(status::NO_PREFIX_AVAIL),
        };
        tracing::info!(supi = %context.supi, kind = request.kind, ?delegation, "DHCPv6");
        let packet = answer(&request, crate::ra::ROUTER, &server, delegation, &dns);
        self.to_ue(&context, &packet).await;
    }

    /// Delegate a prefix of the DNN's to the session's UE: bound to the
    /// session, routed to it by the UPF, and told the PCF (UE_IP_CH).
    async fn delegate(self: &Arc<Self>, reference: &str) -> Option<Delegated> {
        let context = self.context(reference).ok()?;
        let pool = self.dnn(&context.dnn, &context.s_nssai)?.delegation.clone()?;
        let delegated = Delegated {
            prefix: pool.allocate()?,
            length: pool.length(),
        };
        let mut bound = None;
        self.with_context(reference, |c| match &c.delegated {
            Some(d) => bound = Some(d.clone()),
            None => c.delegated = Some(delegated.clone()),
        });
        if let Some(d) = bound {
            // Another message bound one first.
            pool.release(delegated.prefix);
            return Some(d);
        }
        if let Err(e) = self.route_delegated(&context, Some(&delegated)).await {
            tracing::warn!(supi = %context.supi, error = %e, "routing a delegated prefix failed");
            pool.release(delegated.prefix);
            self.with_context(reference, |c| c.delegated = None);
            return None;
        }
        self.keep(reference);
        tracing::info!(supi = %context.supi, prefix = %delegated.text(), "IPv6 prefix delegated");
        let data = json!({ "repPolicyCtrlReqTriggers": ["UE_IP_CH"], "addIpv6AddrPrefixes": delegated.text() });
        self.update_sm_policy(reference, data, true).await;
        Some(delegated)
    }

    /// The UE gave the prefix back.
    async fn undelegate(self: &Arc<Self>, reference: &str, delegated: Delegated) {
        let Ok(context) = self.context(reference) else { return };
        self.with_context(reference, |c| c.delegated = None);
        if let Some(pool) = self
            .dnn(&context.dnn, &context.s_nssai)
            .and_then(|d| d.delegation.clone())
        {
            pool.release(delegated.prefix);
        }
        if let Err(e) = self.route_delegated(&context, None).await {
            tracing::warn!(supi = %context.supi, error = %e, "removing a delegated prefix's route failed");
        }
        self.keep(reference);
        tracing::info!(supi = %context.supi, prefix = %delegated.text(), "delegated IPv6 prefix released");
        let data = json!({ "repPolicyCtrlReqTriggers": ["UE_IP_CH"], "addRelIpv6AddrPrefixes": delegated.text() });
        self.update_sm_policy(reference, data, true).await;
    }

    /// The UPF's downlink PDR with the session's framed routes and
    /// `delegated`'s.
    async fn route_delegated(&self, c: &SmContext, delegated: Option<&Delegated>) -> Result<(), N4Error> {
        let routes: Vec<_> = c
            .framed_routes
            .iter()
            .filter_map(|r| corus_pfcp::ies::FramedRoute::parse(r))
            .chain(delegated.and_then(Delegated::route))
            .collect();
        session::set_framed_routes(
            self.n4(c.upf),
            c.upf_seid,
            &c.dnn,
            c.pdu_session_type,
            (c.ue_ipv4, c.ue_ipv6),
            &routes,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);

    #[test]
    fn delegates_a_prefix() {
        let server = server_duid(&uuid::Uuid::nil());
        let solicit = client_packet(
            CLIENT,
            message::SOLICIT,
            &[client_id_option(b"ue"), ia_pd_option(7), (option::ORO, vec![0, 23])],
        );
        let request = parse(&solicit).unwrap();
        assert_eq!((request.kind, request.ia_pd.as_slice()), (message::SOLICIT, &[7][..]));
        assert_eq!(request.transaction, [0x12, 0x34, 0x56]);
        assert!(acceptable(&request, &server));
        let prefix: Ipv6Addr = "fd00:46:0:100::".parse().unwrap();
        let dns = ["fd00::53".parse().unwrap()];
        let advertise = answer(
            &request,
            crate::ra::ROUTER,
            &server,
            Delegation::Prefix(prefix, 56),
            &dns,
        );
        assert_eq!(
            delegated_in(&advertise),
            (message::ADVERTISE, vec![(prefix, 56)], vec![])
        );
        // To the client's port, with a good checksum.
        assert_eq!(&advertise[24..40], &CLIENT.octets());
        assert_eq!(u16::from_be_bytes([advertise[42], advertise[43]]), CLIENT_PORT);
        assert_eq!(crate::ra::checksum(crate::ra::ROUTER, CLIENT, 17, &advertise[40..]), 0);
        assert!(advertise.windows(16).any(|w| w == dns[0].octets()), "the DNS servers");

        // A Request must name this server.
        let request = parse(&client_packet(
            CLIENT,
            message::REQUEST,
            &[client_id_option(b"ue"), server_id_option(b"other"), ia_pd_option(7)],
        ))
        .unwrap();
        assert!(!acceptable(&request, &server));
    }

    #[test]
    fn rapid_commit_and_refusals() {
        let server = server_duid(&uuid::Uuid::nil());
        let request = parse(&client_packet(
            CLIENT,
            message::SOLICIT,
            &[
                client_id_option(b"ue"),
                ia_pd_option(1),
                ia_pd_option(2),
                (option::RAPID_COMMIT, vec![]),
                (option::IA_NA, ia(3, 0, &[])),
            ],
        ))
        .unwrap();
        let prefix: Ipv6Addr = "fd00:46:0:100::".parse().unwrap();
        let reply = answer(
            &request,
            crate::ra::ROUTER,
            &server,
            Delegation::Prefix(prefix, 56),
            &[],
        );
        let (kind, prefixes, statuses) = delegated_in(&reply);
        assert_eq!(kind, message::REPLY, "rapid commit");
        assert_eq!(prefixes, [(prefix, 56)]);
        assert_eq!(statuses, [status::NO_PREFIX_AVAIL], "one prefix per session");
        let refused = answer(
            &request,
            crate::ra::ROUTER,
            &server,
            Delegation::Refused(status::NO_PREFIX_AVAIL),
            &[],
        );
        assert_eq!(
            delegated_in(&refused).2,
            [status::NO_PREFIX_AVAIL, status::NO_PREFIX_AVAIL]
        );
        // Not a DHCPv6 message to the server.
        assert!(parse(&reply).is_none(), "to the client port");
    }
}
