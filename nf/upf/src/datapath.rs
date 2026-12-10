//! Where the UPF's forwarding rules go: eBPF maps on Linux, or memory.

use std::collections::HashMap;
use std::sync::Mutex;

use corus_upf_common::{
    ACTION_BUFFER, DownlinkRule, EthFlowKey, FlowKey, FlowPolicerKey, FlowValue, MacKey, PacketRates, Policer,
    ProxyKey, Redundant, UplinkRule, Usage, redundancy_key,
};
use tokio::sync::mpsc;

/// What the datapath hands the N4 side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A downlink packet buffered for an `ACTION_BUFFER` rule (or too long
    /// for N3): the rule's session index and the IP packet.
    Buffered { session: u32, packet: Vec<u8> },
    /// A GTP-U Error Indication from `gnb` (TS 29.281 §7.3.1): it has no
    /// tunnel `teid`, which a downlink FAR sends to.
    ErrorIndication { teid: u32, gnb: std::net::IpAddr },
    /// Userspace sent an uplink packet of `octets` from `ue` to N6 (one the
    /// kernel reassembled), for usage reporting.
    Uplink { ue: u32, octets: u64 },
    /// An uplink packet of the session for the CP function (a flow's
    /// [`corus_upf_common::ROUTE_CP`]): an IPv6 Router Solicitation.
    ForCp { session: u32, packet: Vec<u8> },
    /// The gNB's answer to a QoS monitoring packet (TS 38.415 §5.5.2.2)
    /// on the uplink tunnel `teid`, received at `received` (64-bit NTP).
    QosMonitoring {
        teid: u32,
        qfi: u8,
        fields: corus_gtpu::QosMonitoring,
        received: u64,
    },
    /// An Ethernet PDU session's uplink frame came from a MAC address that
    /// is not the session's, or was an ARP or Neighbour Discovery frame
    /// showing the IP address behind it (ADR 0010): userspace learns them.
    Learned {
        session: u32,
        key: MacKey,
        ip: Option<std::net::IpAddr>,
    },
    /// A group-addressed frame on Ethernet data network `network` (by
    /// index, from 1), for each of its sessions.
    Flood { network: u32, frame: Vec<u8> },
    /// A PMF message from an MA PDU session's UE (ATSSS, ADR 0014): the IP
    /// packet that came up uplink tunnel `teid` on QoS flow `qfi`.
    Pmf { teid: u32, qfi: u8, packet: Vec<u8> },
}

/// Forwarding rules, keyed as the eBPF maps key them (see corus-upf-common).
pub trait Datapath: Send + Sync + std::fmt::Debug {
    fn set_uplink(&self, teid: u32, rule: UplinkRule) -> anyhow::Result<()>;
    fn remove_uplink(&self, teid: u32) -> anyhow::Result<()>;
    fn set_downlink(&self, ue_ipv4: u32, rule: DownlinkRule) -> anyhow::Result<()>;
    fn remove_downlink(&self, ue_ipv4: u32) -> anyhow::Result<()>;
    /// The downlink rule for IPv6 packets to the UE's /64 (as
    /// [`corus_upf_common::be_key6`] makes it).
    fn set_downlink6(&self, prefix: u64, rule: DownlinkRule) -> anyhow::Result<()>;
    fn remove_downlink6(&self, prefix: u64) -> anyhow::Result<()>;
    /// Packets forwarded uplink and downlink, and dropped.
    fn counters(&self) -> [u64; 3] {
        [0; 3]
    }
    /// The datapath's events: downlink packets that arrive for
    /// `ACTION_BUFFER` rules, Error Indications from gNBs. Taken once, by
    /// the N4 side.
    fn take_events(&self) -> Option<mpsc::UnboundedReceiver<Event>> {
        None
    }
    /// Send an IP packet to the UE down the GTP-U tunnel of a forwarding
    /// downlink rule, from userspace (a packet that was buffered).
    fn send_downlink(&self, rule: &DownlinkRule, packet: &[u8]) -> anyhow::Result<()>;
    /// Start counting the traffic of the UE with key `ue_ipv4`, from zero.
    fn track_usage(&self, key: FlowPolicerKey) -> anyhow::Result<()>;
    /// The traffic counted for the UE so far.
    fn usage(&self, key: FlowPolicerKey) -> Option<Usage>;
    fn untrack_usage(&self, key: FlowPolicerKey);
    /// Limit the UE's traffic to `policer`, or lift the limit (`None`).
    fn set_policer(&self, ue_ipv4: u32, policer: Option<Policer>) -> anyhow::Result<()>;
    /// Put downlink packets that match `key` in the QoS flow `qfi`, or stop
    /// (`None`).
    fn set_flow(&self, key: FlowKey, flow: Option<FlowValue>) -> anyhow::Result<()>;
    /// An Ethernet PDU session's downlink QoS flow (`ETH_FLOWS`, ADR
    /// 0010), or none.
    fn set_eth_flow(&self, key: EthFlowKey, flow: Option<FlowValue>) -> anyhow::Result<()>;
    /// An uplink QoS flow (`UL_FLOWS`), or none.
    fn set_ul_flow(&self, key: FlowKey, flow: Option<FlowValue>) -> anyhow::Result<()>;
    /// Limit a QoS flow's traffic to `policer`, or lift the limit (`None`).
    fn set_flow_policer(&self, key: FlowPolicerKey, policer: Option<Policer>) -> anyhow::Result<()>;
    /// Relay G-PDUs arriving on N3 for TEID key `teid` (whose uplink rule
    /// is `ACTION_RELAY`) down the tunnel of `target`, or stop (`None`):
    /// indirect data forwarding.
    fn set_relay(&self, teid: u32, target: Option<DownlinkRule>) -> anyhow::Result<()>;
    /// Send an End Marker down a tunnel (TS 29.281 §7.3.2).
    fn send_end_marker(&self, teid: u32, gnb: std::net::IpAddr) -> anyhow::Result<()>;
    /// Send a GTP-U message from userspace: a G-PDU to the CP function.
    fn send_g_pdu(&self, octets: &[u8], to: std::net::SocketAddr) -> anyhow::Result<()>;
    /// Limit the session's packet rates (TS 29.244 §5.4.15), or lift the
    /// limits (`None`).
    fn set_packet_rates(&self, session: u32, rates: Option<PacketRates>) -> anyhow::Result<()>;
    /// The session's packet rate windows as they stand, with their counts.
    fn packet_rates(&self, session: u32) -> Option<PacketRates>;
    /// An N6 tunnel (N6 tunnelling, TS 29.244 §8.2.56 NOTE 5) at `index`,
    /// for uplink flows' [`corus_upf_common::ROUTE_N6_TUNNEL`]; packets
    /// from its endpoint lose their outer header on N6.
    fn set_n6_tunnel(&self, index: u32, tunnel: corus_pfcp::ies::N6Tunnel) -> anyhow::Result<()>;
    /// A Non-IP (Unstructured) PDU session's IPv6 address (ADR 0010), the
    /// source of its uplink in its N6 tunnel; `None` forgets it.
    fn set_non_ip(&self, session: u32, address: Option<std::net::Ipv6Addr>) -> anyhow::Result<()>;
    /// A framed route (TS 23.501 §5.6.14) to the session whose downlink
    /// rule has key `ue` (its UE address for IPv4, as `set_downlink`
    /// takes it; its /64 for IPv6, as `set_downlink6` does); `None`
    /// removes the route.
    fn set_framed_route(&self, route: corus_pfcp::ies::FramedRoute, ue: Option<u64>) -> anyhow::Result<()>;
    /// Redundant transmission (TS 29.244 §5.24.2, ADR 0013): the second
    /// downlink tunnel of the session's QoS flow `qfi`, whose packets are
    /// then numbered and sent down both; `None` stops.
    fn set_redundant(&self, session: u32, qfi: u8, tunnel: Option<Redundant>) -> anyhow::Result<()>;
    /// Eliminate the duplicates among the uplink packets of the session's
    /// QoS flow `qfi` (by their UL QFI Sequence Number), or stop.
    fn set_eliminate(&self, session: u32, qfi: u8, on: bool) -> anyhow::Result<()>;
    /// ATSSS (ADR 0014): how the downlink of the session's QoS flow `qfi`
    /// is split: the share over 3GPP access in percent (the downlink
    /// rule's tunnel), or [`corus_upf_common::NO_ACCESS`], and the
    /// non-3GPP access's tunnel; `None` stops.
    fn set_steering(&self, session: u32, qfi: u8, steering: Option<(u32, DownlinkRule)>) -> anyhow::Result<()>;
    /// The PMF's addresses: multi-access sessions' uplink UDP packets to
    /// them go to userspace.
    fn set_pmf(&self, ipv4: Option<std::net::Ipv4Addr>, ipv6: Option<std::net::Ipv6Addr>) -> anyhow::Result<()>;
    /// A redirect address (traffic redirection, TS 29.244 §5.4.7) at
    /// `index`, for uplink flows' [`corus_upf_common::ROUTE_REDIRECT`].
    fn set_redirect(&self, index: u32, address: std::net::Ipv4Addr) -> anyhow::Result<()>;
    /// An Ethernet PDU session's downlink rule (ADR 0010), by its index;
    /// `None` removes it.
    fn set_ethernet_downlink(&self, session: u32, rule: Option<DownlinkRule>) -> anyhow::Result<()>;
    /// A MAC address behind an Ethernet PDU session's UE: frames to it go
    /// to the session `session`; `None` forgets it.
    fn set_mac(&self, key: MacKey, session: Option<u32>) -> anyhow::Result<()>;
    /// An IP address on an Ethernet data network whose ARP requests or
    /// Neighbour Solicitations the datapath answers with `mac`; `None`
    /// stops.
    fn set_proxy(&self, key: ProxyKey, mac: Option<[u8; 6]>) -> anyhow::Result<()>;
    /// When the uplink last had a frame from a learned MAC address, on
    /// [`Datapath::clock_ns`]'s clock (0: not since it was learned); `None`
    /// if it is not learned.
    fn mac_seen(&self, key: MacKey) -> Option<u64>;
    /// The interface (ifindex) of Ethernet data network `network` (its
    /// index from 1), which [`MacKey`]s name.
    fn ethernet_interface(&self, network: u32) -> Option<u32>;
    /// The clock the windows' times are on (the programs' CLOCK_MONOTONIC),
    /// in nanoseconds.
    fn clock_ns(&self) -> u64 {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        START.get_or_init(std::time::Instant::now).elapsed().as_nanos() as u64 + 1
    }
}

/// Rules in memory, forwarding nothing.
#[derive(Debug)]
pub struct Memory {
    pub uplink: Mutex<HashMap<u32, UplinkRule>>,
    pub downlink: Mutex<HashMap<u32, DownlinkRule>>,
    pub downlink6: Mutex<HashMap<u64, DownlinkRule>>,
    /// What [`Datapath::send_downlink`] sent: the rule and the packet.
    pub sent: Mutex<Vec<(DownlinkRule, Vec<u8>)>>,
    /// What [`Datapath::send_g_pdu`] sent, and where.
    pub g_pdus: Mutex<Vec<(Vec<u8>, std::net::SocketAddr)>>,
    /// Traffic counts by UE, as the programs would keep them; tests set them.
    pub usage: Mutex<HashMap<FlowPolicerKey, Usage>>,
    /// Rate limits by UE.
    pub policers: Mutex<HashMap<u32, Policer>>,
    /// Downlink QoS flows by flow key.
    pub flows: Mutex<HashMap<FlowKey, FlowValue>>,
    /// Ethernet PDU sessions' downlink QoS flows.
    pub eth_flows: Mutex<HashMap<EthFlowKey, FlowValue>>,
    /// Uplink QoS flows by flow key.
    pub ul_flows: Mutex<HashMap<FlowKey, FlowValue>>,
    /// Rate limits by QoS flow.
    pub flow_policers: Mutex<HashMap<FlowPolicerKey, Policer>>,
    /// Relays by TEID key.
    pub relays: Mutex<HashMap<u32, DownlinkRule>>,
    /// End Markers sent: TEID and gNB.
    pub end_markers: Mutex<Vec<(u32, std::net::IpAddr)>>,
    /// Uplink packets userspace sent to N6.
    pub forwarded: Mutex<Vec<Vec<u8>>>,
    /// Packet rate limits by session index.
    pub packet_rates: Mutex<HashMap<u32, PacketRates>>,
    /// N6 tunnels by index.
    pub n6_tunnels: Mutex<HashMap<u32, corus_pfcp::ies::N6Tunnel>>,
    /// Non-IP sessions' IPv6 addresses by session index.
    pub non_ip: Mutex<HashMap<u32, std::net::Ipv6Addr>>,
    /// Framed routes, to their sessions' downlink rule keys.
    pub framed_routes: Mutex<HashMap<corus_pfcp::ies::FramedRoute, u64>>,
    /// Redundant QoS flows' second downlink tunnels, and the flows
    /// whose uplink duplicates are eliminated, by
    /// [`corus_upf_common::redundancy_key`].
    pub redundant: Mutex<HashMap<u64, Redundant>>,
    pub eliminating: Mutex<std::collections::HashSet<u64>>,
    /// ATSSS steering by [`corus_upf_common::redundancy_key`], and the
    /// PMF's addresses.
    pub steering: Mutex<HashMap<u64, (u32, DownlinkRule)>>,
    pub pmf: Mutex<(Option<std::net::Ipv4Addr>, Option<std::net::Ipv6Addr>)>,
    /// Redirect addresses by index.
    pub redirects: Mutex<HashMap<u32, std::net::Ipv4Addr>>,
    /// Ethernet PDU sessions' downlink rules by session index.
    pub ethernet_downlink: Mutex<HashMap<u32, DownlinkRule>>,
    /// Learned MAC addresses, to their sessions, and when frames from
    /// them were last seen.
    pub macs: Mutex<HashMap<MacKey, u32>>,
    pub mac_seen: Mutex<HashMap<MacKey, u64>>,
    /// Addresses answered for (proxying), to the MAC address.
    pub proxies: Mutex<HashMap<ProxyKey, [u8; 6]>>,
    events_tx: mpsc::UnboundedSender<Event>,
    events: Mutex<Option<mpsc::UnboundedReceiver<Event>>>,
}

impl Default for Memory {
    fn default() -> Self {
        let (events_tx, events) = mpsc::unbounded_channel();
        Memory {
            uplink: Mutex::default(),
            downlink: Mutex::default(),
            downlink6: Mutex::default(),
            sent: Mutex::default(),
            g_pdus: Mutex::default(),
            usage: Mutex::default(),
            policers: Mutex::default(),
            flows: Mutex::default(),
            eth_flows: Mutex::default(),
            ul_flows: Mutex::default(),
            flow_policers: Mutex::default(),
            relays: Mutex::default(),
            end_markers: Mutex::default(),
            forwarded: Mutex::default(),
            packet_rates: Mutex::default(),
            n6_tunnels: Mutex::default(),
            non_ip: Mutex::default(),
            framed_routes: Mutex::default(),
            redirects: Mutex::default(),
            redundant: Mutex::default(),
            eliminating: Mutex::default(),
            steering: Mutex::default(),
            pmf: Mutex::default(),
            ethernet_downlink: Mutex::default(),
            macs: Mutex::default(),
            mac_seen: Mutex::default(),
            proxies: Mutex::default(),
            events_tx,
            events: Mutex::new(Some(events)),
        }
    }
}

impl Memory {
    /// What the datapath does with a G-PDU on N3 for TEID key `teid`, as
    /// far as relaying goes: if there is a relay, the IP packet is sent on
    /// (to [`Memory::sent`]). For tests.
    pub fn uplink_g_pdu(&self, teid: u32, packet: &[u8]) -> bool {
        let relay = self
            .relays
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&teid)
            .copied();
        match relay {
            Some(rule) => self.send_downlink(&rule, packet).is_ok(),
            None => false,
        }
    }

    /// The QFI the XDP program gives a downlink packet to `ue` from
    /// `remote` (keys as [`corus_upf_common::be_key`] makes them), with
    /// protocol `proto` and source port `port`: its QoS flow's, or the
    /// default flow's. For tests.
    pub fn qfi(&self, ue: u32, remote: u32, proto: u8, port: u16) -> Option<u8> {
        let rule = *self.downlink.lock().unwrap_or_else(|e| e.into_inner()).get(&ue)?;
        self.flow_qfi(rule, corus_upf_common::remote_v4(remote.to_ne_bytes()), proto, port)
    }

    /// [`Self::qfi`] for an IPv6 packet to the UE's /64 `ue` from `remote`.
    pub fn qfi6(&self, ue: std::net::Ipv6Addr, remote: std::net::Ipv6Addr, proto: u8, port: u16) -> Option<u8> {
        let rule = *self
            .downlink6
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&corus_upf_common::be_key6(ue.octets()))?;
        self.flow_qfi(rule, remote.octets(), proto, port)
    }

    fn flow_qfi(&self, rule: DownlinkRule, remote: [u8; 16], proto: u8, port: u16) -> Option<u8> {
        if rule.flows == 0 {
            return Some(rule.qfi);
        }
        let flows = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        let found = FlowKey::lookups(rule.session, remote, proto, corus_upf_common::be_port(port))
            .iter()
            .filter_map(|k| flows.get(k))
            .min_by_key(|v| v.precedence)
            .map(|v| v.qfi);
        Some(found.unwrap_or(rule.qfi))
    }

    /// What userspace does with a GTP-U message the XDP program passes up
    /// on N3 (signalling, a G-PDU on an unknown TEID or a relayed one),
    /// as [`crate::n3::N3`] decides: the message sent in answer, and where;
    /// an event goes to [`Datapath::take_events`]. For tests.
    pub fn n3_message(
        &self,
        n3: &crate::n3::N3,
        message: &[u8],
        from: std::net::SocketAddr,
    ) -> Option<(Vec<u8>, std::net::SocketAddr)> {
        let relays = |teid| {
            self.relays
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&teid)
                .copied()
        };
        let uplink = |teid| {
            self.uplink
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&teid)
                .copied()
        };
        let mut received = n3.receive(message, from, relays, uplink);
        if let crate::n3::Received::Monitored(event, then) = received {
            let _ = self.events_tx.send(event);
            received = *then;
        }
        match received {
            crate::n3::Received::Monitored(..) => None,
            crate::n3::Received::Send(octets, to) | crate::n3::Received::Relay(octets, to) => Some((octets, to)),
            crate::n3::Received::Forward { ue, packet } => {
                let _ = self.events_tx.send(Event::Uplink {
                    ue,
                    octets: packet.len() as u64,
                });
                self.forwarded.lock().unwrap_or_else(|e| e.into_inner()).push(packet);
                None
            }
            crate::n3::Received::Event(event) => {
                let _ = self.events_tx.send(event);
                None
            }
            crate::n3::Received::Nothing => None,
        }
    }

    /// The session index of the downlink rule for `ue` (as
    /// [`corus_upf_common::be_key`] makes it), which its rate limits, usage
    /// counts and QoS flows are keyed by. For tests.
    pub fn session_of(&self, ue: u32) -> u32 {
        self.downlink
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ue)
            .map_or(0, |r| r.session)
    }

    /// What the XDP program does with an uplink packet of `session` that
    /// matches a flow to the CP function: hand it to userspace. For tests.
    pub fn uplink_for_cp(&self, session: u32, packet: &[u8]) {
        let _ = self.events_tx.send(Event::ForCp {
            session,
            packet: packet.to_vec(),
        });
    }

    /// What the XDP program does with an Ethernet PDU session's uplink
    /// frame from `key`'s address: report it to learn, unless it is the
    /// session's already, in which case it is seen now. For tests. The
    /// MAC addresses' Ethernet data networks are their own interfaces
    /// here ([`Datapath::ethernet_interface`]).
    pub fn uplink_frame(&self, session: u32, key: MacKey) {
        let known = self.macs.lock().unwrap_or_else(|e| e.into_inner()).get(&key) == Some(&session);
        if known {
            let now = self.clock_ns();
            self.mac_seen.lock().unwrap_or_else(|e| e.into_inner()).insert(key, now);
        } else {
            let _ = self.events_tx.send(Event::Learned { session, key, ip: None });
        }
    }

    /// The same for an uplink ARP or Neighbour Discovery frame showing
    /// `ip` behind `key`'s address: always reported. For tests.
    pub fn uplink_neighbour(&self, session: u32, key: MacKey, ip: std::net::IpAddr) {
        let _ = self.events_tx.send(Event::Learned {
            session,
            key,
            ip: Some(ip),
        });
    }

    /// What the XDP program does with a group-addressed frame on Ethernet
    /// data network `network` that it does not answer: hand it to
    /// userspace. For tests.
    pub fn group_frame(&self, network: u32, frame: &[u8]) {
        let _ = self.events_tx.send(Event::Flood {
            network,
            frame: frame.to_vec(),
        });
    }

    /// What the XDP program and the N3 side do with a G-PDU on an MA PDU
    /// session's uplink tunnel `teid` carrying a PMF message: hand it to
    /// the N4 side. For tests.
    pub fn pmf_g_pdu(&self, teid: u32, qfi: u8, packet: &[u8]) {
        let _ = self.events_tx.send(Event::Pmf {
            teid,
            qfi,
            packet: packet.to_vec(),
        });
    }

    /// What the XDP program does with a downlink packet for `ue_ipv4`, as
    /// far as buffering goes: for an `ACTION_BUFFER` rule, hand it to
    /// userspace. For tests.
    pub fn downlink_packet(&self, ue_ipv4: u32, packet: &[u8]) {
        let rules = self.downlink.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(r) = rules.get(&ue_ipv4).filter(|r| r.action == ACTION_BUFFER) {
            let _ = self.events_tx.send(Event::Buffered {
                session: r.session,
                packet: packet.to_vec(),
            });
        }
    }
}

impl Datapath for Memory {
    fn set_uplink(&self, teid: u32, rule: UplinkRule) -> anyhow::Result<()> {
        self.uplink.lock().unwrap_or_else(|e| e.into_inner()).insert(teid, rule);
        Ok(())
    }

    fn remove_uplink(&self, teid: u32) -> anyhow::Result<()> {
        self.uplink.lock().unwrap_or_else(|e| e.into_inner()).remove(&teid);
        Ok(())
    }

    fn set_downlink(&self, ue_ipv4: u32, rule: DownlinkRule) -> anyhow::Result<()> {
        self.downlink
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(ue_ipv4, rule);
        Ok(())
    }

    fn remove_downlink(&self, ue_ipv4: u32) -> anyhow::Result<()> {
        self.downlink.lock().unwrap_or_else(|e| e.into_inner()).remove(&ue_ipv4);
        Ok(())
    }

    fn set_downlink6(&self, prefix: u64, rule: DownlinkRule) -> anyhow::Result<()> {
        self.downlink6
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(prefix, rule);
        Ok(())
    }

    fn remove_downlink6(&self, prefix: u64) -> anyhow::Result<()> {
        self.downlink6.lock().unwrap_or_else(|e| e.into_inner()).remove(&prefix);
        Ok(())
    }

    fn take_events(&self) -> Option<mpsc::UnboundedReceiver<Event>> {
        self.events.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    fn track_usage(&self, key: FlowPolicerKey) -> anyhow::Result<()> {
        self.usage
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, Usage::default());
        Ok(())
    }

    fn usage(&self, key: FlowPolicerKey) -> Option<Usage> {
        self.usage.lock().unwrap_or_else(|e| e.into_inner()).get(&key).copied()
    }

    fn untrack_usage(&self, key: FlowPolicerKey) {
        self.usage.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
    }

    fn set_n6_tunnel(&self, index: u32, tunnel: corus_pfcp::ies::N6Tunnel) -> anyhow::Result<()> {
        self.n6_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(index, tunnel);
        Ok(())
    }

    fn set_non_ip(&self, session: u32, address: Option<std::net::Ipv6Addr>) -> anyhow::Result<()> {
        let mut all = self.non_ip.lock().unwrap_or_else(|e| e.into_inner());
        match address {
            Some(a) => all.insert(session, a),
            None => all.remove(&session),
        };
        Ok(())
    }

    fn set_framed_route(&self, route: corus_pfcp::ies::FramedRoute, ue: Option<u64>) -> anyhow::Result<()> {
        let mut all = self.framed_routes.lock().unwrap_or_else(|e| e.into_inner());
        match ue {
            Some(k) => all.insert(route, k),
            None => all.remove(&route),
        };
        Ok(())
    }

    fn set_redundant(&self, session: u32, qfi: u8, tunnel: Option<Redundant>) -> anyhow::Result<()> {
        let mut all = self.redundant.lock().unwrap_or_else(|e| e.into_inner());
        match tunnel {
            Some(t) => all.insert(redundancy_key(session, qfi), t),
            None => all.remove(&redundancy_key(session, qfi)),
        };
        Ok(())
    }

    fn set_eliminate(&self, session: u32, qfi: u8, on: bool) -> anyhow::Result<()> {
        let mut all = self.eliminating.lock().unwrap_or_else(|e| e.into_inner());
        if on {
            all.insert(redundancy_key(session, qfi));
        } else {
            all.remove(&redundancy_key(session, qfi));
        }
        Ok(())
    }

    fn set_steering(&self, session: u32, qfi: u8, steering: Option<(u32, DownlinkRule)>) -> anyhow::Result<()> {
        let mut all = self.steering.lock().unwrap_or_else(|e| e.into_inner());
        match steering {
            Some(s) => all.insert(redundancy_key(session, qfi), s),
            None => all.remove(&redundancy_key(session, qfi)),
        };
        Ok(())
    }

    fn set_pmf(&self, ipv4: Option<std::net::Ipv4Addr>, ipv6: Option<std::net::Ipv6Addr>) -> anyhow::Result<()> {
        *self.pmf.lock().unwrap_or_else(|e| e.into_inner()) = (ipv4, ipv6);
        Ok(())
    }

    fn set_redirect(&self, index: u32, address: std::net::Ipv4Addr) -> anyhow::Result<()> {
        self.redirects
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(index, address);
        Ok(())
    }

    fn set_ethernet_downlink(&self, session: u32, rule: Option<DownlinkRule>) -> anyhow::Result<()> {
        let mut rules = self.ethernet_downlink.lock().unwrap_or_else(|e| e.into_inner());
        match rule {
            Some(r) => rules.insert(session, r),
            None => rules.remove(&session),
        };
        Ok(())
    }

    fn set_mac(&self, key: MacKey, session: Option<u32>) -> anyhow::Result<()> {
        let mut macs = self.macs.lock().unwrap_or_else(|e| e.into_inner());
        self.mac_seen.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
        match session {
            Some(s) => macs.insert(key, s),
            None => macs.remove(&key),
        };
        Ok(())
    }

    fn mac_seen(&self, key: MacKey) -> Option<u64> {
        self.macs.lock().unwrap_or_else(|e| e.into_inner()).get(&key)?;
        Some(
            self.mac_seen
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&key)
                .copied()
                .unwrap_or(0),
        )
    }

    fn ethernet_interface(&self, network: u32) -> Option<u32> {
        Some(network)
    }

    fn set_proxy(&self, key: ProxyKey, mac: Option<[u8; 6]>) -> anyhow::Result<()> {
        let mut proxies = self.proxies.lock().unwrap_or_else(|e| e.into_inner());
        match mac {
            Some(m) => proxies.insert(key, m),
            None => proxies.remove(&key),
        };
        Ok(())
    }

    fn set_packet_rates(&self, session: u32, rates: Option<PacketRates>) -> anyhow::Result<()> {
        let mut all = self.packet_rates.lock().unwrap_or_else(|e| e.into_inner());
        match rates {
            Some(r) => all.insert(session, r),
            None => all.remove(&session),
        };
        Ok(())
    }

    fn packet_rates(&self, session: u32) -> Option<PacketRates> {
        self.packet_rates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&session)
            .copied()
    }

    fn set_policer(&self, ue_ipv4: u32, policer: Option<Policer>) -> anyhow::Result<()> {
        let mut policers = self.policers.lock().unwrap_or_else(|e| e.into_inner());
        match policer {
            Some(p) => policers.insert(ue_ipv4, p),
            None => policers.remove(&ue_ipv4),
        };
        Ok(())
    }

    fn set_eth_flow(&self, key: EthFlowKey, flow: Option<FlowValue>) -> anyhow::Result<()> {
        let mut flows = self.eth_flows.lock().unwrap_or_else(|e| e.into_inner());
        match flow {
            Some(f) => flows.insert(key, f),
            None => flows.remove(&key),
        };
        Ok(())
    }

    fn set_flow(&self, key: FlowKey, flow: Option<FlowValue>) -> anyhow::Result<()> {
        let mut flows = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        match flow {
            Some(f) => flows.insert(key, f),
            None => flows.remove(&key),
        };
        Ok(())
    }

    fn set_ul_flow(&self, key: FlowKey, flow: Option<FlowValue>) -> anyhow::Result<()> {
        let mut flows = self.ul_flows.lock().unwrap_or_else(|e| e.into_inner());
        match flow {
            Some(f) => flows.insert(key, f),
            None => flows.remove(&key),
        };
        Ok(())
    }

    fn set_flow_policer(&self, key: FlowPolicerKey, policer: Option<Policer>) -> anyhow::Result<()> {
        let mut policers = self.flow_policers.lock().unwrap_or_else(|e| e.into_inner());
        match policer {
            Some(p) => policers.insert(key, p),
            None => policers.remove(&key),
        };
        Ok(())
    }

    fn set_relay(&self, teid: u32, target: Option<DownlinkRule>) -> anyhow::Result<()> {
        let mut relays = self.relays.lock().unwrap_or_else(|e| e.into_inner());
        match target {
            Some(rule) => relays.insert(teid, rule),
            None => relays.remove(&teid),
        };
        Ok(())
    }

    fn send_g_pdu(&self, octets: &[u8], to: std::net::SocketAddr) -> anyhow::Result<()> {
        self.g_pdus
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((octets.to_vec(), to));
        Ok(())
    }

    fn send_end_marker(&self, teid: u32, gnb: std::net::IpAddr) -> anyhow::Result<()> {
        self.end_markers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((teid, gnb));
        Ok(())
    }

    fn send_downlink(&self, rule: &DownlinkRule, packet: &[u8]) -> anyhow::Result<()> {
        self.sent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((*rule, packet.to_vec()));
        Ok(())
    }
}
