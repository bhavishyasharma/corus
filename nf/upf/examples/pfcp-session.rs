//! Create one PFCP session on a UPF, as the SMF would, for testing its
//! datapath (nf/upf/tests/datapath.sh):
//!
//!     pfcp-session <upf N4 address> <UE IPv4> <gNB IPv4 or IPv6> <gNB TEID>
//!         [<target gNB IPv4> <target forwarding TEID> <target TEID> <trigger file>]
//!
//! Prints the uplink TEID the UPF chose, then keeps the session until killed.
//! The session has a QoS flow for a PCC rule: UDP from 10.201.0.2 port
//! 5000 gets QFI 2 (5QI 1, held to 1 Mbit/s).
//! With a target, as for an N2 handover with indirect data forwarding, it
//! also sets up forwarding to the target's forwarding tunnel and prints the
//! TEID the UPF chose for it; once the trigger file exists, it moves the
//! downlink to the target's tunnel, which sends an End Marker to the gNB.
//! With PFCP_SESSION_UE_IPV6 (a /64's first address), the session is
//! IPv4v6, and the UE's Router Solicitations come to GTP-U TEID 0x5e1d on
//! this program's N4 address, port 2152. With PFCP_SESSION_PPI (0 to 7),
//! the default flow's downlink carries the RQI and that Paging Policy
//! Indicator. With PFCP_SESSION_UPLINK_RATE (packets a minute), the
//! session's uplink is limited to that packet rate. With
//! PFCP_SESSION_MONITOR_PERIOD (seconds), the default QoS flow's data rate
//! is monitored, reported each period; each report is printed as
//! `qos <QFI> ul <kbit/s> dl <kbit/s> delay <DL ms> <UL ms> <round trip
//! ms> failure <0 or 1>`; with PFCP_SESSION_MONITOR_DELAY too, its packet
//! delay as well (else the delays are 0). With PFCP_SESSION_PATH_QOS_PERIOD
//! (seconds), the UPF measures the packet delay of the GTP-U path to the
//! gNB, reported at once and each period; each report is printed as
//! `path <peer> trigger <QoS Report Trigger> avg <ms> min <ms> max <ms>`.
//! With PFCP_SESSION_STEER (a Forwarding Policy Identifier), UDP to
//! 10.201.0.2 port 6000 is steered by that policy (traffic steering).
//! With PFCP_SESSION_REDIRECT (an IPv4 address), UDP to 10.201.0.99 port
//! 8000 is redirected to that address (traffic redirection).
//! With PFCP_SESSION_N6_TUNNEL (`<IPv4>` for IP-in-IP, `<IPv4>:<port>`
//! for UDP), the session's traffic goes through that N6 tunnel.
//! With PFCP_SESSION_ETHERNET (a Network Instance), the session is an
//! Ethernet PDU session there (ADR 0010): no UE address (give `-`), no
//! PCC rule, and the UPF proxies ARP and Neighbour Solicitation for it.
//! With PFCP_SESSION_NON_IP, the session is an Unstructured one (ADR 0010
//! step 6): no UE address (give `-`), PFCP_SESSION_UE_IPV6 its N6 address
//! and PFCP_SESSION_N6_TUNNEL its server (`[IPv6]:port`).
//! With PFCP_SESSION_FRAMED_ROUTES (`network/len`, comma-separated), the
//! session has those framed routes: networks behind the UE.
//! With PFCP_SESSION_REDUNDANT (`<gNB IPv4>:<TEID>`, the gNB's second
//! tunnel), the session has redundant transmission on N3 (ADR 0013): it
//! also prints `redundant <TEID>`, the UPF's second uplink TEID.
//! With PFCP_SESSION_MULTI_ACCESS (`<N3IWF IPv4>:<TEID>`), the session is
//! an MA PDU session (ATSSS-LL, ADR 0014) with the PMF, in steering mode
//! PFCP_SESSION_STEERING_MODE (TS 29.244 §8.2.164; 0, Active-Standby, if
//! not given), its non-3GPP access through that tunnel: it also prints
//! `non-3gpp <TEID>`, the UPF's uplink TEID for it, and `pmf <3GPP port>
//! <non-3GPP port>`, the PMF's UDP ports.
//! With PFCP_SESSION_TSN too (ADR 0015), the Ethernet session asks for the
//! UPF's TSN bridge: it prints `bridge <Bridge ID> port <DS-TT port>`.
//! With PFCP_SESSION_TSN_STATIC (a MAC address), a static filtering entry
//! sends frames to it to the session's DS-TT port; it prints `static
//! <MAC>` once the UPF took it. It then reads the NW-TT port's LLDP
//! neighbour each second and prints `lldp-remote <chassis ID, hex>` when
//! it first has one.

use std::time::Duration;

use corus_smf::n4::N4;
use corus_smf::session;

fn teid(s: &str) -> anyhow::Result<u32> {
    Ok(u32::from_str_radix(s.trim_start_matches("0x"), 16)?)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (upf, ue, gnb, gnb_teid, target) = match &args[..] {
        [upf, ue, gnb, t] => (upf, ue, gnb, teid(t)?, None),
        [upf, ue, gnb, t, target, forwarding, target_teid, trigger] => (
            upf,
            ue,
            gnb,
            teid(t)?,
            Some((target.parse()?, teid(forwarding)?, teid(target_teid)?, trigger.clone())),
        ),
        _ => anyhow::bail!(
            "usage: pfcp-session <upf N4 address> <UE IPv4> <gNB IPv4 or IPv6> <gNB TEID> \
             [<target gNB IPv4> <target forwarding TEID> <target TEID> <trigger file>]"
        ),
    };
    // Where to send from: any port, unless PFCP_SESSION_BIND says (some
    // UPFs answer port 8805, not the request's).
    let bind = std::env::var("PFCP_SESSION_BIND").unwrap_or_else(|_| "127.0.0.1:0".into());
    let n4 = N4::start(bind.parse()?, upf.parse()?).await?;
    anyhow::ensure!(n4.wait_associated(Duration::from_secs(5)).await, "no PFCP association");
    let mut qos = corus_smf::qos::SessionQos::default();
    qos.apply(&serde_json::json!({
        "pccRules": { "voice": {
            "flowInfos": [
                { "flowDescription": "permit out 17 from 10.201.0.2 5000 to assigned" },
                { "flowDescription": "permit out 17 from fd00:201::2 5000 to assigned" },
            ],
            "precedence": 10,
            "refQosData": ["qos-voice"],
        } },
        "qosDecs": { "qos-voice": {
            "5qi": 1, "maxbrUl": "1 Mbps", "maxbrDl": "1 Mbps", "gbrUl": "64 Kbps", "gbrDl": "64 Kbps",
        } },
    }));
    // PFCP_SESSION_STEER: UDP to 10.201.0.2 port 6000 is steered to that
    // forwarding policy (TS 29.512 traffic control data).
    if let Ok(policy) = std::env::var("PFCP_SESSION_STEER") {
        qos.apply(&serde_json::json!({
            "pccRules": { "steered": {
                "flowInfos": [{ "flowDescription": "permit out 17 from 10.201.0.2 6000 to assigned" }],
                "precedence": 20,
                "refQosData": ["qos-voice"],
                "refTcData": ["tc-steer"],
            } },
            "traffContDecs": { "tc-steer": { "trafficSteeringPolIdUl": policy } },
        }));
    }
    // PFCP_SESSION_REDIRECT: UDP to 10.201.0.99 port 8000 is redirected
    // there (TS 29.512 traffic control data's redirectInfo).
    if let Ok(server) = std::env::var("PFCP_SESSION_REDIRECT") {
        qos.apply(&serde_json::json!({
            "pccRules": { "redirected": {
                "flowInfos": [{ "flowDescription": "permit out 17 from 10.201.0.99 8000 to assigned" }],
                "precedence": 30,
                "refQosData": ["qos-voice"],
                "refTcData": ["tc-redirect"],
            } },
            "traffContDecs": { "tc-redirect": { "redirectInfo": {
                "redirectEnabled": true, "redirectAddressType": "IPV4_ADDR", "redirectServerAddress": server,
            } } },
        }));
    }
    let ue_ipv6 = match std::env::var("PFCP_SESSION_UE_IPV6") {
        Ok(a) => Some(a.parse()?),
        Err(_) => None,
    };
    let smf_tunnel = match (ue_ipv6, n4.local_addr()?.ip()) {
        (Some(_), std::net::IpAddr::V4(a)) => Some((a, 0x5e1d)),
        _ => None,
    };
    // PFCP_SESSION_PPI: the default flow's downlink carries the RQI and
    // that Paging Policy Indicator.
    let ppi = match std::env::var("PFCP_SESSION_PPI") {
        Ok(p) => Some(p.parse()?),
        Err(_) => None,
    };
    // PFCP_SESSION_UPLINK_RATE: small data rate control, packets a minute.
    let packet_rate = match std::env::var("PFCP_SESSION_UPLINK_RATE") {
        Ok(r) => Some(corus_pfcp::ies::PacketRate {
            uplink: Some(corus_pfcp::ies::Rate {
                unit: corus_pfcp::ies::TimeUnit::Minute,
                max: r.parse()?,
            }),
            ..Default::default()
        }),
        Err(_) => None,
    };
    // PFCP_SESSION_MONITOR_PERIOD: data rate monitoring of the default
    // flow, periodic.
    let qos_monitoring = match std::env::var("PFCP_SESSION_MONITOR_PERIOD") {
        Ok(p) => vec![corus_pfcp::ies::QosMonitoringControl {
            qfis: vec![corus_smf::gsm::DEFAULT_QFI],
            requested: corus_pfcp::ies::requested_qos::DLDR
                | corus_pfcp::ies::requested_qos::ULDR
                | if std::env::var("PFCP_SESSION_MONITOR_DELAY").is_ok() {
                    corus_pfcp::ies::requested_qos::DLPD
                        | corus_pfcp::ies::requested_qos::ULPD
                        | corus_pfcp::ies::requested_qos::RPPD
                } else {
                    0
                },
            periodic: true,
            measurement_period: Some(p.parse()?),
            ..Default::default()
        }],
        Err(_) => Vec::new(),
    };
    // PFCP_SESSION_PATH_QOS_PERIOD: the GTP-U path to the gNB's packet
    // delay, reported at once and periodically.
    let path_qos = match std::env::var("PFCP_SESSION_PATH_QOS_PERIOD") {
        Ok(p) => vec![corus_pfcp::ies::PathQosControl {
            peers: vec![corus_pfcp::ies::RemotePeer::new(gnb.parse::<std::net::IpAddr>()?)],
            trigger: corus_pfcp::ies::qos_report_trigger::PER | corus_pfcp::ies::qos_report_trigger::IRE,
            period: Some(p.parse()?),
            ..Default::default()
        }],
        Err(_) => Vec::new(),
    };
    if (!qos_monitoring.is_empty() || !path_qos.is_empty())
        && let Some(mut reports) = n4.take_reports()
    {
        tokio::spawn(async move {
            while let Some(report) = reports.recv().await {
                match report {
                    corus_smf::n4::Report::QosMonitoring(_, results) => {
                        for (_, qfi, m) in results {
                            println!(
                                "qos {qfi} ul {} dl {} delay {} {} {} failure {}",
                                m.ul_rate.unwrap_or(0),
                                m.dl_rate.unwrap_or(0),
                                m.dl_delay.unwrap_or(0),
                                m.ul_delay.unwrap_or(0),
                                m.rt_delay.unwrap_or(0),
                                u8::from(m.delay_failure)
                            );
                        }
                    }
                    corus_smf::n4::Report::PathQos(reports) => {
                        for r in reports {
                            for i in r.information {
                                println!(
                                    "path {} trigger {} avg {} min {} max {}",
                                    r.peer.address,
                                    r.trigger,
                                    i.average,
                                    i.minimum.unwrap_or(0),
                                    i.maximum.unwrap_or(0)
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
        });
    }
    if !path_qos.is_empty() {
        n4.monitor_paths(&path_qos).await?;
    }
    // PFCP_SESSION_N6_TUNNEL: N6 tunnelling, IP-in-IP (an IPv4 address) or
    // UDP (an address and port, `[address]:port` over IPv6).
    let n6_tunnel = match std::env::var("PFCP_SESSION_N6_TUNNEL") {
        Ok(t) => Some(match t.parse::<std::net::SocketAddr>() {
            Ok(a) => corus_pfcp::ies::N6Tunnel {
                address: a.ip(),
                port: Some(a.port()),
            },
            Err(_) => corus_pfcp::ies::N6Tunnel {
                address: std::net::IpAddr::V4(t.parse()?),
                port: None,
            },
        }),
        Err(_) => None,
    };
    // PFCP_SESSION_ETHERNET: an Ethernet PDU session on that Network
    // Instance, without the PCC rule's IP flows.
    let ethernet = std::env::var("PFCP_SESSION_ETHERNET").ok();
    let non_ip = std::env::var("PFCP_SESSION_NON_IP").is_ok();
    let (qos, pdn_type) = match (&ethernet, non_ip) {
        (Some(_), _) => (Default::default(), corus_pfcp::ies::pdn_type::ETHERNET),
        (None, true) => (Default::default(), corus_pfcp::ies::pdn_type::NON_IP),
        (None, false) => (qos, 0),
    };
    // An Unstructured session's address is not the UE's: no Router
    // Advertisements for it.
    let smf_tunnel = smf_tunnel.filter(|_| !non_ip);
    // PFCP_SESSION_FRAMED_ROUTES: networks behind the UE.
    let framed_routes = match std::env::var("PFCP_SESSION_FRAMED_ROUTES") {
        Ok(list) => list
            .split(',')
            .map(|r| corus_pfcp::ies::FramedRoute::parse(r.trim()).ok_or_else(|| anyhow::anyhow!("framed route {r:?}")))
            .collect::<anyhow::Result<Vec<_>>>()?,
        Err(_) => Vec::new(),
    };
    // PFCP_SESSION_REDUNDANT: the gNB's second tunnel.
    let redundant_gnb = match std::env::var("PFCP_SESSION_REDUNDANT") {
        Ok(t) => {
            let (address, t) = t
                .split_once(':')
                .ok_or_else(|| anyhow::anyhow!("PFCP_SESSION_REDUNDANT {t:?}"))?;
            Some(session::Tunnel::v4(address.parse()?, teid(t)?))
        }
        Err(_) => None,
    };
    // PFCP_SESSION_MULTI_ACCESS: the N3IWF's tunnel.
    let n3iwf = match std::env::var("PFCP_SESSION_MULTI_ACCESS") {
        Ok(t) => {
            let (address, t) = t
                .split_once(':')
                .ok_or_else(|| anyhow::anyhow!("PFCP_SESSION_MULTI_ACCESS {t:?}"))?;
            Some(session::Tunnel::v4(address.parse()?, teid(t)?))
        }
        Err(_) => None,
    };
    let mode: u8 = match std::env::var("PFCP_SESSION_STEERING_MODE") {
        Ok(m) => m.parse()?,
        Err(_) => 0,
    };
    let rules = session::Rules {
        redundant: redundant_gnb.is_some(),
        multi_access: n3iwf.map(|_| session::MultiAccess { mode, pmf: true }),
        qos,
        pdn_type,
        framed_routes,
        proxying: ethernet.is_some(),
        tsc: ethernet.is_some() && std::env::var("PFCP_SESSION_TSN").is_ok(),
        ue_ipv6,
        smf_tunnel,
        rqi: ppi.is_some(),
        ppi,
        packet_rate,
        n6_tunnel,
        ..Default::default()
    };
    let (ue, dnn) = match &ethernet {
        Some(dnn) => (None, dnn.as_str()),
        None if non_ip => (None, "internet"),
        None => (Some(ue.parse()?), "internet"),
    };
    let established = session::establish(&n4, 1, ue, dnn, rules).await?;
    let seid = established.upf_seid;
    // The default flow's monitoring: no PCC rule binds to it, so SRR 1
    // comes in a modification, as a policy update would bring it.
    session::update_qos_monitoring(&n4, seid, &[], &qos_monitoring).await?;
    let gnb = match gnb.parse()? {
        std::net::IpAddr::V4(a) => session::Tunnel::v4(a, gnb_teid),
        std::net::IpAddr::V6(a) => session::Tunnel::v6(a, gnb_teid),
    };
    session::forward_downlink(&n4, seid, gnb, redundant_gnb).await?;
    println!("{:#x}", established.upf_n3.teid);
    if let Some(second) = established.upf_n3_redundant {
        println!("redundant {:#x}", second.teid);
    }
    if let Some(n3iwf) = n3iwf {
        let ue = (ue, None);
        let non_3gpp = session::add_non_3gpp_access(&n4, seid, dnn, ue, n3iwf, true, mode).await?;
        println!("non-3gpp {:#x}", non_3gpp.teid);
        if let Some((_, pmf)) = established.atsss.as_ref().and_then(|a| a.pmf.first()) {
            println!("pmf {} {}", pmf.port_3gpp, pmf.port_non_3gpp);
        }
    }
    if let Some(bridge) = established.bridge {
        println!("bridge {} port {}", bridge.bridge_id, bridge.port);
        tsn(&n4, seid, bridge.port).await?;
    }
    if let Some((target, forwarding, target_teid, trigger)) = target {
        let relay = session::create_forwarding(&n4, seid, session::Tunnel::v4(target, forwarding)).await?;
        println!("{:#x}", relay.teid);
        while !std::path::Path::new(&trigger).exists() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        session::switch_downlink(&n4, seid, session::Tunnel::v4(target, target_teid), false).await?;
        println!("switched");
    }
    std::future::pending::<()>().await;
    Ok(())
}

/// One TS 24.539 command to the UPF's bridge (a UMIC, or a PMIC of NW-TT
/// `port`), and its MANAGE ... COMPLETE.
async fn manage(
    n4: &N4,
    seid: u64,
    port: Option<u16>,
    ops: Vec<corus_upf::nwtt::Operation>,
) -> anyhow::Result<corus_upf::nwtt::Message> {
    use corus_pfcp::tsn::TscContainer;
    let container = corus_upf::nwtt::Message::Command(ops).encode();
    let container = match port {
        Some(port) => TscContainer::Port { port, container },
        None => TscContainer::Node(container),
    };
    let answers = session::tsc_management(n4, seid, &[container]).await?;
    let answer = match answers.first() {
        Some(TscContainer::Node(c) | TscContainer::Port { container: c, .. }) => c,
        None => anyhow::bail!("no answer from the NW-TT"),
    };
    corus_upf::nwtt::Message::decode(answer).ok_or_else(|| anyhow::anyhow!("answer {answer:02x?}"))
}

/// PFCP_SESSION_TSN_STATIC's entry, then the NW-TT port's LLDP neighbour.
async fn tsn(n4: &N4, seid: u64, ds_tt: u16) -> anyhow::Result<()> {
    use corus_upf::nwtt::{Message, Operation, StaticEntry, node, op, port};
    if let Ok(mac) = std::env::var("PFCP_SESSION_TSN_STATIC") {
        let octets: Vec<u8> = mac
            .split(':')
            .map(|o| u8::from_str_radix(o, 16))
            .collect::<Result<_, _>>()?;
        let mac_octets: [u8; 6] = octets
            .try_into()
            .map_err(|_| anyhow::anyhow!("PFCP_SESSION_TSN_STATIC {mac:?}"))?;
        let entry = StaticEntry {
            mac: mac_octets,
            vid: 0,
            port: ds_tt,
        };
        let set = Operation::with_value(
            op::SET,
            node::STATIC_FILTERING_ENTRIES,
            StaticEntry::encode_all(&[entry]),
        );
        match manage(n4, seid, None, vec![set]).await? {
            Message::Complete {
                update: Some(update), ..
            } if update.errors.is_empty() => println!("static {mac}"),
            other => anyhow::bail!("static filtering entry refused: {other:?}"),
        }
    }
    let nw_tt = match manage(n4, seid, None, vec![Operation::new(op::READ, node::NW_TT_PORT_NUMBERS)]).await? {
        Message::Complete {
            status: Some(status), ..
        } => status
            .values
            .first()
            .and_then(|(_, v)| Some(u16::from_be_bytes(v.get(..2)?.try_into().ok()?)))
            .ok_or_else(|| anyhow::anyhow!("no NW-TT port"))?,
        other => anyhow::bail!("NW-TT ports: {other:?}"),
    };
    loop {
        let read = vec![Operation::new(op::READ, port::LLDP_REM_CHASSIS_ID)];
        if let Message::Complete {
            status: Some(status), ..
        } = manage(n4, seid, Some(nw_tt), read).await?
            && let Some((_, chassis)) = status.values.first().filter(|(_, v)| !v.is_empty())
        {
            let hex: String = chassis.iter().map(|b| format!("{b:02x}")).collect();
            println!("lldp-remote {hex}");
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}
