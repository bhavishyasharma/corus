//! The SMF's N4 client against the UPF's control plane, with the rules
//! checked in an in-memory datapath.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use corus_pfcp::Message;
use corus_pfcp::ies::{self, VolumeMeasurement};
use corus_pfcp::types::message as m;
use corus_smf::n4::{N4, Report};
use corus_smf::session;
use corus_upf::config::{Config, N3Config};
use corus_upf::datapath::Memory;
use corus_upf_common::{ACTION_BUFFER, ACTION_DROP, ACTION_FORWARD, ACTION_TUNNEL, Bucket, Usage, be_key};
use tokio::net::UdpSocket;

const N3: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 1);
const UE: Ipv4Addr = Ipv4Addr::new(10, 45, 0, 2);
const GNB: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 2);

async fn start() -> (
    Arc<Memory>,
    Arc<corus_upf::session::Sessions>,
    Arc<N4>,
    std::net::SocketAddr,
) {
    let config = Config {
        n3: N3Config {
            address: N3,
            address6: None,
            interface: "lo".into(),
        },
        ..Default::default()
    };
    let memory = Arc::new(Memory::default());
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upf = socket.local_addr().unwrap();
    let sessions = corus_upf::serve(&config, socket, memory.clone(), std::future::pending())
        .await
        .unwrap();
    let n4 = N4::start("127.0.0.1:0".parse().unwrap(), upf).await.unwrap();
    assert!(n4.wait_associated(Duration::from_secs(5)).await, "association");
    (memory, sessions, n4, upf)
}

#[tokio::test]
async fn session_lifecycle_installs_rules() {
    let (memory, sessions, n4, _) = start().await;

    let established = session::establish(&n4, 0x1001, Some(UE), "internet", Default::default())
        .await
        .unwrap();
    assert_eq!(
        established.upf_n3.ipv4.unwrap(),
        N3,
        "the UPF chose an F-TEID on its N3 address"
    );
    let teid = established.upf_n3.teid;
    assert_eq!(sessions.count(), 1);

    let uplink = memory
        .uplink
        .lock()
        .unwrap()
        .get(&be_key(teid.to_be_bytes()))
        .copied()
        .unwrap();
    assert_eq!(uplink.action, ACTION_FORWARD);
    assert_eq!(uplink.ue_ipv4, be_key(UE.octets()));
    let downlink = memory
        .downlink
        .lock()
        .unwrap()
        .get(&be_key(UE.octets()))
        .copied()
        .unwrap();
    assert_eq!(downlink.action, ACTION_DROP, "no gNB tunnel yet");

    session::forward_downlink(&n4, established.upf_seid, session::Tunnel::v4(GNB, 0x77), None)
        .await
        .unwrap();
    let downlink = memory
        .downlink
        .lock()
        .unwrap()
        .get(&be_key(UE.octets()))
        .copied()
        .unwrap();
    assert_eq!(downlink.action, ACTION_FORWARD);
    assert_eq!(downlink.gnb_ipv4, be_key(GNB.octets()));
    assert_eq!(downlink.teid, be_key(0x77u32.to_be_bytes()));
    assert_eq!(downlink.n3_ipv4, be_key(N3.octets()));
    assert_eq!(downlink.qfi, 1);

    session::delete(&n4, established.upf_seid).await.unwrap();
    assert_eq!(sessions.count(), 0);
    assert!(memory.uplink.lock().unwrap().is_empty());
    assert!(memory.downlink.lock().unwrap().is_empty());

    // An unknown session.
    let err = session::delete(&n4, established.upf_seid).await.unwrap_err();
    assert!(err.to_string().contains("65"), "{err}");
}

#[tokio::test]
async fn retransmitted_requests_are_not_applied_twice() {
    let (_, sessions, _, upf) = start().await;
    // A session establishment request, sent twice with the same sequence number.
    let smf = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let request = Message::new(
        m::SESSION_ESTABLISHMENT_REQUEST,
        Some(0),
        42,
        vec![
            corus_pfcp::ies::NodeId::Ipv4(Ipv4Addr::LOCALHOST).to_ie(),
            corus_pfcp::ies::FSeid {
                seid: 9,
                ipv4: Some(Ipv4Addr::LOCALHOST),
                ipv6: None,
            }
            .to_ie(),
        ],
    )
    .encode()
    .unwrap();
    let mut answers = Vec::new();
    for _ in 0..2 {
        smf.send_to(&request, upf).await.unwrap();
        let mut buf = [0u8; 1500];
        let n = tokio::time::timeout(Duration::from_secs(2), smf.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        answers.push(buf[..n].to_vec());
    }
    assert_eq!(answers[0], answers[1], "the same response");
    assert_eq!(sessions.count(), 1, "one session");
}

/// A session whose user plane is down (the UE in CM-IDLE) holds downlink
/// packets, reports the first to the SMF once, and sends them all down the
/// new tunnel when the user plane is back.
#[tokio::test]
async fn downlink_data_is_held_and_reported_once() {
    let (memory, _sessions, n4, _) = start().await;
    let mut reports = n4.take_reports().unwrap();
    let established = session::establish(&n4, 0x2001, Some(UE), "internet", Default::default())
        .await
        .unwrap();
    session::forward_downlink(&n4, established.upf_seid, session::Tunnel::v4(GNB, 0x77), None)
        .await
        .unwrap();
    session::buffer_downlink(&n4, established.upf_seid).await.unwrap();
    let ue = be_key(UE.octets());
    let action = |memory: &Memory| memory.downlink.lock().unwrap()[&ue].action;
    assert_eq!(action(&memory), ACTION_BUFFER);

    memory.downlink_packet(ue, b"first");
    let seid = tokio::time::timeout(Duration::from_secs(5), reports.recv())
        .await
        .unwrap();
    assert!(
        matches!(seid, Some(Report::DownlinkData(0x2001, _))),
        "reported with the SMF's SEID: {seid:?}"
    );
    memory.downlink_packet(ue, b"second");
    assert!(
        tokio::time::timeout(Duration::from_millis(300), reports.recv())
            .await
            .is_err(),
        "no second report"
    );
    assert!(memory.sent.lock().unwrap().is_empty(), "held, not sent");

    // The SMF asks again (as when paging went unanswered): one more report.
    session::buffer_downlink(&n4, established.upf_seid).await.unwrap();
    memory.downlink_packet(ue, b"third");
    let seid = tokio::time::timeout(Duration::from_secs(5), reports.recv())
        .await
        .unwrap();
    assert!(matches!(seid, Some(Report::DownlinkData(0x2001, _))), "{seid:?}");

    // The UE is back on a new tunnel: the held packets go down it, in order.
    session::forward_downlink(&n4, established.upf_seid, session::Tunnel::v4(GNB, 0x88), None)
        .await
        .unwrap();
    assert_eq!(action(&memory), ACTION_FORWARD);
    let sent = memory.sent.lock().unwrap().clone();
    let packets: Vec<&[u8]> = sent.iter().map(|(_, p)| p.as_slice()).collect();
    assert_eq!(packets, [&b"first"[..], b"second", b"third"]);
    assert!(sent.iter().all(|(rule, _)| rule.teid == be_key(0x88u32.to_be_bytes())));
}

/// Usage reporting: periodic reports carry the traffic since the previous
/// one, and deletion returns what is left.
#[tokio::test]
async fn usage_is_reported() {
    let (memory, _sessions, n4, _) = start().await;
    let mut reports = n4.take_reports().unwrap();
    let established = session::establish(
        &n4,
        0x3001,
        Some(UE),
        "internet",
        session::Rules {
            usage_period: 1,
            ambr_kbps: None,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    // Counted by UE and QoS flow: the SMF's default flow is QFI 1.
    let ue = corus_upf_common::FlowPolicerKey {
        session: memory.session_of(be_key(UE.octets())),
        qfi: 1,
        access: 0,
        _pad: [0; 2],
    };
    assert_eq!(
        memory.usage.lock().unwrap().get(&ue),
        Some(&Usage::default()),
        "counting started"
    );

    let set = |u: Usage| {
        memory.usage.lock().unwrap().insert(ue, u);
    };
    set(Usage {
        uplink_octets: 1000,
        uplink_packets: 10,
        downlink_octets: 5000,
        downlink_packets: 20,
    });
    let report = tokio::time::timeout(Duration::from_secs(5), reports.recv())
        .await
        .unwrap();
    let expected = VolumeMeasurement {
        uplink_octets: 1000,
        downlink_octets: 5000,
        uplink_packets: 10,
        downlink_packets: 20,
    };
    // URR 1 (the total) and URR 2 (the default rating group's, ADR 0017)
    // measure the same traffic; URR 2 its duration too (H6b).
    let Some(Report::Usage(0x3001, Some(total), charged, triggers)) = report else {
        panic!("expected a usage report, got {report:?}")
    };
    assert_eq!(total, expected);
    assert_eq!(triggers, ies::report_trigger::PERIO);
    assert_eq!(charged.len(), 1);
    assert_eq!((charged[0].0, charged[0].1.volume), (2, expected));

    // The final report: only what came after the periodic one.
    set(Usage {
        uplink_octets: 1100,
        uplink_packets: 11,
        downlink_octets: 5500,
        downlink_packets: 22,
    });
    let last = session::delete(&n4, established.upf_seid).await.unwrap();
    let last = last.unwrap();
    assert!(last.uplink_octets <= 100 && last.downlink_octets <= 500, "{last:?}");
    assert!(memory.usage.lock().unwrap().get(&ue).is_none(), "counting stopped");
}

/// The QER's MBR (the Session-AMBR) limits the UE's traffic.
#[tokio::test]
async fn ambr_is_enforced() {
    let (memory, _sessions, n4, _) = start().await;
    let rules = session::Rules {
        usage_period: 0,
        ambr_kbps: Some((100_000, 2_000_000)),
        ..Default::default()
    };
    let established = session::establish(&n4, 0x4001, Some(UE), "internet", rules)
        .await
        .unwrap();
    let ue = be_key(UE.octets());
    let policer = memory.policers.lock().unwrap()[&memory.session_of(ue)];
    assert_eq!(policer.uplink, Bucket::for_rate(100_000_000));
    assert_eq!(policer.downlink.rate, 2_000_000_000 / 8, "octets per second");
    // A new Session-AMBR from the PCF.
    session::update_ambr(&n4, established.upf_seid, (10_000, 20_000))
        .await
        .unwrap();
    let policer = memory.policers.lock().unwrap()[&memory.session_of(ue)];
    assert_eq!(policer.uplink, Bucket::for_rate(10_000_000));
    assert_eq!(policer.downlink, Bucket::for_rate(20_000_000));
    session::delete(&n4, established.upf_seid).await.unwrap();
    assert!(memory.policers.lock().unwrap().is_empty());
}

/// Indirect data forwarding during an N2 handover: a relay from a new N3
/// F-TEID to the target's forwarding tunnel, an End Marker down the source's
/// tunnel when the downlink moves, and the relay gone once removed.
#[tokio::test]
async fn indirect_forwarding_and_end_marker() {
    let (memory, _, n4, _) = start().await;
    let target = Ipv4Addr::new(10, 200, 0, 3);
    let established = session::establish(&n4, 0x1004, Some(UE), "internet", Default::default())
        .await
        .unwrap();
    let seid = established.upf_seid;
    session::forward_downlink(&n4, seid, session::Tunnel::v4(GNB, 0x77), None)
        .await
        .unwrap();

    let relay = session::create_forwarding(&n4, seid, session::Tunnel::v4(target, 0x88))
        .await
        .unwrap();
    let teid = relay.teid;
    assert_eq!(relay.ipv4, Some(N3));
    assert_ne!(teid, established.upf_n3.teid, "a tunnel of its own");
    let key = be_key(teid.to_be_bytes());
    let rule = memory.uplink.lock().unwrap().get(&key).copied().unwrap();
    assert_eq!(rule.action, ACTION_TUNNEL);
    assert_eq!(rule.toward_ue, 1, "forwarded packets go to the UE");
    let packet = [0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 10, 201, 0, 2, 10, 45, 0, 2];
    assert!(memory.uplink_g_pdu(key, &packet), "relayed");
    let (relayed, sent) = memory.sent.lock().unwrap().last().cloned().unwrap();
    assert_eq!(relayed.gnb_ipv4, be_key(target.octets()));
    assert_eq!(relayed.teid, be_key(0x88u32.to_be_bytes()));
    assert_eq!(sent, packet);
    // The session's downlink still goes to the source meanwhile.
    let downlink = memory
        .downlink
        .lock()
        .unwrap()
        .get(&be_key(UE.octets()))
        .copied()
        .unwrap();
    assert_eq!(downlink.gnb_ipv4, be_key(GNB.octets()));

    // The UE arrived: the downlink moves, with an End Marker to the source.
    session::switch_downlink(&n4, seid, session::Tunnel::v4(target, 0x99), false)
        .await
        .unwrap();
    assert_eq!(*memory.end_markers.lock().unwrap(), vec![(0x77, GNB.into())]);
    let downlink = memory
        .downlink
        .lock()
        .unwrap()
        .get(&be_key(UE.octets()))
        .copied()
        .unwrap();
    assert_eq!(downlink.teid, be_key(0x99u32.to_be_bytes()));
    // A plain update sends none.
    session::forward_downlink(&n4, seid, session::Tunnel::v4(GNB, 0x77), None)
        .await
        .unwrap();
    assert_eq!(memory.end_markers.lock().unwrap().len(), 1);

    session::remove_forwarding(&n4, seid).await.unwrap();
    assert!(memory.relays.lock().unwrap().is_empty());
    assert!(!memory.uplink.lock().unwrap().contains_key(&key));
    assert!(!memory.uplink_g_pdu(key, &packet));
}

/// PCC rules' QoS flows: downlink packets get their flow's QFI, GBR flows
/// are held to their MBR, and the flows go when their rules do.
#[tokio::test]
async fn qos_flows() {
    use corus_smf::qos::SessionQos;
    use corus_upf_common::FlowPolicerKey;
    let (memory, _sessions, n4, _) = start().await;
    let decision = serde_json::json!({
        "pccRules": {
            "voice": {
                "flowInfos": [{ "flowDescription": "permit out 17 from 10.201.0.2 5000 to assigned", "flowDirection": "BIDIRECTIONAL" }],
                "precedence": 10,
                "refQosData": ["qos-voice"],
            },
            "web": {
                "flowInfos": [{ "flowDescription": "permit out 6 from any 443 to assigned", "flowDirection": "DOWNLINK" }],
                "precedence": 20,
                "refQosData": ["qos-web"],
            },
        },
        "qosDecs": {
            "qos-voice": { "5qi": 1, "maxbrUl": "128 Kbps", "maxbrDl": "256 Kbps", "gbrUl": "64 Kbps", "gbrDl": "64 Kbps" },
            "qos-web": { "5qi": 6 },
        },
    });
    let mut qos = SessionQos::default();
    qos.apply(&decision);
    let rules = session::Rules {
        qos: qos.clone(),
        ..Default::default()
    };
    let established = session::establish(&n4, 0x5001, Some(UE), "internet", rules)
        .await
        .unwrap();
    session::forward_downlink(&n4, established.upf_seid, session::Tunnel::v4(GNB, 0x77), None)
        .await
        .unwrap();
    let ue = be_key(UE.octets());
    let server = be_key([10, 201, 0, 2]);
    // QFI 2 (voice), 3 (web), 1 (the default flow).
    assert_eq!(memory.qfi(ue, server, 17, 5000), Some(2));
    assert_eq!(memory.qfi(ue, be_key([1, 1, 1, 1]), 6, 443), Some(3));
    assert_eq!(memory.qfi(ue, server, 17, 5001), Some(1));
    assert_eq!(memory.qfi(ue, server, 1, 0), Some(1));
    let voice = FlowPolicerKey {
        session: memory.session_of(ue),
        qfi: 2,
        access: 0,
        _pad: [0; 2],
    };
    let policer = memory.flow_policers.lock().unwrap()[&voice];
    assert_eq!(policer.downlink, Bucket::for_rate(256_000));
    assert_eq!(
        memory.flow_policers.lock().unwrap().len(),
        1,
        "the non-GBR flow has no MBR"
    );
    // The uplink rule is the session's, whatever the flows.
    assert_eq!(memory.uplink.lock().unwrap().len(), 1);

    // The voice rule goes.
    let mut fewer = qos.clone();
    fewer.apply(&serde_json::json!({ "pccRules": { "voice": null }, "qosDecs": { "qos-voice": null } }));
    session::update_flows(
        &n4,
        established.upf_seid,
        (established.upf_n3, None),
        (Some(UE), None),
        "internet",
        &qos,
        &fewer,
    )
    .await
    .unwrap();
    assert_eq!(memory.qfi(ue, server, 17, 5000), Some(1));
    assert_eq!(memory.qfi(ue, be_key([1, 1, 1, 1]), 6, 443), Some(3));
    assert!(memory.flow_policers.lock().unwrap().is_empty());
    // And comes back.
    session::update_flows(
        &n4,
        established.upf_seid,
        (established.upf_n3, None),
        (Some(UE), None),
        "internet",
        &fewer,
        &qos,
    )
    .await
    .unwrap();
    assert_eq!(memory.qfi(ue, server, 17, 5000), Some(2));

    session::delete(&n4, established.upf_seid).await.unwrap();
    assert!(memory.flows.lock().unwrap().is_empty());
    assert!(memory.flow_policers.lock().unwrap().is_empty());
}

/// A volume quota: once used up, the UPF reports it (VOLQU) and drops the
/// session's traffic; a new quota lets it through again.
#[tokio::test]
async fn volume_quota_is_enforced() {
    let (memory, _sessions, n4, _) = start().await;
    let mut reports = n4.take_reports().unwrap();
    let rules = session::Rules {
        // On URR 2, the default rating group's (ADR 0017).
        quotas: [(
            2,
            session::UrrQuota {
                volume: Some(10_000),
                ..Default::default()
            },
        )]
        .into(),
        ..Default::default()
    };
    let established = session::establish(&n4, 0x6001, Some(UE), "internet", rules)
        .await
        .unwrap();
    session::forward_downlink(&n4, established.upf_seid, session::Tunnel::v4(GNB, 0x77), None)
        .await
        .unwrap();
    let ue = corus_upf_common::FlowPolicerKey {
        session: memory.session_of(be_key(UE.octets())),
        qfi: 1,
        access: 0,
        _pad: [0; 2],
    };
    let set = |up: u64, down: u64| {
        memory.usage.lock().unwrap().insert(
            ue,
            Usage {
                uplink_octets: up,
                uplink_packets: 1,
                downlink_octets: down,
                downlink_packets: 1,
            },
        );
    };
    let forwarding = || {
        let uplink = memory
            .uplink
            .lock()
            .unwrap()
            .values()
            .all(|r| r.action == ACTION_FORWARD);
        let downlink = memory.downlink.lock().unwrap()[&be_key(UE.octets())].action == ACTION_FORWARD;
        uplink && downlink
    };
    assert!(forwarding());
    set(3_000, 4_000);
    // Under the quota: no report (no periodic reporting either).
    assert!(
        tokio::time::timeout(Duration::from_millis(1500), reports.recv())
            .await
            .is_err()
    );
    set(4_000, 7_000);
    let report = tokio::time::timeout(Duration::from_secs(5), reports.recv())
        .await
        .unwrap()
        .unwrap();
    // The quota is URR 2's, the default rating group's (ADR 0017).
    let Report::Usage(0x6001, _, charged, triggers) = report else {
        panic!("expected a quota report, got {report:?}")
    };
    let (_, usage) = charged.iter().find(|(id, _)| *id == 2).expect("URR 2's usage");
    assert_ne!(triggers & ies::report_trigger::VOLQU, 0, "a quota report");
    assert_eq!(
        (usage.volume.uplink_octets, usage.volume.downlink_octets),
        (4_000, 7_000)
    );
    assert!(!forwarding(), "traffic dropped once the quota is used up");
    assert_eq!(
        memory.downlink.lock().unwrap()[&be_key(UE.octets())].action,
        ACTION_DROP
    );

    // A new quota: forwarding again, counted from now.
    let quota = session::UrrQuota {
        volume: Some(5_000),
        ..Default::default()
    };
    session::set_quota(&n4, established.upf_seid, 2, 0, &quota)
        .await
        .unwrap();
    assert!(forwarding());
    set(5_000, 9_000);
    assert!(
        tokio::time::timeout(Duration::from_millis(1500), reports.recv())
            .await
            .is_err()
    );
    set(6_000, 11_000);
    let report = tokio::time::timeout(Duration::from_secs(5), reports.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(report, Report::Usage(0x6001, _, _, t) if t & ies::report_trigger::VOLQU != 0),
        "{report:?}"
    );
    session::delete(&n4, established.upf_seid).await.unwrap();
}

/// GTP-U on N3: an Echo Request is answered, a G-PDU on an unknown TEID
/// gets an Error Indication, and an Error Indication from the gNB for a
/// session's downlink tunnel is reported to the SMF (ERIR).
#[tokio::test]
async fn gtpu_signalling() {
    let (memory, _, n4, _) = start().await;
    let n3 = corus_upf::n3::N3::new(N3);
    let gnb = std::net::SocketAddr::from((GNB, 2152));

    let echo = [0x32, 1, 0, 4, 0, 0, 0, 0, 0, 7, 0, 0];
    assert_eq!(
        memory.n3_message(&n3, &echo, gnb),
        Some((corus_gtpu::echo_response(7), gnb))
    );
    let pdu = corus_gtpu::downlink_g_pdu(0x4242, 1, &[0x45, 0, 0, 20]);
    assert_eq!(
        memory.n3_message(&n3, &pdu, gnb),
        Some((corus_gtpu::error_indication(0x4242, N3, 2152), gnb))
    );

    let mut reports = n4.take_reports().unwrap();
    let established = session::establish(&n4, 0x7001, Some(UE), "internet", Default::default())
        .await
        .unwrap();
    session::forward_downlink(&n4, established.upf_seid, session::Tunnel::v4(GNB, 0x77), None)
        .await
        .unwrap();
    let ei = corus_gtpu::error_indication(0x77, GNB, 2152);
    assert_eq!(memory.n3_message(&n3, &ei, gnb), None, "an event, not an answer");
    let report = tokio::time::timeout(Duration::from_secs(5), reports.recv())
        .await
        .unwrap();
    assert_eq!(report, Some(Report::ErrorIndication(0x7001, 0x77, GNB.into())));
}

/// An IPv4v6 session (ADR 0007): downlink rules for the UE's IPv4 address
/// and for its /64, one session, and the uplink rule knows both.
#[tokio::test]
async fn ipv4v6_sessions() {
    let (memory, _, n4, _) = start().await;
    let prefix: std::net::Ipv6Addr = "fd00:45::".parse().unwrap();
    let rules = session::Rules {
        ue_ipv6: Some(prefix),
        ..Default::default()
    };
    let established = session::establish(&n4, 0x8001, Some(UE), "internet", rules)
        .await
        .unwrap();
    session::forward_downlink(&n4, established.upf_seid, session::Tunnel::v4(GNB, 0x77), None)
        .await
        .unwrap();
    let v4 = memory.downlink.lock().unwrap()[&be_key(UE.octets())];
    let v6 = memory.downlink6.lock().unwrap()[&corus_upf_common::be_key6(prefix.octets())];
    assert_eq!(v4, v6, "the same rule, the same session");
    assert_eq!(v6.action, ACTION_FORWARD);
    let teid = established.upf_n3.teid;
    let uplink = memory.uplink.lock().unwrap()[&be_key(teid.to_be_bytes())];
    assert_eq!(uplink.ue_ipv6, corus_upf_common::be_key6(prefix.octets()));
    assert_eq!(uplink.ue_ipv4, be_key(UE.octets()));
    session::delete(&n4, established.upf_seid).await.unwrap();
    assert!(memory.downlink6.lock().unwrap().is_empty());
}

/// IPv6 QoS flows (ADR 0007 step 6): an IPv6 remote's filter matches the
/// UE's IPv6 traffic only; one with any remote matches both families.
#[tokio::test]
async fn ipv6_qos_flows() {
    use corus_smf::qos::SessionQos;
    let (memory, _, n4, _) = start().await;
    let decision = serde_json::json!({
        "pccRules": {
            "voice": {
                "flowInfos": [{ "flowDescription": "permit out 17 from 2001:db8::5 5000 to assigned", "flowDirection": "BIDIRECTIONAL" }],
                "precedence": 10,
                "refQosData": ["qos-voice"],
            },
            "web": {
                "flowInfos": [{ "flowDescription": "permit out 6 from any 443 to assigned", "flowDirection": "DOWNLINK" }],
                "precedence": 20,
                "refQosData": ["qos-web"],
            },
        },
        "qosDecs": {
            "qos-voice": { "5qi": 1, "maxbrUl": "128 Kbps", "maxbrDl": "256 Kbps", "gbrUl": "64 Kbps", "gbrDl": "64 Kbps" },
            "qos-web": { "5qi": 6 },
        },
    });
    let mut qos = SessionQos::default();
    qos.apply(&decision);
    let prefix: std::net::Ipv6Addr = "fd00:45::".parse().unwrap();
    let rules = session::Rules {
        qos,
        ue_ipv6: Some(prefix),
        ..Default::default()
    };
    let established = session::establish(&n4, 0x8101, Some(UE), "internet", rules)
        .await
        .unwrap();
    session::forward_downlink(&n4, established.upf_seid, session::Tunnel::v4(GNB, 0x77), None)
        .await
        .unwrap();
    let server: std::net::Ipv6Addr = "2001:db8::5".parse().unwrap();
    let other: std::net::Ipv6Addr = "2001:db8::6".parse().unwrap();
    // QFI 2 (voice), 3 (web), 1 (the default flow).
    assert_eq!(memory.qfi6(prefix, server, 17, 5000), Some(2));
    assert_eq!(memory.qfi6(prefix, other, 17, 5000), Some(1));
    assert_eq!(memory.qfi6(prefix, other, 6, 443), Some(3));
    let ue = be_key(UE.octets());
    assert_eq!(memory.qfi(ue, be_key([1, 1, 1, 1]), 6, 443), Some(3), "IPv4 too");
    assert_eq!(
        memory.qfi(ue, be_key([32, 1, 13, 184]), 17, 5000),
        Some(1),
        "not an IPv4 address that looks like the IPv6 one"
    );
    session::delete(&n4, established.upf_seid).await.unwrap();
    assert!(memory.flows.lock().unwrap().is_empty());
}

/// Router Solicitations (ADR 0007), and DHCPv6 (F1b): the SMF's PDRs for
/// them make uplink flows to the CP function, and a packet the datapath hands up for
/// it goes to the SMF in the FAR's GTP-U tunnel.
#[tokio::test]
async fn router_solicitations_go_to_the_smf() {
    use corus_upf_common::ROUTE_CP;
    let (memory, _, n4, _) = start().await;
    let prefix: std::net::Ipv6Addr = "fd00:45::".parse().unwrap();
    let smf = (Ipv4Addr::new(127, 0, 0, 9), 0x5e1d);
    let rules = session::Rules {
        ue_ipv6: Some(prefix),
        smf_tunnel: Some(smf),
        ..Default::default()
    };
    let established = session::establish(&n4, 0x8201, None, "internet", rules).await.unwrap();
    session::forward_downlink(&n4, established.upf_seid, session::Tunnel::v4(GNB, 0x77), None)
        .await
        .unwrap();
    let all_routers: std::net::Ipv6Addr = "ff02::2".parse().unwrap();
    let index = {
        let ul = memory.ul_flows.lock().unwrap();
        let (key, value) = ul
            .iter()
            .find(|(k, _)| k.remote == all_routers.octets())
            .expect("an uplink flow for router solicitations");
        assert_eq!((key.proto, key.port, value.route), (58, 0, ROUTE_CP));
        // DHCPv6 to the servers (prefix delegation, F1b) too.
        let servers: std::net::Ipv6Addr = "ff02::1:2".parse().unwrap();
        let (dhcp, value) = ul
            .iter()
            .find(|(k, _)| k.remote == servers.octets())
            .expect("an uplink flow for DHCPv6");
        assert_eq!(
            (dhcp.proto, dhcp.port, value.route),
            (17, corus_upf_common::be_port(547), ROUTE_CP)
        );
        key.session
    };
    let teid = established.upf_n3.teid;
    let uplink = memory.uplink.lock().unwrap()[&be_key(teid.to_be_bytes())];
    assert_eq!(uplink.flows, 1, "the datapath looks the flows up");
    assert_eq!(uplink.session, index);

    let mut rs = vec![0x60, 0, 0, 0, 0, 8, 58, 255];
    rs.extend_from_slice(&"fe80::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
    rs.extend_from_slice(&all_routers.octets());
    rs.extend_from_slice(&[133, 0, 0, 0, 0, 0, 0, 0]);
    memory.uplink_for_cp(index, &rs);
    let mut sent = None;
    for _ in 0..100 {
        if let Some(s) = memory.g_pdus.lock().unwrap().first().cloned() {
            sent = Some(s);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (octets, to) = sent.expect("the solicitation forwarded to the SMF");
    assert_eq!(to, std::net::SocketAddr::from((smf.0, 2152)));
    let pdu = corus_gtpu::parse_g_pdu(&octets).unwrap();
    assert_eq!(pdu.teid, smf.1);
    assert_eq!(pdu.payload, &rs[..]);
}
