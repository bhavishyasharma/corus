//! IPsec between a UE and the P-CSCF (TS 33.203 §7): the security
//! agreement during registration, then requests over the SAs.
//!
//! Everywhere the SAs are only agreed (kernel `none`). With
//! `CORUS_TEST_XFRM=1`, as root in a network namespace of its own (CI:
//! `unshare --net`), the P-CSCF puts them in Linux XFRM, the UE's side of
//! the policies goes in too, and the test checks that ESP carried the
//! traffic. Linux leaves loopback out of XFRM (`disable_xfrm` and
//! `disable_policy` are set on `lo`), so the test clears both first.

mod common;

use std::sync::Arc;

use common::*;
use corus_ims_test::{Agreed, Subscriber, Ue};
use corus_pcscf::config::{IpsecConfig, KernelKind};
use corus_pcscf::ipsec::{self, Dir, IpXfrm, Kernel, Sa};
use corus_sip::Peer;

/// The UE's offer: what a Rel-17 UE might send.
const OFFERS: &[(&str, &str)] = &[
    ("hmac-sha-1-96", "null"),
    ("hmac-sha2-256-128", "aes-cbc"),
    ("hmac-sha2-256-128", "null"),
];

fn xfrm() -> bool {
    static LOOPBACK: std::sync::Once = std::sync::Once::new();
    let on = std::env::var("CORUS_TEST_XFRM").is_ok_and(|v| v == "1");
    if on {
        // Everything here is on 127.0.0.1: let XFRM see loopback.
        LOOPBACK.call_once(|| {
            for knob in ["disable_xfrm", "disable_policy"] {
                std::fs::write(format!("/proc/sys/net/ipv4/conf/lo/{knob}"), "0")
                    .unwrap_or_else(|e| panic!("lo {knob}: {e} (run as root in a network namespace of its own)"));
            }
        });
    }
    on
}

fn ipsec_config() -> IpsecConfig {
    IpsecConfig {
        port_s: 0,
        port_c: vec![0, 0],
        kernel: if xfrm() { KernelKind::Xfrm } else { KernelKind::None },
        ..Default::default()
    }
}

/// The UE's side of the policies (TS 33.203 §7.1): out from its client
/// port and its server port, in to them. The SAs themselves are the
/// P-CSCF's, on the same host.
fn ue_policies(a: &Agreed) {
    let none = ipsec::transform(
        ipsec::PREFERENCE[5],
        &a.ck,
        &a.ik,
        ipsec::Flow {
            downlink: false,
            from_server: false,
        },
    );
    let sa = |src, dst, spi| Sa {
        src,
        dst,
        spi,
        transform: none.clone(),
    };
    let kernel = IpXfrm;
    for (sa, dir) in [
        (sa(a.port_uc, a.port_ps, a.spi_ps), Dir::Out),
        (sa(a.port_us, a.port_pc, a.spi_pc), Dir::Out),
        (sa(a.port_pc, a.port_us, a.spi_us), Dir::In),
        (sa(a.port_ps, a.port_uc, a.spi_uc), Dir::In),
    ] {
        kernel.add_policy(&sa, dir).expect("the UE's policy");
    }
}

/// The bytes ESP carried on the SA with this SPI, from `ip -s xfrm
/// state`: the line after its `lifetime current:` reads
/// `1234(bytes), 5(packets)`.
fn esp_bytes(spi: u32) -> u64 {
    let out = std::process::Command::new("ip")
        .args(["-s", "xfrm", "state"])
        .output()
        .expect("ip");
    let text = String::from_utf8_lossy(&out.stdout);
    let wanted = format!("spi {spi:#010x}");
    let (mut in_sa, mut current) = (false, false);
    for line in text.lines() {
        if line.starts_with("src ") {
            (in_sa, current) = (false, false);
        } else if line.contains(&wanted) {
            in_sa = true;
        } else if in_sa && line.trim() == "lifetime current:" {
            current = true;
        } else if current {
            return line
                .trim()
                .split_once("(bytes)")
                .and_then(|(b, _)| b.parse().ok())
                .unwrap_or(0);
        }
    }
    0
}

#[tokio::test]
async fn registration_and_requests_over_security_associations() {
    let alice = Subscriber::numbered(51);
    let bob = Subscriber::numbered(52);
    let net = start_with(&[alice.clone(), bob.clone()], |c| c.ipsec = Some(ipsec_config())).await;
    let security = net.nf.security.as_ref().expect("IPsec configured");

    // Without the agreement: refused (TS 24.229 §5.2.2.1).
    let mut plain = Ue::new(alice.clone(), net.pcscf).await;
    let refused = plain.register(600_000).await;
    assert_eq!(refused.status, 421);
    assert_eq!(refused.headers.get("Require"), Some("sec-agree"));

    let mut ue = Ue::with_sec_agree(alice.clone(), net.pcscf, OFFERS).await;
    if xfrm() {
        ue.sec_agree.as_mut().unwrap().on_agreed = Some(Arc::new(ue_policies));
    }
    let ok = ue.register(600_000).await;
    assert_eq!(ok.status, 200, "{ok:?}");
    let agreed = ue.sec_agree.as_ref().unwrap().agreed.clone().expect("agreed");
    assert_eq!(
        (agreed.alg.as_str(), agreed.ealg.as_str()),
        ("hmac-sha2-256-128", "null"),
        "the P-CSCF's first choice the UE offered"
    );
    assert_ne!(agreed.port_ps.port(), net.pcscf.port());
    let registered = net
        .nf
        .registry
        .by_flow(agreed.port_uc)
        .expect("known by its protected client port");
    assert!(registered.security.is_some());
    assert_eq!(security.in_use(), 1);
    assert!(
        !ok.headers.contains("Security-Server") && !ok.headers.contains("Security-Verify"),
        "the 200 has no security lines (SM12)"
    );

    // A refresh over the SAs, offering the UE's other client port: the
    // S-CSCF believes the P-CSCF that it came protected, so does not
    // authenticate again (TS 33.203 §7.4), and the agreement stays.
    let refreshed = ue.register(600_000).await;
    assert_eq!(refreshed.status, 200);
    assert_eq!(security.in_use(), 1);
    let still = ue.sec_agree.as_ref().unwrap().agreed.clone().expect("agreed");
    assert_eq!((still.port_uc, still.spi_ps), (agreed.port_uc, agreed.spi_ps));
    assert!(net.nf.registry.by_flow(agreed.port_uc).is_some());

    // An unprotected REGISTER: the S-CSCF authenticates, and the new
    // agreement, on the UE's other client port and this P-CSCF's other
    // client port, replaces the old (TS 33.203 §7.4).
    let again = ue.reauthenticate(600_000).await;
    assert_eq!(again.status, 200);
    let renewed = ue.sec_agree.as_ref().unwrap().agreed.clone().expect("agreed");
    assert_ne!(renewed.port_uc, agreed.port_uc);
    assert_ne!(renewed.port_pc, agreed.port_pc);
    assert_eq!(renewed.port_ps, agreed.port_ps, "the protected server port stays");
    assert_eq!(security.in_use(), 1, "the old agreement released");
    assert!(net.nf.registry.by_flow(agreed.port_uc).is_none());
    assert!(net.nf.registry.by_flow(renewed.port_uc).is_some());
    let agreed = renewed;

    // Originating over the SAs, as far as bob's S-CSCF.
    let message = parse(format!(
        "MESSAGE {} SIP/2.0\r\nMax-Forwards: 70\r\n\
         From: <{}>;tag=a1\r\nTo: <{}>\r\nCall-ID: ipsec-1\r\nCSeq: 1 MESSAGE\r\nContent-Length: 0\r\n\r\n",
        bob.tel(),
        alice.impu(),
        bob.tel(),
    ));
    let r = final_response(&ue.endpoint, message.clone(), ue.next_hop()).await;
    assert_eq!(r.status, 480, "bob is not registered");

    // The same from outside the SAs, to the protected port: refused.
    let r = final_response(&plain.endpoint, message, Peer::udp(agreed.port_ps)).await;
    assert_eq!(r.status, 403);

    if xfrm() {
        assert!(esp_bytes(agreed.spi_ps) > 0, "ESP carried the UE's requests");
        assert!(esp_bytes(agreed.spi_us) > 0, "and the P-CSCF's responses");
    }

    // Deregistration over the SAs releases them.
    assert_eq!(ue.register(0).await.status, 200);
    assert_eq!(security.in_use(), 0);
    assert!(net.nf.registry.by_flow(agreed.port_uc).is_none());
}

/// A registered UE behind SAs, with its side of the policies in XFRM
/// when the test runs there.
async fn protected_ue(net: &Net, subscriber: Subscriber) -> (Ue, Agreed) {
    let mut ue = Ue::with_sec_agree(subscriber, net.pcscf, OFFERS).await;
    if xfrm() {
        ue.sec_agree.as_mut().unwrap().on_agreed = Some(Arc::new(ue_policies));
    }
    assert_eq!(ue.register(600_000).await.status, 200);
    let agreed = ue.sec_agree.as_ref().unwrap().agreed.clone().unwrap();
    (ue, agreed)
}

/// The ports of the P-CSCF's Record-Route entries, in order: its SIP
/// port and its protected server port.
fn pcscf_ports(rr: &[corus_sip::NameAddr], sip: std::net::SocketAddr, protected: std::net::SocketAddr) -> Vec<u16> {
    rr.iter()
        .filter_map(|r| r.uri.as_sip()?.port)
        .filter(|p| [sip.port(), protected.port()].contains(p))
        .collect()
}

/// A call between two UEs behind SAs at the same P-CSCF: everything
/// between each UE and the P-CSCF goes over its SAs, and each UE's route
/// set reaches the P-CSCF at its protected server port (TS 24.229
/// §5.2.6.3.3, §5.2.6.4.4).
#[tokio::test]
async fn a_call_over_security_associations() {
    use corus_sip::{ClientEvent, Dialog, Inbound, Message, Method};
    use tokio::time::timeout;

    let a = Subscriber::numbered(53);
    let b = Subscriber::numbered(54);
    let net = start_with(&[a.clone(), b.clone()], |c| c.ipsec = Some(ipsec_config())).await;
    let (alice, alice_sa) = protected_ue(&net, a).await;
    let (mut bob, bob_sa) = protected_ue(&net, b).await;

    let invite = parse(format!(
        "INVITE {to} SIP/2.0\r\nMax-Forwards: 70\r\n\
         From: <{from}>;tag=caller\r\nTo: <{to}>\r\nCall-ID: ipsec-call\r\nCSeq: 1 INVITE\r\n\
         Contact: {contact}\r\nContent-Length: 0\r\n\r\n",
        to = bob.subscriber.tel(),
        from = alice.subscriber.impu(),
        contact = alice.contact(),
    ));
    let mut call = alice.endpoint.send_request(invite, alice.next_hop());

    // Bob's INVITE comes from the P-CSCF's protected client port, with the
    // P-CSCF's protected server port in the Record-Route next to him.
    let ringing = next_request(&mut bob.inbound).await;
    assert_eq!(ringing.peer().addr, bob_sa.port_pc);
    assert_eq!(ringing.peer().local, Some(bob_sa.port_us));
    let got = ringing.request().clone();
    let rr = got.name_addrs("Record-Route").unwrap();
    assert_eq!(
        pcscf_ports(&rr, net.pcscf, bob_sa.port_ps),
        [bob_sa.port_ps.port(), net.pcscf.port()],
        "terminating entry protected, originating entry not (yet)"
    );

    let mut ok = got.response(200, "OK");
    let mut to = got.to().unwrap();
    to.params.set("tag", Some("callee"));
    ok.headers.set("To", to.to_string());
    ok.headers.push("Contact", bob.contact());
    for v in got.headers.get_all("Record-Route") {
        ok.headers.push("Record-Route", v);
    }
    let mut bob_dialog = Dialog::as_uas(&got, &ok).unwrap();
    ringing.respond(ok);
    let ok = loop {
        match timeout(WAIT, call.next()).await.unwrap() {
            Some(ClientEvent::Response(r)) if r.status >= 200 => break r,
            Some(ClientEvent::Response(_)) => continue,
            other => panic!("expected the 200, got {other:?}"),
        }
    };
    assert_eq!(ok.status, 200);
    let rr = ok.name_addrs("Record-Route").unwrap();
    assert_eq!(
        pcscf_ports(&rr, net.pcscf, alice_sa.port_ps),
        [net.pcscf.port(), alice_sa.port_ps.port()],
        "alice sees the originating entry protected, the network the terminating one not"
    );

    // Alice's ACK, over her SAs, reaches Bob over his.
    let mut alice_dialog = Dialog::as_uac(call.request(), &ok).unwrap();
    assert_eq!(
        alice_dialog.next_hop().as_sip().unwrap().port,
        Some(alice_sa.port_ps.port())
    );
    let mut ack = alice_dialog.request(Method::Ack);
    let peer = alice.next_hop();
    ack.headers.push_front("Via", alice.endpoint.via_to(&peer));
    alice.endpoint.send(&Message::Request(ack), &peer).await.unwrap();
    match timeout(WAIT, bob.inbound.recv()).await.unwrap().unwrap() {
        Inbound::Ack(ack, from) => {
            assert_eq!(ack.call_id().unwrap(), "ipsec-call");
            assert_eq!(from.addr, bob_sa.port_pc);
        }
        other => panic!("expected the ACK, got {other:?}"),
    }

    // Bob hangs up over his SAs; Alice gets the BYE over hers.
    assert_eq!(
        bob_dialog.next_hop().as_sip().unwrap().port,
        Some(bob_sa.port_ps.port())
    );
    let bye = bob_dialog.request(Method::Bye);
    let peer = bob.next_hop();
    let mut alice_in = alice.inbound;
    let hangup = tokio::spawn({
        let endpoint = bob.endpoint.clone();
        async move { final_response(&endpoint, bye, peer).await }
    });
    let bye = next_request(&mut alice_in).await;
    assert_eq!(bye.request().method, Method::Bye);
    assert_eq!(bye.peer().addr, alice_sa.port_pc);
    bye.respond(corus_cscf::reply(bye.request(), 200, "OK"));
    assert_eq!(hangup.await.unwrap().status, 200);
}
