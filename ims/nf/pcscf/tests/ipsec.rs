//! IPsec between a UE and the P-CSCF (TS 33.203 §7): the security
//! agreement during registration, then requests over the SAs.
//!
//! Everywhere the SAs are only agreed (kernel `none`). With
//! `CORUS_TEST_XFRM=1`, as root in a network namespace of its own (CI:
//! `unshare --net`), the P-CSCF puts them in Linux XFRM, the UE's side of
//! the policies goes in too, and the test checks that ESP carried the
//! traffic.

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
    std::env::var("CORUS_TEST_XFRM").is_ok_and(|v| v == "1")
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
