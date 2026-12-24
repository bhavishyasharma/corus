//! The Kubernetes test's IMS client (corus-test-ims-ue) against the MRF's
//! services, on loopback through a P-CSCF, an S-CSCF and the MMTel AS: a
//! barred call that hears its announcement as early media before the 603,
//! and a conference where Alice brings Bob in and each hears the other;
//! then all of it with the P-CSCF as IMS-AGW, relaying every call's
//! media, and Alice's with SRTP (e2ae).

mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::{WAIT, simservs, start_with};
use corus_ims_test::audio::{self, Conference, Tones};
use corus_ims_test::{Subscriber, Ue, calls};
use corus_sip::{Endpoint, Transport};

async fn mrf(port_min: u16) -> SocketAddr {
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (endpoint, inbound) = Endpoint::bind(corus_sip::Config::new(any)).await.unwrap();
    let sip = endpoint.local_addr(Transport::Udp).unwrap();
    let mut announcements = BTreeMap::new();
    announcements.insert(
        "barred".to_string(),
        corus_mrf::config::Announcement::tone(1000.0, 1500).rejecting(603),
    );
    let config = corus_mrf::Config {
        name: format!("sip:{sip}"),
        media: corus_mrf::config::MediaConfig {
            port_min,
            port_max: port_min + 99,
            ..Default::default()
        },
        announcements,
        ..Default::default()
    };
    let mrf = corus_mrf::Mrf::new(endpoint, config).unwrap();
    tokio::spawn(corus_mrf::serve(mrf, inbound, std::future::pending()));
    sip
}

/// A P-CSCF in front of the S-CSCF, which is its I-CSCF too; with
/// `media`, the IMS-AGW too.
async fn pcscf(scscf: SocketAddr, media: Option<corus_pcscf::config::MediaConfig>) -> SocketAddr {
    let mut config = corus_pcscf::Config {
        icscf: Some(format!("sip:{scscf}")),
        media,
        ..Default::default()
    };
    config.sip.bind = "127.0.0.1:0".parse().unwrap();
    config.sip.trusted = vec!["127.0.0.1".into()];
    let (p, p_in) = Endpoint::bind(corus_pcscf::endpoint_config(&config)).await.unwrap();
    let addr = p.local_addr(Transport::Udp).unwrap();
    config.name = format!("sip:{addr}");
    let nf: Arc<corus_pcscf::Pcscf> = corus_pcscf::Pcscf::new(p, config).unwrap();
    tokio::spawn(nf.serve(p_in, std::future::pending()));
    addr
}

fn say(who: &'static str) -> impl Fn(&str) + Sync {
    move |line: &str| println!("{who}: {line}")
}

#[tokio::test]
async fn the_k8s_clients_barred_call_and_conference() {
    barred_call_and_conference(43600, None).await;
}

#[tokio::test]
async fn the_same_through_the_ims_agw() {
    let media = corus_pcscf::config::MediaConfig {
        anchor: corus_pcscf::config::Anchor::Always,
        port_min: 43800,
        port_max: 43899,
        ..Default::default()
    };
    barred_call_and_conference(43700, Some(media)).await;
}

async fn barred_call_and_conference(mrf_ports: u16, media: Option<corus_pcscf::config::MediaConfig>) {
    let (a, b) = (Subscriber::numbered(1), Subscriber::numbered(2));
    let agw = media.is_some();
    let mrf = mrf(mrf_ports).await;
    let net = start_with(&[a.clone(), b.clone()], |c, scscf| {
        c.services.home_country_code = Some("1".into());
        c.services.barred_announcement = Some(format!("sip:annc@{mrf};play=barred"));
        c.conference.mrf = Some(format!("sip:{mrf}"));
        c.conference.outbound = Some(format!("sip:{scscf}"));
    })
    .await;
    // Alice may not call other countries.
    let ocb = r#"<outgoing-communication-barring active="true"><cp:ruleset>
        <cp:rule id="intl"><cp:conditions><international/></cp:conditions><cp:actions><allow>false</allow></cp:actions></cp:rule>
        </cp:ruleset></outgoing-communication-barring>"#;
    net.store(&a, 0, &simservs(ocb)).await;
    let pcscf = pcscf(net.scscf, media).await;
    let mut alice = Ue::new(a.clone(), pcscf).await;
    let mut bob = Ue::new(b.clone(), pcscf).await;
    assert_eq!(alice.register(600_000).await.status, 200);
    assert_eq!(bob.register(600_000).await.status, 200);
    net.holds(&a.impu(), Some(0)).await;

    audio::barred(&mut alice, "tel:+447700900002", 1000.0, pcscf, WAIT, &say("alice"))
        .await
        .expect("the barred call");

    let answering = tokio::spawn(async move {
        let tones = Tones {
            say: 1000.0,
            hear: 400.0,
        };
        calls::answer_with(&mut bob, WAIT, Some(tones), &say("bob")).await
    });
    let conference = Conference {
        factory: format!("sip:conference-factory@{}", net.as_addr),
        invite: vec![b.impu()],
        tones: Tones {
            say: 400.0,
            hear: 1000.0,
        },
        hold: Duration::from_secs(2),
        srtp: agw,
    };
    audio::conference(&mut alice, &conference, pcscf, WAIT, &say("alice"))
        .await
        .expect("the conference");
    answering.await.unwrap().expect("Bob in the conference");
    assert!(net.mmtel.focus.conferences().is_empty());
}
