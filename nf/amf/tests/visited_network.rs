//! A roaming UE (TS 23.502 §4.2.2.2.2; TS 33.501 §6.1.2): the AMF of PLMN
//! 001-01 registers a subscriber of 001-02, whose AUSF and UDM it finds
//! through both PLMNs' NRFs, and uses through both SEPPs.
//!
//! A process has one SBI identity: its certificate stands for every NF of
//! both PLMNs, also as an SCP, which lets it register them all.

mod common;

use std::time::Duration;

use common::*;
use corus_amf::{Amf, Config};
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::security::header_type;
use corus_nas::types::{MobileIdentity, Ngksi};
use corus_sbi::client::SbiClient;
use corus_sbi::interconnect::Plmn;
use corus_sbi::nrf::{NrfClient, NrfConfig};
use corus_sbi::tls::test_pki::TestCa;
use corus_sbi::tls::{Tls, TlsConfig};
use corus_sepp::config::{N32Config, Peer, TrustAnchor};
use corus_udr::SubscriberStore;
use corus_udr::provision::{self, Credentials};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

const ROAMER: &str = "imsi-001020000000001";

struct Scratch(std::path::PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fqdn(nf: &str, mnc: &str) -> String {
    format!("{nf}.5gc.mnc{mnc:0>3}.mcc001.3gppnetwork.org")
}

fn plmn(mnc: &str) -> Plmn {
    Plmn {
        mcc: "001".into(),
        mnc: mnc.into(),
    }
}

/// A PLMN: its NRF's and SEPP's listeners, and its CA for N32.
struct Network {
    mnc: &'static str,
    nrf: Option<TcpListener>,
    n32: Option<TcpListener>,
    nrf_root: String,
    n32_port: u16,
    ca: TestCa,
    n32_tls: TlsConfig,
}

impl Network {
    async fn new(mnc: &'static str, scratch: &Scratch) -> Self {
        let (nrf, _) = listener().await;
        let (n32, _) = listener().await;
        for nf in ["nrf", "ausf", "udm", "amf", "sepp", "udr"] {
            corus_sbi::client::learn(&fqdn(nf, mnc), "127.0.0.1".parse().unwrap());
        }
        let ca = TestCa::new(mnc);
        Network {
            mnc,
            nrf_root: format!("https://{}:{}", fqdn("nrf", mnc), nrf.local_addr().unwrap().port()),
            n32_port: n32.local_addr().unwrap().port(),
            n32_tls: ca.write(&scratch.0.join(mnc), &[&fqdn("sepp", mnc)], None),
            nrf: Some(nrf),
            n32: Some(n32),
            ca,
        }
    }

    /// The configuration of its NF `nf`.
    fn nrf_config(&self, nf: &str) -> NrfConfig {
        NrfConfig {
            api_root: self.nrf_root.clone(),
            nf_instance_id: Some(uuid::Uuid::new_v4()),
            fqdn: Some(fqdn(nf, self.mnc)),
            plmns: vec![plmn(self.mnc)],
            ..Default::default()
        }
    }

    /// Run its NRF and SEPP.
    async fn start(&mut self, partner: &Network, stops: &mut Vec<oneshot::Sender<()>>) {
        let config = corus_nrf::Config {
            plmn_list: vec![serde_json::from_value(json!(plmn(self.mnc))).unwrap()],
            partners: vec![corus_nrf::config::PartnerNrf {
                plmn: plmn(partner.mnc),
                api_root: partner.nrf_root.clone(),
            }],
            ..Default::default()
        };
        tokio::spawn(corus_nrf::serve(self.nrf.take().unwrap(), config, stopper(stops)));
        let config = corus_sepp::config::Config {
            fqdn: fqdn("sepp", self.mnc),
            plmns: vec![plmn(self.mnc)],
            sbi: Default::default(),
            n32: N32Config {
                tls: Some(self.n32_tls.clone()),
                ..Default::default()
            },
            trust_anchors: vec![TrustAnchor {
                plmns: vec![plmn(partner.mnc)],
                certificates: partner.ca.certificate(),
            }],
            peers: vec![Peer {
                fqdn: fqdn("sepp", partner.mnc),
                port: partner.n32_port,
                address: Some("127.0.0.1".parse().unwrap()),
                plmns: vec![plmn(partner.mnc)],
                purposes: vec!["ROAMING".into()],
                initiate: true,
                max_requests_per_second: None,
            }],
            services: None,
            nrf: Some(self.nrf_config("sepp")),
        };
        let (sbi, _) = listener().await;
        let n32 = self.n32.take().unwrap();
        tokio::spawn(corus_sepp::serve_with(sbi, n32, config, stopper(stops), |_| {}));
    }
}

/// Wait until the NRF at `root` finds the NF.
async fn found(root: &str, target: &str, requester: &str, service: Option<&str>, params: &[(&str, String)]) {
    let nrf = NrfClient::new(SbiClient::new().unwrap(), root);
    let services: Vec<&str> = service.into_iter().collect();
    for _ in 0..250 {
        if let Ok(r) = nrf.discover_with(target, requester, &services, params).await
            && !r.nf_instances.is_empty()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{target} not found at {root}");
}

/// The home network's AUSF, UDM and UDR, with the subscriber.
async fn home_network(home: &Network, stops: &mut Vec<oneshot::Sender<()>>) -> SubscriberStore {
    let store = SubscriberStore::memory();
    let credentials = Credentials {
        supi: ROAMER.into(),
        k: K.into(),
        opc: OPC.into(),
        amf: "8000".into(),
        sqn: "000000000000".into(),
        eap_aka_prime: false,
        akma: false,
    };
    provision::add(&store, &credentials).await.unwrap();
    provision::set_profile(&store, ROAMER, &default_profile())
        .await
        .unwrap();
    let (l, _) = listener().await;
    let udr = Some(home.nrf_config("udr"));
    tokio::spawn(corus_udr::serve_registered(l, store.clone(), udr, stopper(stops)));
    let partner = |mnc: &str| corus_udm::config::Plmn {
        mcc: "001".into(),
        mnc: mnc.into(),
    };
    let udm = corus_udm::Config {
        nrf: Some(home.nrf_config("udm")),
        uecm: corus_udm::config::UecmConfig {
            roaming_partners: Some(vec![partner("01")]),
            require_authentication: true,
        },
        ..Default::default()
    };
    let (l, _) = listener().await;
    tokio::spawn(corus_udm::serve(l, udm, stopper(stops)));
    let ausf = corus_ausf::Config {
        nrf: Some(home.nrf_config("ausf")),
        plmn_list: vec![corus_ausf::config::Plmn {
            mcc: "001".into(),
            mnc: "02".into(),
        }],
        ..Default::default()
    };
    let (l, _) = listener().await;
    tokio::spawn(corus_ausf::serve(l, ausf, stopper(stops)));
    store
}

#[tokio::test]
async fn a_roaming_ue_registers_through_its_home_network() {
    let scratch = Scratch(std::env::temp_dir().join(format!("corus-roaming-{}", uuid::Uuid::new_v4())));
    let names: Vec<String> = ["nrf", "sepp", "udm", "ausf", "udr", "amf"]
        .iter()
        .flat_map(|nf| [fqdn(nf, "01"), fqdn(nf, "02")])
        .chain(["127.0.0.1".to_string()])
        .collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let types = ["AMF", "AUSF", "UDM", "UDR", "NRF", "SEPP", "SCP"];
    let id = uuid::Uuid::new_v4();
    let files = TestCa::new("operators").write_for(&scratch.0.join("sbi"), &names, Some(id), &types);
    corus_sbi::tls::install(Tls::load(files).unwrap()).unwrap();

    let mut stops = Vec::new();
    let (mut visited, mut home) = (Network::new("01", &scratch).await, Network::new("02", &scratch).await);
    visited.start(&home, &mut stops).await;
    home.start(&visited, &mut stops).await;
    let store = home_network(&home, &mut stops).await;

    let config = Config {
        nrf: Some(visited.nrf_config("amf")),
        ..Default::default()
    };
    let amf = Amf::new(config).unwrap();
    let (associations, rx) = mpsc::channel(4);
    tokio::spawn(corus_amf::serve(amf.clone(), rx, stopper(&mut stops)));
    let (l, _) = listener().await;
    tokio::spawn(corus_amf::serve_sbi(amf.clone(), l, stopper(&mut stops)));

    // All there: at the home NRF, and as the visited one sees them.
    found(&home.nrf_root, "UDR", "UDM", Some("nudr-dr"), &[]).await;
    for (network, partner) in [(&visited, "02"), (&home, "01")] {
        let remote = [("remote-plmn-id", json!(plmn(partner)).to_string())];
        found(&network.nrf_root, "SEPP", "AMF", None, &remote).await;
    }
    let target = [("target-plmn-list", json!([plmn("02")]).to_string())];
    for (nf, requester, service) in [("AUSF", "AMF", "nausf-auth"), ("UDM", "AMF", "nudm-uecm")] {
        found(&visited.nrf_root, nf, requester, Some(service), &target).await;
    }

    let amf = OtherAmf { amf, associations };
    let mut gnb = amf.connect_gnb("test-gnb", GNB_ID).await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    // The USIM ahead of the UDM: also a resynchronisation at home.
    let mut ue = Ue::new(0x10_000);
    ue.home_mnc = "02";
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!("no 5G-GUTI")
    };
    assert_eq!(guti.plmn.mnc, "01");

    // The home UDM has the visited AMF, by its FQDN.
    let udm = NrfClient::new(SbiClient::new().unwrap(), &home.nrf_root)
        .discover_api_root("UDM", "AMF", "nudm-uecm")
        .await
        .unwrap()
        .unwrap();
    let url = format!("{udm}/nudm-uecm/v1/{ROAMER}/registrations/amf-3gpp-access");
    let direct = SbiClient::new().unwrap();
    let registration = direct.get::<Value>(&url).await.unwrap().body.unwrap();
    assert_eq!(registration["guami"]["plmnId"], json!(plmn("01")));
    assert_eq!(registration["amfInstanceId"], amf.amf.nf_instance_id.to_string());
    let callback = registration["deregCallbackUri"].as_str().unwrap();
    assert!(
        callback.starts_with(&format!("https://{}:", fqdn("amf", "01"))),
        "{callback}"
    );

    // A change of the subscription: notified to the AMF through the SEPPs.
    let mut profile = default_profile();
    profile.ue_ambr = "500 Mbps".into();
    provision::set_profile(&store, ROAMER, &profile).await.unwrap();
    let pdu = tokio::time::timeout(Duration::from_secs(5), gnb.recv())
        .await
        .expect("the changed UE-AMBR goes to the gNB");
    assert!(format!("{pdu:?}").contains("UEContextModification"), "{pdu:?}");

    // An AMF of a third PLMN's, that comes from the visited one.
    let mut third = registration.clone();
    third["guami"]["plmnId"] = json!(plmn("03"));
    let from = direct.with_header(
        http::HeaderName::from_static("3gpp-sbi-originating-network-id"),
        "001-01".into(),
    );
    assert!(from.put::<_, Value>(&url, &third).await.is_err());

    // Deregistered: the home UDM is told.
    let request = GmmMessage::new(GmmBody::DeregistrationRequestUeOriginating {
        deregistration_type: 0x01,
        ngksi: Ngksi { mapped: false, ksi: 0 },
        mobile_identity: MobileIdentity::Guti(guti),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &request);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let accept = gnb.downlink().await;
    assert!(matches!(
        ue.read(&accept.nas).body,
        GmmBody::DeregistrationAcceptUeOriginating
    ));
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    let mut purged = false;
    for _ in 0..250 {
        let registration = direct.get::<Value>(&url).await.unwrap().body.unwrap();
        purged = registration["purgeFlag"] == true;
        if purged {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(purged, "purged at the home UDM");
}
