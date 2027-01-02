//! A roaming UE (TS 23.502 §4.2.2.2.2; TS 33.501 §6.1.2): the AMF of PLMN
//! 001-01 registers a subscriber of 001-02, whose AUSF and UDM it finds
//! through both PLMNs' NRFs, and uses through both SEPPs. Its PDU sessions
//! are home-routed, through an SMF of each PLMN, or break out in the
//! visited one where its subscription allows it (TS 23.502 §4.3.2.2).
//!
//! A process has one SBI identity: its certificate stands for every NF of
//! both PLMNs, also as an SCP, which lets it register them all. So each way
//! of N32-f has a test, and process, of its own.

#[allow(dead_code)]
#[path = "../../../sepp/tests/common/ri.rs"]
mod ri;

use std::sync::Arc;
use std::time::Duration;

use crate::common::sessions::*;
use crate::common::*;
use corus_amf::{Amf, Config};
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::gsm::{self, GsmBody, GsmMessage};
use corus_nas::security::header_type;
use corus_nas::types::{MobileIdentity, Ngksi};
use corus_pfcp::types::message as m;
use corus_sbi::client::SbiClient;
use corus_sbi::interconnect::Plmn;
use corus_sbi::nrf::{NrfClient, NrfConfig};
use corus_sbi::tls::test_pki::TestCa;
use corus_sbi::tls::{Tls, TlsConfig};
use corus_sepp::config::{N32Config, Peer, TopologyHiding, TrustAnchor};
use corus_subscriber_store::{Key, resource::AM_DATA, resource::SMF_SELECTION_DATA};
use corus_udr::SubscriberStore;
use corus_udr::provision::{self, Credentials};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

const ROAMER: &str = "imsi-001020000000001";

/// How the SEPPs protect N32-f.
#[derive(Clone, Copy, PartialEq)]
#[allow(dead_code)]
pub enum N32f {
    Tls,
    /// With a roaming intermediary of each PLMN's.
    Prins,
}

struct Scratch(std::path::PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fqdn(nf: &str, network: &Plmn) -> String {
    format!("{nf}.5gc.{}.3gppnetwork.org", network.domain().unwrap())
}

fn plmn(mnc: &str) -> Plmn {
    Plmn {
        mcc: "001".into(),
        mnc: mnc.into(),
        nid: None,
    }
}

fn snpn(mnc: &str, nid: &str) -> Plmn {
    Plmn {
        nid: Some(nid.into()),
        ..plmn(mnc)
    }
}

/// A PLMN or SNPN: its NRF's and SEPP's listeners, and its CA for N32.
struct Network {
    id: Plmn,
    nrf: Option<TcpListener>,
    n32: Option<TcpListener>,
    nrf_root: String,
    n32_port: u16,
    ca: TestCa,
    n32_tls: TlsConfig,
}

impl Network {
    fn id(&self) -> Plmn {
        self.id.clone()
    }

    fn fqdn(&self) -> String {
        fqdn("sepp", &self.id)
    }

    async fn new(id: Plmn, scratch: &Scratch) -> Self {
        let (nrf, _) = listener().await;
        let (n32, _) = listener().await;
        for nf in ["nrf", "ausf", "udm", "amf", "sepp", "udr", "smf"] {
            corus_sbi::client::learn(&fqdn(nf, &id), "127.0.0.1".parse().unwrap());
        }
        let ca = TestCa::new(&id.mnc);
        Network {
            nrf_root: format!("https://{}:{}", fqdn("nrf", &id), nrf.local_addr().unwrap().port()),
            n32_port: n32.local_addr().unwrap().port(),
            n32_tls: ca.write(&scratch.0.join(&id.mnc), &[&fqdn("sepp", &id)], None),
            nrf: Some(nrf),
            n32: Some(n32),
            ca,
            id,
        }
    }

    /// The configuration of its NF `nf`.
    fn nrf_config(&self, nf: &str) -> NrfConfig {
        NrfConfig {
            api_root: self.nrf_root.clone(),
            nf_instance_id: Some(uuid::Uuid::new_v4()),
            fqdn: Some(fqdn(nf, &self.id)),
            plmns: vec![self.id()],
            ..Default::default()
        }
    }

    /// Run its NRF and SEPP, which has the partner through `ri`, if any.
    async fn start(&mut self, partner: &Network, ri: Option<&ri::Ri>, stops: &mut Vec<oneshot::Sender<()>>) {
        let config = corus_nrf::Config {
            plmn_list: vec![self.id()],
            partners: vec![corus_nrf::config::PartnerNrf {
                plmn: partner.id(),
                api_root: partner.nrf_root.clone(),
            }],
            ..Default::default()
        };
        tokio::spawn(corus_nrf::serve(self.nrf.take().unwrap(), config, stopper(stops)));
        let config = corus_sepp::config::Config {
            fqdn: fqdn("sepp", &self.id),
            plmns: vec![self.id()],
            sbi: Default::default(),
            n32: N32Config {
                tls: Some(self.n32_tls.clone()),
                ..Default::default()
            },
            trust_anchors: vec![TrustAnchor {
                plmns: vec![partner.id()],
                certificates: partner.ca.certificate(),
            }],
            peers: vec![Peer {
                fqdn: fqdn("sepp", &partner.id),
                port: partner.n32_port,
                address: Some("127.0.0.1".parse().unwrap()),
                plmns: vec![partner.id()],
                purposes: vec![
                    if self.id.nid.is_some() || partner.id.nid.is_some() {
                        "SNPN_INTERCONNECT"
                    } else {
                        "ROAMING"
                    }
                    .into(),
                ],
                initiate: true,
                prins: ri.is_some(),
                intermediary: ri.map(|ri| ri.fqdn.clone()),
                modifiable: Vec::new(),
                partner_modifiable: None,
                encrypt_identities: true,
                policy_mismatch: Default::default(),
                max_requests_per_second: None,
            }],
            intermediaries: ri.map(ri::Ri::intermediary).into_iter().collect(),
            // Everything here works without either network knowing the
            // other's NFs.
            topology_hiding: Some(TopologyHiding {
                key: "0f".repeat(32),
                ..Default::default()
            }),
            nrf: Some(self.nrf_config("sepp")),
            ..Default::default()
        };
        let (sbi, _) = listener().await;
        let n32 = self.n32.take().unwrap();
        tokio::spawn(corus_sepp::serve_with(sbi, n32, config, stopper(stops), |_| {}));
    }
}

/// Whether `uri` names an NF of `network` as its SEPP hides it.
fn is_hidden(uri: &str, network: &Plmn) -> bool {
    let host = uri.strip_prefix("https://nf-").and_then(|u| u.split('/').next());
    host.is_some_and(|h| h.ends_with(&fqdn("", network)) && h.split('.').nth(1) == Some("5gc"))
}

/// The subscriber's services: "internet", "ims", and "iot", which no SMF
/// serves.
fn profile() -> corus_udr::provision::Profile {
    corus_udr::provision::Profile {
        dnns: vec!["internet".into(), "ims".into(), "iot".into()],
        ..default_profile()
    }
}

/// An SMF of `network` with a simulated UPF. Its addresses are its own:
/// `10.{net}.0.0/16` for "internet", the next for "ims".
async fn smf(network: &Network, net: u8, stops: &mut Vec<oneshot::Sender<()>>) -> (Arc<corus_smf::Smf>, FakeUpf) {
    let upf = FakeUpf::start().await;
    let dnn = |name: &str, net: u8| corus_smf::config::DnnConfig {
        dnn: name.into(),
        pool: format!("10.{net}.0.0/16"),
        ..Default::default()
    };
    let config = corus_smf::Config {
        nrf: Some(network.nrf_config("smf")),
        n4: corus_smf::config::N4Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            address: None,
            heartbeat_interval: 1,
            gtpu_port: 0,
        },
        upfs: vec![corus_smf::config::UpfConfig {
            n4: upf.addr,
            ..Default::default()
        }],
        dnns: vec![dnn("internet", net), dnn("ims", net + 1)],
        ..Default::default()
    };
    let (l, _) = listener().await;
    let (smf, serving) = corus_smf::start(l, config).await.unwrap();
    for u in &smf.upfs {
        assert!(u.n4.wait_associated(Duration::from_secs(5)).await, "PFCP association");
    }
    tokio::spawn(serving.serve(smf.clone(), stopper(stops)));
    (smf, upf)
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
async fn home_network(home: &Network, visited: &Network, stops: &mut Vec<oneshot::Sender<()>>) -> SubscriberStore {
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
    provision::set_profile(&store, ROAMER, &profile()).await.unwrap();
    // "ims" may break out in the visited network.
    let key = Key::new(ROAMER, SMF_SELECTION_DATA);
    let mut selection = store.get(&key).await.unwrap().unwrap();
    for slice in selection["subscribedSnssaiInfos"].as_object_mut().unwrap().values_mut() {
        slice["dnnInfos"][1]["lboRoamingAllowed"] = json!(true);
    }
    store.put(&key, selection).await.unwrap();
    let (l, _) = listener().await;
    let udr = Some(home.nrf_config("udr"));
    tokio::spawn(corus_udr::serve_registered(l, store.clone(), udr, stopper(stops)));
    let udm = corus_udm::Config {
        nrf: Some(home.nrf_config("udm")),
        uecm: corus_udm::config::UecmConfig {
            roaming_partners: Some(vec![visited.id.clone()]),
            require_authentication: true,
        },
        nid: home.id.nid.clone(),
        ..Default::default()
    };
    let (l, _) = listener().await;
    tokio::spawn(corus_udm::serve(l, udm, stopper(stops)));
    let ausf = corus_ausf::Config {
        nrf: Some(home.nrf_config("ausf")),
        plmn_list: vec![home.id.clone()],
        ..Default::default()
    };
    let (l, _) = listener().await;
    tokio::spawn(corus_ausf::serve(l, ausf, stopper(stops)));
    store
}

/// What an SMF registered at the UDM, once it has.
async fn registered(client: &SbiClient, url: &str) -> Value {
    for _ in 0..250 {
        if let Ok(r) = client.get::<Value>(url).await {
            return r.body.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("no registration at {url}");
}

/// Deregisters the UE, which its `guti` names.
async fn deregister(gnb: &mut Gnb, ue: &mut Ue, amf_id: u64, guti: corus_nas::types::Guti) {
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
}

/// The AMF's registration at `url` of the home UDM is purged.
async fn purged(client: &SbiClient, url: &str) {
    for _ in 0..250 {
        let registration = client.get::<Value>(url).await.unwrap().body.unwrap();
        if registration["purgeFlag"] == true {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("not purged at the home UDM");
}

/// The PLMNs' roaming intermediaries, one after the other between them.
async fn intermediaries(scratch: &Scratch, visited: &Network, home: &Network) -> [Arc<ri::Ri>; 2] {
    let (first, second) = (ri::idle("ri.one.example").await, ri::idle("ri.two.example").await);
    let to = |i: &ri::Idle| (i.fqdn.clone(), i.port, i.ca.certificate());
    let (one, two) = (to(&first), to(&second));
    [
        first.start(scratch, [visited, home], Some((&two.0, two.1, two.2))),
        second.start(scratch, [home, visited], Some((&one.0, one.1, one.2))),
    ]
}

/// Two networks, connected, and a gNB of the first.
#[allow(dead_code)]
struct Scene {
    _scratch: Scratch,
    visited: Network,
    home: Network,
    ris: Option<[Arc<ri::Ri>; 2]>,
    store: SubscriberStore,
    v_smf: Arc<corus_smf::Smf>,
    v_upf: FakeUpf,
    h_smf: Arc<corus_smf::Smf>,
    h_upf: FakeUpf,
    amf: OtherAmf,
    gnb: Gnb,
    /// The home UDM's apiRoot.
    udm: String,
    _stops: Vec<oneshot::Sender<()>>,
}

async fn scene(n32f: N32f, visited: Plmn, home: Plmn) -> Scene {
    let scratch = Scratch(std::env::temp_dir().join(format!("corus-roaming-{}", uuid::Uuid::new_v4())));
    let names: Vec<String> = ["nrf", "sepp", "udm", "ausf", "udr", "amf", "smf"]
        .iter()
        .flat_map(|nf| [fqdn(nf, &visited), fqdn(nf, &home)])
        .chain(["127.0.0.1".to_string()])
        .collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let types = ["AMF", "AUSF", "UDM", "UDR", "NRF", "SEPP", "SCP", "SMF"];
    let id = uuid::Uuid::new_v4();
    let files = TestCa::new("operators").write_for(&scratch.0.join("sbi"), &names, Some(id), &types);
    corus_sbi::tls::install(Tls::load(files).unwrap()).unwrap();

    let mut stops = Vec::new();
    let (mut visited, mut home) = (
        Network::new(visited, &scratch).await,
        Network::new(home, &scratch).await,
    );
    let ris = match n32f {
        N32f::Tls => None,
        N32f::Prins => Some(intermediaries(&scratch, &visited, &home).await),
    };
    let [v_ri, h_ri] = [0, 1].map(|i| ris.as_ref().map(|ris| &*ris[i]));
    visited.start(&home, v_ri, &mut stops).await;
    home.start(&visited, h_ri, &mut stops).await;
    let store = home_network(&home, &visited, &mut stops).await;
    let (v_smf, v_upf) = smf(&visited, 55, &mut stops).await;
    let (h_smf, h_upf) = smf(&home, 45, &mut stops).await;

    let mut config = Config {
        nrf: Some(visited.nrf_config("amf")),
        ..Default::default()
    };
    config.guami.nid = visited.id.nid.clone();
    let amf = Amf::new(config).unwrap();
    let (associations, rx) = mpsc::channel(4);
    tokio::spawn(corus_amf::serve(amf.clone(), rx, stopper(&mut stops)));
    let (l, _) = listener().await;
    tokio::spawn(corus_amf::serve_sbi(amf.clone(), l, stopper(&mut stops)));

    // All there: at the home NRF, and as the visited one sees them.
    found(&home.nrf_root, "UDR", "UDM", Some("nudr-dr"), &[]).await;
    for (network, partner) in [(&visited, &home.id), (&home, &visited.id)] {
        let parameter = match partner.nid {
            Some(_) => "remote-snpn-id",
            None => "remote-plmn-id",
        };
        let remote = [(parameter, json!(partner).to_string())];
        found(&network.nrf_root, "SEPP", "AMF", None, &remote).await;
    }
    let target = [corus_sbi::nrf::in_plmn(&home.id.domain().unwrap())];
    for (nf, requester, service) in [
        ("AUSF", "AMF", "nausf-auth"),
        ("UDM", "AMF", "nudm-uecm"),
        ("SMF", "AMF", "nsmf-pdusession"),
    ] {
        found(&visited.nrf_root, nf, requester, Some(service), &target).await;
    }
    found(&visited.nrf_root, "SMF", "AMF", Some("nsmf-pdusession"), &[]).await;

    let amf = OtherAmf { amf, associations };
    let mut gnb = amf.connect_gnb("test-gnb", GNB_ID).await;
    gnb.nid = visited.id.nid.as_deref().map(|_| NID);
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let udm = NrfClient::new(SbiClient::new().unwrap(), &home.nrf_root)
        .discover_api_root("UDM", "AMF", "nudm-uecm")
        .await
        .unwrap()
        .unwrap();
    Scene {
        _scratch: scratch,
        visited,
        home,
        ris,
        store,
        v_smf,
        v_upf,
        h_smf,
        h_upf,
        amf,
        gnb,
        udm,
        _stops: stops,
    }
}

#[allow(dead_code)]
pub async fn run(n32f: N32f) {
    let Scene {
        visited,
        ris,
        store,
        v_smf,
        v_upf,
        h_smf,
        h_upf,
        amf,
        mut gnb,
        udm,
        _scratch,
        _stops,
        ..
    } = scene(n32f, plmn("01"), plmn("02")).await;
    // The USIM ahead of the UDM: also a resynchronisation at home.
    let mut ue = Ue::new(0x10_000);
    ue.home_mnc = "02";
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!("no 5G-GUTI")
    };
    assert_eq!(guti.plmn.mnc, "01");

    // The home UDM has the visited AMF, by a hidden name.
    let url = format!("{udm}/nudm-uecm/v1/{ROAMER}/registrations/amf-3gpp-access");
    let direct = SbiClient::new().unwrap();
    let registration = direct.get::<Value>(&url).await.unwrap().body.unwrap();
    assert_eq!(registration["guami"]["plmnId"], json!(plmn("01")));
    assert_eq!(registration["amfInstanceId"], amf.amf.nf_instance_id.to_string());
    let callback = registration["deregCallbackUri"].as_str().unwrap();
    assert!(is_hidden(callback, &visited.id), "{callback}");

    // A change of the subscription: notified to the AMF through the SEPPs.
    let key = Key::new(ROAMER, AM_DATA);
    let mut access = store.get(&key).await.unwrap().unwrap();
    access["subscribedUeAmbr"] = json!({ "uplink": "500 Mbps", "downlink": "500 Mbps" });
    store.put(&key, access).await.unwrap();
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

    // A home-routed session: the AMF finds the H-SMF in the home PLMN.
    let smfs = HomeRouted {
        v_smf: &v_smf,
        v_upf: &v_upf,
        h_smf: &h_smf,
        h_upf: &h_upf,
    };
    establish(&smfs, &mut gnb, &mut ue, amf_id).await;
    let sessions = format!("{udm}/nudm-uecm/v1/{ROAMER}/registrations/smf-registrations");
    let session = registered(&direct, &format!("{sessions}/1")).await;
    assert_eq!(session["smfInstanceId"], h_smf.nf_instance_id.to_string());
    // The UE releases it: through the V-SMF to the H-SMF.
    gsm_up(&gnb, &mut ue, amf_id, GsmMessage::new(1, 3, GsmBody::ReleaseRequest)).await;
    let command = release_command(&mut gnb, &mut ue).await;
    assert_eq!(command.body, GsmBody::ReleaseCommand { cause: 36 });
    gsm_up(&gnb, &mut ue, amf_id, GsmMessage::new(1, 3, GsmBody::ReleaseComplete)).await;
    until("both sessions released", || {
        v_smf.session_count() == 0 && h_smf.session_count() == 0
    })
    .await;

    // One that breaks out here: the visited SMF's alone, with the
    // subscription of the home UDM, where it registers.
    let (accept, _) = open(&mut gnb, &mut ue, amf_id, 2, "ims").await;
    assert_eq!(&accept.ies.get(gsm::iei::PDU_ADDRESS).unwrap()[..3], [1, 10, 56]);
    gnb.send(setup_response(amf_id, 2)).await;
    assert_eq!((v_smf.session_count(), h_smf.session_count()), (1, 0));
    let session = registered(&direct, &format!("{sessions}/2")).await;
    assert_eq!(session["smfInstanceId"], v_smf.nf_instance_id.to_string());
    assert_eq!(session["plmnId"], json!(plmn("01")));
    let callback = session["deregCallbackUri"].as_str().unwrap();
    assert!(is_hidden(callback, &visited.id), "{callback}");

    // One whose DNN no SMF of the home network serves: it does not break
    // out here instead.
    let request = establishment_request(4, "iot");
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &request);
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let answer = gnb.downlink().await;
    let answer = ue.read(&answer.nas);
    assert!(matches!(answer.body, GmmBody::DlNasTransport { .. }), "{answer:?}");
    assert_eq!(answer.ies.get(iei::CAUSE), Some(&[90][..]), "payload was not forwarded");
    assert_eq!((v_smf.session_count(), h_smf.session_count()), (1, 0));

    // A home-routed one that the home network ends, as its DNN is no longer
    // subscribed: the H-SMF tells the V-SMF.
    let (accept, _) = open(&mut gnb, &mut ue, amf_id, 3, "internet").await;
    assert_eq!(&accept.ies.get(gsm::iei::PDU_ADDRESS).unwrap()[..3], [1, 10, 45]);
    gnb.send(setup_response(amf_id, 3)).await;
    assert_eq!((v_smf.session_count(), h_smf.session_count()), (2, 1));
    until("the H-SMF hears of the subscription", || {
        h_smf.sessions_subscribed() == 1
    })
    .await;
    let mut profile = profile();
    profile.dnns = vec!["ims".into()];
    profile.ue_ambr = "500 Mbps".into();
    provision::set_profile(&store, ROAMER, &profile).await.unwrap();
    let command = release_command(&mut gnb, &mut ue).await;
    assert_eq!(command.pdu_session_id, 3);
    assert_eq!(command.body, GsmBody::ReleaseCommand { cause: 36 });
    gsm_up(&gnb, &mut ue, amf_id, GsmMessage::new(3, 0, GsmBody::ReleaseComplete)).await;
    until("the home-routed session released, the other not", || {
        v_smf.session_count() == 1 && h_smf.session_count() == 0
    })
    .await;
    // The SMF forgets the session first.
    until("both sessions deleted at the H-UPF", || {
        h_upf.received(m::SESSION_DELETION_REQUEST).len() == 2
    })
    .await;

    // Deregistered: the home UDM is told, by the SMF too.
    deregister(&mut gnb, &mut ue, amf_id, guti).await;
    purged(&direct, &url).await;
    until("the last session released", || v_smf.session_count() == 0).await;
    let mut gone = false;
    for _ in 0..250 {
        gone = direct.get::<Value>(&format!("{sessions}/2")).await.is_err();
        if gone {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(gone, "deregistered at the home UDM");

    // All that went through both intermediaries, and nothing they could
    // read says who the UE is, or its keys (TS 33.501 §5.9.3.3).
    for ri in ris.iter().flatten() {
        assert!(!ri.connects.lock().unwrap().is_empty());
        let read = ri.read.lock().unwrap();
        for service in ["nausf-auth", "nudm-uecm", "nudm-sdm", "nsmf-pdusession", "nnrf-disc"] {
            assert!(read.iter().any(|m| m.contains(service)), "{}: no {service}", ri.fqdn);
        }
        for message in read.iter() {
            for secret in ["imsi-", &ROAMER[5..], "suci-"] {
                assert!(!message.contains(secret), "{} reads {secret} in {message}", ri.fqdn);
            }
        }
    }
}

/// The NID of the serving SNPN.
const NID: &str = "000007ed9d5";

/// A credentials holder's UE in an SNPN (ADR 0027; TS 23.501 §5.30.2.9.3):
/// the SNPN's AMF registers a subscriber of the PLMN 001-02, or of the SNPN
/// with that PLMN ID and `holder`, whose AUSF and UDM it uses through both
/// SEPPs. The UE does not roam: its sessions are the SNPN's, and it is not
/// steered.
#[allow(dead_code)]
pub async fn in_an_snpn(holder: Option<&str>) {
    let holder = holder.map_or_else(|| plmn("02"), |nid| snpn("02", nid));
    let serving = snpn("01", NID);
    // The holder's NFs are for the SNPN, too.
    corus_sbi::authz::set_policy(corus_sbi::authz::Policy {
        snpns: Some(vec![serving.clone()]),
        ..Default::default()
    });
    let Scene {
        visited,
        home,
        store,
        v_smf,
        h_smf,
        amf,
        mut gnb,
        udm,
        _scratch,
        _stops,
        // They run until dropped.
        v_upf: _v_upf,
        h_upf: _h_upf,
        ..
    } = scene(N32f::Tls, serving.clone(), holder).await;
    let key = Key::new(ROAMER, AM_DATA);
    let mut access = store.get(&key).await.unwrap().unwrap();
    access["sorInfo"] = json!({
        "ackInd": false,
        "provisioningTime": "2026-12-23T10:00:00Z",
        "steeringContainer": [{ "plmnId": plmn("03"), "accessTechList": ["NR"] }],
    });
    store.put(&key, access.clone()).await.unwrap();

    let mut ue = Ue::new(0x10_000);
    ue.home_mnc = "02";
    ue.nid = Some(NID);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    assert!(accept.ies.get(iei::SOR_TRANSPARENT_CONTAINER).is_none(), "not steered");
    let guti = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap();
    let status = Key::new(ROAMER, "authentication-status");
    assert_eq!(
        store.get(&status).await.unwrap().unwrap()["servingNetworkName"],
        "5G:mnc001.mcc001.3gppnetwork.org:000007ED9D5"
    );
    let direct = SbiClient::new().unwrap();
    let url = format!("{udm}/nudm-uecm/v1/{ROAMER}/registrations/amf-3gpp-access");
    let registration = direct.get::<Value>(&url).await.unwrap().body.unwrap();
    assert_eq!(registration["guami"]["plmnId"], json!(serving));
    assert_eq!(registration["amfInstanceId"], amf.amf.nf_instance_id.to_string());
    let callback = registration["deregCallbackUri"].as_str().unwrap();
    assert!(is_hidden(callback, &visited.id), "{callback}");

    // Its subscription changes: told through the SEPPs, and still without
    // steering, though the AMF's subscription names a PLMN ID only.
    access["subscribedUeAmbr"] = json!({ "uplink": "500 Mbps", "downlink": "500 Mbps" });
    store.put(&key, access).await.unwrap();
    let pdu = tokio::time::timeout(Duration::from_secs(5), gnb.recv())
        .await
        .expect("the changed UE-AMBR goes to the gNB");
    assert!(format!("{pdu:?}").contains("UEContextModification"), "{pdu:?}");
    let steering = Key::new(ROAMER, "ue-update-sor-data");
    assert!(store.get(&steering).await.unwrap().is_none(), "no steering protected");

    // "internet" may not break out in a visited PLMN; here it is the
    // SNPN's all the same, with the holder's subscription.
    let (accept, _) = open(&mut gnb, &mut ue, amf_id, 1, "internet").await;
    assert_eq!(&accept.ies.get(gsm::iei::PDU_ADDRESS).unwrap()[..3], [1, 10, 55]);
    gnb.send(setup_response(amf_id, 1)).await;
    assert_eq!((v_smf.session_count(), h_smf.session_count()), (1, 0));
    let session = format!("{udm}/nudm-uecm/v1/{ROAMER}/registrations/smf-registrations/1");
    let session = registered(&direct, &session).await;
    assert_eq!(session["smfInstanceId"], v_smf.nf_instance_id.to_string());
    assert_eq!(session["plmnId"], json!(plmn("01")));

    // The PLMN with the SNPN's PLMN ID is none of the holder's partners.
    let mut other = registration.clone();
    other["guami"]["plmnId"] = json!(plmn("01"));
    let from = |network: &Plmn| {
        direct.with_header(
            http::HeaderName::from_static("3gpp-sbi-originating-network-id"),
            network.to_string(),
        )
    };
    for (network, cause) in [
        (&serving, None),
        (&home.id, None),
        (&plmn("01"), Some("ROAMING_NOT_ALLOWED")),
    ] {
        let Err(corus_sbi::client::ClientError::Problem(refused)) = from(network).put::<_, Value>(&url, &other).await
        else {
            panic!("taken from {network}");
        };
        assert_eq!(refused.status, http::StatusCode::FORBIDDEN, "from {network}");
        assert_eq!(refused.problem.cause.as_deref(), cause, "from {network}");
    }

    let MobileIdentity::Guti(guti) = guti else {
        panic!("no 5G-GUTI");
    };
    deregister(&mut gnb, &mut ue, amf_id, guti).await;
    purged(&direct, &url).await;
    until("the session released", || v_smf.session_count() == 0).await;
}
