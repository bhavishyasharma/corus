//! The test harness: the NRF, UDR, UDM and AUSF over HTTP/2, the AMF over an
//! in-memory N2 association, and the test playing the gNB and the UE (with
//! real 5G-AKA and NAS security).
#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use bitvec::prelude::*;
use corus_amf::{Amf, Association, Config, N2Out};
use corus_crypto::aka::{sqn_bytes, sqn_from_bytes};
use corus_crypto::kdf::{self, AlgorithmType};
use corus_crypto::milenage::Milenage;
use corus_crypto::nas::{CipheringAlgorithm, Direction, IntegrityAlgorithm};
use corus_nas::gmm::{GmmBody, GmmMessage, RegistrationType, iei};
use corus_nas::security::{NasKeys, Protected, header_type, protect, unprotect};
use corus_nas::types::{MobileIdentity, NaiSuci, Ngksi, Nssai, PlmnId, SNssai, Suci, UeSecurityCapability};
use corus_ngap::*;
use corus_sbi::nrf::{NrfClient, NrfConfig};
use corus_udr::SubscriberStore;
use corus_udr::provision::{self, Credentials, Profile};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

pub const K: &str = "465b5ce8b199b49faa5f0a2ee238a6bc";
pub const OPC: &str = "cd63cb71954a9f4e48a5994e37a02baf";
pub const MSIN: &str = "0000000001";
pub const SUPI: &str = "imsi-001010000000001";

// ---- The core -----------------------------------------------------------

/// The test subscriber's services: both slices the AMF serves, "internet".
/// The test subscriber's MSISDN.
pub const MSISDN: &str = "15551230001";

/// A change to the SMF's configuration before it starts.
type SmfTweak = Box<dyn FnOnce(&mut corus_smf::Config) + Send>;
/// A change to the AMF's configuration.
type AmfTweak = Box<dyn FnOnce(&mut Config) + Send>;

pub fn default_profile() -> Profile {
    Profile {
        slices: vec!["1".into(), "1:000001".into()],
        msisdn: Some(MSISDN.into()),
        ..Default::default()
    }
}

pub struct Core {
    pub amf: Arc<Amf>,
    pub associations: mpsc::Sender<Association>,
    /// With [`Core::start_with_smf`]: the SMF and the simulated UPF.
    pub smf: Option<Arc<corus_smf::Smf>>,
    pub upf: Option<FakeUpf>,
    /// The SMF's configuration, to start another like it.
    pub smf_config: Option<corus_smf::Config>,
    /// The SMF's SBI API root.
    pub smf_api: Option<String>,
    /// With [`Core::start_with_pcf`]: the PCF.
    pub pcf: Option<Arc<corus_pcf::Pcf>>,
    /// The UDR's subscriber store.
    pub store: SubscriberStore,
    /// With [`Core::start_with_nssf`]: the NSSF.
    pub nssf: Option<Arc<corus_nssf::Nssf>>,
    /// With [`Core::start_with_chf`]: the CHF.
    pub chf: Option<Arc<corus_chf::Chf>>,
    /// With [`Core::start_with_smsf`]: the SMSF.
    pub smsf: Option<Arc<corus_smsf::Smsf>>,
    /// With [`Core::start_with_udsf`]: the UDSF the AMF keeps UE contexts in.
    pub udsf: Option<Arc<corus_udsf::Udsf>>,
    /// The NRF, for other NFs (the AMF's own configuration has its NF
    /// Instance ID).
    pub nrf: NrfConfig,
    /// Stop the AMF ([`Core::restart_amf`]).
    amf_stops: Vec<oneshot::Sender<()>>,
    pub _stops: Vec<oneshot::Sender<()>>,
}

pub fn stopper(stops: &mut Vec<oneshot::Sender<()>>) -> impl Future<Output = ()> + Send + 'static {
    let (stop, stopped) = oneshot::channel::<()>();
    stops.push(stop);
    async {
        let _ = stopped.await;
    }
}

pub async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", l.local_addr().unwrap());
    (l, root)
}

impl Core {
    pub async fn start(sqn: &str, t3560: u64) -> Self {
        Core::start_full(
            sqn,
            t3560,
            false,
            default_profile(),
            None,
            None,
            None,
            None,
            false,
            None,
        )
        .await
    }

    /// An SMF with a simulated UPF, and a UDSF that the AMF keeps its UE
    /// contexts in.
    pub async fn start_with_udsf() -> Self {
        Core::start_full(
            "000000000000",
            6,
            true,
            default_profile(),
            None,
            None,
            None,
            None,
            true,
            None,
        )
        .await
    }

    /// Like [`Core::start_with_udsf`], with the SMF's configuration changed
    /// by `tweak`.
    pub async fn start_with_udsf_and(tweak: SmfTweak) -> Self {
        Core::start_full(
            "000000000000",
            6,
            true,
            default_profile(),
            None,
            None,
            None,
            None,
            true,
            Some(tweak),
        )
        .await
    }

    /// Stop the AMF and start another with its configuration and NF
    /// Instance ID, as the AMF restarted: it knows no UE but what the UDSF
    /// keeps. Its gNBs are to connect again.
    pub async fn restart_amf(&mut self) {
        self.restart_amf_with(|_| {}).await;
    }

    /// [`Core::restart_amf`], the new AMF's configuration changed by
    /// `tweak` (as another AMF of the set, by its AMF Pointer).
    pub async fn restart_amf_with(&mut self, tweak: impl FnOnce(&mut Config)) {
        self.amf_stops.clear();
        // Wait for the old one to deregister from the NRF.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut config = self.amf.config.clone();
        tweak(&mut config);
        let amf = Amf::new(config).unwrap();
        let (associations, rx) = mpsc::channel(4);
        tokio::spawn(corus_amf::serve(amf.clone(), rx, stopper(&mut self.amf_stops)));
        let (l, _) = listener().await;
        tokio::spawn(corus_amf::serve_sbi(amf.clone(), l, stopper(&mut self.amf_stops)));
        let nrf = amf.config.nrf.clone().unwrap();
        let client = NrfClient::new(corus_sbi::client::SbiClient::new().unwrap(), &nrf.api_root);
        let id = amf.nf_instance_id;
        for _ in 0..100 {
            if client
                .instance_api_root(&id.to_string(), "namf-comm")
                .await
                .ok()
                .flatten()
                .is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.amf = amf;
        self.associations = associations;
    }

    /// Also an SMF, with a simulated UPF on N4.
    pub async fn start_with_smf() -> Self {
        Core::start_full(
            "000000000000",
            6,
            true,
            default_profile(),
            None,
            None,
            None,
            None,
            false,
            None,
        )
        .await
    }

    /// Also an SMF with its configuration changed by `tweak`, which may
    /// hold on to what it needs (such as more UPFs).
    pub async fn start_with_smf_tweak(tweak: SmfTweak) -> Self {
        Core::start_full(
            "000000000000",
            6,
            true,
            default_profile(),
            None,
            None,
            None,
            None,
            false,
            Some(tweak),
        )
        .await
    }

    /// Also an SMF with its configuration changed by `tweak`.
    pub async fn start_with_smf_config(tweak: fn(&mut corus_smf::Config)) -> Self {
        Core::start_full(
            "000000000000",
            6,
            true,
            default_profile(),
            None,
            None,
            None,
            None,
            false,
            Some(Box::new(tweak)),
        )
        .await
    }

    /// Also an SMF whose CHF is `chf`, a fake (and PCF `pcf`, if given),
    /// with charging failure handling `handling`.
    pub async fn start_with_fake_chf(
        chf: &FakeChf,
        pcf: Option<&FakePcf>,
        handling: corus_smf::config::FailureHandling,
    ) -> Self {
        let (chf, pcf) = (chf.root.clone(), pcf.map(|p| p.root.clone()));
        Core::start_full(
            "000000000000",
            6,
            true,
            default_profile(),
            None,
            None,
            None,
            None,
            false,
            Some(Box::new(move |c: &mut corus_smf::Config| {
                c.chf_api_root = Some(chf);
                c.pcf_api_root = pcf;
                c.charging_failure_handling = handling;
            })),
        )
        .await
    }

    /// Also an SMF whose PCF is `pcf`, a fake.
    pub async fn start_with_fake_pcf(pcf: &FakePcf) -> Self {
        let root = pcf.root.clone();
        Core::start_full(
            "000000000000",
            6,
            true,
            default_profile(),
            None,
            None,
            None,
            None,
            false,
            Some(Box::new(move |c: &mut corus_smf::Config| c.pcf_api_root = Some(root))),
        )
        .await
    }

    /// A 5G-EIR configured with `eir` (TOML), and no SMF.
    pub async fn start_with_eir(eir: &str) -> Self {
        let mut core = Core::start("000000000000", 6).await;
        let nrf = core.nrf.clone();
        let (l, _) = listener().await;
        let mut config = corus_eir::Config::from_toml(eir).unwrap();
        config.nrf = Some(nrf.clone());
        tokio::spawn(corus_eir::serve(l, config, stopper(&mut core._stops)));
        let client = NrfClient::new(corus_sbi::client::SbiClient::new().unwrap(), &nrf.api_root);
        for _ in 0..100 {
            if client
                .discover_api_root("5G_EIR", "AMF", "n5g-eir-eic")
                .await
                .unwrap()
                .is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        core
    }

    /// With the subscriber subscribed to `profile`.
    pub async fn start_with_profile(profile: Profile) -> Self {
        Core::start_full("000000000000", 6, true, profile, None, None, None, None, false, None).await
    }

    /// With the subscriber subscribed to `profile`, and the AMF's
    /// configuration changed by `tweak`.
    pub async fn start_with_profile_and(profile: Profile, tweak: AmfTweak) -> Self {
        Core::start_full_with(
            "000000000000",
            6,
            true,
            profile,
            None,
            None,
            None,
            None,
            false,
            None,
            Some(tweak),
        )
        .await
    }

    /// An SMF and a PCF configured with `pcf` (TOML).
    pub async fn start_with_pcf(pcf: &str) -> Self {
        Core::start_full(
            "000000000000",
            6,
            true,
            default_profile(),
            Some(pcf),
            None,
            None,
            None,
            false,
            None,
        )
        .await
    }

    /// An SMF tweaked by `tweak`, and a PCF configured with `pcf` (TOML).
    pub async fn start_with_pcf_and_smf(pcf: &str, tweak: SmfTweak) -> Self {
        Core::start_full(
            "000000000000",
            6,
            true,
            default_profile(),
            Some(pcf),
            None,
            None,
            None,
            false,
            Some(tweak),
        )
        .await
    }

    /// An NSSF configured with `nssf` (TOML), and no SMF.
    pub async fn start_with_nssf(nssf: &str) -> Self {
        Core::start_full(
            "000000000000",
            6,
            false,
            default_profile(),
            None,
            Some(nssf),
            None,
            None,
            false,
            None,
        )
        .await
    }

    /// An SMF, a PCF configured with `pcf` and a CHF with `chf`.
    pub async fn start_with_pcf_and_chf(pcf: &str, chf: &str) -> Self {
        Core::start_full(
            "000000000000",
            6,
            true,
            default_profile(),
            Some(pcf),
            None,
            Some(chf),
            None,
            false,
            None,
        )
        .await
    }

    /// An SMSF configured with `smsf` (TOML), and no SMF.
    pub async fn start_with_smsf(smsf: &str) -> Self {
        Core::start_full(
            "000000000000",
            6,
            false,
            default_profile(),
            None,
            None,
            None,
            Some(smsf),
            false,
            None,
        )
        .await
    }

    /// An SMF and a CHF configured with `chf` (TOML).
    pub async fn start_with_chf(chf: &str) -> Self {
        Core::start_full(
            "000000000000",
            6,
            true,
            default_profile(),
            None,
            None,
            Some(chf),
            None,
            false,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_full(
        sqn: &str,
        t3560: u64,
        with_smf: bool,
        profile: Profile,
        pcf: Option<&str>,
        nssf: Option<&str>,
        chf: Option<&str>,
        smsf: Option<&str>,
        udsf: bool,
        tweak_smf: Option<SmfTweak>,
    ) -> Self {
        Core::start_full_with(
            sqn, t3560, with_smf, profile, pcf, nssf, chf, smsf, udsf, tweak_smf, None,
        )
        .await
    }

    /// Also an SMF, with the AMF serving the LADN `dnn` in tracking areas
    /// `tacs`, and the SMF's `dnn` an LADN.
    pub async fn start_with_ladn(dnn: &'static str, tacs: Vec<u32>) -> Self {
        let amf: AmfTweak = Box::new(move |c: &mut Config| {
            c.ladns.push(corus_amf::config::LadnConfig { dnn: dnn.into(), tacs });
        });
        let smf: SmfTweak = Box::new(move |c: &mut corus_smf::Config| {
            for d in c.dnns.iter_mut().filter(|d| d.dnn == dnn) {
                d.ladn = true;
            }
        });
        Core::start_full_with(
            "000000000000",
            6,
            true,
            default_profile(),
            None,
            None,
            None,
            None,
            false,
            Some(smf),
            Some(amf),
        )
        .await
    }

    /// Also an SMF, with the AMF's configuration changed by `tweak`.
    pub async fn start_with_amf_tweak(tweak: AmfTweak) -> Self {
        Core::start_full_with(
            "000000000000",
            6,
            true,
            default_profile(),
            None,
            None,
            None,
            None,
            false,
            None,
            Some(tweak),
        )
        .await
    }

    /// Also an SMF, with the AMF treating its own subscribers' sessions as
    /// home-routed (ADR 0019), with the H-SMF at `h_smf_api`: that SMF is
    /// then the V-SMF.
    /// The SMF's configuration is changed by `tweak_smf`, if given.
    pub async fn start_with_home_smf(h_smf_api: String, tweak_smf: Option<SmfTweak>) -> Self {
        let amf: AmfTweak = Box::new(move |c: &mut Config| {
            c.smf.home.push(corus_amf::config::HomeSmfConfig {
                mcc: "001".into(),
                mnc: "01".into(),
                api_root: h_smf_api,
                nf_instance_id: Some(uuid::Uuid::new_v4().to_string()),
            });
        });
        Core::start_full_with(
            "000000000000",
            6,
            true,
            default_profile(),
            None,
            None,
            None,
            None,
            false,
            tweak_smf,
            Some(amf),
        )
        .await
    }

    /// An SMF, each tweaked.
    pub async fn start_with_tweaks(amf: AmfTweak, smf: SmfTweak) -> Self {
        Core::start_full_with(
            "000000000000",
            6,
            true,
            default_profile(),
            None,
            None,
            None,
            None,
            false,
            Some(smf),
            Some(amf),
        )
        .await
    }

    /// The core of the SNPN with `nid` and the test PLMN ID (ADR 0027), with
    /// an SMF: each NF is the SNPN's, and the UDM takes registrations of its
    /// AMFs alone, once the UE authenticated there.
    /// The SMF's configuration is changed by `tweak_smf`, if given.
    pub async fn start_snpn(nid: &'static str, tweak_smf: Option<SmfTweak>) -> Self {
        Core::start_full_in(
            Some(nid),
            "000000000000",
            6,
            true,
            default_profile(),
            None,
            None,
            None,
            None,
            false,
            tweak_smf,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_full_with(
        sqn: &str,
        t3560: u64,
        with_smf: bool,
        profile: Profile,
        pcf: Option<&str>,
        nssf: Option<&str>,
        chf: Option<&str>,
        smsf: Option<&str>,
        udsf: bool,
        tweak_smf: Option<SmfTweak>,
        tweak_amf: Option<AmfTweak>,
    ) -> Self {
        Core::start_full_in(
            None, sqn, t3560, with_smf, profile, pcf, nssf, chf, smsf, udsf, tweak_smf, tweak_amf,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_full_in(
        nid: Option<&str>,
        sqn: &str,
        t3560: u64,
        with_smf: bool,
        profile: Profile,
        pcf: Option<&str>,
        nssf: Option<&str>,
        chf: Option<&str>,
        smsf: Option<&str>,
        udsf: bool,
        tweak_smf: Option<SmfTweak>,
        tweak_amf: Option<AmfTweak>,
    ) -> Self {
        let mut stops = Vec::new();
        let (l, nrf_root) = listener().await;
        let plmns: Vec<corus_sbi::interconnect::Plmn> = nid
            .map(|nid| corus_sbi::interconnect::Plmn {
                mcc: "001".into(),
                mnc: "01".into(),
                nid: Some(nid.into()),
            })
            .into_iter()
            .collect();
        let of_network = corus_nrf::Config {
            plmn_list: plmns.clone(),
            ..Default::default()
        };
        tokio::spawn(corus_nrf::serve(l, of_network, stopper(&mut stops)));
        let nrf = NrfConfig {
            api_root: nrf_root.clone(),
            nf_instance_id: None,
            advertise: None,
            scp: None,
            fqdn: None,
            plmns: plmns.clone(),
        };

        let store = SubscriberStore::memory();
        provision::add(
            &store,
            &Credentials {
                supi: SUPI.into(),
                k: K.into(),
                opc: OPC.into(),
                amf: "8000".into(),
                sqn: sqn.into(),
                eap_aka_prime: false,
                akma: false,
            },
        )
        .await
        .unwrap();
        provision::set_profile(&store, SUPI, &profile).await.unwrap();
        if pcf.is_some() {
            // Policy data for the PCF's rules to match.
            provision::set_policy(&store, SUPI, &profile.slices, &profile.dnns, &["gold".into()])
                .await
                .unwrap();
        }
        let (l, _) = listener().await;
        tokio::spawn(corus_udr::serve_registered(
            l,
            store.clone(),
            Some(nrf.clone()),
            stopper(&mut stops),
        ));
        let (l, _) = listener().await;
        let udm = corus_udm::Config {
            nrf: Some(nrf.clone()),
            nid: nid.map(str::to_string),
            uecm: corus_udm::config::UecmConfig {
                roaming_partners: nid.map(|_| Vec::new()),
                require_authentication: nid.is_some(),
            },
            ..Default::default()
        };
        tokio::spawn(corus_udm::serve(l, udm, stopper(&mut stops)));
        let (l, _) = listener().await;
        // Serving the test UEs' routing indicator: the AMF selects it by
        // that (AMF U6).
        let ausf = corus_ausf::Config {
            nrf: Some(nrf.clone()),
            ausf_info: Some(serde_json::from_value(serde_json::json!({ "routingIndicators": ["0"] })).unwrap()),
            plmn_list: plmns,
            ..Default::default()
        };
        tokio::spawn(corus_ausf::serve(l, ausf, stopper(&mut stops)));
        let mut pcf_state = None;
        if let Some(pcf) = pcf {
            let (l, _) = listener().await;
            let mut config = corus_pcf::Config::from_toml(pcf).unwrap();
            config.nrf = Some(nrf.clone());
            let (started, state) = oneshot::channel();
            tokio::spawn(corus_pcf::serve_with(l, config, stopper(&mut stops), move |p| {
                let _ = started.send(p);
            }));
            pcf_state = Some(state.await.unwrap());
        }

        let mut nssf_state = None;
        if let Some(nssf) = nssf {
            let (l, _) = listener().await;
            let mut config = corus_nssf::Config::from_toml(nssf).unwrap();
            config.nrf = Some(nrf.clone());
            let (started, state) = oneshot::channel();
            tokio::spawn(corus_nssf::serve_with(l, config, stopper(&mut stops), move |n| {
                let _ = started.send(n);
            }));
            nssf_state = Some(state.await.unwrap());
        }

        let mut chf_state = None;
        if let Some(chf) = chf {
            let (l, _) = listener().await;
            let mut config = corus_chf::Config::from_toml(chf).unwrap();
            config.nrf = Some(nrf.clone());
            let (started, state) = oneshot::channel();
            tokio::spawn(corus_chf::serve_with(l, config, stopper(&mut stops), move |c| {
                let _ = started.send(c);
            }));
            chf_state = Some(state.await.unwrap());
        }

        let mut smsf_state = None;
        if let Some(smsf) = smsf {
            let (l, _) = listener().await;
            let mut config = corus_smsf::Config::from_toml(smsf).unwrap();
            config.nrf = Some(nrf.clone());
            let (started, state) = oneshot::channel();
            tokio::spawn(corus_smsf::serve_with(l, config, stopper(&mut stops), move |s| {
                let _ = started.send(s);
            }));
            smsf_state = Some(state.await.unwrap());
        }

        let mut udsf_state = None;
        if udsf {
            let (l, _) = listener().await;
            let config = corus_udsf::Config {
                nrf: Some(nrf.clone()),
                ..Default::default()
            };
            let (started, state) = oneshot::channel();
            tokio::spawn(corus_udsf::serve_with(l, config, stopper(&mut stops), move |u| {
                let _ = started.send(u);
            }));
            udsf_state = Some(state.await.unwrap());
        }

        // Wait until the UDR, UDM and AUSF (and PCF, NSSF, CHF, SMSF, UDSF)
        // are discoverable.
        let client = NrfClient::new(corus_sbi::client::SbiClient::new().unwrap(), &nrf_root);
        let mut wanted = vec![
            ("UDR", "UDM", "nudr-dr"),
            ("UDM", "AUSF", "nudm-ueau"),
            ("AUSF", "AMF", "nausf-auth"),
        ];
        if pcf.is_some() {
            wanted.push(("PCF", "AMF", "npcf-am-policy-control"));
        }
        if nssf.is_some() {
            wanted.push(("NSSF", "AMF", "nnssf-nsselection"));
        }
        if chf.is_some() {
            wanted.push(("CHF", "SMF", "nchf-convergedcharging"));
        }
        if smsf.is_some() {
            wanted.push(("SMSF", "AMF", "nsmsf-sms"));
        }
        if udsf {
            wanted.push(("UDSF", "AMF", "nudsf-dr"));
        }
        for (target, requester, service) in wanted {
            for _ in 0..100 {
                if client
                    .discover_api_root(target, requester, service)
                    .await
                    .unwrap()
                    .is_some()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        // The AMF's own NF Instance ID, which a restarted AMF keeps.
        let mut config = Config {
            nrf: Some(NrfConfig {
                nf_instance_id: Some(uuid::Uuid::new_v4()),
                ..nrf
            }),
            ..Default::default()
        };
        config.guami.nid = nid.map(str::to_string);
        config.timers.t3560 = t3560;
        config.timers.t3550 = t3560;
        config.slices.push(corus_amf::config::SliceConfig {
            sst: 1,
            sd: Some("000001".into()),
        });
        if let Some(tweak) = tweak_amf {
            tweak(&mut config);
        }
        let amf_nrf = NrfConfig {
            nf_instance_id: None,
            ..config.nrf.clone().unwrap()
        };
        let amf_nrf_shared = amf_nrf.clone();
        let amf = Amf::new(config).unwrap();
        let mut amf_stops = Vec::new();
        let (associations, rx) = mpsc::channel(4);
        tokio::spawn(corus_amf::serve(amf.clone(), rx, stopper(&mut amf_stops)));
        let (l, _) = listener().await;
        tokio::spawn(corus_amf::serve_sbi(amf.clone(), l, stopper(&mut amf_stops)));

        let (mut smf, mut upf, mut smf_config, mut smf_api) = (None, None, None, None);
        if with_smf {
            let fake = FakeUpf::start().await;
            let mut config = corus_smf::Config {
                nrf: Some(amf_nrf),
                n4: corus_smf::config::N4Config {
                    bind: "127.0.0.1:0".parse().unwrap(),
                    address: None,
                    heartbeat_interval: 1,
                    // Tests run side by side: any port.
                    gtpu_port: 0,
                },
                upfs: vec![corus_smf::config::UpfConfig {
                    n4: fake.addr,
                    ..Default::default()
                }],
                // IPv4 and IPv6 (ADR 0007).
                dnns: vec![corus_smf::config::DnnConfig {
                    ipv6_pool: Some("fd00:45::/48".into()),
                    dns6: vec!["fd00::53".parse().unwrap()],
                    ..Default::default()
                }],
                ..Default::default()
            };
            if let Some(tweak) = tweak_smf {
                tweak(&mut config);
            }
            smf_config = Some(config.clone());
            let (l, api) = listener().await;
            smf_api = Some(api);
            let (s, serving) = corus_smf::start(l, config).await.unwrap();
            for u in &s.upfs {
                assert!(u.n4.wait_associated(Duration::from_secs(5)).await, "PFCP association");
            }
            tokio::spawn(serving.serve(s.clone(), stopper(&mut stops)));
            for (target, service) in [("SMF", "nsmf-pdusession"), ("AMF", "namf-comm")] {
                for _ in 0..100 {
                    if client
                        .discover_api_root(target, "AMF", service)
                        .await
                        .unwrap()
                        .is_some()
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
            smf = Some(s);
            upf = Some(fake);
        }
        Core {
            amf,
            associations,
            smf,
            upf,
            smf_config,
            smf_api,
            pcf: pcf_state,
            store,
            nssf: nssf_state,
            chf: chf_state,
            smsf: smsf_state,
            udsf: udsf_state,
            nrf: amf_nrf_shared,
            amf_stops,
            _stops: stops,
        }
    }

    pub async fn connect(&self) -> Gnb {
        self.connect_gnb("test-gnb", GNB_ID).await
    }

    /// Another AMF beside this one, with its configuration changed by
    /// `tweak` (as of another AMF Set) and its own NF Instance ID, once the
    /// NRF has it.
    pub async fn another_amf(&mut self, tweak: impl FnOnce(&mut Config)) -> OtherAmf {
        let mut config = self.amf.config.clone();
        if let Some(nrf) = config.nrf.as_mut() {
            nrf.nf_instance_id = Some(uuid::Uuid::new_v4());
        }
        tweak(&mut config);
        let amf = Amf::new(config).unwrap();
        let (associations, rx) = mpsc::channel(4);
        tokio::spawn(corus_amf::serve(amf.clone(), rx, stopper(&mut self.amf_stops)));
        let (l, _) = listener().await;
        tokio::spawn(corus_amf::serve_sbi(amf.clone(), l, stopper(&mut self.amf_stops)));
        let nrf = amf.config.nrf.clone().unwrap();
        let client = NrfClient::new(corus_sbi::client::SbiClient::new().unwrap(), &nrf.api_root);
        let id = amf.nf_instance_id.to_string();
        for _ in 0..100 {
            if client
                .instance_api_root(&id, "namf-comm")
                .await
                .ok()
                .flatten()
                .is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        OtherAmf { amf, associations }
    }

    /// A gNB with its own peer name and gNB ID, as for handover.
    pub async fn connect_gnb(&self, peer: &str, gnb_id: u32) -> Gnb {
        let (to_amf, rx) = mpsc::channel(32);
        let (tx, from_amf) = mpsc::channel(32);
        self.associations
            .send(Association {
                peer: peer.into(),
                rx,
                tx,
            })
            .await
            .unwrap();
        Gnb {
            to_amf,
            from_amf,
            last_rfsp: None,
            last_restrictions: None,
            location_reporting: None,
            overload: None,
            gnb_id,
            nid: None,
        }
    }
}

/// Another AMF ([`Core::another_amf`]).
pub struct OtherAmf {
    pub amf: Arc<Amf>,
    pub associations: mpsc::Sender<Association>,
}

impl OtherAmf {
    /// A gNB's TNL association with this AMF.
    pub async fn connect_gnb(&self, peer: &str, gnb_id: u32) -> Gnb {
        let (to_amf, rx) = mpsc::channel(32);
        let (tx, from_amf) = mpsc::channel(32);
        self.associations
            .send(Association {
                peer: peer.into(),
                rx,
                tx,
            })
            .await
            .unwrap();
        Gnb {
            to_amf,
            from_amf,
            last_rfsp: None,
            last_restrictions: None,
            location_reporting: None,
            overload: None,
            gnb_id,
            nid: None,
        }
    }
}

// ---- A simulated UPF ----------------------------------------------------

/// Answers PFCP as a UPF would, choosing N3 F-TEIDs, and keeps every
/// request it received.
pub struct FakeUpf {
    pub addr: std::net::SocketAddr,
    pub requests: Arc<std::sync::Mutex<Vec<corus_pfcp::Message>>>,
    /// Its answers, in order.
    answers: Arc<std::sync::Mutex<Vec<corus_pfcp::Message>>>,
    socket: Arc<tokio::net::UdpSocket>,
    /// The SMF's address and SEID of the last session established.
    last_session: Arc<std::sync::Mutex<Option<(std::net::SocketAddr, u64)>>>,
    /// The sequence number of the next request to the SMF: each new one
    /// differs, or the SMF takes it for a retransmission.
    next_sequence: std::sync::atomic::AtomicU32,
    /// Its Recovery Time Stamp: a new one is a restart.
    recovery: Arc<std::sync::atomic::AtomicU32>,
}

/// The N3 address the simulated UPF gives.
pub const UPF_N3: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 0, 0, 2);
/// The TEID the fake UPF gives a session's PDR from the SMF (IPv6 Router
/// Advertisements), on its N4 address.
pub const UPF_CP_TEID: u32 = 0xc0;

impl FakeUpf {
    pub async fn start() -> Self {
        use corus_pfcp::ies::{self, FSeid, FTeid, NodeId, cause};
        use corus_pfcp::types::{ie as t, message as m};
        use corus_pfcp::{Ie, Message};
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = requests.clone();
        let answers = Arc::new(std::sync::Mutex::new(Vec::new()));
        let answered = answers.clone();
        let last_session = Arc::new(std::sync::Mutex::new(None));
        let last = last_session.clone();
        let server = socket.clone();
        let recovery = Arc::new(std::sync::atomic::AtomicU32::new(1));
        let stamp = recovery.clone();
        tokio::spawn(async move {
            let socket = server;
            let mut buf = vec![0u8; 65535];
            let mut next_teid = 0x100u32;
            let node = NodeId::Ipv4(std::net::Ipv4Addr::LOCALHOST).to_ie();
            loop {
                let (n, from) = socket.recv_from(&mut buf).await.unwrap();
                let (request, _) = Message::decode(&buf[..n]).unwrap();
                let seq = request.header.sequence_number;
                let accepted = ies::cause(cause::REQUEST_ACCEPTED);
                let recovery = ies::recovery_time_stamp(stamp.load(std::sync::atomic::Ordering::Relaxed));
                let response = match request.message_type() {
                    m::ASSOCIATION_SETUP_REQUEST => Message::new(
                        m::ASSOCIATION_SETUP_RESPONSE,
                        None,
                        seq,
                        vec![
                            node.clone(),
                            accepted,
                            recovery,
                            Ie::new(t::UP_FUNCTION_FEATURES, vec![0x10, 0x00]), // FTUP
                        ],
                    ),
                    m::HEARTBEAT_REQUEST => Message::new(m::HEARTBEAT_RESPONSE, None, seq, vec![recovery]),
                    m::SESSION_ESTABLISHMENT_REQUEST => {
                        let smf_seid = FSeid::from_ie(request.ie(t::F_SEID).unwrap()).unwrap().seid;
                        *last.lock().unwrap() = Some((from, smf_seid));
                        next_teid += 1;
                        let created = Ie::grouped(
                            t::CREATED_PDR,
                            vec![
                                ies::pdr_id(1),
                                FTeid::Assigned {
                                    teid: next_teid,
                                    ipv4: Some(UPF_N3),
                                    ipv6: None,
                                }
                                .to_ie(),
                            ],
                        );
                        let upf_seid = FSeid {
                            seid: 0x5000 + u64::from(next_teid),
                            ipv4: Some(std::net::Ipv4Addr::LOCALHOST),
                            ipv6: None,
                        };
                        let mut ies = vec![node.clone(), accepted, upf_seid.to_ie(), created];
                        // Other PDRs with an F-TEID of their own to choose
                        // (an intermediate UPF's N9 one); those sharing PDR
                        // 1's CHOOSE ID get its.
                        let choose_id = |pdr: &Ie| {
                            pdr.child(t::PDI)
                                .and_then(|p| p.child(t::F_TEID))
                                .and_then(|f| FTeid::from_ie(f).ok())
                                .and_then(|f| match f {
                                    FTeid::Choose { choose_id, .. } => Some(choose_id),
                                    _ => None,
                                })
                        };
                        let first = request
                            .all(t::CREATE_PDR)
                            .find(|p| p.child(t::PDR_ID) == Some(&ies::pdr_id(1)))
                            .and_then(choose_id);
                        for pdr in request.all(t::CREATE_PDR) {
                            let id = pdr.child(t::PDR_ID);
                            if [Some(&ies::pdr_id(1)), Some(&ies::pdr_id(4))].contains(&id) {
                                continue;
                            }
                            if let (Some(choose), Some(id)) = (choose_id(pdr), id)
                                && (choose.is_none() || Some(choose) != first)
                            {
                                next_teid += 1;
                                ies.push(Ie::grouped(
                                    t::CREATED_PDR,
                                    vec![
                                        id.clone(),
                                        FTeid::Assigned {
                                            teid: next_teid,
                                            ipv4: Some(UPF_N3),
                                            ipv6: None,
                                        }
                                        .to_ie(),
                                    ],
                                ));
                            }
                        }
                        // The PDR from the SMF, for IPv6 sessions.
                        if request
                            .all(t::CREATE_PDR)
                            .any(|p| p.child(t::PDR_ID) == Some(&ies::pdr_id(4)))
                        {
                            ies.push(Ie::grouped(
                                t::CREATED_PDR,
                                vec![
                                    ies::pdr_id(4),
                                    FTeid::Assigned {
                                        teid: UPF_CP_TEID,
                                        ipv4: Some(std::net::Ipv4Addr::LOCALHOST),
                                        ipv6: None,
                                    }
                                    .to_ie(),
                                ],
                            ));
                        }
                        Message::new(m::SESSION_ESTABLISHMENT_RESPONSE, Some(smf_seid), seq, ies)
                    }
                    m::SESSION_MODIFICATION_REQUEST => {
                        // An F-TEID for each PDR created with CHOOSE.
                        let mut ies = vec![accepted];
                        for pdr in request.all(t::CREATE_PDR) {
                            let choose = pdr
                                .child(t::PDI)
                                .and_then(|p| p.child(t::F_TEID))
                                .and_then(|f| FTeid::from_ie(f).ok())
                                .is_some_and(|f| matches!(f, FTeid::Choose { .. }));
                            if let (true, Some(id)) = (choose, pdr.child(t::PDR_ID)) {
                                next_teid += 1;
                                ies.push(Ie::grouped(
                                    t::CREATED_PDR,
                                    vec![
                                        id.clone(),
                                        FTeid::Assigned {
                                            teid: next_teid,
                                            ipv4: Some(UPF_N3),
                                            ipv6: None,
                                        }
                                        .to_ie(),
                                    ],
                                ));
                            }
                        }
                        // Query URR: 300 octets up and 700 down since the
                        // last report.
                        for q in request.all(t::QUERY_URR) {
                            if let Some(id) = q.child(t::URR_ID) {
                                ies.push(Ie::grouped(
                                    t::USAGE_REPORT,
                                    vec![
                                        id.clone(),
                                        corus_pfcp::ies::ur_seqn(0),
                                        corus_pfcp::ies::usage_report_trigger(corus_pfcp::ies::report_trigger::IMMER),
                                        corus_pfcp::ies::VolumeMeasurement {
                                            uplink_octets: 300,
                                            downlink_octets: 700,
                                            uplink_packets: 1,
                                            downlink_packets: 1,
                                        }
                                        .to_ie(),
                                    ],
                                ));
                            }
                        }
                        Message::new(m::SESSION_MODIFICATION_RESPONSE, Some(0), seq, ies)
                    }
                    m::SESSION_DELETION_REQUEST => {
                        Message::new(m::SESSION_DELETION_RESPONSE, Some(0), seq, vec![accepted])
                    }
                    // The SMF's answer to a report: kept, not answered.
                    m::SESSION_REPORT_RESPONSE => {
                        log.lock().unwrap().push(request);
                        continue;
                    }
                    _ => continue,
                };
                log.lock().unwrap().push(request);
                answered.lock().unwrap().push(response.clone());
                socket.send_to(&response.encode().unwrap(), from).await.unwrap();
            }
        });
        FakeUpf {
            addr,
            requests,
            answers,
            socket,
            last_session,
            next_sequence: std::sync::atomic::AtomicU32::new(0x70),
            recovery,
        }
    }

    /// PFCP Session Report Request with a downlink data report for the last
    /// session established, as the UPF sends for a UE in CM-IDLE.
    pub async fn report_downlink_data(&self) {
        use corus_pfcp::types::{ie as t, message as m};
        use corus_pfcp::{Ie, Message, ies};
        let (smf, seid) = self.last_session.lock().unwrap().expect("a session");
        let request = Message::new(
            m::SESSION_REPORT_REQUEST,
            Some(seid),
            self.next_sequence.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            vec![
                Ie::new(t::REPORT_TYPE, vec![0x01]),
                Ie::grouped(t::DOWNLINK_DATA_REPORT, vec![ies::pdr_id(2)]),
            ],
        );
        self.socket.send_to(&request.encode().unwrap(), smf).await.unwrap();
    }

    /// A GTP-U Error Indication from the gNB with this tunnel, reported for
    /// the last session (Report Type ERIR).
    pub async fn report_error_indication(&self, gnb: std::net::Ipv4Addr, teid: u32) {
        use corus_pfcp::types::{ie as t, message as m};
        use corus_pfcp::{Ie, Message, ies};
        let (smf, seid) = self.last_session.lock().unwrap().expect("a session");
        let f_teid = ies::FTeid::Assigned {
            teid,
            ipv4: Some(gnb),
            ipv6: None,
        };
        let request = Message::new(
            m::SESSION_REPORT_REQUEST,
            Some(seid),
            self.next_sequence.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            vec![
                Ie::new(t::REPORT_TYPE, vec![0x04]),
                Ie::grouped(t::ERROR_INDICATION_REPORT, vec![f_teid.to_ie()]),
            ],
        );
        self.socket.send_to(&request.encode().unwrap(), smf).await.unwrap();
    }

    /// A QoS Monitoring Report of SRR 1 for QoS flow `qfi` of the last
    /// session (Report Type SESR).
    pub async fn report_qos_monitoring(&self, qfi: u8, measurement: corus_pfcp::ies::QosMeasurement) {
        use corus_pfcp::types::{ie as t, message as m};
        use corus_pfcp::{Ie, Message, ies};
        let (smf, seid) = self.last_session.lock().unwrap().expect("a session");
        let report = Ie::grouped(
            t::SESSION_REPORT,
            vec![
                ies::srr_id(1),
                Ie::grouped(t::QOS_MONITORING_REPORT, vec![ies::qfi(qfi), measurement.to_ie()]),
            ],
        );
        let request = Message::new(
            m::SESSION_REPORT_REQUEST,
            Some(seid),
            self.next_sequence.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            vec![Ie::new(t::REPORT_TYPE, vec![0x20]), report],
        );
        self.socket.send_to(&request.encode().unwrap(), smf).await.unwrap();
    }

    /// Report the last session's usage to the SMF (Usage Reports, URRs 1
    /// and 2),
    /// as for a volume quota used up (VOLQU) or periodically.
    pub async fn report_usage(&self, uplink: u64, downlink: u64, quota_used_up: bool) {
        let trigger = if quota_used_up {
            corus_pfcp::ies::report_trigger::VOLQU
        } else {
            corus_pfcp::ies::report_trigger::PERIO
        };
        self.report_usage_for(uplink, downlink, trigger).await;
    }

    /// Report the last session's usage with `trigger` (as VOLTH): all of
    /// it the default rating group's, so URR 1 (the total) and URR 2 (ADR
    /// 0017) report the same.
    pub async fn report_usage_for(&self, uplink: u64, downlink: u64, trigger: u32) {
        self.report_urrs(&[(1, uplink, downlink), (2, uplink, downlink)], trigger)
            .await;
    }

    /// Report the last session's usage per URR: `(URR ID, uplink octets,
    /// downlink octets)`, with `trigger`.
    pub async fn report_urrs(&self, urrs: &[(u32, u64, u64)], trigger: u32) {
        let urrs: Vec<_> = urrs.iter().map(|&(id, ul, dl)| (id, ul, dl, None, trigger)).collect();
        self.report_measured(&urrs).await;
    }

    /// Report the last session's usage per URR, each with its own
    /// trigger and, if given, its duration: `(URR ID, uplink octets,
    /// downlink octets, seconds, trigger)`.
    pub async fn report_measured(&self, urrs: &[(u32, u64, u64, Option<u64>, u32)]) {
        use corus_pfcp::types::{ie as t, message as m};
        use corus_pfcp::{Ie, Message, ies};
        let (smf, seid) = self.last_session.lock().unwrap().expect("a session");
        let reports = urrs.iter().map(|&(id, uplink, downlink, seconds, trigger)| {
            let mut ies = vec![
                ies::urr_id(id),
                ies::ur_seqn(0),
                ies::usage_report_trigger(trigger),
                ies::VolumeMeasurement {
                    uplink_octets: uplink,
                    downlink_octets: downlink,
                    uplink_packets: 1,
                    downlink_packets: 1,
                }
                .to_ie(),
            ];
            ies.extend(seconds.map(|s| ies::uint(t::DURATION_MEASUREMENT, s, 4)));
            Ie::grouped(t::USAGE_REPORT_80, ies)
        });
        let request = Message::new(
            m::SESSION_REPORT_REQUEST,
            Some(seid),
            self.next_sequence.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::iter::once(Ie::new(t::REPORT_TYPE, vec![0x02]))
                .chain(reports)
                .collect(),
        );
        self.socket.send_to(&request.encode().unwrap(), smf).await.unwrap();
    }

    /// Restart: a new Recovery Time Stamp, which its Heartbeat Responses
    /// carry; with `associate`, it also sets up the association with the
    /// SMF of the last session, as a restarted UPF does.
    pub async fn restart(&self, associate: bool) {
        use corus_pfcp::ies::{self, NodeId};
        use corus_pfcp::types::message as m;
        let stamp = self.recovery.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        if associate {
            let (smf, _) = self.last_session.lock().unwrap().expect("a session");
            let request = corus_pfcp::Message::new(
                m::ASSOCIATION_SETUP_REQUEST,
                None,
                self.next_sequence.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                vec![
                    NodeId::Ipv4(std::net::Ipv4Addr::LOCALHOST).to_ie(),
                    ies::recovery_time_stamp(stamp),
                ],
            );
            self.socket.send_to(&request.encode().unwrap(), smf).await.unwrap();
        }
    }

    /// Its answers of a message type so far.
    pub fn responses(&self, message_type: u8) -> Vec<corus_pfcp::Message> {
        self.answers
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.message_type() == message_type)
            .cloned()
            .collect()
    }

    /// The requests of a message type received so far.
    pub fn received(&self, message_type: u8) -> Vec<corus_pfcp::Message> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.message_type() == message_type)
            .cloned()
            .collect()
    }
}

// ---- The gNB ------------------------------------------------------------

#[macro_export]
macro_rules! ies {
    ($container:ident, $entry:ident, $value:ident; $(($id:expr, $crit:ident, $variant:ident($v:expr))),* $(,)?) => {
        $container(vec![$($entry {
            id: ProtocolIE_ID($id),
            criticality: Criticality(Criticality::$crit),
            value: $value::$variant($v),
        }),*])
    };
}

pub fn plmn() -> PLMNIdentity {
    PLMNIdentity(PlmnId::new("001", "01").encode().unwrap().to_vec())
}

pub fn uli() -> UserLocationInformation {
    uli_at(1)
}

/// A location in tracking area `tac`, NR cell `cell`.
pub fn uli_in_cell(tac: u32, cell: u64) -> UserLocationInformation {
    let mut uli = uli_at(tac);
    if let UserLocationInformation::UserLocationInformationNR(nr) = &mut uli {
        let bits = &mut nr.nr_cgi.nr_cell_identity.0;
        for i in 0..36 {
            bits.set(i, (cell >> (35 - i)) & 1 == 1);
        }
    }
    uli
}

/// A NID as NGAP has it.
pub fn nid(nid: &str) -> NID {
    let value = u64::from_str_radix(nid, 16).unwrap();
    NID((0..44).rev().map(|i| (value >> i) & 1 == 1).collect())
}

/// A location in tracking area `tac`.
pub fn uli_at(tac: u32) -> UserLocationInformation {
    UserLocationInformation::UserLocationInformationNR(UserLocationInformationNR {
        nr_cgi: NR_CGI {
            plmn_identity: plmn(),
            nr_cell_identity: NRCellIdentity(bitvec![u8, Msb0; 0; 36]),
            ie_extensions: None,
        },
        tai: TAI {
            plmn_identity: plmn(),
            tac: TAC(tac.to_be_bytes()[1..].to_vec()),
            ie_extensions: None,
        },
        time_stamp: None,
        ie_extensions: None,
    })
}

pub fn initiating(code: u8, value: InitiatingMessageValue) -> NGAP_PDU {
    NGAP_PDU::InitiatingMessage(InitiatingMessage {
        procedure_code: ProcedureCode(code),
        criticality: Criticality(Criticality::IGNORE),
        value,
    })
}

/// UE RADIO CAPABILITY INFO INDICATION with capability 01 02 03 and an NR
/// capability for paging of 04 05.
pub fn radio_capability_info_indication(amf_ue_ngap_id: u64, ran_ue_ngap_id: u32) -> NGAP_PDU {
    use UERadioCapabilityInfoIndicationProtocolIEs_EntryValue as V;
    let ies = ies!(UERadioCapabilityInfoIndicationProtocolIEs, UERadioCapabilityInfoIndicationProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
        (ID_UE_RADIO_CAPABILITY, IGNORE, Id_UERadioCapability(UERadioCapability(vec![1, 2, 3]))),
        (ID_UE_RADIO_CAPABILITY_FOR_PAGING, IGNORE, Id_UERadioCapabilityForPaging(UERadioCapabilityForPaging {
            ue_radio_capability_for_paging_of_nr: Some(UERadioCapabilityForPagingOfNR(vec![4, 5])),
            ue_radio_capability_for_paging_of_eutra: None,
            ie_extensions: None,
        })),
    );
    initiating(
        ID_UE_RADIO_CAPABILITY_INFO_INDICATION,
        InitiatingMessageValue::Id_UERadioCapabilityInfoIndication(UERadioCapabilityInfoIndication {
            protocol_i_es: ies,
        }),
    )
}

pub struct Gnb {
    pub to_amf: mpsc::Sender<Vec<u8>>,
    pub from_amf: mpsc::Receiver<N2Out>,
    /// The Index to RFSP of the last INITIAL CONTEXT SETUP REQUEST.
    pub last_rfsp: Option<u16>,
    /// The Mobility Restriction List of the last INITIAL CONTEXT SETUP
    /// REQUEST or DOWNLINK NAS TRANSPORT.
    pub last_restrictions: Option<MobilityRestrictionList>,
    /// The event type of the last LOCATION REPORTING CONTROL (TS 38.413
    /// §9.3.1.65): 1 to report changes of serving cell, 3 to stop.
    pub location_reporting: Option<u8>,
    /// The overload action of the last OVERLOAD START (TS 38.413 §8.7.6),
    /// until an OVERLOAD STOP.
    pub overload: Option<u8>,
    /// The 22-bit gNB ID it sets up with.
    pub gnb_id: u32,
    /// The NID of the SNPN it serves, if that is no PLMN.
    pub nid: Option<&'static str>,
}

/// The gNB ID of [`Core::connect`]'s gNB.
pub const GNB_ID: u32 = 0x3f_ffff;

/// A gNB's Global RAN Node ID in PLMN 001/01.
pub fn global_gnb_id(gnb_id: u32) -> GlobalRANNodeID {
    let mut bits = BitVec::<u8, Msb0>::with_capacity(22);
    for i in (0..22).rev() {
        bits.push((gnb_id >> i) & 1 == 1);
    }
    GlobalRANNodeID::GlobalGNB_ID(GlobalGNB_ID {
        plmn_identity: plmn(),
        gnb_id: GNB_ID::GNB_ID(GNB_ID_gNB_ID(bits)),
        ie_extensions: None,
    })
}

/// A DOWNLINK NAS TRANSPORT or an INITIAL CONTEXT SETUP REQUEST, as the UE sees it.
#[derive(Debug)]
pub struct Downlink {
    pub amf_ue_ngap_id: u64,
    pub nas: Vec<u8>,
    pub kgnb: Option<Vec<u8>>,
}

impl Gnb {
    pub async fn send(&self, pdu: NGAP_PDU) {
        self.to_amf.send(corus_ngap::encode(&pdu).unwrap()).await.unwrap();
    }

    /// The next NGAP message from the AMF. LOCATION REPORTING CONTROL is
    /// taken as a gNB does, in passing: its event type is kept in
    /// `location_reporting`.
    pub async fn recv(&mut self) -> NGAP_PDU {
        loop {
            let out = tokio::time::timeout(Duration::from_secs(5), self.from_amf.recv())
                .await
                .expect("the AMF answers")
                .expect("association open");
            let pdu = corus_ngap::decode(&out.pdu).unwrap();
            if !self.noted(&pdu) {
                return pdu;
            }
        }
    }

    /// Note what the gNB keeps as state rather than answers: LOCATION
    /// REPORTING CONTROL, OVERLOAD START and STOP. Whether `pdu` was one.
    fn noted(&mut self, pdu: &NGAP_PDU) -> bool {
        let NGAP_PDU::InitiatingMessage(InitiatingMessage { value, .. }) = pdu else {
            return false;
        };
        match value {
            InitiatingMessageValue::Id_LocationReportingControl(m) => {
                use LocationReportingControlProtocolIEs_EntryValue as V;
                self.location_reporting =
                    find_ie!(m.protocol_i_es, V::Id_LocationReportingRequestType).map(|r| r.event_type.0);
            }
            InitiatingMessageValue::Id_OverloadStart(m) => {
                use OverloadStartProtocolIEs_EntryValue as V;
                self.overload = match find_ie!(m.protocol_i_es, V::Id_AMFOverloadResponse) {
                    Some(OverloadResponse::OverloadAction(a)) => Some(a.0),
                    _ => Some(u8::MAX),
                };
            }
            InitiatingMessageValue::Id_OverloadStop(_) => self.overload = None,
            _ => return false,
        }
        true
    }

    /// Wait until the AMF has told the gNB it is overloaded (`true`) or no
    /// longer (`false`); nothing else may come meanwhile.
    pub async fn until_overload(&mut self, overloaded: bool) {
        while self.overload.is_some() != overloaded {
            let out = tokio::time::timeout(Duration::from_secs(5), self.from_amf.recv())
                .await
                .expect("the AMF tells")
                .expect("association open");
            let pdu = corus_ngap::decode(&out.pdu).unwrap();
            assert!(self.noted(&pdu), "unexpected {pdu:?}");
        }
    }

    pub async fn ng_setup(&mut self, mcc: &str, mnc: &str) -> NGAP_PDU {
        use NGSetupRequestProtocolIEs_EntryValue as V;
        let p = PLMNIdentity(PlmnId::new(mcc, mnc).encode().unwrap().to_vec());
        let tas = SupportedTAList(vec![SupportedTAItem {
            tac: TAC(vec![0, 0, 1]),
            broadcast_plmn_list: BroadcastPLMNList(vec![BroadcastPLMNItem {
                plmn_identity: p.clone(),
                tai_slice_support_list: SliceSupportList(vec![SliceSupportItem {
                    s_nssai: S_NSSAI {
                        sst: SST(vec![1]),
                        sd: None,
                        ie_extensions: None,
                    },
                    ie_extensions: None,
                }]),
                ie_extensions: self.nid.map(|n| {
                    use BroadcastPLMNItemIE_Extensions_EntryExtensionValue as X;
                    BroadcastPLMNItemIE_Extensions(vec![BroadcastPLMNItemIE_Extensions_Entry {
                        id: ProtocolExtensionID(ID_NPN_SUPPORT),
                        criticality: Criticality(Criticality::REJECT),
                        extension_value: X::Id_NPN_Support(NPN_Support::SNPN(nid(n))),
                    }])
                }),
            }]),
            ie_extensions: None,
        }]);
        let GlobalRANNodeID::GlobalGNB_ID(mut id) = global_gnb_id(self.gnb_id) else {
            unreachable!()
        };
        id.plmn_identity = p;
        let id = GlobalRANNodeID::GlobalGNB_ID(id);
        let ies = ies!(NGSetupRequestProtocolIEs, NGSetupRequestProtocolIEs_Entry, V;
            (ID_GLOBAL_RAN_NODE_ID, REJECT, Id_GlobalRANNodeID(id)),
            (ID_RAN_NODE_NAME, IGNORE, Id_RANNodeName(RANNodeName("test-gnb".into()))),
            (ID_SUPPORTED_TA_LIST, REJECT, Id_SupportedTAList(tas)),
            (ID_DEFAULT_PAGING_DRX, IGNORE, Id_DefaultPagingDRX(PagingDRX(PagingDRX::V128))),
        );
        self.send(initiating(
            ID_NG_SETUP,
            InitiatingMessageValue::Id_NGSetup(NGSetupRequest { protocol_i_es: ies }),
        ))
        .await;
        self.recv().await
    }

    pub async fn initial_ue_message(&self, ran_ue_ngap_id: u32, nas: Vec<u8>) {
        use InitialUEMessageProtocolIEs_EntryValue as V;
        let mut ies = ies!(InitialUEMessageProtocolIEs, InitialUEMessageProtocolIEs_Entry, V;
            (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
            (ID_NAS_PDU, REJECT, Id_NAS_PDU(NAS_PDU(nas))),
            (ID_USER_LOCATION_INFORMATION, REJECT, Id_UserLocationInformation(uli())),
            (ID_RRC_ESTABLISHMENT_CAUSE, IGNORE, Id_RRCEstablishmentCause(RRCEstablishmentCause(RRCEstablishmentCause::MO_SIGNALLING))),
        );
        if let Some(n) = self.nid {
            ies.0.push(InitialUEMessageProtocolIEs_Entry {
                id: ProtocolIE_ID(ID_SELECTED_NID),
                criticality: Criticality(Criticality::IGNORE),
                value: V::Id_SelectedNID(nid(n)),
            });
        }
        self.send(initiating(
            ID_INITIAL_UE_MESSAGE,
            InitiatingMessageValue::Id_InitialUEMessage(InitialUEMessage { protocol_i_es: ies }),
        ))
        .await;
    }

    pub async fn uplink_nas(&self, amf_ue_ngap_id: u64, ran_ue_ngap_id: u32, nas: Vec<u8>) {
        use UplinkNASTransportProtocolIEs_EntryValue as V;
        let ies = ies!(UplinkNASTransportProtocolIEs, UplinkNASTransportProtocolIEs_Entry, V;
            (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
            (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
            (ID_NAS_PDU, REJECT, Id_NAS_PDU(NAS_PDU(nas))),
            (ID_USER_LOCATION_INFORMATION, IGNORE, Id_UserLocationInformation(uli())),
        );
        self.send(initiating(
            ID_UPLINK_NAS_TRANSPORT,
            InitiatingMessageValue::Id_UplinkNASTransport(UplinkNASTransport { protocol_i_es: ies }),
        ))
        .await;
    }

    pub async fn initial_context_setup_response(&self, amf_ue_ngap_id: u64, ran_ue_ngap_id: u32) {
        use InitialContextSetupResponseProtocolIEs_EntryValue as V;
        let ies = ies!(InitialContextSetupResponseProtocolIEs, InitialContextSetupResponseProtocolIEs_Entry, V;
            (ID_AMF_UE_NGAP_ID, IGNORE, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
            (ID_RAN_UE_NGAP_ID, IGNORE, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
        );
        self.send(NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
            procedure_code: ProcedureCode(ID_INITIAL_CONTEXT_SETUP),
            criticality: Criticality(Criticality::REJECT),
            value: SuccessfulOutcomeValue::Id_InitialContextSetup(InitialContextSetupResponse { protocol_i_es: ies }),
        }))
        .await;
    }

    /// UE CONTEXT RELEASE REQUEST, as for user inactivity.
    /// LOCATION REPORT (TS 38.413 §8.12.2): the UE in tracking area `tac`,
    /// NR cell `cell`.
    pub async fn location_report(&self, amf_ue_ngap_id: u64, ran_ue_ngap_id: u32, tac: u32, cell: u64) {
        use LocationReportProtocolIEs_EntryValue as V;
        let request = LocationReportingRequestType {
            event_type: EventType(EventType::CHANGE_OF_SERVE_CELL),
            report_area: ReportArea(ReportArea::CELL),
            area_of_interest_list: None,
            location_reporting_reference_id_to_be_cancelled: None,
            ie_extensions: None,
        };
        let ies = ies!(LocationReportProtocolIEs, LocationReportProtocolIEs_Entry, V;
            (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
            (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
            (ID_USER_LOCATION_INFORMATION, IGNORE, Id_UserLocationInformation(uli_in_cell(tac, cell))),
            (ID_LOCATION_REPORTING_REQUEST_TYPE, IGNORE, Id_LocationReportingRequestType(request)),
        );
        self.send(initiating(
            ID_LOCATION_REPORT,
            InitiatingMessageValue::Id_LocationReport(LocationReport { protocol_i_es: ies }),
        ))
        .await;
    }

    /// SECONDARY RAT DATA USAGE REPORT (TS 38.413 §8.17.1): `transfer`
    /// for session `psi`.
    pub async fn secondary_rat_data_usage_report(
        &self,
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
        psi: u8,
        transfer: Vec<u8>,
    ) {
        use SecondaryRATDataUsageReportProtocolIEs_EntryValue as V;
        let list = PDUSessionResourceSecondaryRATUsageList(vec![PDUSessionResourceSecondaryRATUsageItem {
            pdu_session_id: PDUSessionID(psi),
            secondary_rat_data_usage_report_transfer:
                PDUSessionResourceSecondaryRATUsageItemSecondaryRATDataUsageReportTransfer(transfer),
            ie_extensions: None,
        }]);
        let ies = ies!(SecondaryRATDataUsageReportProtocolIEs, SecondaryRATDataUsageReportProtocolIEs_Entry, V;
            (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
            (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
            (ID_PDU_SESSION_RESOURCE_SECONDARY_RAT_USAGE_LIST, IGNORE, Id_PDUSessionResourceSecondaryRATUsageList(list)),
        );
        self.send(initiating(
            ID_SECONDARY_RAT_DATA_USAGE_REPORT,
            InitiatingMessageValue::Id_SecondaryRATDataUsageReport(SecondaryRATDataUsageReport { protocol_i_es: ies }),
        ))
        .await;
    }

    pub async fn ue_context_release_request(&self, amf_ue_ngap_id: u64, ran_ue_ngap_id: u32) {
        use UEContextReleaseRequestProtocolIEs_EntryValue as V;
        let ies = ies!(UEContextReleaseRequestProtocolIEs, UEContextReleaseRequestProtocolIEs_Entry, V;
            (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
            (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
            (ID_CAUSE, IGNORE, Id_Cause(Cause::RadioNetwork(CauseRadioNetwork(CauseRadioNetwork::USER_INACTIVITY)))),
        );
        self.send(initiating(
            ID_UE_CONTEXT_RELEASE_REQUEST,
            InitiatingMessageValue::Id_UEContextReleaseRequest(UEContextReleaseRequest { protocol_i_es: ies }),
        ))
        .await;
    }

    pub async fn ue_context_release_complete(&self, amf_ue_ngap_id: u64, ran_ue_ngap_id: u32) {
        use UEContextReleaseCompleteProtocolIEs_EntryValue as V;
        let ies = ies!(UEContextReleaseCompleteProtocolIEs, UEContextReleaseCompleteProtocolIEs_Entry, V;
            (ID_AMF_UE_NGAP_ID, IGNORE, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
            (ID_RAN_UE_NGAP_ID, IGNORE, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
        );
        self.send(NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
            procedure_code: ProcedureCode(ID_UE_CONTEXT_RELEASE),
            criticality: Criticality(Criticality::REJECT),
            value: SuccessfulOutcomeValue::Id_UEContextRelease(UEContextReleaseComplete { protocol_i_es: ies }),
        }))
        .await;
    }

    /// The next DOWNLINK NAS TRANSPORT or INITIAL CONTEXT SETUP REQUEST.
    pub async fn downlink(&mut self) -> Downlink {
        match self.recv().await {
            NGAP_PDU::InitiatingMessage(InitiatingMessage {
                value: InitiatingMessageValue::Id_DownlinkNASTransport(m),
                ..
            }) => {
                use DownlinkNASTransportProtocolIEs_EntryValue as V;
                self.last_restrictions = find_ie!(m.protocol_i_es, V::Id_MobilityRestrictionList).cloned();
                Downlink {
                    amf_ue_ngap_id: find_ie!(m.protocol_i_es, V::Id_AMF_UE_NGAP_ID).unwrap().0,
                    nas: find_ie!(m.protocol_i_es, V::Id_NAS_PDU).unwrap().0.clone(),
                    kgnb: None,
                }
            }
            NGAP_PDU::InitiatingMessage(InitiatingMessage {
                value: InitiatingMessageValue::Id_InitialContextSetup(m),
                ..
            }) => {
                use InitialContextSetupRequestProtocolIEs_EntryValue as V;
                self.last_rfsp = find_ie!(m.protocol_i_es, V::Id_IndexToRFSP).map(|r| r.0);
                self.last_restrictions = find_ie!(m.protocol_i_es, V::Id_MobilityRestrictionList).cloned();
                Downlink {
                    amf_ue_ngap_id: find_ie!(m.protocol_i_es, V::Id_AMF_UE_NGAP_ID).unwrap().0,
                    nas: find_ie!(m.protocol_i_es, V::Id_NAS_PDU).unwrap().0.clone(),
                    kgnb: Some(
                        find_ie!(m.protocol_i_es, V::Id_SecurityKey)
                            .unwrap()
                            .0
                            .clone()
                            .into_vec(),
                    ),
                }
            }
            other => panic!("expected a NAS message, got {other:?}"),
        }
    }

    /// Expect a UE CONTEXT RELEASE COMMAND.
    pub async fn expect_release(&mut self) -> Cause {
        match self.recv().await {
            NGAP_PDU::InitiatingMessage(InitiatingMessage {
                value: InitiatingMessageValue::Id_UEContextRelease(m),
                ..
            }) => {
                use UEContextReleaseCommandProtocolIEs_EntryValue as V;
                find_ie!(m.protocol_i_es, V::Id_Cause).unwrap().clone()
            }
            other => panic!("expected a UE context release command, got {other:?}"),
        }
    }
}

// ---- The UE -------------------------------------------------------------

pub struct Ue {
    pub milenage: Milenage,
    /// The USIM's highest accepted SQN.
    pub sqn_ms: u64,
    pub keys: Option<NasKeys>,
    pub kamf: Option<[u8; 32]>,
    pub ul_count: u32,
    pub dl_count: u32,
    /// Whether it asks for SMS over NAS at registration.
    pub sms: bool,
    /// More IEs for its REGISTRATION REQUEST.
    pub extra: Vec<(u8, Vec<u8>)>,
    /// The EAP packet that came with the last SECURITY MODE COMMAND.
    pub eap_in_smc: Option<Vec<u8>>,
    /// Its 5GS registration type (TS 24.501 §9.11.3.7): initial unless
    /// set.
    pub registration_kind: u8,
    /// The MNC of its home PLMN (MCC 001): 01, the AMF's, unless set.
    pub home_mnc: &'static str,
    /// The NID of the SNPN that serves it, if that is no PLMN.
    pub nid: Option<&'static str>,
    /// Its SUPI's user name and realm, if it is an NAI and no IMSI.
    pub nai: Option<(&'static str, &'static str)>,
    /// Its K_AUSF from the last authentication.
    pub kausf: Option<[u8; 32]>,
}

pub fn h<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}

/// NEA0, NEA2 and NIA2 (bit 8 is algorithm 0).
pub fn ue_security_capability() -> UeSecurityCapability {
    UeSecurityCapability::decode(&[0xa0, 0x20]).unwrap()
}

impl Ue {
    pub fn new(sqn_ms: u64) -> Self {
        Ue {
            milenage: Milenage::new(&h(K), &h(OPC)),
            sqn_ms,
            keys: None,
            kamf: None,
            ul_count: 0,
            dl_count: 0,
            sms: false,
            extra: Vec::new(),
            eap_in_smc: None,
            registration_kind: RegistrationType::INITIAL,
            home_mnc: "01",
            nid: None,
            nai: None,
            kausf: None,
        }
    }

    /// Its SUPI's digits.
    pub fn imsi(&self) -> String {
        format!("001{}{MSIN}", self.home_mnc)
    }

    /// What its keys are derived with (TS 33.501 Annex A.7.0): the IMSI's
    /// digits or the NAI.
    pub fn identity(&self) -> String {
        match self.nai {
            Some((username, realm)) => format!("{username}@{realm}"),
            None => self.imsi(),
        }
    }

    pub fn registration_request(&self) -> GmmMessage {
        let mut msin = Vec::new();
        for pair in MSIN.as_bytes().chunks(2) {
            msin.push(((pair[1] - b'0') << 4) | (pair[0] - b'0'));
        }
        let suci = MobileIdentity::Suci(Suci {
            plmn: PlmnId::new("001", self.home_mnc),
            routing_indicator: "0".into(),
            protection_scheme: 0,
            home_network_public_key_id: 0,
            scheme_output: msin,
        });
        let suci = match self.nai {
            Some((username, realm)) => {
                MobileIdentity::NaiSuci(NaiSuci::parse(&format!("type1.rid0.schid0.userid{username}@{realm}")).unwrap())
            }
            None => suci,
        };
        let mut request = GmmMessage::new(GmmBody::RegistrationRequest {
            registration_type: RegistrationType {
                follow_on_request: true,
                kind: self.registration_kind,
            },
            ngksi: Ngksi::NO_KEY,
            mobile_identity: suci,
        });
        request
            .ies
            .set(iei::UE_SECURITY_CAPABILITY, ue_security_capability().encode())
            .unwrap();
        request
            .ies
            .set(
                iei::REQUESTED_NSSAI,
                Nssai(vec![SNssai::new(1, None), SNssai::new(1, Some([0, 0, 1]))]).encode(),
            )
            .unwrap();
        if self.sms {
            // 5GS update type: SMS over NAS requested.
            request.ies.set(iei::UPDATE_TYPE_5GS, vec![0x01]).unwrap();
        }
        for (iei, value) in &self.extra {
            request.ies.set(*iei, value.clone()).unwrap();
        }
        request
    }

    /// Answer an AUTHENTICATION REQUEST as a USIM would (TS 33.102 §6.3.3).
    pub fn authenticate(&mut self, request: &GmmMessage) -> GmmMessage {
        if let Some(eap) = request.ies.get(iei::EAP_MESSAGE) {
            return self.authenticate_eap(eap);
        }
        let rand: [u8; 16] = request.ies.get(iei::RAND).unwrap().try_into().unwrap();
        let autn: [u8; 16] = request.ies.get(iei::AUTN).unwrap().try_into().unwrap();
        let out = self.milenage.f2345(&rand);
        let sqn_xor_ak: [u8; 6] = autn[0..6].try_into().unwrap();
        let sqn: [u8; 6] = std::array::from_fn(|i| sqn_xor_ak[i] ^ out.ak[i]);
        let (xmac, _) = self.milenage.f1(&rand, &sqn, &autn[6..8].try_into().unwrap());
        assert_eq!(xmac, autn[8..16], "AUTN verifies");

        let sqn = sqn_from_bytes(&sqn);
        if sqn <= self.sqn_ms {
            // Synch failure: AUTS = (SQN_MS ⊕ AK*) ‖ MAC-S.
            let ak_star = self.milenage.f5_star(&rand);
            let sqn_ms = sqn_bytes(self.sqn_ms);
            let (_, mac_s) = self.milenage.f1(&rand, &sqn_ms, &[0, 0]);
            let mut auts: Vec<u8> = (0..6).map(|i| sqn_ms[i] ^ ak_star[i]).collect();
            auts.extend_from_slice(&mac_s);
            let mut failure = GmmMessage::new(GmmBody::AuthenticationFailure { cause: 21 });
            failure.ies.set(iei::AUTS, auts).unwrap();
            return failure;
        }
        self.sqn_ms = sqn;

        let sn = kdf::serving_network_name("001", "01", self.nid);
        let res_star = kdf::res_star(&out.ck, &out.ik, &sn, &rand, &out.res);
        let kausf = kdf::kausf(&out.ck, &out.ik, &sn, &sqn_xor_ak);
        self.kausf = Some(kausf);
        let kseaf = kdf::kseaf(&kausf, &sn);
        self.kamf = Some(kdf::kamf(&kseaf, &self.identity(), &kdf::ABBA_INITIAL));
        let mut response = GmmMessage::new(GmmBody::AuthenticationResponse);
        response.ies.set(iei::RES, res_star.to_vec()).unwrap();
        response
    }

    /// Answer an EAP-AKA' request as a peer would (RFC 9048, TS 33.501
    /// §6.1.3.1): AKA'-Challenge response, or synchronization failure.
    pub fn authenticate_eap(&mut self, eap: &[u8]) -> GmmMessage {
        use corus_crypto::eap_aka_prime as aka;
        let request = aka::Packet::decode(eap).unwrap();
        let challenge = aka::Challenge::read(&request).unwrap();
        let (rand, autn) = (challenge.rand, challenge.autn);
        let out = self.milenage.f2345(&rand);
        let sqn_xor_ak: [u8; 6] = autn[0..6].try_into().unwrap();
        let sqn: [u8; 6] = std::array::from_fn(|i| sqn_xor_ak[i] ^ out.ak[i]);
        let (xmac, _) = self.milenage.f1(&rand, &sqn, &autn[6..8].try_into().unwrap());
        assert_eq!(xmac, autn[8..16], "AUTN verifies");
        let mut response = GmmMessage::new(GmmBody::AuthenticationResponse);
        let sqn = sqn_from_bytes(&sqn);
        if sqn <= self.sqn_ms {
            let ak_star = self.milenage.f5_star(&rand);
            let sqn_ms = sqn_bytes(self.sqn_ms);
            let (_, mac_s) = self.milenage.f1(&rand, &sqn_ms, &[0, 0]);
            let mut auts = [0u8; 14];
            for i in 0..6 {
                auts[i] = sqn_ms[i] ^ ak_star[i];
            }
            auts[6..].copy_from_slice(&mac_s);
            let failure = aka::synchronization_failure(request.identifier, &auts);
            response.ies.set(iei::EAP_MESSAGE, failure.encode()).unwrap();
            return response;
        }
        self.sqn_ms = sqn;
        let sn = kdf::serving_network_name("001", "01", self.nid);
        assert_eq!(challenge.network_name, sn, "AT_KDF_INPUT");
        let (ck_p, ik_p) = kdf::ck_ik_prime(&out.ck, &out.ik, &sn, &sqn_xor_ak);
        let keys = aka::Keys::derive(&ik_p, &ck_p, &self.identity());
        assert!(aka::mac_verifies(&keys.k_aut, &request), "AT_MAC verifies");
        self.kausf = Some(keys.kausf());
        let kseaf = kdf::kseaf(&keys.kausf(), &sn);
        self.kamf = Some(kdf::kamf(&kseaf, &self.identity(), &kdf::ABBA_INITIAL));
        let answer = aka::challenge_response(request.identifier, &out.res, &keys.k_aut);
        response.ies.set(iei::EAP_MESSAGE, answer.encode()).unwrap();
        response
    }

    /// Take the selected algorithms into use, from a SECURITY MODE COMMAND.
    pub fn start_security(&mut self, integrity: u8, ciphering: u8) {
        // Unauthenticated (emergency services with NIA0 and NEA0): no
        // K_AMF, and none needed.
        let kamf = self.kamf.unwrap_or([0; 32]);
        let integrity = match integrity {
            2 => IntegrityAlgorithm::Nia2,
            0 => IntegrityAlgorithm::Nia0,
            n => panic!("NIA{n}"),
        };
        let ciphering = match ciphering {
            2 => CipheringAlgorithm::Nea2,
            0 => CipheringAlgorithm::Nea0,
            n => panic!("NEA{n}"),
        };
        self.keys = Some(NasKeys {
            integrity,
            ciphering,
            k_nas_int: kdf::algorithm_key(&kamf, AlgorithmType::NasInt, integrity as u8),
            k_nas_enc: kdf::algorithm_key(&kamf, AlgorithmType::NasEnc, ciphering as u8),
        });
    }

    /// Read a downlink NAS message, checking and deciphering it if protected.
    pub fn read(&mut self, nas: &[u8]) -> GmmMessage {
        match corus_nas::decode(nas).unwrap() {
            corus_nas::NasMessage::Gmm(m) => m,
            corus_nas::NasMessage::Protected(p) => {
                if p.header_type == header_type::INTEGRITY_PROTECTED_NEW_CONTEXT {
                    // The SECURITY MODE COMMAND: take its algorithms into use.
                    let inner = GmmMessage::decode(&p.message).unwrap();
                    self.eap_in_smc = inner.ies.get(iei::EAP_MESSAGE).map(<[u8]>::to_vec);
                    let GmmBody::SecurityModeCommand { algorithms, .. } = inner.body else {
                        panic!("new context without a security mode command")
                    };
                    self.start_security(algorithms.integrity, algorithms.ciphering);
                }
                let keys = self.keys.as_ref().expect("security started");
                // The COUNT from the sequence number and the next expected
                // (TS 33.501 §6.4.3.1): an AMF may skip some.
                let sn = u32::from(p.sequence_number);
                let mut count = (self.dl_count & !0xff) | sn;
                if count < self.dl_count {
                    count += 0x100;
                }
                let plain = unprotect(keys, count, Direction::Downlink, &p)
                    .unwrap_or_else(|e| panic!("downlink at COUNT {count}: {e}"));
                self.dl_count = count + 1;
                GmmMessage::decode(&plain).unwrap()
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Protect an uplink message.
    pub fn protect(&mut self, header: u8, message: &GmmMessage) -> Vec<u8> {
        let keys = self.keys.as_ref().expect("security started");
        let p: Protected = protect(
            keys,
            header,
            self.ul_count,
            Direction::Uplink,
            &message.encode().unwrap(),
        )
        .unwrap();
        self.ul_count += 1;
        p.encode()
    }
}

// ---- Tests --------------------------------------------------------------

pub const RAN_ID: u32 = 7;

/// A UE's registration up to its SECURITY MODE COMPLETE (with the IMEISV):
/// returns the AMF UE NGAP ID.
pub async fn authenticate_and_secure(gnb: &mut Gnb, ue: &mut Ue) -> u64 {
    let request = ue.registration_request();
    gnb.initial_ue_message(RAN_ID, request.encode().unwrap()).await;

    // Authentication, perhaps after a resynchronisation.
    let mut dl = gnb.downlink().await;
    let amf_id = dl.amf_ue_ngap_id;
    let response = loop {
        let auth = ue.read(&dl.nas);
        assert!(matches!(auth.body, GmmBody::AuthenticationRequest { .. }), "{auth:?}");
        let answer = ue.authenticate(&auth);
        // An EAP synchronization failure is a response, but not the last.
        let resync = answer
            .ies
            .get(iei::EAP_MESSAGE)
            .and_then(|eap| corus_crypto::eap_aka_prime::Packet::decode(eap).ok())
            .is_some_and(|p| p.subtype() == Some(corus_crypto::eap_aka_prime::subtype::SYNCHRONIZATION_FAILURE));
        let done = matches!(answer.body, GmmBody::AuthenticationResponse) && !resync;
        gnb.uplink_nas(amf_id, RAN_ID, answer.encode().unwrap()).await;
        if done {
            break answer;
        }
        dl = gnb.downlink().await;
    };
    drop(response);

    // Security mode control.
    let dl = gnb.downlink().await;
    let smc = ue.read(&dl.nas);
    let GmmBody::SecurityModeCommand {
        algorithms,
        replayed_ue_security_capability,
        ..
    } = &smc.body
    else {
        panic!("expected a security mode command, got {smc:?}")
    };
    assert_eq!((algorithms.integrity, algorithms.ciphering), (2, 2), "NIA2 and NEA2");
    assert_eq!(*replayed_ue_security_capability, ue_security_capability());
    assert_eq!(smc.ies.half(iei::IMEISV_REQUEST), Some(1));
    let mut complete = GmmMessage::new(GmmBody::SecurityModeComplete);
    complete
        .ies
        .set(iei::IMEISV, MobileIdentity::Imeisv(IMEISV.into()).encode().unwrap())
        .unwrap();
    complete
        .ies
        .set(iei::NAS_MESSAGE_CONTAINER, request.encode().unwrap())
        .unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED_NEW_CONTEXT, &complete);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    amf_id
}

/// The IMEISV the test UE sends in SECURITY MODE COMPLETE.
pub const IMEISV: &str = "4370816125816151";

/// Register a UE: returns the AMF UE NGAP ID, the UE, and the Registration Accept.
pub async fn register(gnb: &mut Gnb, ue: &mut Ue) -> (u64, GmmMessage) {
    let amf_id = authenticate_and_secure(gnb, ue).await;

    // The accept comes in the initial context setup, with K_gNB.
    let ics = gnb.downlink().await;
    let kgnb = ics.kgnb.expect("initial context setup request");
    assert_eq!(
        kgnb,
        kdf::kgnb(&ue.kamf.unwrap(), 0).to_vec(),
        "the gNB gets the UE's K_gNB"
    );
    let accept = ue.read(&ics.nas);
    assert!(matches!(accept.body, GmmBody::RegistrationAccept { .. }), "{accept:?}");
    gnb.initial_context_setup_response(amf_id, RAN_ID).await;
    let complete = ue.protect(
        header_type::INTEGRITY_PROTECTED_AND_CIPHERED,
        &GmmMessage::new(GmmBody::RegistrationComplete),
    );
    gnb.uplink_nas(amf_id, RAN_ID, complete).await;
    (amf_id, accept)
}

pub fn is_ng_setup_response(pdu: &NGAP_PDU) -> bool {
    matches!(
        pdu,
        NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
            value: SuccessfulOutcomeValue::Id_NGSetup(_),
            ..
        })
    )
}

/// A PCF for the SMF's SM policy associations (Npcf_SMPolicyControl), as
/// a test drives it: the decision it gives at creation and in answer to
/// updates, the updates and deletions it gets, and notifications it sends.
#[derive(Clone)]
pub struct FakePcf {
    pub root: String,
    state: Arc<FakePcfState>,
}

#[derive(Default)]
struct FakePcfState {
    created: std::sync::Mutex<Vec<serde_json::Value>>,
    decision: std::sync::Mutex<serde_json::Value>,
    update_answer: std::sync::Mutex<serde_json::Value>,
    updates: std::sync::Mutex<Vec<serde_json::Value>>,
    deleted: std::sync::atomic::AtomicUsize,
    notification_uri: std::sync::Mutex<Option<String>>,
}

impl FakePcf {
    /// A PCF that decides `decision` at creation.
    pub async fn start(decision: serde_json::Value) -> Self {
        use axum::extract::State;
        use axum::routing::post;
        let (l, root) = listener().await;
        let state = Arc::new(FakePcfState::default());
        *state.decision.lock().unwrap() = decision;
        *state.update_answer.lock().unwrap() = serde_json::json!({});
        let base = "/npcf-smpolicycontrol/v1/sm-policies";
        let location = format!("{root}{base}/1");
        let app = axum::Router::new()
            .route(
                base,
                post(
                    move |State(s): State<Arc<FakePcfState>>, axum::Json(context): axum::Json<serde_json::Value>| async move {
                        *s.notification_uri.lock().unwrap() = context["notificationUri"].as_str().map(str::to_string);
                        s.created.lock().unwrap().push(context);
                        let decision = s.decision.lock().unwrap().clone();
                        (
                            http::StatusCode::CREATED,
                            [(http::header::LOCATION, location)],
                            axum::Json(decision),
                        )
                    },
                ),
            )
            .route(
                &format!("{base}/{{id}}/update"),
                post(
                    |State(s): State<Arc<FakePcfState>>, axum::Json(data): axum::Json<serde_json::Value>| async move {
                        s.updates.lock().unwrap().push(data);
                        axum::Json(s.update_answer.lock().unwrap().clone())
                    },
                ),
            )
            .route(
                &format!("{base}/{{id}}/delete"),
                post(|State(s): State<Arc<FakePcfState>>| async move {
                    s.deleted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    http::StatusCode::NO_CONTENT
                }),
            )
            .with_state(state.clone());
        tokio::spawn(async move { axum::serve(l, app).await });
        FakePcf { root, state }
    }

    /// The decision it answers updates with from now on.
    pub fn answer_updates(&self, decision: serde_json::Value) {
        *self.state.update_answer.lock().unwrap() = decision;
    }

    /// What the associations were created with (`SmPolicyContextData`).
    pub fn created(&self) -> Vec<serde_json::Value> {
        self.state.created.lock().unwrap().clone()
    }

    pub fn updates(&self) -> Vec<serde_json::Value> {
        self.state.updates.lock().unwrap().clone()
    }

    pub fn deleted(&self) -> usize {
        self.state.deleted.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Wait for an update for which `f` holds.
    pub async fn update_where(&self, f: impl Fn(&serde_json::Value) -> bool) -> serde_json::Value {
        for _ in 0..500 {
            if let Some(u) = self.updates().into_iter().find(|u| f(u)) {
                return u;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no such SM policy update; got {:?}", self.updates())
    }

    /// Send the SMF `{notificationUri}/{what}` with `body`: its status and
    /// body.
    pub async fn notify(&self, what: &str, body: serde_json::Value) -> (http::StatusCode, Option<serde_json::Value>) {
        let uri = self
            .state
            .notification_uri
            .lock()
            .unwrap()
            .clone()
            .expect("an association");
        let client = corus_sbi::client::SbiClient::new().unwrap();
        match client
            .post::<_, serde_json::Value>(&format!("{uri}/{what}"), &body)
            .await
        {
            Ok(r) => (r.status, r.body),
            Err(corus_sbi::client::ClientError::Problem(e)) => (e.status, None),
            Err(e) => panic!("{e}"),
        }
    }

    /// UpdateNotify with `decision`.
    pub async fn update_notify(&self, decision: serde_json::Value) -> (http::StatusCode, Option<serde_json::Value>) {
        let resource = format!("{}/npcf-smpolicycontrol/v1/sm-policies/1", self.root);
        self.notify(
            "update",
            serde_json::json!({ "resourceUri": resource, "smPolicyDecision": decision }),
        )
        .await
    }
}

/// A CHF for the SMF's converged charging (Nchf_ConvergedCharging), as a
/// test drives it: what it answers (or that it fails), the requests it
/// gets, and notifications it sends.
#[derive(Clone)]
pub struct FakeChf {
    pub root: String,
    state: Arc<FakeChfState>,
}

#[derive(Default)]
struct FakeChfState {
    /// Answers to the initial request and to updates; `None`: 500.
    initial: std::sync::Mutex<Option<serde_json::Value>>,
    update: std::sync::Mutex<Option<serde_json::Value>>,
    /// Every request: its operation ("create", "update", "release") and
    /// body.
    requests: std::sync::Mutex<Vec<(String, serde_json::Value)>>,
    notify_uri: std::sync::Mutex<Option<String>>,
}

impl FakeChf {
    /// A CHF that answers the initial request with `initial` and updates
    /// with `update` (`None`: it fails with 500).
    pub async fn start(initial: Option<serde_json::Value>, update: Option<serde_json::Value>) -> Self {
        use axum::extract::State;
        use axum::routing::post;
        let (l, root) = listener().await;
        let state = Arc::new(FakeChfState::default());
        *state.initial.lock().unwrap() = initial;
        *state.update.lock().unwrap() = update;
        let base = "/nchf-convergedcharging/v3/chargingdata";
        let location = format!("{root}{base}/1");
        let answer = |v: Option<serde_json::Value>, created: Option<String>| -> axum::response::Response {
            use axum::response::IntoResponse;
            match (v, created) {
                (None, _) => http::StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                (Some(v), Some(l)) => {
                    (http::StatusCode::CREATED, [(http::header::LOCATION, l)], axum::Json(v)).into_response()
                }
                (Some(v), None) => axum::Json(v).into_response(),
            }
        };
        let app = axum::Router::new()
            .route(
                base,
                post(
                    move |State(s): State<Arc<FakeChfState>>, axum::Json(body): axum::Json<serde_json::Value>| async move {
                        *s.notify_uri.lock().unwrap() = body["notifyUri"].as_str().map(str::to_string);
                        s.requests.lock().unwrap().push(("create".into(), body));
                        answer(s.initial.lock().unwrap().clone(), Some(location))
                    },
                ),
            )
            .route(
                &format!("{base}/{{id}}/update"),
                post(
                    move |State(s): State<Arc<FakeChfState>>, axum::Json(body): axum::Json<serde_json::Value>| async move {
                        s.requests.lock().unwrap().push(("update".into(), body));
                        answer(s.update.lock().unwrap().clone(), None)
                    },
                ),
            )
            .route(
                &format!("{base}/{{id}}/release"),
                post(
                    |State(s): State<Arc<FakeChfState>>, axum::Json(body): axum::Json<serde_json::Value>| async move {
                        s.requests.lock().unwrap().push(("release".into(), body));
                        http::StatusCode::NO_CONTENT
                    },
                ),
            )
            .with_state(state.clone());
        tokio::spawn(async move { axum::serve(l, app).await });
        FakeChf { root, state }
    }

    /// What it answers updates with from now on.
    pub fn answer_updates(&self, update: Option<serde_json::Value>) {
        *self.state.update.lock().unwrap() = update;
    }

    pub fn requests(&self) -> Vec<(String, serde_json::Value)> {
        self.state.requests.lock().unwrap().clone()
    }

    /// Wait for a request for which `f` holds (its operation and body).
    pub async fn request_where(&self, f: impl Fn(&str, &serde_json::Value) -> bool) -> serde_json::Value {
        for _ in 0..500 {
            if let Some((_, b)) = self.requests().into_iter().find(|(op, b)| f(op, b)) {
                return b;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no such charging request; got {:?}", self.requests())
    }

    /// An update whose used unit container has `trigger`.
    pub async fn update_for(&self, trigger: &str) -> serde_json::Value {
        let trigger = trigger.to_string();
        self.request_where(move |op, b| {
            op == "update"
                && b["multipleUnitUsage"][0]["usedUnitContainer"][0]["triggers"][0]["triggerType"] == trigger.as_str()
        })
        .await
    }

    /// A `ChargingNotifyRequest` to the SMF: the status.
    pub async fn notify(&self, kind: &str) -> http::StatusCode {
        let uri = self
            .state
            .notify_uri
            .lock()
            .unwrap()
            .clone()
            .expect("a charging session");
        let client = corus_sbi::client::SbiClient::new().unwrap();
        match client
            .post::<_, serde_json::Value>(&uri, &serde_json::json!({ "notificationType": kind }))
            .await
        {
            Ok(r) => r.status,
            Err(corus_sbi::client::ClientError::Problem(e)) => e.status,
            Err(e) => panic!("{e}"),
        }
    }
}

/// A grant of `volume` octets (rating group 1), with a threshold and
/// validity time if given.
pub fn volume_grant(volume: u64, threshold: Option<u64>, validity: Option<u32>) -> serde_json::Value {
    let mut unit = serde_json::json!({ "ratingGroup": 1, "grantedUnit": { "totalVolume": volume } });
    if let Some(t) = threshold {
        unit["volumeQuotaThreshold"] = serde_json::json!(t);
    }
    if let Some(v) = validity {
        unit["validityTime"] = serde_json::json!(v);
    }
    serde_json::json!({ "multipleUnitInformation": [unit] })
}

/// A collector of notifications: its URI and what reached it.
pub async fn notification_sink() -> (String, tokio::sync::mpsc::UnboundedReceiver<serde_json::Value>) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let app = axum::Router::new().route(
        "/notify",
        axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(body);
                http::StatusCode::NO_CONTENT
            }
        }),
    );
    let (l, root) = listener().await;
    tokio::spawn(async move { axum::serve(l, app).await });
    (format!("{root}/notify"), rx)
}

pub async fn next_notification(rx: &mut tokio::sync::mpsc::UnboundedReceiver<serde_json::Value>) -> serde_json::Value {
    tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
        .await
        .expect("a notification in time")
        .unwrap()
}

/// A 5GMM message with no IEs from the UE, protected, on the UE's
/// connection.
pub async fn send_protected(gnb: &Gnb, ue: &mut Ue, amf_ue_ngap_id: u64, ran_ue_ngap_id: u32, body: GmmBody) {
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &GmmMessage::new(body));
    gnb.uplink_nas(amf_ue_ngap_id, ran_ue_ngap_id, nas).await;
}

/// The CONFIGURATION UPDATE COMMAND with a new 5G-GUTI that a UE gets once
/// connected after paging (TS 33.501 §6.12.3), acknowledgement requested:
/// its AMF UE NGAP ID and the new 5G-GUTI.
pub async fn new_guti_command(gnb: &mut Gnb, ue: &mut Ue) -> (u64, corus_nas::types::Guti) {
    let dl = gnb.downlink().await;
    let command = ue.read(&dl.nas);
    assert_eq!(command.body, GmmBody::ConfigurationUpdateCommand, "{command:?}");
    assert_eq!(
        command.ies.half(iei::CONFIGURATION_UPDATE_INDICATION),
        Some(0x01),
        "ACK requested"
    );
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(command.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!("no 5G-GUTI")
    };
    (dl.amf_ue_ngap_id, guti)
}

/// Downlink for the UE in CM-IDLE, as from an SMF: an N1N2 message
/// transfer for PDU session 5, which makes the AMF page it. The status.
pub async fn reach_ue(core: &Core, body: serde_json::Value) -> http::StatusCode {
    let (status, _, _) = corus_sbi::client::SbiClient::new()
        .unwrap()
        .send_raw(
            http::Method::POST,
            &format!(
                "{}/namf-comm/v1/ue-contexts/{SUPI}/n1-n2-messages",
                core.amf.sbi_api_root()
            ),
            Some(("application/json", serde_json::to_vec(&body).unwrap())),
            &[],
        )
        .await
        .unwrap();
    status
}

/// A SERVICE REQUEST answering paging (mobile terminated services) from
/// the UE whose REGISTRATION ACCEPT was `accept`, its full message
/// ciphered in the NAS message container.
pub fn paged_service_request(ue: &mut Ue, accept: &GmmMessage) -> Vec<u8> {
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!("no 5G-GUTI")
    };
    let s_tmsi = corus_nas::types::STmsi {
        amf_set_id: guti.amf_set_id,
        amf_pointer: guti.amf_pointer,
        tmsi: guti.tmsi,
    };
    let body = GmmBody::ServiceRequest {
        ngksi: Ngksi { mapped: false, ksi: 0 },
        service_type: 2,
        s_tmsi: MobileIdentity::STmsi(s_tmsi),
    };
    let mut container = GmmMessage::new(body.clone()).encode().unwrap();
    let keys = ue.keys.as_ref().unwrap();
    keys.ciphering
        .apply(&keys.k_nas_enc, ue.ul_count, 1, Direction::Uplink, &mut container)
        .unwrap();
    let mut outer = GmmMessage::new(body);
    outer.ies.set(iei::NAS_MESSAGE_CONTAINER, container).unwrap();
    ue.protect(header_type::INTEGRITY_PROTECTED, &outer)
}

/// Registered, then released by the gNB: in CM-IDLE. Its REGISTRATION
/// ACCEPT.
pub async fn register_then_idle(gnb: &mut Gnb, ue: &mut Ue) -> GmmMessage {
    let (amf_id, accept) = register(gnb, ue).await;
    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    accept
}

/// The gNB is asked to page.
pub async fn expect_paging(gnb: &mut Gnb) {
    match gnb.recv().await {
        NGAP_PDU::InitiatingMessage(InitiatingMessage {
            value: InitiatingMessageValue::Id_Paging(_),
            ..
        }) => {}
        other => panic!("expected PAGING, got {other:?}"),
    }
}

/// The paged UE comes back (on RAN UE NGAP ID `RAN_ID + 1`): its SERVICE
/// REQUEST, SERVICE ACCEPT in INITIAL CONTEXT SETUP, and the gNB's
/// response. The new AMF UE NGAP ID.
pub async fn answer_paging(gnb: &mut Gnb, ue: &mut Ue, accept: &GmmMessage) -> u64 {
    let nas = paged_service_request(ue, accept);
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let setup = gnb.downlink().await;
    assert!(setup.kgnb.is_some(), "an initial context setup");
    assert_eq!(ue.read(&setup.nas).body, GmmBody::ServiceAccept);
    gnb.initial_context_setup_response(setup.amf_ue_ngap_id, RAN_ID + 1)
        .await;
    setup.amf_ue_ngap_id
}

/// A request to the AMF's SBI: its status and JSON body.
pub async fn ask_amf(
    core: &Core,
    method: http::Method,
    path: &str,
    body: Option<serde_json::Value>,
) -> (http::StatusCode, serde_json::Value) {
    ask_at(core.amf.sbi_api_root(), method, path, body).await
}

/// A request to an SBI at `root`: its status and JSON body.
pub async fn ask_at(
    root: String,
    method: http::Method,
    path: &str,
    body: Option<serde_json::Value>,
) -> (http::StatusCode, serde_json::Value) {
    let (status, _, body) = corus_sbi::client::SbiClient::new()
        .unwrap()
        .send_raw(
            method,
            &format!("{root}{path}"),
            body.map(|b| ("application/json", serde_json::to_vec(&b).unwrap())),
            &[],
        )
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null))
}

/// The next 5GSM message for the UE through `gnb`: alone, or in a PDU
/// session resource setup, modify or release; and which NGAP message
/// carried it.
pub async fn next_gsm(gnb: &mut Gnb, ue: &mut Ue) -> (&'static str, corus_nas::gsm::GsmMessage) {
    loop {
        let (kind, nas) = match gnb.recv().await {
            NGAP_PDU::InitiatingMessage(InitiatingMessage {
                value: InitiatingMessageValue::Id_DownlinkNASTransport(m),
                ..
            }) => {
                use DownlinkNASTransportProtocolIEs_EntryValue as D;
                ("alone", find_ie!(m.protocol_i_es, D::Id_NAS_PDU).unwrap().0.clone())
            }
            NGAP_PDU::InitiatingMessage(InitiatingMessage {
                value: InitiatingMessageValue::Id_PDUSessionResourceRelease(m),
                ..
            }) => {
                use PDUSessionResourceReleaseCommandProtocolIEs_EntryValue as R;
                ("release", find_ie!(m.protocol_i_es, R::Id_NAS_PDU).unwrap().0.clone())
            }
            NGAP_PDU::InitiatingMessage(InitiatingMessage {
                value: InitiatingMessageValue::Id_PDUSessionResourceSetup(m),
                ..
            }) => {
                use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
                let items = find_ie!(m.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
                ("setup", items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0.clone())
            }
            _ => continue,
        };
        let GmmBody::DlNasTransport { payload_container, .. } = ue.read(&nas).body else {
            continue;
        };
        return (kind, corus_nas::gsm::GsmMessage::decode(&payload_container).unwrap());
    }
}

/// The UDM has another AMF registered for the test subscriber, with this
/// NF Instance ID and AMF ID (Region, Set and Pointer).
pub async fn registered_with_another_amf(core: &Core, instance: &str, amf_id: &str) {
    let key = corus_udr::store::Key::new(SUPI, "context-amf-3gpp-access");
    let mut registration = core.store.get(&key).await.unwrap().expect("registered");
    registration["amfInstanceId"] = serde_json::json!(instance);
    registration["guami"]["amfId"] = serde_json::json!(amf_id);
    core.store.put(&key, registration).await.unwrap();
}

/// The UDM's deregistration notification for the test subscriber to `amf`:
/// a `DeregistrationData`.
pub async fn dereg_notify(amf: &Amf, reason: &str, access: &str) -> http::StatusCode {
    let body = serde_json::json!({ "deregReason": reason, "accessType": access });
    corus_sbi::client::SbiClient::new()
        .unwrap()
        .send_raw(
            http::Method::POST,
            &format!("{}/namf-callback/v1/{SUPI}/dereg-notify", amf.sbi_api_root()),
            Some(("application/json", serde_json::to_vec(&body).unwrap())),
            &[],
        )
        .await
        .unwrap()
        .0
}

// After the macros, which it uses.
pub mod sessions;
