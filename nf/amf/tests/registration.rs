//! Registration end to end, in process: the NRF, UDR, UDM and AUSF over
//! HTTP/2, the AMF over an in-memory N2 association, and the test playing
//! the gNB and the UE (with real 5G-AKA and NAS security).

use std::sync::Arc;
use std::time::Duration;

use bitvec::prelude::*;
use corus_amf::{Amf, Association, Config, N2Out};
use corus_crypto::aka::{sqn_bytes, sqn_from_bytes};
use corus_crypto::kdf::{self, AlgorithmType};
use corus_crypto::milenage::Milenage;
use corus_crypto::nas::{CipheringAlgorithm, Direction, IntegrityAlgorithm};
use corus_nas::gmm::{GmmBody, GmmMessage, RegistrationType, iei};
use corus_nas::gsm::{GsmBody, GsmMessage};
use corus_nas::security::{NasKeys, Protected, header_type, protect, unprotect};
use corus_nas::types::{MobileIdentity, Ngksi, Nssai, PlmnId, SNssai, Suci, UeSecurityCapability};
use corus_ngap::*;
use corus_sbi::nrf::{NrfClient, NrfConfig};
use corus_udr::SubscriberStore;
use corus_udr::provision::{self, Credentials};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

const K: &str = "465b5ce8b199b49faa5f0a2ee238a6bc";
const OPC: &str = "cd63cb71954a9f4e48a5994e37a02baf";
const MSIN: &str = "0000000001";
const SUPI: &str = "imsi-001010000000001";

// ---- The core -----------------------------------------------------------

struct Core {
    amf: Arc<Amf>,
    associations: mpsc::Sender<Association>,
    _stops: Vec<oneshot::Sender<()>>,
}

fn stopper(stops: &mut Vec<oneshot::Sender<()>>) -> impl Future<Output = ()> + Send + 'static {
    let (stop, stopped) = oneshot::channel::<()>();
    stops.push(stop);
    async {
        let _ = stopped.await;
    }
}

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", l.local_addr().unwrap());
    (l, root)
}

impl Core {
    async fn start(sqn: &str, t3560: u64) -> Self {
        let mut stops = Vec::new();
        let (l, nrf_root) = listener().await;
        tokio::spawn(corus_nrf::serve(l, corus_nrf::Config::default(), stopper(&mut stops)));
        let nrf = NrfConfig {
            api_root: nrf_root.clone(),
            nf_instance_id: None,
            advertise: None,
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
            },
        )
        .await
        .unwrap();
        let (l, _) = listener().await;
        tokio::spawn(corus_udr::serve_registered(
            l,
            store,
            Some(nrf.clone()),
            stopper(&mut stops),
        ));
        let (l, _) = listener().await;
        let udm = corus_udm::Config {
            nrf: Some(nrf.clone()),
            ..Default::default()
        };
        tokio::spawn(corus_udm::serve(l, udm, stopper(&mut stops)));
        let (l, _) = listener().await;
        let ausf = corus_ausf::Config {
            nrf: Some(nrf.clone()),
            ..Default::default()
        };
        tokio::spawn(corus_ausf::serve(l, ausf, stopper(&mut stops)));

        // Wait until the UDR, UDM and AUSF are discoverable.
        let client = NrfClient::new(corus_sbi::client::SbiClient::new().unwrap(), &nrf_root);
        for (target, requester, service) in [
            ("UDR", "UDM", "nudr-dr"),
            ("UDM", "AUSF", "nudm-ueau"),
            ("AUSF", "AMF", "nausf-auth"),
        ] {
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

        let mut config = Config {
            nrf: Some(nrf),
            ..Default::default()
        };
        config.timers.t3560 = t3560;
        config.timers.t3550 = t3560;
        config.slices.push(corus_amf::config::SliceConfig {
            sst: 1,
            sd: Some("000001".into()),
        });
        let amf = Amf::new(config).unwrap();
        let (associations, rx) = mpsc::channel(4);
        tokio::spawn(corus_amf::serve(amf.clone(), rx, stopper(&mut stops)));
        Core {
            amf,
            associations,
            _stops: stops,
        }
    }

    async fn connect(&self) -> Gnb {
        let (to_amf, rx) = mpsc::channel(32);
        let (tx, from_amf) = mpsc::channel(32);
        self.associations
            .send(Association {
                peer: "test-gnb".into(),
                rx,
                tx,
            })
            .await
            .unwrap();
        Gnb { to_amf, from_amf }
    }
}

// ---- The gNB ------------------------------------------------------------

macro_rules! ies {
    ($container:ident, $entry:ident, $value:ident; $(($id:expr, $crit:ident, $variant:ident($v:expr))),* $(,)?) => {
        $container(vec![$($entry {
            id: ProtocolIE_ID($id),
            criticality: Criticality(Criticality::$crit),
            value: $value::$variant($v),
        }),*])
    };
}

fn plmn() -> PLMNIdentity {
    PLMNIdentity(PlmnId::new("001", "01").encode().unwrap().to_vec())
}

fn uli() -> UserLocationInformation {
    UserLocationInformation::UserLocationInformationNR(UserLocationInformationNR {
        nr_cgi: NR_CGI {
            plmn_identity: plmn(),
            nr_cell_identity: NRCellIdentity(bitvec![u8, Msb0; 0; 36]),
            ie_extensions: None,
        },
        tai: TAI {
            plmn_identity: plmn(),
            tac: TAC(vec![0, 0, 1]),
            ie_extensions: None,
        },
        time_stamp: None,
        ie_extensions: None,
    })
}

fn initiating(code: u8, value: InitiatingMessageValue) -> NGAP_PDU {
    NGAP_PDU::InitiatingMessage(InitiatingMessage {
        procedure_code: ProcedureCode(code),
        criticality: Criticality(Criticality::IGNORE),
        value,
    })
}

struct Gnb {
    to_amf: mpsc::Sender<Vec<u8>>,
    from_amf: mpsc::Receiver<N2Out>,
}

/// A DOWNLINK NAS TRANSPORT or an INITIAL CONTEXT SETUP REQUEST, as the UE sees it.
#[derive(Debug)]
struct Downlink {
    amf_ue_ngap_id: u64,
    nas: Vec<u8>,
    kgnb: Option<Vec<u8>>,
}

impl Gnb {
    async fn send(&self, pdu: NGAP_PDU) {
        self.to_amf.send(corus_ngap::encode(&pdu).unwrap()).await.unwrap();
    }

    async fn recv(&mut self) -> NGAP_PDU {
        let out = tokio::time::timeout(Duration::from_secs(5), self.from_amf.recv())
            .await
            .expect("the AMF answers")
            .expect("association open");
        corus_ngap::decode(&out.pdu).unwrap()
    }

    async fn ng_setup(&mut self, mcc: &str, mnc: &str) -> NGAP_PDU {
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
                ie_extensions: None,
            }]),
            ie_extensions: None,
        }]);
        let id = GlobalRANNodeID::GlobalGNB_ID(GlobalGNB_ID {
            plmn_identity: p,
            gnb_id: GNB_ID::GNB_ID(GNB_ID_gNB_ID(bitvec![u8, Msb0; 1; 22])),
            ie_extensions: None,
        });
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

    async fn initial_ue_message(&self, ran_ue_ngap_id: u32, nas: Vec<u8>) {
        use InitialUEMessageProtocolIEs_EntryValue as V;
        let ies = ies!(InitialUEMessageProtocolIEs, InitialUEMessageProtocolIEs_Entry, V;
            (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
            (ID_NAS_PDU, REJECT, Id_NAS_PDU(NAS_PDU(nas))),
            (ID_USER_LOCATION_INFORMATION, REJECT, Id_UserLocationInformation(uli())),
            (ID_RRC_ESTABLISHMENT_CAUSE, IGNORE, Id_RRCEstablishmentCause(RRCEstablishmentCause(RRCEstablishmentCause::MO_SIGNALLING))),
        );
        self.send(initiating(
            ID_INITIAL_UE_MESSAGE,
            InitiatingMessageValue::Id_InitialUEMessage(InitialUEMessage { protocol_i_es: ies }),
        ))
        .await;
    }

    async fn uplink_nas(&self, amf_ue_ngap_id: u64, ran_ue_ngap_id: u32, nas: Vec<u8>) {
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

    async fn initial_context_setup_response(&self, amf_ue_ngap_id: u64, ran_ue_ngap_id: u32) {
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

    async fn ue_context_release_complete(&self, amf_ue_ngap_id: u64, ran_ue_ngap_id: u32) {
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
    async fn downlink(&mut self) -> Downlink {
        match self.recv().await {
            NGAP_PDU::InitiatingMessage(InitiatingMessage {
                value: InitiatingMessageValue::Id_DownlinkNASTransport(m),
                ..
            }) => {
                use DownlinkNASTransportProtocolIEs_EntryValue as V;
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
    async fn expect_release(&mut self) -> Cause {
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

struct Ue {
    milenage: Milenage,
    /// The USIM's highest accepted SQN.
    sqn_ms: u64,
    keys: Option<NasKeys>,
    kamf: Option<[u8; 32]>,
    ul_count: u32,
    dl_count: u32,
}

fn h<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}

/// NEA0, NEA2 and NIA2 (bit 8 is algorithm 0).
fn ue_security_capability() -> UeSecurityCapability {
    UeSecurityCapability::decode(&[0xa0, 0x20]).unwrap()
}

impl Ue {
    fn new(sqn_ms: u64) -> Self {
        Ue {
            milenage: Milenage::new(&h(K), &h(OPC)),
            sqn_ms,
            keys: None,
            kamf: None,
            ul_count: 0,
            dl_count: 0,
        }
    }

    fn registration_request(&self) -> GmmMessage {
        let mut msin = Vec::new();
        for pair in MSIN.as_bytes().chunks(2) {
            msin.push(((pair[1] - b'0') << 4) | (pair[0] - b'0'));
        }
        let suci = MobileIdentity::Suci(Suci {
            plmn: PlmnId::new("001", "01"),
            routing_indicator: "0".into(),
            protection_scheme: 0,
            home_network_public_key_id: 0,
            scheme_output: msin,
        });
        let mut request = GmmMessage::new(GmmBody::RegistrationRequest {
            registration_type: RegistrationType {
                follow_on_request: true,
                kind: RegistrationType::INITIAL,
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
                Nssai(vec![SNssai::new(1, Some([0, 0, 1]))]).encode(),
            )
            .unwrap();
        request
    }

    /// Answer an AUTHENTICATION REQUEST as a USIM would (TS 33.102 §6.3.3).
    fn authenticate(&mut self, request: &GmmMessage) -> GmmMessage {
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

        let sn = kdf::serving_network_name("001", "01");
        let res_star = kdf::res_star(&out.ck, &out.ik, &sn, &rand, &out.res);
        let kseaf = kdf::kseaf(&kdf::kausf(&out.ck, &out.ik, &sn, &sqn_xor_ak), &sn);
        self.kamf = Some(kdf::kamf(&kseaf, "001010000000001", &kdf::ABBA_INITIAL));
        let mut response = GmmMessage::new(GmmBody::AuthenticationResponse);
        response.ies.set(iei::RES, res_star.to_vec()).unwrap();
        response
    }

    /// Take the selected algorithms into use, from a SECURITY MODE COMMAND.
    fn start_security(&mut self, integrity: u8, ciphering: u8) {
        let kamf = self.kamf.expect("authenticated");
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
    fn read(&mut self, nas: &[u8]) -> GmmMessage {
        match corus_nas::decode(nas).unwrap() {
            corus_nas::NasMessage::Gmm(m) => m,
            corus_nas::NasMessage::Protected(p) => {
                if p.header_type == header_type::INTEGRITY_PROTECTED_NEW_CONTEXT {
                    // The SECURITY MODE COMMAND: take its algorithms into use.
                    let inner = GmmMessage::decode(&p.message).unwrap();
                    let GmmBody::SecurityModeCommand { algorithms, .. } = inner.body else {
                        panic!("new context without a security mode command")
                    };
                    self.start_security(algorithms.integrity, algorithms.ciphering);
                }
                let keys = self.keys.as_ref().expect("security started");
                let plain = unprotect(keys, self.dl_count, Direction::Downlink, &p)
                    .unwrap_or_else(|e| panic!("downlink at COUNT {}: {e}", self.dl_count));
                self.dl_count += 1;
                GmmMessage::decode(&plain).unwrap()
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Protect an uplink message.
    fn protect(&mut self, header: u8, message: &GmmMessage) -> Vec<u8> {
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

const RAN_ID: u32 = 7;

/// Register a UE: returns the AMF UE NGAP ID, the UE, and the Registration Accept.
async fn register(gnb: &mut Gnb, ue: &mut Ue) -> (u64, GmmMessage) {
    let request = ue.registration_request();
    gnb.initial_ue_message(RAN_ID, request.encode().unwrap()).await;

    // Authentication, perhaps after a resynchronisation.
    let mut dl = gnb.downlink().await;
    let amf_id = dl.amf_ue_ngap_id;
    let response = loop {
        let auth = ue.read(&dl.nas);
        assert!(matches!(auth.body, GmmBody::AuthenticationRequest { .. }), "{auth:?}");
        let answer = ue.authenticate(&auth);
        let done = matches!(answer.body, GmmBody::AuthenticationResponse);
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
        .set(
            iei::IMEISV,
            MobileIdentity::Imeisv("4370816125816151".into()).encode().unwrap(),
        )
        .unwrap();
    complete
        .ies
        .set(iei::NAS_MESSAGE_CONTAINER, request.encode().unwrap())
        .unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED_NEW_CONTEXT, &complete);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;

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

fn is_ng_setup_response(pdu: &NGAP_PDU) -> bool {
    matches!(
        pdu,
        NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
            value: SuccessfulOutcomeValue::Id_NGSetup(_),
            ..
        })
    )
}

#[tokio::test]
async fn register_and_deregister() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    let response = gnb.ng_setup("001", "01").await;
    assert!(is_ng_setup_response(&response), "{response:?}");
    let NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
        value: SuccessfulOutcomeValue::Id_NGSetup(setup),
        ..
    }) = &response
    else {
        unreachable!()
    };
    use NGSetupResponseProtocolIEs_EntryValue as S;
    assert_eq!(find_ie!(setup.protocol_i_es, S::Id_AMFName).unwrap().0, "corus-amf");
    let plmns = find_ie!(setup.protocol_i_es, S::Id_PLMNSupportList).unwrap();
    assert_eq!(plmns.0[0].slice_support_list.0.len(), 2);

    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;

    let guti = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap();
    let MobileIdentity::Guti(guti) = guti else {
        panic!("{guti:?}")
    };
    assert_eq!(
        (guti.plmn.mcc.as_str(), guti.amf_region_id, guti.amf_set_id),
        ("001", 1, 1)
    );
    let allowed = Nssai::decode(accept.ies.get(iei::ALLOWED_NSSAI).unwrap()).unwrap();
    assert_eq!(
        allowed.0,
        vec![SNssai::new(1, Some([0, 0, 1]))],
        "the requested slice, which is served"
    );
    assert!(accept.ies.get(iei::TAI_LIST).is_some() && accept.ies.get(iei::T3512).is_some());
    assert_eq!(core.amf.ue_count(), 1);

    // Deregistration (not switch-off).
    let request = GmmMessage::new(GmmBody::DeregistrationRequestUeOriginating {
        deregistration_type: 0x01,
        ngksi: Ngksi { mapped: false, ksi: 0 },
        mobile_identity: MobileIdentity::Guti(guti),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &request);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let dl = gnb.downlink().await;
    assert!(matches!(
        ue.read(&dl.nas).body,
        GmmBody::DeregistrationAcceptUeOriginating
    ));
    assert_eq!(gnb.expect_release().await, Cause::Nas(CauseNas(CauseNas::DEREGISTER)));
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    for _ in 0..50 {
        if core.amf.ue_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(core.amf.ue_count(), 0, "the UE context is gone");
}

#[tokio::test]
async fn ng_setup_rejects_an_unserved_plmn() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    let response = gnb.ng_setup("999", "99").await;
    let NGAP_PDU::UnsuccessfulOutcome(UnsuccessfulOutcome {
        value: UnsuccessfulOutcomeValue::Id_NGSetup(failure),
        ..
    }) = response
    else {
        panic!("expected NG setup failure, got {response:?}")
    };
    use NGSetupFailureProtocolIEs_EntryValue as F;
    assert_eq!(
        find_ie!(failure.protocol_i_es, F::Id_Cause).unwrap(),
        &Cause::Misc(CauseMisc(CauseMisc::UNKNOWN_PLMN_OR_SNPN))
    );
    // Nothing else is accepted before a successful setup.
    gnb.initial_ue_message(1, Ue::new(0).registration_request().encode().unwrap())
        .await;
    assert!(matches!(
        gnb.recv().await,
        NGAP_PDU::InitiatingMessage(InitiatingMessage {
            value: InitiatingMessageValue::Id_ErrorIndication(_),
            ..
        })
    ));
}

#[tokio::test]
async fn resynchronises_when_the_usim_is_ahead() {
    // The UDR's SQN is behind the USIM's.
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0x10_000);
    let (_, accept) = register(&mut gnb, &mut ue).await;
    assert!(matches!(accept.body, GmmBody::RegistrationAccept { .. }));
    assert!(ue.sqn_ms > 0x10_000, "the new vector is ahead of the USIM");
}

#[tokio::test]
async fn wrong_res_star_is_rejected() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let ue = Ue::new(0);
    gnb.initial_ue_message(RAN_ID, ue.registration_request().encode().unwrap())
        .await;
    let dl = gnb.downlink().await;
    let mut wrong = GmmMessage::new(GmmBody::AuthenticationResponse);
    wrong.ies.set(iei::RES, vec![0; 16]).unwrap();
    gnb.uplink_nas(dl.amf_ue_ngap_id, RAN_ID, wrong.encode().unwrap()).await;
    let reject = gnb.downlink().await;
    assert!(matches!(
        GmmMessage::decode(&reject.nas).unwrap().body,
        GmmBody::AuthenticationReject
    ));
    assert_eq!(
        gnb.expect_release().await,
        Cause::Nas(CauseNas(CauseNas::AUTHENTICATION_FAILURE))
    );
}

#[tokio::test]
async fn authentication_request_is_retransmitted() {
    let core = Core::start("000000000000", 1).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let ue = Ue::new(0);
    gnb.initial_ue_message(RAN_ID, ue.registration_request().encode().unwrap())
        .await;
    let first = gnb.downlink().await;
    // No answer: T3560 (1 s here) expires and the request comes again.
    let again = gnb.downlink().await;
    assert_eq!(again.nas, first.nas);
}

#[tokio::test]
async fn session_requests_are_returned_until_there_is_an_smf() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;

    let sm = GsmMessage::new(
        5,
        1,
        GsmBody::EstablishmentRequest {
            integrity_protection_max_data_rate: [0xff, 0xff],
        },
    );
    let mut ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: 1,
        payload_container: sm.encode().unwrap(),
    });
    ul.ies.set(iei::PDU_SESSION_ID, vec![5]).unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ul);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let dl = gnb.downlink().await;
    let back = ue.read(&dl.nas);
    assert!(matches!(back.body, GmmBody::DlNasTransport { .. }), "{back:?}");
    assert_eq!(back.ies.get(iei::CAUSE), Some(&[90u8][..]), "payload was not forwarded");
    assert_eq!(back.ies.get(iei::PDU_SESSION_ID), Some(&[5u8][..]));
}
