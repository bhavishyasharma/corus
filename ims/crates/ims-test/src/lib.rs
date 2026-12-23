//! Test support for the IMS NFs.
//!
//! - [`Core`]: a UDR (with Ud), a UDM and an HSS on loopback over a
//!   memory store, with subscribers provisioned for IMS.
//! - [`Ue`]: a SIP UE with an ISIM: it registers with IMS AKA (RFC 3310,
//!   TS 33.203), answering challenges, and resynchronises when asked.
//! - [`calls`]: a call between two of them.
//! - [`peer`]: another network at the IBCF: it answers calls from the
//!   home network and makes calls into it.

pub mod audio;
pub mod calls;
pub mod peer;

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use corus_crypto::aka::{sqn_bytes, sqn_from_bytes};
use corus_crypto::milenage::Milenage;
use corus_sip::auth::{AKA_V1_MD5, Auth, encode_auts, parse_aka_nonce};
use corus_sip::ims::{SECURITY_CLIENT, SECURITY_SERVER, SECURITY_VERIFY};
use corus_sip::secagree::SecMechanism;
use corus_sip::transaction::Timers;
use corus_sip::{
    ClientEvent, Config, Endpoint, ExtraUdp, Inbound, Message, Method, Peer, Request, Response, Transport,
};
use corus_subscriber_store::{SubscriberStore, provision};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

pub const K: &str = "465b5ce8b199b49faa5f0a2ee238a6bc";
pub const OPC: &str = "cd63cb71954a9f4e48a5994e37a02baf";
pub const MNC: &str = "01";
/// The home domain of the test subscribers (TS 23.003 §13.2).
pub const DOMAIN: &str = "ims.mnc001.mcc001.3gppnetwork.org";
const WAIT: Duration = Duration::from_secs(10);

/// A test subscriber: IMSI `00101` followed by ten digits.
#[derive(Debug, Clone)]
pub struct Subscriber {
    pub imsi: String,
    pub msisdn: String,
}

impl Subscriber {
    /// Subscriber `n`: IMSI 0010100000000nn, MSISDN 155500000nn.
    pub fn numbered(n: u32) -> Subscriber {
        Subscriber {
            imsi: format!("0010100000{n:05}"),
            msisdn: format!("15550{n:06}"),
        }
    }

    pub fn supi(&self) -> String {
        format!("imsi-{}", self.imsi)
    }

    /// The IMPI derived from the IMSI (TS 23.003 §13.3).
    pub fn impi(&self) -> String {
        format!("{}@{DOMAIN}", self.imsi)
    }

    /// The SIP IMPU derived from the IMSI (TS 23.003 §13.4B).
    pub fn impu(&self) -> String {
        format!("sip:{}@{DOMAIN}", self.imsi)
    }

    /// The tel IMPU from the MSISDN.
    pub fn tel(&self) -> String {
        format!("tel:+{}", self.msisdn)
    }
}

/// A UDR, UDM and HSS on loopback. They stop when it is dropped.
pub struct Core {
    /// The HSS's apiRoot.
    pub hss: String,
    /// The UDM's apiRoot.
    pub udm: String,
    pub store: SubscriberStore,
    _stops: Vec<oneshot::Sender<()>>,
}

impl std::fmt::Debug for Core {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Core").field("hss", &self.hss).finish_non_exhaustive()
    }
}

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let root = format!("http://{}", l.local_addr().expect("address"));
    (l, root)
}

impl Core {
    /// Starts the core with these subscribers, and the HSS offering these
    /// S-CSCF names for selection.
    pub async fn start(subscribers: &[Subscriber], scscf_names: &[&str]) -> Core {
        let store = SubscriberStore::memory();
        for s in subscribers {
            provision(&store, s).await;
        }

        let mut stops = Vec::new();
        let mut stop = || {
            let (tx, rx) = oneshot::channel::<()>();
            stops.push(tx);
            async move {
                let _ = rx.await;
            }
        };

        let (udr, udr_root) = listener().await;
        tokio::spawn(corus_udr::serve(udr, store.clone(), stop()));
        let ud = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let ud_addr = ud.local_addr().expect("address");
        let front_ends = vec![corus_udr::config::FrontEnd {
            name: "cn=hss-1".into(),
            password: "secret".into(),
            id: None,
            notify_uri: None,
        }];
        tokio::spawn(corus_udr::ud::serve(ud, store.clone(), front_ends));

        let (udm, udm_root) = listener().await;
        let mut udm_config = corus_udm::Config::default();
        udm_config.udr.api_root = Some(udr_root);
        tokio::spawn(corus_udm::serve(udm, udm_config, stop()));
        let udm_api_root = udm_root.clone();

        let (hss, hss_root) = listener().await;
        let mut config = corus_hss::Config {
            udm: corus_hss::config::UdmConfig {
                api_root: Some(udm_root),
            },
            ud: corus_hss::config::UdConfig {
                addr: ud_addr,
                name: "cn=hss-1".into(),
                password: "secret".into(),
            },
            ..Default::default()
        };
        config.scscf_selection.scscf_names = scscf_names.iter().map(|s| s.to_string()).collect();
        tokio::spawn(corus_hss::serve(hss, config, stop()));

        Core {
            hss: hss_root,
            udm: udm_api_root,
            store,
            _stops: stops,
        }
    }
}

async fn provision(store: &SubscriberStore, s: &Subscriber) {
    provision::add(
        store,
        &provision::Credentials {
            supi: s.supi(),
            k: K.into(),
            opc: OPC.into(),
            amf: "8000".into(),
            sqn: "000000000000".into(),
            eap_aka_prime: false,
            akma: false,
        },
    )
    .await
    .expect("credentials");
    let profile = provision::Profile {
        msisdn: Some(s.msisdn.clone()),
        ..Default::default()
    };
    provision::set_profile(store, &s.supi(), &profile)
        .await
        .expect("profile");
    let ims = provision::Ims {
        mnc: MNC.into(),
        ifc_sets: vec![1],
        ..Default::default()
    };
    provision::set_ims(store, &s.supi(), &ims).await.expect("IMS profile");
}

/// What the ISIM made of a challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AkaResult {
    /// AUTN verified: RES, CK and IK.
    Ok { res: Vec<u8>, ck: [u8; 16], ik: [u8; 16] },
    /// The SQN was out of range: AUTS for resynchronisation.
    SyncFailure([u8; 14]),
    /// MAC-A did not verify: the network is not genuine.
    MacFailure,
}

/// The ISIM's AKA (TS 33.102 §6.3.3).
#[derive(Debug, Clone)]
pub struct Isim {
    milenage: Milenage,
    /// The highest SQN accepted.
    pub sqn: u64,
}

impl Isim {
    /// The test subscribers' ISIM ([`K`], [`OPC`]).
    pub fn new() -> Isim {
        let k: [u8; 16] = hex::decode(K).expect("K").try_into().expect("K");
        let opc: [u8; 16] = hex::decode(OPC).expect("OPc").try_into().expect("OPc");
        Isim::with_keys(&k, &opc)
    }

    /// An ISIM with these keys.
    pub fn with_keys(k: &[u8; 16], opc: &[u8; 16]) -> Isim {
        Isim {
            milenage: Milenage::new(k, opc),
            sqn: 0,
        }
    }

    pub fn authenticate(&mut self, rand: &[u8; 16], autn: &[u8; 16]) -> AkaResult {
        let out = self.milenage.f2345(rand);
        let sqn: [u8; 6] = std::array::from_fn(|i| autn[i] ^ out.ak[i]);
        let amf: [u8; 2] = [autn[6], autn[7]];
        let (xmac, _) = self.milenage.f1(rand, &sqn, &amf);
        if xmac != autn[8..16] {
            return AkaResult::MacFailure;
        }
        let sqn = sqn_from_bytes(&sqn);
        if sqn <= self.sqn {
            // AUTS = SQN_MS xor AK* || MAC-S (TS 33.102 §6.3.3).
            let ak_star = self.milenage.f5_star(rand);
            let sqn_ms = sqn_bytes(self.sqn);
            let (_, mac_s) = self.milenage.f1(rand, &sqn_ms, &[0, 0]);
            let mut auts = [0u8; 14];
            for i in 0..6 {
                auts[i] = sqn_ms[i] ^ ak_star[i];
            }
            auts[6..].copy_from_slice(&mac_s);
            return AkaResult::SyncFailure(auts);
        }
        self.sqn = sqn;
        AkaResult::Ok {
            res: out.res.to_vec(),
            ck: out.ck,
            ik: out.ik,
        }
    }
}

impl Default for Isim {
    fn default() -> Self {
        Isim::new()
    }
}

/// What a test does with a new agreement.
pub type OnAgreed = std::sync::Arc<dyn Fn(&Agreed) + Send + Sync>;

/// The UE's side of the security agreement (TS 33.203 §7.2): its offer,
/// and the agreement once the P-CSCF's challenge is answered.
pub struct SecAgree {
    /// The algorithm combinations it offers, by preference: (`alg`,
    /// `ealg`).
    pub offers: Vec<(String, String)>,
    /// The SPIs and client port of the offer in the registration
    /// procedure under way: new for each (TS 33.203 §7.1, §7.4).
    pub spi_uc: u32,
    pub spi_us: u32,
    pub port_uc: SocketAddr,
    /// Its protected server port, and its two client ports, used in turn.
    pub port_us: SocketAddr,
    pub ports_uc: [SocketAddr; 2],
    /// The client port of the agreement in use, which answers what the
    /// P-CSCF sends.
    current_uc: std::sync::Arc<std::sync::Mutex<Option<SocketAddr>>>,
    /// `Security-Server` as received, echoed in `Security-Verify`.
    pub server: Option<String>,
    pub agreed: Option<Agreed>,
    /// Called with a new agreement before the UE sends anything over it:
    /// where a test sets up the UE's side of the SAs.
    pub on_agreed: Option<OnAgreed>,
}

impl std::fmt::Debug for SecAgree {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecAgree")
            .field("offers", &self.offers)
            .field("port_us", &self.port_us)
            .field("port_uc", &self.port_uc)
            .field("agreed", &self.agreed)
            .finish_non_exhaustive()
    }
}

/// An agreement the UE made.
#[derive(Debug, Clone)]
pub struct Agreed {
    pub alg: String,
    pub ealg: String,
    pub spi_uc: u32,
    pub spi_us: u32,
    pub spi_pc: u32,
    pub spi_ps: u32,
    pub port_uc: SocketAddr,
    pub port_us: SocketAddr,
    pub port_pc: SocketAddr,
    pub port_ps: SocketAddr,
    pub ck: [u8; 16],
    pub ik: [u8; 16],
}

/// A UE on loopback, registering through `first_hop`.
#[derive(Debug)]
pub struct Ue {
    pub subscriber: Subscriber,
    pub endpoint: Endpoint,
    pub inbound: mpsc::Receiver<Inbound>,
    pub isim: Isim,
    pub first_hop: Peer,
    call_id: String,
    cseq: u32,
    nc: u32,
    /// The last challenge, answered in the next REGISTER.
    challenge: Option<Auth>,
    /// Headers added to each REGISTER, such as `Route`.
    pub extra: Vec<(String, String)>,
    /// The security agreement, for a UE made with
    /// [`with_sec_agree`](Ue::with_sec_agree).
    pub sec_agree: Option<SecAgree>,
    /// CK and IK of the last challenge answered.
    keys: Option<([u8; 16], [u8; 16])>,
    /// Send the next REGISTER outside the agreement in use.
    unprotected: bool,
}

impl Ue {
    pub async fn new(subscriber: Subscriber, first_hop: SocketAddr) -> Ue {
        Ue::bind(subscriber, first_hop, Vec::new()).await
    }

    /// A UE that agrees on IPsec with its P-CSCF (TS 33.203 §7.2),
    /// offering `offers` (`alg`, `ealg`). It has a protected server and
    /// client port; once agreed, it sends from the client port to the
    /// P-CSCF's protected server port.
    pub async fn with_sec_agree(subscriber: Subscriber, first_hop: SocketAddr, offers: &[(&str, &str)]) -> Ue {
        let any = "127.0.0.1:0".parse().expect("address");
        let client = ExtraUdp {
            sent_by: Some(0),
            ..ExtraUdp::new(any)
        };
        let extra = vec![ExtraUdp::new(any), client, client];
        let mut ue = Ue::bind(subscriber, first_hop, extra).await;
        let ports = ue.endpoint.extra_udp();
        // Responses to the P-CSCF go from the client port in use.
        let current_uc = std::sync::Arc::new(std::sync::Mutex::new(None::<SocketAddr>));
        let current = current_uc.clone();
        ue.endpoint
            .set_response_route(std::sync::Arc::new(move |request, _peer| {
                let from = (*current.lock().expect("current"))?;
                let via = request.vias().ok()?.into_iter().next()?;
                let ip = via.received()?.parse().ok()?;
                Some(Peer::udp(SocketAddr::new(ip, via.port?)).via_local(from))
            }));
        ue.sec_agree = Some(SecAgree {
            offers: offers.iter().map(|(a, e)| ((*a).to_owned(), (*e).to_owned())).collect(),
            spi_uc: 0,
            spi_us: 0,
            port_uc: ports[1],
            port_us: ports[0],
            ports_uc: [ports[1], ports[2]],
            current_uc,
            server: None,
            agreed: None,
            on_agreed: None,
        });
        ue
    }

    /// A UE at `local` (any port), such as its IMS PDU session's address,
    /// with SIP's T1 at `t1` (RFC 3261 §17: 500 ms in a real network).
    pub async fn at(subscriber: Subscriber, local: IpAddr, first_hop: SocketAddr, t1: Duration) -> Ue {
        Ue::bind_at(subscriber, SocketAddr::new(local, 0), first_hop, Vec::new(), t1).await
    }

    async fn bind(subscriber: Subscriber, first_hop: SocketAddr, extra: Vec<ExtraUdp>) -> Ue {
        let any = "127.0.0.1:0".parse().expect("address");
        Ue::bind_at(subscriber, any, first_hop, extra, Duration::from_millis(50)).await
    }

    async fn bind_at(
        subscriber: Subscriber,
        local: SocketAddr,
        first_hop: SocketAddr,
        extra: Vec<ExtraUdp>,
        t1: Duration,
    ) -> Ue {
        let mut config = Config::new(local);
        config.timers = Timers {
            t1,
            ..Timers::default()
        };
        config.extra_udp = extra;
        let (endpoint, inbound) = Endpoint::bind(config).await.expect("UE endpoint");
        Ue {
            subscriber,
            endpoint,
            inbound,
            isim: Isim::new(),
            first_hop: Peer::udp(first_hop),
            call_id: format!("reg-{}", std::process::id()) + &rand_hex(),
            cseq: 0,
            nc: 0,
            challenge: None,
            extra: Vec::new(),
            sec_agree: None,
            keys: None,
            unprotected: false,
        }
    }

    /// The UE's Contact address: with IPsec, its protected server port.
    pub fn contact(&self) -> String {
        let addr = match &self.sec_agree {
            Some(s) => s.port_us,
            None => self.endpoint.local_addr(Transport::Udp).expect("UDP"),
        };
        format!("<sip:{}@{addr}>", self.subscriber.imsi)
    }

    /// A REGISTER for the SIP IMPU (TS 24.229 §5.1.1.2), with an
    /// Authorization header: empty-response for the first, the answer to
    /// `credentials` after a challenge.
    pub fn register_request(&mut self, expires: u32, credentials: Option<Auth>) -> Request {
        self.cseq += 1;
        let s = &self.subscriber;
        let authorization = credentials.unwrap_or_else(|| {
            let mut a = Auth::digest();
            a.set_quoted("username", &s.impi());
            a.set_quoted("realm", DOMAIN);
            a.set_quoted("uri", &format!("sip:{DOMAIN}"));
            a.set_quoted("nonce", "");
            a.set_quoted("response", "");
            a
        });
        let mut text = format!(
            "REGISTER sip:{DOMAIN} SIP/2.0\r\n\
             Max-Forwards: 70\r\n\
             From: <{impu}>;tag={tag}\r\n\
             To: <{impu}>\r\n\
             Call-ID: {call_id}\r\n\
             CSeq: {cseq} REGISTER\r\n\
             Contact: {contact};expires={expires};+sip.instance=\"<urn:gsma:imei:35209900-176148-0>\"\r\n\
             Supported: path, gruu\r\n\
             Authorization: {authorization}\r\n",
            impu = s.impu(),
            tag = rand_hex(),
            call_id = self.call_id,
            cseq = self.cseq,
            contact = self.contact(),
        );
        for (name, value) in &self.extra {
            text.push_str(&format!("{name}: {value}\r\n"));
        }
        if let Some(sec) = &self.sec_agree {
            let client: Vec<String> = sec
                .offers
                .iter()
                .map(|(alg, ealg)| {
                    format!(
                        "ipsec-3gpp;alg={alg};ealg={ealg};spi-c={};spi-s={};port-c={};port-s={}",
                        sec.spi_uc,
                        sec.spi_us,
                        sec.port_uc.port(),
                        sec.port_us.port()
                    )
                })
                .collect();
            text.push_str(&format!("{SECURITY_CLIENT}: {}\r\n", client.join(", ")));
            text.push_str("Require: sec-agree\r\nProxy-Require: sec-agree\r\n");
            if let (Some(_), Some(server), false) = (&sec.agreed, &sec.server, self.unprotected) {
                text.push_str(&format!("{SECURITY_VERIFY}: {server}\r\n"));
            }
        }
        text.push_str("Content-Length: 0\r\n\r\n");
        match Message::parse_datagram(text.as_bytes()).expect("REGISTER") {
            Message::Request(r) => r,
            Message::Response(_) => unreachable!(),
        }
    }

    /// Where the UE sends: the first hop, or with an agreement the
    /// P-CSCF's protected server port from the UE's client port.
    pub fn next_hop(&self) -> Peer {
        match self.sec_agree.as_ref().and_then(|s| s.agreed.as_ref()) {
            Some(a) if !self.unprotected => Peer::udp(a.port_ps).via_local(a.port_uc),
            _ => self.first_hop.clone(),
        }
    }

    /// Sends a request and waits for its final response.
    pub async fn send(&self, request: Request) -> Response {
        let mut handle = self.endpoint.send_request(request, self.next_hop());
        loop {
            match timeout(WAIT, handle.next()).await.expect("a response in time") {
                Some(ClientEvent::Response(r)) if r.status >= 200 => return r,
                Some(ClientEvent::Response(_)) => continue,
                other => panic!("no final response: {other:?}"),
            }
        }
    }

    /// The credentials answering a challenge: the response with RES, or
    /// `auts` after a synchronisation failure. None if AUTN does not
    /// verify.
    pub fn answer(&mut self, challenge: &Auth) -> Option<Auth> {
        assert!(challenge.is_aka_v1(), "an AKAv1-MD5 challenge");
        let (rand, autn) = parse_aka_nonce(challenge.nonce()?)?;
        self.nc += 1;
        let uri = format!("sip:{DOMAIN}");
        let impi = self.subscriber.impi();
        match self.isim.authenticate(&rand, &autn) {
            AkaResult::Ok { res, ck, ik } => {
                self.keys = Some((ck, ik));
                Auth::answer(challenge, &impi, &uri, &Method::Register, &res, &rand_hex(), self.nc)
            }
            AkaResult::SyncFailure(auts) => {
                // RFC 3310 §3.4: the response with an empty password, and
                // auts.
                let mut c = Auth::answer(challenge, &impi, &uri, &Method::Register, b"", &rand_hex(), self.nc)?;
                c.set_quoted("auts", &encode_auts(&auts));
                Some(c)
            }
            AkaResult::MacFailure => None,
        }
    }

    /// Registers (or with `expires` 0 deregisters): REGISTER, the 401
    /// challenge answered, until a final response other than 401.
    /// Returns the final response.
    pub async fn register(&mut self, expires: u32) -> Response {
        if let Some(sec) = &mut self.sec_agree {
            // A new offer: new SPIs, and the client port not in use.
            let seed = u32::from_str_radix(&rand_hex()[..8], 16).unwrap_or(1) | 0x1000_0000;
            sec.spi_uc = seed;
            sec.spi_us = seed.wrapping_add(1);
            let in_use = sec.agreed.as_ref().map(|a| a.port_uc);
            sec.port_uc = if in_use == Some(sec.ports_uc[0]) {
                sec.ports_uc[1]
            } else {
                sec.ports_uc[0]
            };
        }
        let first = self.register_request(expires, None);
        let mut response = self.send(first).await;
        self.unprotected = false;
        for _ in 0..3 {
            if response.status != 401 {
                break;
            }
            let challenge = Auth::parse(response.headers.get("WWW-Authenticate").expect("a challenge"))
                .expect("a well-formed challenge");
            let credentials = self.answer(&challenge).expect("AUTN verifies");
            self.challenge = Some(challenge);
            self.agree(&response);
            let request = self.register_request(expires, Some(credentials));
            response = self.send(request).await;
        }
        if expires == 0
            && response.status == 200
            && let Some(sec) = &mut self.sec_agree
        {
            sec.agreed = None;
            sec.server = None;
            *sec.current_uc.lock().expect("current") = None;
        }
        response
    }

    /// Registers again with the first REGISTER outside the agreement in
    /// use, so the S-CSCF authenticates and a new agreement replaces it
    /// (TS 33.203 §7.4).
    pub async fn reauthenticate(&mut self, expires: u32) -> Response {
        self.unprotected = true;
        self.register(expires).await
    }

    /// SM6 answered (TS 33.203 §7.2): the first combination on the
    /// P-CSCF's list that the UE offered.
    fn agree(&mut self, challenge: &Response) {
        let (Some(sec), Some((ck, ik))) = (&mut self.sec_agree, self.keys) else {
            return;
        };
        let Some(server) = challenge.headers.get(SECURITY_SERVER) else {
            return;
        };
        let mechanisms = SecMechanism::from_headers(&challenge.headers, SECURITY_SERVER).expect("Security-Server");
        let chosen = mechanisms
            .iter()
            .filter_map(|m| m.ipsec().ok())
            .find(|p| {
                sec.offers
                    .iter()
                    .any(|(a, e)| a.eq_ignore_ascii_case(&p.alg) && e.eq_ignore_ascii_case(&p.ealg))
            })
            .expect("a combination the UE offered");
        let pcscf = self.first_hop.addr.ip();
        let agreed = Agreed {
            alg: chosen.alg.clone(),
            ealg: chosen.ealg.clone(),
            spi_uc: sec.spi_uc,
            spi_us: sec.spi_us,
            spi_pc: chosen.spi_c,
            spi_ps: chosen.spi_s,
            port_uc: sec.port_uc,
            port_us: sec.port_us,
            port_pc: SocketAddr::new(pcscf, chosen.port_c),
            port_ps: SocketAddr::new(pcscf, chosen.port_s),
            ck,
            ik,
        };
        if let Some(f) = &sec.on_agreed {
            f(&agreed);
        }
        *sec.current_uc.lock().expect("current") = Some(agreed.port_uc);
        sec.server = Some(server.to_owned());
        sec.agreed = Some(agreed);
    }

    /// The last challenge the UE answered.
    pub fn last_challenge(&self) -> Option<&Auth> {
        self.challenge.as_ref()
    }
}

/// The algorithm a challenge must name.
pub const ALGORITHM: &str = AKA_V1_MD5;

pub(crate) fn rand_hex() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(1);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("{t:08x}{n:04x}")
}
