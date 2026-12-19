//! The security agreement with UEs (TS 33.203 §7.2, Annex H; TS 24.229
//! §5.2.2): what each UE offers, the agreements made, and their security
//! associations.
//!
//! - SM1, the first REGISTER, carries the UE's `Security-Client`: its
//!   algorithms, SPIs and protected ports ([`Security::offer`]).
//! - SM6, the 401 with CK and IK: this P-CSCF picks the algorithms, its
//!   SPIs and a protected client port, sets up the SAs, and answers with
//!   `Security-Server` ([`Security::challenge`]).
//! - SM7, the REGISTER over the new SAs, echoes `Security-Server` in
//!   `Security-Verify` and repeats `Security-Client`
//!   ([`Security::verify`]).
//! - SM12, the 200, puts the agreement into use ([`Security::promote`]).
//!
//! An agreement not completed in time is released, and so is one a later
//! authentication replaces (§7.4.2a; old SAs are dropped at once rather
//! than after their pending transactions).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use corus_sip::ims::{SECURITY_CLIENT, SECURITY_VERIFY};
use corus_sip::secagree::{Ipsec3gpp, SecMechanism};
use corus_sip::{Headers, Peer};

use crate::ipsec::{self, Algorithms, Dir, Flow, Kernel, Sa};

/// Why an offer is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// `Security-Client` is malformed.
    Malformed,
    /// No `ipsec-3gpp` combination this P-CSCF supports (§7.3.2.1).
    Unacceptable,
    /// The UE's protected client port is already in an agreement (§7.1
    /// rule 3).
    PortInUse,
}

/// What a UE offered in SM1.
#[derive(Debug, Clone)]
struct Offer {
    ue: IpAddr,
    client: Vec<SecMechanism>,
    algorithms: Algorithms,
    params: Ipsec3gpp,
}

/// An agreement and its four SAs.
#[derive(Debug)]
pub struct Agreement {
    pub impi: String,
    pub ue: IpAddr,
    pub algorithms: Algorithms,
    /// The UE's SPIs and protected ports.
    pub spi_uc: u32,
    pub spi_us: u32,
    pub port_uc: u16,
    pub port_us: u16,
    /// This P-CSCF's.
    pub spi_pc: u32,
    pub spi_ps: u32,
    pub port_pc: SocketAddr,
    pub port_ps: SocketAddr,
    /// `Security-Server` as sent, and `Security-Client` as received.
    pub server: Vec<SecMechanism>,
    client: Vec<SecMechanism>,
    /// The SAs, with the direction of their policies here.
    pub sas: Vec<(Sa, Dir)>,
}

impl Agreement {
    /// The UE's protected client port: where its requests come from.
    pub fn ue_client(&self) -> SocketAddr {
        SocketAddr::new(self.ue, self.port_uc)
    }

    /// The UE's protected server port.
    pub fn ue_server(&self) -> SocketAddr {
        SocketAddr::new(self.ue, self.port_us)
    }

    /// How to reach the UE over UDP: its server port from this P-CSCF's
    /// client port.
    pub fn to_ue(&self) -> Peer {
        Peer::udp(self.ue_server()).via_local(self.port_pc)
    }

    /// Whether `Security-Verify` echoes this agreement's `Security-Server`.
    pub fn verifies(&self, headers: &Headers) -> bool {
        SecMechanism::from_headers(headers, SECURITY_VERIFY).is_ok_and(|v| v == self.server)
    }

    /// `Security-Server` as a header value.
    pub fn server_header(&self) -> String {
        self.server
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// The outcome of checking a protected REGISTER against the agreement
/// in progress.
#[derive(Debug, PartialEq, Eq)]
pub enum Verified {
    /// SM7, over the new SAs, consistent with SM1 and SM6.
    Ok,
    /// SM7 whose security lines differ (§7.3.2.3).
    Mismatch,
    /// Not over the new SAs.
    NotPending,
}

/// The security agreements of one P-CSCF.
#[derive(Debug)]
pub struct Security {
    kernel: Arc<dyn Kernel>,
    /// The protected server port, fixed for all UEs.
    pub port_ps: SocketAddr,
    /// The protected client ports, used in turn: each authentication
    /// takes another (§7.4).
    ports_pc: Vec<SocketAddr>,
    supported: Vec<Algorithms>,
    auth_timeout: Duration,
    offers: Mutex<HashMap<String, Offer>>,
    pending: Mutex<HashMap<String, (Arc<Agreement>, Instant)>>,
    spis: Mutex<HashSet<u32>>,
    /// The UE client ports of agreements in use (`(ip, port_uc)`).
    in_use: Mutex<HashSet<SocketAddr>>,
    /// Agreements ended by a deregistration whose SAs stay a while
    /// ([`Security::release_later`]), until when.
    lingering: Mutex<Vec<(Arc<Agreement>, Instant)>>,
}

/// How long a deregistered UE's SAs stay: 64*T1, as long as the UE may
/// retransmit its REGISTER (RFC 3261 §17.2.2, Timer J).
pub const LINGER: Duration = Duration::from_secs(32);

impl Security {
    pub fn new(
        kernel: Arc<dyn Kernel>,
        port_ps: SocketAddr,
        ports_pc: Vec<SocketAddr>,
        confidentiality: bool,
        auth_timeout: Duration,
    ) -> Security {
        Security {
            kernel,
            port_ps,
            ports_pc,
            supported: ipsec::supported(confidentiality),
            auth_timeout,
            offers: Mutex::default(),
            pending: Mutex::default(),
            spis: Mutex::default(),
            in_use: Mutex::default(),
            lingering: Mutex::default(),
        }
    }

    /// Records SM1's offer (§7.2): the first combination on this P-CSCF's
    /// list that the UE offers.
    pub fn offer(&self, impi: &str, ue: IpAddr, headers: &Headers) -> Result<(), Refusal> {
        let client = SecMechanism::from_headers(headers, SECURITY_CLIENT).map_err(|_| Refusal::Malformed)?;
        let offered: Vec<Ipsec3gpp> = client
            .iter()
            .filter(|m| m.is_ipsec_3gpp())
            .filter_map(|m| m.ipsec().ok())
            .filter(|p| p.prot.eq_ignore_ascii_case("esp") && p.mode.eq_ignore_ascii_case("trans"))
            .collect();
        let (algorithms, params) = self
            .supported
            .iter()
            .find_map(|a| offered.iter().find(|p| a.is(&p.alg, &p.ealg)).map(|p| (*a, p.clone())))
            .ok_or(Refusal::Unacceptable)?;
        if self
            .in_use
            .lock()
            .expect("in use")
            .contains(&SocketAddr::new(ue, params.port_c))
        {
            return Err(Refusal::PortInUse);
        }
        self.offers.lock().expect("offers").insert(
            impi.to_owned(),
            Offer {
                ue,
                client,
                algorithms,
                params,
            },
        );
        Ok(())
    }

    /// SM6: the agreement for the offer of `impi`, with its SAs set up;
    /// its `Security-Server`. None if the UE offered nothing. The client
    /// port differs from `previous`, the UE's agreement in use.
    pub fn challenge(
        &self,
        impi: &str,
        ck: &[u8; 16],
        ik: &[u8; 16],
        previous: Option<SocketAddr>,
        local: IpAddr,
    ) -> std::io::Result<Option<String>> {
        let Some(offer) = self.offers.lock().expect("offers").get(impi).cloned() else {
            return Ok(None);
        };
        // §7.3.1.4: a new challenge ends the registration in progress.
        self.abandon(impi);
        // A deregistered agreement's SAs may hold the ports the new one
        // takes.
        let lingering: Vec<Arc<Agreement>> = {
            let mut l = self.lingering.lock().expect("lingering");
            let (mine, others) = l.drain(..).partition(|(a, _)| a.impi == impi);
            *l = others;
            mine.into_iter().map(|(a, _)| a).collect()
        };
        for a in lingering {
            self.release(&a);
        }
        let port_pc = self
            .ports_pc
            .iter()
            .copied()
            .find(|p| Some(*p) != previous)
            .unwrap_or(self.ports_pc[0]);
        let p = &offer.params;
        let (spi_pc, spi_ps) = self.allocate_spis(&[p.spi_c, p.spi_s]);
        let ue = offer.ue;
        let port_ps = SocketAddr::new(local, self.port_ps.port());
        let port_pc = SocketAddr::new(local, port_pc.port());
        let sa = |src: SocketAddr, dst: SocketAddr, spi: u32, downlink: bool, from_server: bool| Sa {
            src,
            dst,
            spi,
            transform: ipsec::transform(offer.algorithms, ck, ik, Flow { downlink, from_server }),
        };
        let (uc, us) = (SocketAddr::new(ue, p.port_c), SocketAddr::new(ue, p.port_s));
        let sas = vec![
            (sa(uc, port_ps, spi_ps, false, false), Dir::In),
            (sa(us, port_pc, spi_pc, false, true), Dir::In),
            (sa(port_pc, us, p.spi_s, true, false), Dir::Out),
            (sa(port_ps, uc, p.spi_c, true, true), Dir::Out),
        ];
        let server = self
            .supported
            .iter()
            .enumerate()
            .map(|(i, a)| {
                let mut m = Ipsec3gpp {
                    alg: a.integrity.name().into(),
                    ealg: a.encryption.name().into(),
                    prot: "esp".into(),
                    mode: "trans".into(),
                    spi_c: spi_pc,
                    spi_s: spi_ps,
                    port_c: port_pc.port(),
                    port_s: port_ps.port(),
                }
                .to_mechanism();
                // Descending preference (RFC 3329 §2.2).
                let q = 0.9 - 0.1 * i as f32;
                m.params.set("q", Some(&format!("{:.1}", q.max(0.1))));
                m
            })
            .collect();
        let agreement = Arc::new(Agreement {
            impi: impi.to_owned(),
            ue,
            algorithms: offer.algorithms,
            spi_uc: p.spi_c,
            spi_us: p.spi_s,
            port_uc: p.port_c,
            port_us: p.port_s,
            spi_pc,
            spi_ps,
            port_pc,
            port_ps,
            server,
            client: offer.client,
            sas,
        });
        if let Err(e) = self.install(&agreement) {
            self.release(&agreement);
            return Err(e);
        }
        let header = agreement.server_header();
        tracing::info!(
            impi,
            alg = offer.algorithms.integrity.name(),
            ealg = offer.algorithms.encryption.name(),
            spi_pc,
            spi_ps,
            "security associations set up"
        );
        self.pending
            .lock()
            .expect("pending")
            .insert(impi.to_owned(), (agreement, Instant::now() + self.auth_timeout));
        Ok(Some(header))
    }

    /// SM7: whether a protected REGISTER from `flow` is the response over
    /// the new SAs, and consistent (§7.2).
    pub fn verify(&self, impi: &str, flow: SocketAddr, headers: &Headers) -> Verified {
        let pending = self.pending.lock().expect("pending");
        let Some((agreement, _)) = pending.get(impi).filter(|(a, _)| a.ue_client() == flow) else {
            return Verified::NotPending;
        };
        let client = SecMechanism::from_headers(headers, SECURITY_CLIENT);
        if agreement.verifies(headers) && client.is_ok_and(|c| c == agreement.client) {
            Verified::Ok
        } else {
            Verified::Mismatch
        }
    }

    /// SM12: the agreement in progress for `impi` over `flow`, now in
    /// use.
    pub fn promote(&self, impi: &str, flow: SocketAddr) -> Option<Arc<Agreement>> {
        let mut pending = self.pending.lock().expect("pending");
        if pending.get(impi).is_none_or(|(a, _)| a.ue_client() != flow) {
            return None;
        }
        let (agreement, _) = pending.remove(impi)?;
        self.offers.lock().expect("offers").remove(impi);
        self.in_use.lock().expect("in use").insert(agreement.ue_client());
        Some(agreement)
    }

    /// How many agreements are in use.
    pub fn in_use(&self) -> usize {
        self.in_use.lock().expect("in use").len()
    }

    /// The agreement in progress for a flow, if any (for the responses
    /// to its SM7).
    pub fn pending_for(&self, flow: SocketAddr) -> Option<Arc<Agreement>> {
        self.pending
            .lock()
            .expect("pending")
            .values()
            .find(|(a, _)| a.ue_client() == flow)
            .map(|(a, _)| a.clone())
    }

    /// The deregistered agreement of a flow whose SAs are still there,
    /// if any (for the 200 to the deregistration, and its
    /// retransmissions).
    pub fn lingering_for(&self, flow: SocketAddr) -> Option<Arc<Agreement>> {
        self.lingering
            .lock()
            .expect("lingering")
            .iter()
            .rev()
            .find(|(a, _)| a.ue_client() == flow)
            .map(|(a, _)| a.clone())
    }

    /// Ends the agreement in progress for `impi`, if any.
    pub fn abandon(&self, impi: &str) {
        let gone = self.pending.lock().expect("pending").remove(impi);
        if let Some((agreement, _)) = gone {
            self.release(&agreement);
        }
    }

    /// Deletes an agreement's SAs and frees its SPIs.
    pub fn release(&self, agreement: &Agreement) {
        for (sa, dir) in &agreement.sas {
            if let Err(e) = self.kernel.delete_policy(sa, *dir) {
                tracing::debug!(spi = sa.spi, error = %e, "IPsec policy not deleted");
            }
            if let Err(e) = self.kernel.delete_state(sa) {
                tracing::debug!(spi = sa.spi, error = %e, "IPsec SA not deleted");
            }
        }
        let mut spis = self.spis.lock().expect("spis");
        spis.remove(&agreement.spi_pc);
        spis.remove(&agreement.spi_ps);
        self.in_use.lock().expect("in use").remove(&agreement.ue_client());
        tracing::debug!(impi = agreement.impi, "security associations released");
    }

    /// Ends an agreement now, but leaves its SAs for [`LINGER`]: the 200
    /// to the UE's deregistration goes back over them (TS 33.203 §7.4: a
    /// response goes over the SA its request came on), and so do the
    /// answers to its retransmissions.
    pub fn release_later(&self, agreement: &Arc<Agreement>, now: Instant) {
        self.in_use.lock().expect("in use").remove(&agreement.ue_client());
        self.lingering
            .lock()
            .expect("lingering")
            .push((agreement.clone(), now + LINGER));
    }

    /// Releases the agreements in progress past their time, and the SAs
    /// of deregistered ones past [`LINGER`].
    pub fn expire(&self, now: Instant) {
        let done: Vec<Arc<Agreement>> = {
            let mut l = self.lingering.lock().expect("lingering");
            let (done, left) = l.drain(..).partition(|(_, until)| *until <= now);
            *l = left;
            done.into_iter().map(|(a, _)| a).collect()
        };
        for agreement in done {
            self.release(&agreement);
        }
        let gone: Vec<Arc<Agreement>> = {
            let mut pending = self.pending.lock().expect("pending");
            let impis: Vec<String> = pending
                .iter()
                .filter(|(_, (_, deadline))| *deadline <= now)
                .map(|(k, _)| k.clone())
                .collect();
            impis.iter().filter_map(|k| pending.remove(k)).map(|(a, _)| a).collect()
        };
        for agreement in gone {
            tracing::info!(impi = agreement.impi, "security agreement not completed in time");
            self.release(&agreement);
        }
    }

    fn install(&self, agreement: &Agreement) -> std::io::Result<()> {
        for (sa, dir) in &agreement.sas {
            self.kernel.add_state(sa)?;
            self.kernel.add_policy(sa, *dir)?;
        }
        Ok(())
    }

    /// Two SPIs for the inbound SAs: unused, and not the UE's (§7.1).
    fn allocate_spis(&self, theirs: &[u32]) -> (u32, u32) {
        let mut spis = self.spis.lock().expect("spis");
        let mut take = || loop {
            let mut b = [0u8; 4];
            getrandom::fill(&mut b).expect("random SPI");
            // 0–255 are reserved (RFC 4303 §2.1).
            let spi = u32::from_be_bytes(b).max(0x1000);
            if !theirs.contains(&spi) && spis.insert(spi) {
                return spi;
            }
        };
        (take(), take())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipsec::NoKernel;

    const UE: &str = "192.0.2.1";

    fn security(kernel: Arc<NoKernel>) -> Security {
        Security::new(
            kernel,
            "198.51.100.1:5100".parse().unwrap(),
            vec![
                "198.51.100.1:5101".parse().unwrap(),
                "198.51.100.1:5102".parse().unwrap(),
            ],
            true,
            Duration::from_secs(60),
        )
    }

    fn sm1() -> Headers {
        let mut h = Headers::default();
        h.push(
            SECURITY_CLIENT,
            "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=1111;spi-s=2222;port-c=31000;port-s=31001, \
             ipsec-3gpp;alg=hmac-sha2-256-128;ealg=aes-cbc;spi-c=1111;spi-s=2222;port-c=31000;port-s=31001",
        );
        h
    }

    #[test]
    fn an_agreement() {
        let kernel = Arc::new(NoKernel::default());
        let s = security(kernel.clone());
        let ue: IpAddr = UE.parse().unwrap();
        s.offer("alice", ue, &sm1()).unwrap();
        let header = s
            .challenge("alice", &[1; 16], &[2; 16], None, "198.51.100.1".parse().unwrap())
            .unwrap()
            .unwrap();
        assert!(header.starts_with("ipsec-3gpp;alg=null;ealg=aes-gcm-us"), "{header}");
        assert_eq!(kernel.log().iter().filter(|e| e.starts_with("add-state")).count(), 4);

        // SM7 from the UE's client port, echoing SM6 and repeating SM1.
        let flow = SocketAddr::new(ue, 31000);
        let mut sm7 = sm1();
        sm7.push(SECURITY_VERIFY, header.clone());
        assert_eq!(s.verify("alice", flow, &sm7), Verified::Ok);
        assert_eq!(s.verify("alice", SocketAddr::new(ue, 9), &sm7), Verified::NotPending);
        let mut tampered = sm1();
        tampered.push(SECURITY_VERIFY, header.replace("aes-gcm-us", "null"));
        assert_eq!(s.verify("alice", flow, &tampered), Verified::Mismatch);

        let a = s.promote("alice", flow).unwrap();
        assert_eq!(a.algorithms, ipsec::PREFERENCE[3], "the UE's sha2-256 with aes-cbc");
        assert_eq!(a.to_ue().addr, SocketAddr::new(ue, 31001));
        assert_eq!(a.to_ue().local, Some(a.port_pc));
        assert!(![1111, 2222].contains(&a.spi_pc) && a.spi_pc != a.spi_ps);
        assert_eq!(s.offer("alice", ue, &sm1()), Err(Refusal::PortInUse), "§7.1 rule 3");

        s.release(&a);
        assert_eq!(kernel.log().iter().filter(|e| e.starts_with("delete-state")).count(), 4);
        s.offer("alice", ue, &sm1()).unwrap();
    }

    #[test]
    fn refusals_and_timeouts() {
        let kernel = Arc::new(NoKernel::default());
        let s = security(kernel.clone());
        let ue: IpAddr = UE.parse().unwrap();
        let mut md5 = Headers::default();
        md5.push(
            SECURITY_CLIENT,
            "ipsec-3gpp;alg=hmac-md5-96;spi-c=1;spi-s=2;port-c=3;port-s=4",
        );
        assert_eq!(
            s.offer("bob", ue, &md5),
            Err(Refusal::Unacceptable),
            "removed from Annex H"
        );

        s.offer("bob", ue, &sm1()).unwrap();
        let local = "198.51.100.1".parse().unwrap();
        s.challenge("bob", &[1; 16], &[2; 16], None, local).unwrap();
        let first = s.pending_for(SocketAddr::new(ue, 31000)).unwrap();
        // Another challenge replaces the agreement, on the other client port.
        s.challenge("bob", &[1; 16], &[2; 16], Some(first.port_pc), local)
            .unwrap();
        let second = s.pending_for(SocketAddr::new(ue, 31000)).unwrap();
        assert_ne!(first.port_pc, second.port_pc);
        assert_eq!(kernel.log().iter().filter(|e| e.starts_with("delete-state")).count(), 4);

        s.expire(Instant::now() + Duration::from_secs(61));
        assert!(s.pending_for(SocketAddr::new(ue, 31000)).is_none());
    }

    /// A deregistered UE's SAs stay for the 200 and retransmissions, until
    /// LINGER or a new challenge for it.
    #[test]
    fn deregistered_sas_linger() {
        let kernel = Arc::new(NoKernel::default());
        let s = security(kernel.clone());
        let ue: IpAddr = UE.parse().unwrap();
        let local = "198.51.100.1".parse().unwrap();
        let flow = SocketAddr::new(ue, 31000);
        let agree = |s: &Security| {
            s.offer("carol", ue, &sm1()).unwrap();
            s.challenge("carol", &[1; 16], &[2; 16], None, local).unwrap();
            s.promote("carol", flow).unwrap()
        };
        let deleted = || kernel.log().iter().filter(|e| e.starts_with("delete-state")).count();

        let now = Instant::now();
        s.release_later(&agree(&s), now);
        assert_eq!(s.in_use(), 0, "no longer in use");
        assert!(s.lingering_for(flow).is_some(), "the 200 still goes over it");
        assert_eq!(deleted(), 0, "but its SAs stay");
        s.expire(now + LINGER - Duration::from_secs(1));
        assert_eq!(deleted(), 0);
        s.expire(now + LINGER);
        assert_eq!(deleted(), 4);
        assert!(s.lingering_for(flow).is_none());

        // Registering again at once: the new challenge clears them.
        s.release_later(&agree(&s), now);
        s.offer("carol", ue, &sm1()).unwrap();
        s.challenge("carol", &[1; 16], &[2; 16], None, local).unwrap();
        assert_eq!(deleted(), 8);
        s.expire(now + LINGER);
        assert_eq!(deleted(), 8, "released once");
    }
}
