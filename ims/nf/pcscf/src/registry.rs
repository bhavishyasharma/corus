//! What the P-CSCF keeps of each UE's registration (TS 24.229 §5.2.2):
//! learnt from the REGISTER it forwarded and the 200 that answered it.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use corus_sip::{NameAddr, Uri};

use crate::secagree::Agreement;

/// A UE registered through this P-CSCF, by the flow it registered over.
#[derive(Debug, Clone)]
pub struct UeRegistration {
    /// The address the UE sends from: requests from it are the UE's. With
    /// IPsec, its protected client port.
    pub flow: SocketAddr,
    pub impi: Option<String>,
    /// The public identity it registered.
    pub impu: String,
    /// P-Associated-URI: the identities it may use, the default first.
    pub associated: Vec<NameAddr>,
    /// Service-Route: the route of its originating requests.
    pub service_route: Vec<NameAddr>,
    /// The contact it registered.
    pub contact: Uri,
    pub expires: Instant,
    /// The security agreement it registered over (TS 33.203 §7).
    pub security: Option<Arc<Agreement>>,
    /// The Call-ID of this P-CSCF's reg event subscription for the UE.
    pub subscription: Option<String>,
}

impl UeRegistration {
    /// Whether the UE may assert this identity.
    pub fn may_use(&self, uri: &Uri) -> bool {
        let wanted = corus_cscf::public_identity(uri);
        self.associated
            .iter()
            .any(|a| corus_cscf::public_identity(&a.uri).eq_ignore_ascii_case(&wanted))
    }

    /// The default public identity: the first associated one, or the one
    /// registered.
    pub fn default_identity(&self) -> Uri {
        self.associated
            .first()
            .map(|a| a.uri.clone())
            .or_else(|| Uri::parse(&self.impu).ok())
            .unwrap_or_else(|| self.contact.clone())
    }
}

#[derive(Debug, Default)]
pub struct Registry {
    by_flow: Mutex<HashMap<SocketAddr, UeRegistration>>,
}

impl Registry {
    pub fn by_flow(&self, flow: SocketAddr) -> Option<UeRegistration> {
        let now = Instant::now();
        self.by_flow
            .lock()
            .expect("registry")
            .get(&flow)
            .filter(|r| r.expires > now)
            .cloned()
    }

    pub fn insert(&self, registration: UeRegistration) {
        self.by_flow
            .lock()
            .expect("registry")
            .insert(registration.flow, registration);
    }

    pub fn remove(&self, flow: SocketAddr) -> Option<UeRegistration> {
        self.by_flow.lock().expect("registry").remove(&flow)
    }

    /// The UE with security associations whose protected server port is
    /// `addr`.
    pub fn by_server(&self, addr: SocketAddr) -> Option<UeRegistration> {
        let now = Instant::now();
        self.by_flow
            .lock()
            .expect("registry")
            .values()
            .find(|r| r.expires > now && r.security.as_ref().is_some_and(|a| a.ue_server() == addr))
            .cloned()
    }

    /// The registrations of an IMPI.
    /// The registration whose Contact is at `addr`.
    pub fn by_contact(&self, addr: SocketAddr) -> Option<UeRegistration> {
        let now = Instant::now();
        let at = |uri: &Uri| {
            let sip = uri.as_sip()?;
            let ip: std::net::IpAddr = match &sip.host {
                corus_sip::Host::V4(a) => (*a).into(),
                corus_sip::Host::V6(a) => (*a).into(),
                corus_sip::Host::Name(_) => return None,
            };
            Some(SocketAddr::new(ip, sip.port.unwrap_or(corus_sip::PORT)))
        };
        self.by_flow
            .lock()
            .expect("registry")
            .values()
            .find(|r| r.expires > now && at(&r.contact) == Some(addr))
            .cloned()
    }

    pub fn by_impi(&self, impi: &str) -> Vec<UeRegistration> {
        self.by_flow
            .lock()
            .expect("registry")
            .values()
            .filter(|r| r.impi.as_deref() == Some(impi))
            .cloned()
            .collect()
    }

    /// Drops expired registrations; returns them.
    pub fn expire(&self, now: Instant) -> Vec<UeRegistration> {
        let mut map = self.by_flow.lock().expect("registry");
        let gone: Vec<SocketAddr> = map.iter().filter(|(_, r)| r.expires <= now).map(|(k, _)| *k).collect();
        gone.iter().filter_map(|k| map.remove(k)).collect()
    }
}
