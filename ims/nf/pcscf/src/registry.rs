//! What the P-CSCF keeps of each UE's registration (TS 24.229 §5.2.2):
//! learnt from the REGISTER it forwarded and the 200 that answered it.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Instant;

use corus_sip::{NameAddr, Uri};

/// CK and IK.
pub type Keys = ([u8; 16], [u8; 16]);

/// A UE registered through this P-CSCF, by the flow it registered over.
#[derive(Debug, Clone)]
pub struct UeRegistration {
    /// The address the UE sends from: requests from it are the UE's.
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
    /// CK and IK from the challenge, for the security associations
    /// (TS 33.203 §7): kept, not used until IPsec is.
    pub keys: Option<Keys>,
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
    /// CK and IK of challenges in progress, by IMPI.
    keys: Mutex<HashMap<String, Keys>>,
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

    pub fn stash_keys(&self, impi: &str, ck: [u8; 16], ik: [u8; 16]) {
        self.keys.lock().expect("keys").insert(impi.to_owned(), (ck, ik));
    }

    pub fn take_keys(&self, impi: &str) -> Option<Keys> {
        self.keys.lock().expect("keys").remove(impi)
    }

    /// Drops expired registrations; returns how many.
    pub fn expire(&self, now: Instant) -> usize {
        let mut map = self.by_flow.lock().expect("registry");
        let before = map.len();
        map.retain(|_, r| r.expires > now);
        before - map.len()
    }
}
