//! Data networks beyond the default one (Network Instance, TS 29.244
//! §5.2.1; several N6s): which a session's uplink goes to.
//!
//! The default data network is N6's ([`crate::config::N6Config`]). Each of
//! [`crate::config::Config::n6_networks`] serves the Network Instances it
//! lists; a session whose uplink FAR (or downlink PDR) names one of them
//! has its UE's uplink routed there ([`UeRouting`]: on Linux, a rule for
//! the UE's address to that network's routing table). Downlink needs no
//! choice: the XDP program is on every N6 interface.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;

/// Routes a UE's uplink to a data network.
pub trait UeRouting: Send + Sync + std::fmt::Debug {
    /// Route the uplink from `ue` to network `network` (an index into
    /// `n6_networks`), or to the default one.
    fn route(&self, ue: Ipv4Addr, network: Option<usize>);
}

/// Routing kept in memory: where each UE's uplink goes. For tests, and
/// when there is no datapath.
#[derive(Debug, Default)]
pub struct Recorded {
    pub routes: Mutex<HashMap<Ipv4Addr, usize>>,
}

impl UeRouting for Recorded {
    fn route(&self, ue: Ipv4Addr, network: Option<usize>) {
        let mut routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        match network {
            Some(n) => routes.insert(ue, n),
            None => routes.remove(&ue),
        };
    }
}
