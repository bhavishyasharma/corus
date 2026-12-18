//! A CSCF's NF profile (TS 29.510 `NFType` `PCSCF`, `ICSCF`, `SCSCF`).

use std::net::SocketAddr;

use corus_sbi::nrf::{NrfClient, NrfConfig, Registration, Service, advertised, nf_profile};
use corus_sbi_models::NnrfNfManagementNfProfile as NfProfile;
use uuid::Uuid;

pub const PCSCF: &str = "PCSCF";
pub const ICSCF: &str = "ICSCF";
pub const SCSCF: &str = "SCSCF";

/// The profile of a CSCF at `addr` (its SBI address if it serves one,
/// else its SIP address), with the services it offers over the SBI, if
/// any.
pub fn profile(
    nf_instance_id: Uuid,
    nf_type: &str,
    config: &NrfConfig,
    addr: SocketAddr,
    services: &[Service],
) -> NfProfile {
    nf_profile(nf_instance_id, nf_type, advertised(config, addr), services)
}

/// Keeps the profile registered until the registration is stopped.
pub fn register(nrf: NrfClient, profile: NfProfile) -> Registration {
    Registration::start(nrf, profile)
}
