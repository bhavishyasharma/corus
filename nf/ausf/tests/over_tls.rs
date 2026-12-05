//! The 5G-AKA tests again, with the NRF, UDR, UDM and AUSF on mutually
//! authenticated TLS (TS 33.501 §13.1.0): registration, discovery and
//! every request over "https", each NF presenting a certificate from the
//! test CA. A process has one SBI identity, so they share one: an SCP's,
//! whose requests the NRF takes as possibly other NFs' (TS 33.501
//! §13.3.1.2), since these NFs' are not that certificate's NF instance or
//! type. The NRF's checks of an NF's own certificate are corus-nrf's tests.
//! The NFs are reached by their FQDN, which the certificate names (TS
//! 33.310 §6.1.3c.3 NOTE 2), at the address their profiles give with it;
//! the NRF's name stands in the operator's DNS.

use std::sync::OnceLock;

#[path = "five_g_aka.rs"]
mod five_g_aka;

/// Every NF's here: they share the process's identity.
const FQDN: &str = "nf.5gc.mnc001.mcc001.3gppnetwork.org";

fn fqdn() -> Option<String> {
    Some(FQDN.into())
}

fn setup() {
    static DIR: OnceLock<std::path::PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("corus-ausf-tls-{}", std::process::id()));
        let ca = corus_sbi::tls::test_pki::TestCa::new("operator CA");
        let files = ca.write_for(&dir, &[FQDN], Some(uuid::Uuid::new_v4()), &["SCP"]);
        corus_sbi::client::learn(FQDN, std::net::Ipv4Addr::LOCALHOST.into());
        let tls = corus_sbi::tls::Tls::load(files).unwrap();
        corus_sbi::tls::install(tls).unwrap();
        assert_eq!(corus_sbi::tls::scheme(), "https");
        dir
    });
}
