//! The 5G-AKA tests again, with the NRF, UDR, UDM and AUSF on mutually
//! authenticated TLS (TS 33.501 §13.1.0): registration, discovery and
//! every request over "https", each NF presenting a certificate from the
//! test CA. A process has one SBI identity, so they share one: an SCP's,
//! whose requests the NRF takes as possibly other NFs' (TS 33.501
//! §13.3.1.2), since these NFs' are not that certificate's NF instance or
//! type. The NRF's checks of an NF's own certificate are corus-nrf's tests.

use std::sync::OnceLock;

#[path = "five_g_aka.rs"]
mod five_g_aka;

fn setup() {
    static DIR: OnceLock<std::path::PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("corus-ausf-tls-{}", std::process::id()));
        let ca = corus_sbi::tls::test_pki::TestCa::new("operator CA");
        let files = ca.write_for(&dir, &["127.0.0.1"], Some(uuid::Uuid::new_v4()), &["SCP"]);
        let tls = corus_sbi::tls::Tls::load(files).unwrap();
        corus_sbi::tls::install(tls).unwrap();
        assert_eq!(corus_sbi::tls::scheme(), "https");
        dir
    });
}
