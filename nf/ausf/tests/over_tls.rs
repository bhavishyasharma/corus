//! The 5G-AKA tests again, with the NRF, UDR, UDM and AUSF on mutually
//! authenticated TLS (TS 33.501 §13.1.0): registration, discovery and
//! every request over "https", each NF presenting a certificate from the
//! test CA. A process has one SBI identity, so they share one.

use std::sync::OnceLock;

#[path = "five_g_aka.rs"]
mod five_g_aka;

fn setup() {
    static DIR: OnceLock<std::path::PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("corus-ausf-tls-{}", std::process::id()));
        let ca = corus_sbi::tls::test_pki::TestCa::new("operator CA");
        let files = ca.write(&dir, &["127.0.0.1"], Some(uuid::Uuid::new_v4()));
        let tls = corus_sbi::tls::Tls::load(files).unwrap();
        corus_sbi::tls::install(tls).unwrap();
        assert_eq!(corus_sbi::tls::scheme(), "https");
        dir
    });
}
