//! Serving network authorization (TS 33.501 §6.1.2): the AUSF checks that
//! the requesting SEAF is entitled to the serving network name it sent,
//! before asking the UDM for a vector.
//!
//! The serving networks it takes are the PLMNs it serves, and, for requests
//! that the SEPP brings from them, visited PLMNs: a request says which PLMN
//! it comes from (`3gpp-Sbi-Originating-Network-Id`, TS 29.500), which the
//! SEPPs verify, and must name that one.

use corus_sbi::interconnect::{PlmnDomain, originating_plmn};
use corus_sbi::server::ClientIdentity;
use corus_sbi::{Cause, SbiError};
use http::{HeaderMap, StatusCode};

use crate::config::{Config, Plmn};

/// The header naming the PLMN a request came from (TS 29.500).
pub use corus_sbi::interconnect::ORIGINATING_NETWORK_ID;

/// The PLMN of a serving network name (`5G:mnc<MNC>.mcc<MCC>.3gppnetwork.org`,
/// TS 24.501 §9.12.1), or the SNPN of one with `:<NID>`, in upper case: in
/// another the keys would be others than the UE's.
pub(crate) fn plmn_of(serving_network_name: &str) -> Option<PlmnDomain> {
    let name = serving_network_name.strip_prefix("5G:")?;
    let (name, nid) = match name.split_once(':') {
        Some((name, nid)) => (name, Some(nid)),
        None => (name, None),
    };
    let plmn = name.starts_with("mnc").then(|| PlmnDomain::of_fqdn(name))??;
    let (mcc, mnc) = plmn.parts();
    match nid {
        Some(nid) if nid.bytes().any(|b| b.is_ascii_lowercase()) => None,
        Some(nid) => PlmnDomain::snpn(mcc, mnc, nid),
        None => Some(plmn),
    }
}

/// The PLMN a request came from, if it says; an error if that is none.
fn origin(headers: &HeaderMap) -> Result<Option<PlmnDomain>, SbiError> {
    let Some(value) = headers.get(ORIGINATING_NETWORK_ID) else {
        return Ok(None);
    };
    match value.to_str().ok().and_then(originating_plmn) {
        Some(plmn) => Ok(Some(plmn)),
        None => Err(not_authorized(format!(
            "{} is not a PLMN's ID",
            String::from_utf8_lossy(value.as_bytes())
        ))),
    }
}

fn not_authorized(detail: String) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::FORBIDDEN, "SERVING_NETWORK_NOT_AUTHORIZED".into()),
        detail,
    )
}

fn listed(plmns: &[Plmn], plmn: &PlmnDomain) -> bool {
    plmns.iter().any(|p| p.domain().as_ref() == Some(plmn))
}

/// Check the serving network name: of a PLMN served (none configured: any),
/// or of the visited PLMN that the request came from by way of `client`, if
/// that is a roaming partner (none configured: any whose SEPP is).
pub fn authorize(
    config: &Config,
    client: &ClientIdentity,
    headers: &HeaderMap,
    serving_network_name: &str,
) -> Result<(), SbiError> {
    let Some(plmn) = plmn_of(serving_network_name) else {
        return Err(not_authorized(format!(
            "{serving_network_name} is not a PLMN's serving network name"
        )));
    };
    let origin = origin(headers)?;
    if let Some(origin) = origin.as_ref().filter(|o| **o != plmn) {
        return Err(not_authorized(format!(
            "a request from {origin} may not use {serving_network_name}"
        )));
    }
    if config.plmn_list.is_empty() || listed(&config.plmn_list, &plmn) {
        return Ok(());
    }
    // Only a SEPP (or an SCP that got it from one) brings requests from
    // other PLMNs.
    let relayed = match client {
        ClientIdentity::Certificate(identity) => identity.is_relay(),
        ClientIdentity::Cleartext => true,
        ClientIdentity::Anonymous => false,
    };
    if origin.is_none() || !relayed {
        return Err(not_authorized(format!(
            "{serving_network_name} is not a network this AUSF serves"
        )));
    }
    if config.roaming_partners.as_ref().is_some_and(|p| !listed(p, &plmn)) {
        return Err(not_authorized(format!("{plmn} is not a roaming partner")));
    }
    Ok(())
}

/// Whether a request may act on what was authenticated for
/// `serving_network_name`: one from another PLMN only if that is its own.
pub fn may_act_on(headers: &HeaderMap, serving_network_name: &str) -> Result<bool, SbiError> {
    Ok(origin(headers)?.is_none_or(|origin| plmn_of(serving_network_name) == Some(origin)))
}

#[cfg(test)]
mod tests {
    use corus_sbi::tls::Identity;

    use super::*;

    const SN: &str = "5G:mnc001.mcc001.3gppnetwork.org";
    const VISITED: &str = "5G:mnc002.mcc001.3gppnetwork.org";

    fn plmn(mcc: &str, mnc: &str) -> Plmn {
        Plmn {
            mcc: mcc.into(),
            mnc: mnc.into(),
            nid: None,
        }
    }

    fn snpn(nid: &str) -> Plmn {
        Plmn {
            nid: Some(nid.into()),
            ..plmn("001", "01")
        }
    }

    fn serving(plmns: &[Plmn]) -> Config {
        Config {
            plmn_list: plmns.to_vec(),
            ..Default::default()
        }
    }

    fn from(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(ORIGINATING_NETWORK_ID, value.parse().unwrap());
        headers
    }

    fn check(config: &Config, headers: &HeaderMap, name: &str) -> Result<(), SbiError> {
        authorize(config, &ClientIdentity::Cleartext, headers, name)
    }

    fn refused(result: Result<(), SbiError>) -> bool {
        result.is_err_and(|e| {
            e.status == StatusCode::FORBIDDEN && e.problem.cause.as_deref() == Some("SERVING_NETWORK_NOT_AUTHORIZED")
        })
    }

    #[test]
    fn names() {
        assert_eq!(plmn_of(SN), PlmnDomain::new("001", "001"));
        assert_eq!(
            plmn_of("5G:mnc456.mcc123.3gppnetwork.org:000007ED9D3"),
            PlmnDomain::snpn("123", "456", "000007ed9d3")
        );
        for none in [
            "5G:mnc001.mcc001.3gppnetwork.org:000007ed9d3",
            "5G:mnc001.mcc001.3gppnetwork.org:7ED9D3",
            "5G:mnc001.mcc001.3gppnetwork.org:",
            "5G:mnc01.mcc001.3gppnetwork.org",
            "5G:mnc001.mcc001.3gppnetwork.org.evil",
            "5G:evil.mnc001.mcc001.3gppnetwork.org",
            "5G:NSWO",
        ] {
            assert_eq!(plmn_of(none), None, "{none}");
        }
    }

    #[test]
    fn served_plmns() {
        let served = serving(&[plmn("001", "01"), plmn("310", "260")]);
        let none = HeaderMap::new();
        assert!(check(&served, &none, SN).is_ok(), "a two-digit MNC padded");
        assert!(check(&served, &none, "5G:mnc260.mcc310.3gppnetwork.org").is_ok());
        assert!(refused(check(&served, &none, VISITED)));
        assert!(check(&serving(&[]), &none, VISITED).is_ok());
    }

    /// An SNPN's name is its own alone, and not that of the PLMN with its
    /// PLMN ID.
    #[test]
    fn served_snpns() {
        let none = HeaderMap::new();
        let name = |nid: &str| format!("{SN}:{nid}");
        let served = serving(&[snpn("000007ed9d5")]);
        assert!(check(&served, &none, &name("000007ED9D5")).is_ok());
        assert!(refused(check(&served, &none, &name("000007ED9D6"))));
        assert!(refused(check(&served, &none, SN)));
        assert!(refused(check(
            &serving(&[plmn("001", "01")]),
            &none,
            &name("000007ED9D5")
        )));
        // One that comes from an SNPN names that one.
        let any = serving(&[]);
        assert!(check(&any, &from("001-01-000007ed9d5"), &name("000007ED9D5")).is_ok());
        assert!(refused(check(&any, &from("001-01"), &name("000007ED9D5"))));
        assert!(refused(check(&any, &from("001-01-000007ed9d5"), SN)));
        assert!(!may_act_on(&from("001-01"), &name("000007ED9D5")).unwrap());
    }

    #[test]
    fn originating_network() {
        let served = serving(&[plmn("001", "01")]);
        assert!(check(&served, &from("001-01"), SN).is_ok());
        assert!(check(&served, &from("001-001; src: SEPP"), SN).is_ok());
        assert!(refused(check(&served, &from("002-01"), SN)));
        assert!(refused(check(&served, &from("garbage"), SN)));
        assert!(refused(check(&serving(&[]), &from("002-01"), SN)));
    }

    #[test]
    fn visited_networks() {
        let mut home = serving(&[plmn("001", "01")]);
        assert!(check(&home, &from("001-02"), VISITED).is_ok());
        assert!(refused(check(&home, &from("001-03"), VISITED)), "not its own");
        home.roaming_partners = Some(vec![plmn("001", "03")]);
        assert!(refused(check(&home, &from("001-02"), VISITED)));
        home.roaming_partners = Some(vec![plmn("001", "02")]);
        assert!(check(&home, &from("001-02"), VISITED).is_ok());
        // Over TLS, by way of a SEPP; not an AMF that says it is visited.
        let by = |nf_type: &str| {
            let client = ClientIdentity::Certificate(
                Identity {
                    nf_instance_id: None,
                    nf_types: vec![nf_type.into()],
                    dns_names: vec![],
                }
                .into(),
            );
            authorize(&home, &client, &from("001-02"), VISITED)
        };
        assert!(by("SEPP").is_ok());
        assert!(refused(by("AMF")));
    }

    #[test]
    fn what_a_visited_network_authenticated() {
        assert!(may_act_on(&HeaderMap::new(), SN).unwrap());
        assert!(may_act_on(&from("001-02"), VISITED).unwrap());
        assert!(!may_act_on(&from("001-02"), SN).unwrap());
    }
}
