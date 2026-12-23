//! Serving network authorization (TS 33.501 §6.1.2): the AUSF checks that
//! the requesting SEAF is entitled to the serving network name it sent,
//! before asking the UDM for a vector.
//!
//! The serving networks it takes are the PLMNs it serves. A request that
//! came from another PLMN (`3gpp-Sbi-Originating-Network-Id`, TS 29.500)
//! must name that PLMN. Visited networks need a SEPP, which
//! corus does not have yet.

use corus_sbi::{Cause, SbiError};
use http::{HeaderMap, StatusCode};

use crate::config::Plmn;

/// The header naming the PLMN a request came from (TS 29.500).
pub const ORIGINATING_NETWORK_ID: &str = "3gpp-sbi-originating-network-id";

/// The MCC and three-digit MNC of a serving network name
/// (`5G:mnc<MNC>.mcc<MCC>.3gppnetwork.org`, TS 24.501 §9.12.1, with an
/// optional `:<NID>` for an SNPN).
fn plmn_of(serving_network_name: &str) -> Option<(&str, &str)> {
    let rest = serving_network_name.strip_prefix("5G:mnc")?;
    let (mnc, rest) = rest.split_once(".mcc")?;
    let (mcc, rest) = rest.split_once('.')?;
    let rest = rest.strip_prefix("3gppnetwork.org")?;
    if !(rest.is_empty() || rest.starts_with(':')) {
        return None;
    }
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    (digits(mcc, 3) && digits(mnc, 3)).then_some((mcc, mnc))
}

/// Whether `plmn` is the PLMN of the name's MCC and three-digit MNC.
fn is(plmn: &Plmn, mcc: &str, mnc: &str) -> bool {
    plmn.mcc == mcc && format!("{:0>3}", plmn.mnc) == mnc
}

/// The PLMN of a `3gpp-Sbi-Originating-Network-Id` value: `<mcc>-<mnc>`,
/// then an optional NID and `; src: ...`.
fn originating(value: &str) -> Option<Plmn> {
    let id = value.split(';').next()?.trim();
    let mut parts = id.split('-');
    let (mcc, mnc) = (parts.next()?, parts.next()?);
    let digits = |s: &str, n: &[usize]| n.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    (digits(mcc, &[3]) && digits(mnc, &[2, 3])).then(|| Plmn {
        mcc: mcc.to_string(),
        mnc: mnc.to_string(),
    })
}

fn not_authorized(detail: String) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::FORBIDDEN, "SERVING_NETWORK_NOT_AUTHORIZED".into()),
        detail,
    )
}

/// Check the serving network name against the PLMNs served (none: any) and
/// the PLMN the request came from, if it says.
pub fn authorize(served: &[Plmn], headers: &HeaderMap, serving_network_name: &str) -> Result<(), SbiError> {
    let Some((mcc, mnc)) = plmn_of(serving_network_name) else {
        return Err(not_authorized(format!(
            "{serving_network_name} is not a PLMN's serving network name"
        )));
    };
    if !served.is_empty() && !served.iter().any(|p| is(p, mcc, mnc)) {
        return Err(not_authorized(format!(
            "{serving_network_name} is not a network this AUSF serves"
        )));
    }
    if let Some(value) = headers.get(ORIGINATING_NETWORK_ID) {
        let from = value.to_str().ok().and_then(originating);
        if !from.is_some_and(|p| is(&p, mcc, mnc)) {
            return Err(not_authorized(format!(
                "a request from {} may not use {serving_network_name}",
                String::from_utf8_lossy(value.as_bytes())
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SN: &str = "5G:mnc001.mcc001.3gppnetwork.org";

    fn plmn(mcc: &str, mnc: &str) -> Plmn {
        Plmn {
            mcc: mcc.into(),
            mnc: mnc.into(),
        }
    }

    fn from(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(ORIGINATING_NETWORK_ID, value.parse().unwrap());
        headers
    }

    fn refused(result: Result<(), SbiError>) -> bool {
        result.is_err_and(|e| {
            e.status == StatusCode::FORBIDDEN && e.problem.cause.as_deref() == Some("SERVING_NETWORK_NOT_AUTHORIZED")
        })
    }

    #[test]
    fn names() {
        assert_eq!(plmn_of(SN), Some(("001", "001")));
        assert_eq!(
            plmn_of("5G:mnc456.mcc123.3gppnetwork.org:000007ED9D3"),
            Some(("123", "456"))
        );
        assert_eq!(plmn_of("5G:mnc01.mcc001.3gppnetwork.org"), None);
        assert_eq!(plmn_of("5G:mnc001.mcc001.3gppnetwork.org.evil"), None);
        assert_eq!(plmn_of("5G:NSWO"), None);
    }

    #[test]
    fn served_plmns() {
        let served = [plmn("001", "01"), plmn("310", "260")];
        let none = HeaderMap::new();
        assert!(authorize(&served, &none, SN).is_ok(), "a two-digit MNC padded");
        assert!(authorize(&served, &none, "5G:mnc260.mcc310.3gppnetwork.org").is_ok());
        assert!(refused(authorize(&served, &none, "5G:mnc002.mcc001.3gppnetwork.org")));
        assert!(authorize(&[], &none, "5G:mnc002.mcc001.3gppnetwork.org").is_ok());
    }

    #[test]
    fn originating_network() {
        let served = [plmn("001", "01")];
        assert!(authorize(&served, &from("001-01"), SN).is_ok());
        assert!(authorize(&served, &from("001-001; src: SEPP"), SN).is_ok());
        assert!(refused(authorize(&served, &from("002-01"), SN)));
        assert!(refused(authorize(&served, &from("garbage"), SN)));
        assert!(refused(authorize(&[], &from("002-01"), SN)));
    }
}
