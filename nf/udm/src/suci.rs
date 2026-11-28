//! Subscription identifiers: SUCI to SUPI (TS 23.003 §2.2B, TS 33.501 §6.12).

use corus_sbi::{Cause, SbiError};
use http::StatusCode;

/// Resolve a `supiOrSuci` path parameter (TS 29.503 §6.3.3.2.2) to a SUPI.
///
/// A SUPI (`imsi-…`, `nai-…`) is returned as is. A SUCI
/// `suci-<type>-<mcc>-<mnc>-<routing indicator>-<scheme>-<key id>-<output>`
/// is de-concealed; only the null scheme (0) is supported so far.
pub fn resolve(supi_or_suci: &str) -> Result<String, SbiError> {
    if !supi_or_suci.starts_with("suci-") {
        return Ok(supi_or_suci.to_string());
    }
    let parts: Vec<&str> = supi_or_suci.split('-').collect();
    let [_, supi_type, mcc, mnc, _routing, scheme, _key_id, output] = parts[..] else {
        return Err(invalid_suci(supi_or_suci, "expected 8 fields"));
    };
    if supi_type != "0" {
        return Err(invalid_suci(
            supi_or_suci,
            "only IMSI-based SUCIs (SUPI type 0) are supported",
        ));
    }
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !(mcc.len() == 3 && digits(mcc) && (2..=3).contains(&mnc.len()) && digits(mnc)) {
        return Err(invalid_suci(supi_or_suci, "invalid MCC or MNC"));
    }
    match scheme {
        "0" if digits(output) && mcc.len() + mnc.len() + output.len() <= 15 => Ok(format!("imsi-{mcc}{mnc}{output}")),
        "0" => Err(invalid_suci(
            supi_or_suci,
            "the null-scheme output must be the MSIN digits",
        )),
        _ => Err(SbiError::new(
            Cause::Other(StatusCode::NOT_IMPLEMENTED, "UNSUPPORTED_PROTECTION_SCHEME".into()),
            format!("protection scheme {scheme} is not supported yet; only the null scheme is"),
        )),
    }
}

fn invalid_suci(suci: &str, reason: &str) -> SbiError {
    SbiError::new(Cause::MandatoryIeIncorrect, format!("{suci:?}: {reason}")).with_invalid_param("supiOrSuci", reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_scheme() {
        assert_eq!(
            resolve("suci-0-001-01-0000-0-0-0000000001").unwrap(),
            "imsi-001010000000001"
        );
        assert_eq!(
            resolve("suci-0-310-410-0000-0-0-123456789").unwrap(),
            "imsi-310410123456789"
        );
    }

    #[test]
    fn supi_passes_through() {
        assert_eq!(resolve("imsi-001010000000001").unwrap(), "imsi-001010000000001");
    }

    #[test]
    fn rejects_bad_sucis() {
        let err = resolve("suci-0-001-01-0000-1-1-abcdef").unwrap_err();
        assert_eq!(err.status, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(err.cause(), Some("UNSUPPORTED_PROTECTION_SCHEME"));
        assert_eq!(resolve("suci-0-001-01").unwrap_err().status, StatusCode::BAD_REQUEST);
        assert_eq!(
            resolve("suci-0-001-01-0000-0-0-12ab").unwrap_err().status,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            resolve("suci-1-001-01-0000-0-0-1234").unwrap_err().status,
            StatusCode::BAD_REQUEST
        );
    }
}
