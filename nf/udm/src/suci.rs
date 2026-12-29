//! Subscription identifiers: SUCI to SUPI (TS 23.003 §2.2B, TS 33.501
//! §6.12), the SIDF's part of the UDM: the null scheme, and ECIES Profiles A
//! and B with the home network private keys of the configuration (TS 33.501
//! Annex C).

use std::collections::HashMap;

use anyhow::Context;
use corus_crypto::suci::{PROFILE_A, PROFILE_B, PrivateKey, SuciError, msin_from_bcd};
use corus_sbi::suci::{Suci, is_nai_part};
use corus_sbi::{Cause, SbiError};
use http::StatusCode;

use crate::config::SuciKey;

/// The home network private keys, by Protection Scheme Identifier and Home
/// Network Public Key Identifier.
#[derive(Debug, Default)]
pub struct HomeNetworkKeys(HashMap<(u8, u8), PrivateKey>);

impl HomeNetworkKeys {
    /// Read the configured keys from their files.
    pub fn load(keys: &[SuciKey]) -> anyhow::Result<Self> {
        let mut map = HashMap::new();
        for key in keys {
            let file = key.private_key_file.display();
            let text = std::fs::read_to_string(&key.private_key_file)
                .with_context(|| format!("reading the SUCI private key {file}"))?;
            let bytes = hex::decode(text.trim()).with_context(|| format!("{file}: not hex"))?;
            let private = PrivateKey::from_bytes(key.scheme, &bytes)
                .with_context(|| format!("{file}: SUCI key {} of scheme {}", key.id, key.scheme))?;
            anyhow::ensure!(
                map.insert((key.scheme, key.id), private).is_none(),
                "SUCI key {} of scheme {} is configured twice",
                key.id,
                key.scheme
            );
            tracing::info!(scheme = key.scheme, id = key.id, "SUCI private key loaded");
        }
        Ok(HomeNetworkKeys(map))
    }

    /// Keys given directly, for tests.
    pub fn from_keys(keys: impl IntoIterator<Item = (u8, PrivateKey)>) -> Self {
        HomeNetworkKeys(keys.into_iter().map(|(id, k)| ((k.scheme(), id), k)).collect())
    }
}

/// Resolve a `supiOrSuci` path parameter (TS 29.503 §6.3.3.2.2) to a SUPI.
///
/// A SUPI (`imsi-…`, `nai-…`) is returned as is. A SUCI (TS 29.503 Annex C)
/// of an IMSI or of a network specific identifier is de-concealed; an
/// anonymous one gives the anonymous SUPI of its realm. Errors are those of
/// TS 29.503 Table 6.3.7.3-1.
pub fn resolve(supi_or_suci: &str, keys: &HomeNetworkKeys) -> Result<String, SbiError> {
    if !supi_or_suci.starts_with("suci-") {
        return Ok(supi_or_suci.to_string());
    }
    let suci = Suci::parse(supi_or_suci).ok_or_else(|| invalid_suci(supi_or_suci, "not a SUCI"))?;
    match suci.supi_type {
        0 => imsi(supi_or_suci, &suci, keys),
        1 => network_specific_identifier(supi_or_suci, &suci, keys),
        _ => Err(invalid_suci(
            supi_or_suci,
            "only SUCIs of IMSIs and network specific identifiers (SUPI types 0 and 1) are supported",
        )),
    }
}

fn imsi(text: &str, suci: &Suci<'_>, keys: &HomeNetworkKeys) -> Result<String, SbiError> {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let (mcc, mnc) = suci.home_network.split_once('-').unwrap_or_default();
    if !(mcc.len() == 3 && digits(mcc) && (2..=3).contains(&mnc.len()) && digits(mnc)) {
        return Err(invalid_suci(text, "invalid MCC or MNC"));
    }
    let msin = match scheme_input(text, suci, keys)? {
        None if digits(suci.scheme_output) => suci.scheme_output.to_string(),
        None => return Err(invalid_suci(text, "the null-scheme output must be the MSIN digits")),
        Some(input) => msin_from_bcd(&input).ok_or_else(|| invalid_output("the scheme input is not an MSIN in BCD"))?,
    };
    if mcc.len() + mnc.len() + msin.len() > 15 {
        return Err(invalid_output("the IMSI is longer than 15 digits"));
    }
    Ok(format!("imsi-{mcc}{mnc}{msin}"))
}

/// `nai-<user name>@<realm>`: the user name is what was concealed (TS
/// 33.501 §6.12.2). One left out, with the null scheme, or `anonymous` is
/// an anonymous SUPI's (TS 29.503 Table 6.3.3.2.2-1 NOTE 3).
fn network_specific_identifier(text: &str, suci: &Suci<'_>, keys: &HomeNetworkKeys) -> Result<String, SbiError> {
    let realm = suci.home_network;
    if !is_nai_part(realm) {
        return Err(invalid_suci(text, "not a realm"));
    }
    let username = match scheme_input(text, suci, keys)? {
        None if is_nai_part(suci.scheme_output) => suci.scheme_output.to_string(),
        None => return Err(invalid_suci(text, "the null-scheme output must be a user name")),
        Some(input) => String::from_utf8(input)
            .ok()
            .filter(|name| !name.is_empty() && is_nai_part(name))
            .ok_or_else(|| invalid_output("the scheme input is not a user name"))?,
    };
    Ok(format!("nai-{username}@{realm}"))
}

/// The scheme input that a SUCI conceals, or `None` with the null scheme.
fn scheme_input(text: &str, suci: &Suci<'_>, keys: &HomeNetworkKeys) -> Result<Option<Vec<u8>>, SbiError> {
    let (scheme, key_id) = (suci.protection_scheme, suci.home_network_public_key_id);
    let scheme = match scheme.parse::<u8>() {
        Ok(0) => return Ok(None),
        Ok(scheme @ (PROFILE_A | PROFILE_B)) => scheme,
        _ => {
            return Err(SbiError::new(
                Cause::Other(StatusCode::NOT_IMPLEMENTED, "UNSUPPORTED_PROTECTION_SCHEME".into()),
                format!("protection scheme {scheme} is not supported"),
            ));
        }
    };
    let key = key_id
        .parse::<u8>()
        .ok()
        .and_then(|id| keys.0.get(&(scheme, id)))
        .ok_or_else(|| {
            SbiError::new(
                Cause::Other(StatusCode::FORBIDDEN, "INVALID_HN_PUBLIC_KEY_IDENTIFIER".into()),
                format!("no home network key {key_id} for protection scheme {scheme}"),
            )
        })?;
    let output = hex::decode(suci.scheme_output).map_err(|_| invalid_output("the scheme output is not hex"))?;
    let input = key.deconceal(&output).map_err(|e| {
        tracing::warn!(suci = text, error = %e, "SUCI de-concealment failed");
        invalid_output(match e {
            SuciError::MacMismatch => "the MAC tag does not verify",
            _ => "the scheme output is malformed",
        })
    })?;
    tracing::info!(scheme, key_id, "SUCI de-concealed");
    Ok(Some(input))
}

fn invalid_suci(suci: &str, reason: &str) -> SbiError {
    SbiError::new(Cause::MandatoryIeIncorrect, format!("{suci:?}: {reason}")).with_invalid_param("supiOrSuci", reason)
}

fn invalid_output(reason: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::FORBIDDEN, "INVALID_SCHEME_OUTPUT".into()),
        reason,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The home network keys of TS 33.501 Annex C.4, as key 1 of each scheme.
    fn keys() -> HomeNetworkKeys {
        let a = hex::decode("c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d").unwrap();
        let b = hex::decode("f1ab1074477ebcc7f554ea1c5fc368b1616730155e0041ac447d6301975fecda").unwrap();
        HomeNetworkKeys::from_keys([
            (1, PrivateKey::from_bytes(PROFILE_A, &a).unwrap()),
            (1, PrivateKey::from_bytes(PROFILE_B, &b).unwrap()),
        ])
    }

    const PROFILE_A_OUTPUT: &str =
        "b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457dcb02352410cddd9e730ef3fa87";
    const PROFILE_B_OUTPUT: &str =
        "039aab8376597021e855679a9778ea0b67396e68c66df32c0f41e9acca2da9b9d146a33fc2716ac7dae96aa30a4d";

    #[test]
    fn null_scheme() {
        let keys = HomeNetworkKeys::default();
        assert_eq!(
            resolve("suci-0-001-01-0000-0-0-0000000001", &keys).unwrap(),
            "imsi-001010000000001"
        );
        assert_eq!(
            resolve("suci-0-310-410-0000-0-0-123456789", &keys).unwrap(),
            "imsi-310410123456789"
        );
    }

    /// TS 33.501 Annex C.4.3.1 and C.4.4.1: MCC 274, MNC 012, MSIN
    /// 001002086.
    #[test]
    fn ecies_profiles() {
        let keys = keys();
        let a = format!("suci-0-274-012-0000-1-1-{PROFILE_A_OUTPUT}");
        assert_eq!(resolve(&a, &keys).unwrap(), "imsi-274012001002086");
        let b = format!("suci-0-274-012-0000-2-1-{}", PROFILE_B_OUTPUT.to_uppercase());
        assert_eq!(resolve(&b, &keys).unwrap(), "imsi-274012001002086");
    }

    #[test]
    fn ecies_failures() {
        let keys = keys();
        let err = resolve(&format!("suci-0-274-012-0000-1-2-{PROFILE_A_OUTPUT}"), &keys).unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        assert_eq!(err.cause(), Some("INVALID_HN_PUBLIC_KEY_IDENTIFIER"));

        let mut tampered = PROFILE_A_OUTPUT.to_string();
        tampered.replace_range(70..72, "00");
        let err = resolve(&format!("suci-0-274-012-0000-1-1-{tampered}"), &keys).unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        assert_eq!(err.cause(), Some("INVALID_SCHEME_OUTPUT"));

        // Profile A's output given as Profile B's.
        let err = resolve(&format!("suci-0-274-012-0000-2-1-{PROFILE_A_OUTPUT}"), &keys).unwrap_err();
        assert_eq!(err.cause(), Some("INVALID_SCHEME_OUTPUT"));
        let err = resolve("suci-0-274-012-0000-1-1-zz", &keys).unwrap_err();
        assert_eq!(err.cause(), Some("INVALID_SCHEME_OUTPUT"));
    }

    /// TS 33.501 Annex C.4.2.2, C.4.3.2 and C.4.4.2: the SUPI
    /// verylongusername1@3gpp.com.
    #[test]
    fn network_specific_identifiers() {
        const SUPI: &str = "nai-verylongusername1@3gpp.com";
        let keys = keys();
        let a = "977D8B2FDAA7B64AA700D04227D5B440630EA4EC50F9082273A26BB678C92222\
                 8E358A1582ADB15322C10E515141D2039A12E1D7783A97F1AC";
        let b = "03759BB22C563D9F4A6B3C1419E543FC2F39D6823F02A9D71162B39399218B244B\
                 BE22D8B9F856A52ED381CD7EAF4CF2D5253CDDC61A0A7882EB";
        for suci in [
            "suci-1-3gpp.com-0-0-0-verylongusername1".to_string(),
            format!("suci-1-3gpp.com-0-1-1-{a}"),
            format!("suci-1-3gpp.com-0-2-1-{b}"),
        ] {
            assert_eq!(resolve(&suci, &keys).unwrap(), SUPI);
        }
        // With another realm it is another SUPI: the realm is not concealed.
        let other = resolve(&format!("suci-1-my-plant.example-0-1-1-{a}"), &keys).unwrap();
        assert_eq!(other, "nai-verylongusername1@my-plant.example");
        // Anonymous SUCIs, with and without the user name.
        for (output, supi) in [("anonymous", "nai-anonymous@operator.com"), ("", "nai-@operator.com")] {
            let suci = format!("suci-1-operator.com-3456-0-0-{output}");
            assert_eq!(resolve(&suci, &keys).unwrap(), supi);
        }
    }

    /// What was concealed goes into URIs: only a user name that can.
    #[test]
    fn bad_user_names() {
        use corus_crypto::suci::conceal;
        let keys = keys();
        let public = keys.0[&(PROFILE_A, 1)].public_key();
        for name in [&b"a/../b"[..], b"a@b", b"a?b", b"a%2fb", b"\xff"] {
            let output = hex::encode(conceal(PROFILE_A, &public, &[0x42; 32], name).unwrap());
            let err = resolve(&format!("suci-1-example.com-0-1-1-{output}"), &keys).unwrap_err();
            assert_eq!(err.status, StatusCode::FORBIDDEN);
            assert_eq!(err.cause(), Some("INVALID_SCHEME_OUTPUT"));
        }
        for bad in [
            "suci-1-example.com-0-0-0-a/b",
            "suci-1-exam/ple.com-0-0-0-a",
            "suci-2-example.com-0-0-0-a",
        ] {
            assert_eq!(
                resolve(bad, &keys).unwrap_err().status,
                StatusCode::BAD_REQUEST,
                "{bad}"
            );
        }
    }

    #[test]
    fn supi_passes_through() {
        let keys = HomeNetworkKeys::default();
        assert_eq!(resolve("imsi-001010000000001", &keys).unwrap(), "imsi-001010000000001");
    }

    #[test]
    fn rejects_bad_sucis() {
        let keys = HomeNetworkKeys::default();
        let err = resolve("suci-0-001-01-0000-3-1-abcdef", &keys).unwrap_err();
        assert_eq!(err.status, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(err.cause(), Some("UNSUPPORTED_PROTECTION_SCHEME"));
        let err = resolve("suci-0-001-01-0000-1-1-abcdef", &keys).unwrap_err();
        assert_eq!(err.cause(), Some("INVALID_HN_PUBLIC_KEY_IDENTIFIER"), "no keys");
        assert_eq!(
            resolve("suci-0-001-01", &keys).unwrap_err().status,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            resolve("suci-0-001-01-0000-0-0-12ab", &keys).unwrap_err().status,
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn loads_keys_from_files() {
        let dir = std::env::temp_dir().join(format!("corus-udm-suci-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("profile-a.key");
        std::fs::write(
            &file,
            "c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d\n",
        )
        .unwrap();
        let config = |scheme| SuciKey {
            id: 7,
            scheme,
            private_key_file: file.clone(),
        };
        let keys = HomeNetworkKeys::load(&[config(PROFILE_A)]).unwrap();
        let a = format!("suci-0-274-012-0000-1-7-{PROFILE_A_OUTPUT}");
        assert_eq!(resolve(&a, &keys).unwrap(), "imsi-274012001002086");
        assert!(HomeNetworkKeys::load(&[config(PROFILE_A), config(PROFILE_A)]).is_err());
        assert!(HomeNetworkKeys::load(&[config(9)]).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
