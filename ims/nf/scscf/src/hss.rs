//! The HSS, over `Nhss_imsUEAU`, `Nhss_imsUECM` and `Nhss_imsSDM`
//! (TS 29.562).

use corus_cscf::hss::HssClient;
pub use corus_cscf::hss::HssError;
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::NrfClient;
use serde_json::{Value, json};

/// One IMS AKA vector (TS 29.562 `3GAkaAv`).
#[derive(Debug, Clone)]
pub struct Vector {
    pub rand: [u8; 16],
    pub xres: Vec<u8>,
    pub autn: [u8; 16],
    pub ck: [u8; 16],
    pub ik: [u8; 16],
}

fn hex_field<const N: usize>(v: &Value, name: &str) -> Option<[u8; N]> {
    hex::decode(v[name].as_str()?).ok()?.try_into().ok()
}

#[derive(Debug, Clone)]
pub struct Hss(HssClient);

impl Hss {
    pub fn new(client: SbiClient, nrf: Option<NrfClient>, api_root: Option<String>) -> Hss {
        Hss(HssClient::new(client, nrf, api_root, "SCSCF"))
    }

    /// Generate SIP auth data (TS 29.562 §5.4.2.2): `count` vectors for
    /// IMS AKA, after resynchronisation with `(RAND, AUTS)` if given.
    pub async fn vectors(
        &self,
        impi: &str,
        server_name: &str,
        count: u32,
        resync: Option<(&[u8; 16], &[u8; 14])>,
    ) -> Result<Vec<Vector>, HssError> {
        let mut body = json!({
            "cscfServerName": server_name,
            "sipAuthenticationScheme": "DIGEST-AKAV1-MD5",
            "sipNumberAuthItems": count,
        });
        if let Some((rand, auts)) = resync {
            body["resynchronizationInfo"] = json!({ "rand": hex::encode(rand), "auts": hex::encode(auts) });
        }
        let response = self
            .0
            .post(
                "nhss-ims-ueau",
                impi,
                "security-information/generate-sip-auth-data",
                &body,
            )
            .await?;
        let vectors: Vec<Vector> = response["3gAkaAvs"]
            .as_array()
            .map(|avs| {
                avs.iter()
                    .filter_map(|av| {
                        Some(Vector {
                            rand: hex_field(av, "rand")?,
                            xres: hex::decode(av["xres"].as_str()?).ok()?,
                            autn: hex_field(av, "autn")?,
                            ck: hex_field(av, "ck")?,
                            ik: hex_field(av, "ik")?,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        if vectors.is_empty() {
            return Err(HssError::Unavailable("no vectors".into()));
        }
        Ok(vectors)
    }

    /// S-CSCF registration or deregistration (TS 29.562 §5.2.2.2): PUT
    /// `scscf-registration` with `imsRegistrationType`. `ims_ue_id` is
    /// `impu-…` or `impi-…`. Returns the HSS's answer.
    pub async fn registration(&self, ims_ue_id: &str, body: Value) -> Result<Value, HssError> {
        self.0
            .put("nhss-ims-uecm", ims_ue_id, "scscf-registration", &body)
            .await
    }

    /// The IMSI that goes with an IMPI (TS 29.562 §5.3.2.2.2.3, the
    /// private identities of `impu` with `impi`).
    pub async fn imsi(&self, impu: &str, impi: &str) -> Result<Option<String>, HssError> {
        let path = format!("identities/private-identities?impi={}", corus_sbi::nrf::percent(impi));
        let ids = self.0.get("nhss-ims-sdm", impu, &path).await?;
        Ok(ids["privateIdentities"].as_array().and_then(|l| {
            l.iter()
                .find(|i| i["privateIdentityType"] == "IMSI")
                .and_then(|i| i["privateIdentity"].as_str().map(str::to_owned))
        }))
    }

    /// The user's IMS profile (TS 29.562 §5.3.2.2.4).
    pub async fn profile(&self, impu: &str) -> Result<Value, HssError> {
        self.0.get("nhss-ims-sdm", impu, "ims-data/profile-data").await
    }
}

/// The implicit registration set of `impu` in a profile: the public
/// identities of its service profile, the default first (TS 23.228
/// §4.3.3.4).
pub fn implicit_registration_set(profile: &Value, impu: &str) -> Vec<String> {
    let Some(profiles) = profile["imsServiceProfiles"].as_array() else {
        return vec![impu.to_owned()];
    };
    for p in profiles {
        let ids: Vec<(&str, bool, bool)> = p["publicIdentifierList"]
            .as_array()
            .map(|l| {
                l.iter()
                    .filter_map(|i| {
                        let pi = &i["publicIdentity"];
                        Some((
                            pi["imsPublicId"].as_str()?,
                            pi["irsIsDefault"].as_bool().unwrap_or(false),
                            i["barringIndication"].as_bool().unwrap_or(false),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        if ids.iter().any(|(id, _, _)| same_identity(id, impu)) {
            let mut set: Vec<(&str, bool)> = ids.iter().filter(|i| !i.2).map(|i| (i.0, i.1)).collect();
            set.sort_by_key(|(_, default)| !*default);
            return set.into_iter().map(|(id, _)| id.to_owned()).collect();
        }
    }
    vec![impu.to_owned()]
}

/// Whether two public identities are the same: SIP URIs compare with the
/// scheme and host case-insensitively.
pub fn same_identity(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn irs() {
        let profile = json!({ "imsServiceProfiles": [{ "publicIdentifierList": [
            { "publicIdentity": { "imsPublicId": "tel:+1555", "irsIsDefault": false } },
            { "publicIdentity": { "imsPublicId": "sip:a@ims", "irsIsDefault": true } },
            { "publicIdentity": { "imsPublicId": "sip:barred@ims" }, "barringIndication": true },
        ]}]});
        assert_eq!(
            implicit_registration_set(&profile, "tel:+1555"),
            ["sip:a@ims", "tel:+1555"]
        );
        assert_eq!(implicit_registration_set(&profile, "sip:other@ims"), ["sip:other@ims"]);
    }
}
