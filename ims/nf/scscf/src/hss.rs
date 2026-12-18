//! The HSS, over `Nhss_imsUEAU`, `Nhss_imsUECM` and `Nhss_imsSDM`
//! (TS 29.562).

use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::nrf::NrfClient;
use serde_json::{Value, json};

/// Why an HSS request failed, as the registrar answers it.
#[derive(Debug)]
pub enum HssError {
    /// The HSS does not know the user (`USER_NOT_FOUND`), or the
    /// identities do not belong together: 403.
    Forbidden(String),
    /// Another S-CSCF serves the user (`IDENTITY_ALREADY_REGISTERED`).
    AlreadyRegistered,
    /// No HSS, or it failed: 500 or 480.
    Unavailable(String),
}

impl std::fmt::Display for HssError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HssError::Forbidden(c) => write!(f, "refused by the HSS: {c}"),
            HssError::AlreadyRegistered => write!(f, "another S-CSCF serves the user"),
            HssError::Unavailable(e) => write!(f, "HSS unavailable: {e}"),
        }
    }
}

fn hss_error(e: ClientError) -> HssError {
    match e {
        ClientError::Problem(p) => match p.cause() {
            Some("USER_NOT_FOUND" | "IDENTITIES_DO_NOT_MATCH" | "ERROR_IN_REGISTRATION_TYPE") => {
                HssError::Forbidden(p.cause().unwrap_or_default().to_owned())
            }
            Some("IDENTITY_ALREADY_REGISTERED") => HssError::AlreadyRegistered,
            _ => HssError::Unavailable(format!("{} {}", p.status, p.cause().unwrap_or_default())),
        },
        other => HssError::Unavailable(other.to_string()),
    }
}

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
pub struct Hss {
    client: SbiClient,
    nrf: Option<NrfClient>,
    api_root: Option<String>,
}

impl Hss {
    pub fn new(client: SbiClient, nrf: Option<NrfClient>, api_root: Option<String>) -> Hss {
        Hss { client, nrf, api_root }
    }

    /// The apiRoot of the HSS serving an identity: the configured one,
    /// or one the NRF finds by it (TS 29.510 `ims-private-identity`,
    /// `ims-public-identity`).
    async fn root(&self, service: &str, param: &str, identity: &str) -> Result<String, HssError> {
        if let Some(root) = &self.api_root {
            return Ok(root.clone());
        }
        let nrf = self
            .nrf
            .as_ref()
            .ok_or_else(|| HssError::Unavailable("no HSS configured and no NRF".into()))?;
        nrf.discover_api_root_with("HSS", "SCSCF", service, &[(param, identity.to_owned())])
            .await
            .map_err(|e| HssError::Unavailable(e.to_string()))?
            .ok_or_else(|| HssError::Unavailable(format!("no HSS found for {identity}")))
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
        let root = self.root("nhss-ims-ueau", "ims-private-identity", impi).await?;
        let url = format!("{root}/nhss-ims-ueau/v1/{impi}/security-information/generate-sip-auth-data");
        let mut body = json!({
            "cscfServerName": server_name,
            "sipAuthenticationScheme": "DIGEST-AKAV1-MD5",
            "sipNumberAuthItems": count,
        });
        if let Some((rand, auts)) = resync {
            body["resynchronizationInfo"] = json!({ "rand": hex::encode(rand), "auts": hex::encode(auts) });
        }
        let response = self.client.post::<_, Value>(&url, &body).await.map_err(hss_error)?;
        let vectors: Vec<Vector> = response
            .body
            .as_ref()
            .and_then(|b| b["3gAkaAvs"].as_array())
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
    /// `impu-…` or `impi-…`. Returns the HSS's answer, if any.
    pub async fn registration(&self, ims_ue_id: &str, body: Value) -> Result<Option<Value>, HssError> {
        let (param, identity) = match ims_ue_id.split_once('-') {
            Some(("impi", id)) => ("ims-private-identity", id),
            Some((_, id)) => ("ims-public-identity", id),
            None => ("ims-public-identity", ims_ue_id),
        };
        let root = self.root("nhss-ims-uecm", param, identity).await?;
        let url = format!("{root}/nhss-ims-uecm/v1/{ims_ue_id}/scscf-registration");
        let response = self.client.put::<_, Value>(&url, &body).await.map_err(hss_error)?;
        Ok(response.body)
    }

    /// The user's IMS profile (TS 29.562 §5.3.2.2.4).
    pub async fn profile(&self, impu: &str) -> Result<Value, HssError> {
        let root = self.root("nhss-ims-sdm", "ims-public-identity", impu).await?;
        let url = format!("{root}/nhss-ims-sdm/v1/{impu}/ims-data/profile-data");
        let response = self.client.get::<Value>(&url).await.map_err(hss_error)?;
        Ok(response.body.unwrap_or_default())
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
