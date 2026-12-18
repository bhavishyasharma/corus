//! A CSCF's client of the HSS (TS 29.562 `Nhss_ims*`): the HSS serving a
//! user, configured or discovered through the NRF by the user's identity
//! (TS 29.510 `ims-private-identity`, `ims-public-identity`), and its
//! errors.

use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::nrf::NrfClient;
use serde_json::Value;

/// Why an HSS request failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HssError {
    /// The HSS answered with an application error: its cause, such as
    /// `USER_NOT_FOUND` or `IDENTITIES_DO_NOT_MATCH`.
    Refused(String),
    /// No HSS, or it could not answer.
    Unavailable(String),
}

impl HssError {
    pub fn cause(&self) -> Option<&str> {
        match self {
            HssError::Refused(c) => Some(c),
            HssError::Unavailable(_) => None,
        }
    }
}

impl std::fmt::Display for HssError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HssError::Refused(c) => write!(f, "refused by the HSS: {c}"),
            HssError::Unavailable(e) => write!(f, "HSS unavailable: {e}"),
        }
    }
}

impl std::error::Error for HssError {}

fn hss_error(e: ClientError) -> HssError {
    match e {
        ClientError::Problem(p) if p.status.is_client_error() => match p.cause() {
            Some(cause) => HssError::Refused(cause.to_owned()),
            None => HssError::Unavailable(format!("{} without a cause", p.status)),
        },
        ClientError::Problem(p) => HssError::Unavailable(format!("{} {}", p.status, p.cause().unwrap_or_default())),
        other => HssError::Unavailable(other.to_string()),
    }
}

/// The NRF discovery parameter for an identity: `impi-…` and bare private
/// identities by `ims-private-identity`; `impu-…`, `sip:` and `tel:` by
/// `ims-public-identity`.
pub fn discovery_param(identity: &str) -> (&'static str, &str) {
    if let Some(impi) = identity.strip_prefix("impi-") {
        ("ims-private-identity", impi)
    } else if let Some(impu) = identity.strip_prefix("impu-") {
        ("ims-public-identity", impu)
    } else if identity.starts_with("sip:") || identity.starts_with("sips:") || identity.starts_with("tel:") {
        ("ims-public-identity", identity)
    } else {
        ("ims-private-identity", identity)
    }
}

#[derive(Debug, Clone)]
pub struct HssClient {
    client: SbiClient,
    nrf: Option<NrfClient>,
    api_root: Option<String>,
    /// This CSCF's NF type, for discovery.
    requester: &'static str,
}

impl HssClient {
    pub fn new(client: SbiClient, nrf: Option<NrfClient>, api_root: Option<String>, requester: &'static str) -> Self {
        HssClient {
            client,
            nrf,
            api_root,
            requester,
        }
    }

    /// The apiRoot of the HSS serving `identity` for `service`.
    pub async fn root(&self, service: &str, identity: &str) -> Result<String, HssError> {
        if let Some(root) = &self.api_root {
            return Ok(root.clone());
        }
        let nrf = self
            .nrf
            .as_ref()
            .ok_or_else(|| HssError::Unavailable("no HSS configured and no NRF".into()))?;
        let (param, value) = discovery_param(identity);
        nrf.discover_api_root_with("HSS", self.requester, service, &[(param, value.to_owned())])
            .await
            .map_err(|e| HssError::Unavailable(e.to_string()))?
            .ok_or_else(|| HssError::Unavailable(format!("no HSS found for {identity}")))
    }

    /// `GET {apiRoot}/{service}/v1/{identity}/{path}`.
    pub async fn get(&self, service: &str, identity: &str, path: &str) -> Result<Value, HssError> {
        let url = format!("{}/{service}/v1/{identity}/{path}", self.root(service, identity).await?);
        let response = self.client.get::<Value>(&url).await.map_err(hss_error)?;
        Ok(response.body.unwrap_or_default())
    }

    /// `POST {apiRoot}/{service}/v1/{identity}/{path}`.
    pub async fn post(&self, service: &str, identity: &str, path: &str, body: &Value) -> Result<Value, HssError> {
        let url = format!("{}/{service}/v1/{identity}/{path}", self.root(service, identity).await?);
        let response = self.client.post::<_, Value>(&url, body).await.map_err(hss_error)?;
        Ok(response.body.unwrap_or_default())
    }

    /// `PUT {apiRoot}/{service}/v1/{identity}/{path}`.
    pub async fn put(&self, service: &str, identity: &str, path: &str, body: &Value) -> Result<Value, HssError> {
        let url = format!("{}/{service}/v1/{identity}/{path}", self.root(service, identity).await?);
        let response = self.client.put::<_, Value>(&url, body).await.map_err(hss_error)?;
        Ok(response.body.unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_params() {
        assert_eq!(discovery_param("impi-a@ims"), ("ims-private-identity", "a@ims"));
        assert_eq!(discovery_param("impu-sip:a@ims"), ("ims-public-identity", "sip:a@ims"));
        assert_eq!(discovery_param("tel:+1555"), ("ims-public-identity", "tel:+1555"));
        assert_eq!(discovery_param("a@ims"), ("ims-private-identity", "a@ims"));
    }
}
