//! The UDR resources the UDM uses (TS 29.504, TS 29.505).

use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::nrf::NrfClient;
use corus_sbi::{Cause, SbiError};
use corus_sbi_models::{AuthEvent, AuthenticationSubscription};
use http::StatusCode;
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct UdrClient {
    client: SbiClient,
    location: Location,
}

/// Where the UDR is.
#[derive(Debug, Clone)]
enum Location {
    /// A configured apiRoot.
    Fixed(String),
    /// Discovered through the NRF (which caches results).
    Discovered(NrfClient),
}

/// The outcome of a conditional update.
#[derive(Debug, PartialEq, Eq)]
pub enum Update {
    Applied,
    /// A JSON Patch `test` failed: the resource changed since it was read.
    Conflict,
}

impl UdrClient {
    /// A UDR at a fixed apiRoot.
    pub fn fixed(client: SbiClient, api_root: &str) -> Self {
        UdrClient {
            client,
            location: Location::Fixed(api_root.trim_end_matches('/').to_string()),
        }
    }

    /// A UDR discovered through the NRF.
    pub fn discovered(client: SbiClient, nrf: NrfClient) -> Self {
        UdrClient {
            client,
            location: Location::Discovered(nrf),
        }
    }

    /// `{apiRoot}/nudr-dr/v2/subscription-data`
    async fn base(&self) -> Result<String, SbiError> {
        let root = match &self.location {
            Location::Fixed(root) => root.clone(),
            Location::Discovered(nrf) => nrf
                .discover_api_root("UDR", "UDM", "nudr-dr")
                .await
                .map_err(upstream)?
                .ok_or_else(|| SbiError::new(Cause::SystemFailure, "no UDR found through the NRF"))?,
        };
        Ok(format!("{root}/nudr-dr/v2/subscription-data"))
    }

    /// The UE's authentication subscription, or `None` if the UDR has none.
    pub async fn authentication_subscription(
        &self,
        supi: &str,
    ) -> Result<Option<AuthenticationSubscription>, SbiError> {
        let url = format!(
            "{}/{supi}/authentication-data/authentication-subscription",
            self.base().await?
        );
        match self.client.get(&url).await {
            Ok(response) => response
                .body
                .map(Some)
                .ok_or_else(|| upstream("empty authentication subscription")),
            Err(ClientError::Problem(p)) if p.status == StatusCode::NOT_FOUND => Ok(None),
            Err(e) => Err(upstream(e)),
        }
    }

    /// Apply a JSON Patch to the authentication subscription. A failed `test`
    /// operation is reported as [`Update::Conflict`].
    pub async fn patch_authentication_subscription(&self, supi: &str, ops: &Value) -> Result<Update, SbiError> {
        let url = format!(
            "{}/{supi}/authentication-data/authentication-subscription",
            self.base().await?
        );
        match self.client.patch::<_, Value>(&url, ops).await {
            Ok(_) => Ok(Update::Applied),
            // The UDR answers a failed `test` with 400 INVALID_MSG_FORMAT.
            Err(ClientError::Problem(p)) if p.cause() == Some(Cause::InvalidMsgFormat.as_str()) => Ok(Update::Conflict),
            Err(e) => Err(upstream(e)),
        }
    }

    /// A provisioned data set (TS 29.505 `provisioned-data/{resource}`), or
    /// `None` if the UDR has none. The UDR keeps it for any serving PLMN.
    pub async fn provisioned(&self, supi: &str, serving_plmn: &str, resource: &str) -> Result<Option<Value>, SbiError> {
        let url = format!(
            "{}/{supi}/{serving_plmn}/provisioned-data/{resource}",
            self.base().await?
        );
        match self.client.get::<Value>(&url).await {
            Ok(response) => Ok(response.body),
            Err(ClientError::Problem(p)) if p.status == StatusCode::NOT_FOUND => Ok(None),
            Err(e) => Err(upstream(e)),
        }
    }

    pub async fn put_authentication_status(&self, supi: &str, event: &AuthEvent) -> Result<(), SbiError> {
        let url = format!(
            "{}/{supi}/authentication-data/authentication-status",
            self.base().await?
        );
        self.client
            .put::<_, Value>(&url, event)
            .await
            .map(drop)
            .map_err(upstream)
    }

    pub async fn delete_authentication_status(&self, supi: &str) -> Result<(), SbiError> {
        let url = format!(
            "{}/{supi}/authentication-data/authentication-status",
            self.base().await?
        );
        match self.client.delete::<Value>(&url).await {
            Ok(_) => Ok(()),
            Err(ClientError::Problem(p)) if p.status == StatusCode::NOT_FOUND => Ok(()),
            Err(e) => Err(upstream(e)),
        }
    }
}

/// A UDR failure is a system failure of this UDM towards its consumer; the
/// detail goes to the log.
fn upstream(e: impl std::fmt::Display) -> SbiError {
    tracing::error!(error = %e, "UDR request failed");
    SbiError::new(Cause::SystemFailure, "the UDR request failed")
}
