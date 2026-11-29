//! Policy data from the UDR (Nudr_DR, TS 29.519): the subscriber
//! categories in a UE's access and mobility and session management policy
//! data, which the PCF's rules can match.
//!
//! A UE without policy data has no categories. If the UDR cannot be
//! reached, the PCF decides without them and says so in its log, rather
//! than refusing the UE service.
//!
//! The PCF subscribes to changes of the policy data it decided from
//! (`policy-data/subs-to-notify`), to decide again when they change.

use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::nrf::NrfClient;
use http::StatusCode;
use serde_json::{Value, json};

/// Where the UDR is.
#[derive(Debug, Clone)]
enum Location {
    Fixed(String),
    Discovered(NrfClient),
}

#[derive(Debug, Clone)]
pub struct UdrClient {
    client: SbiClient,
    location: Location,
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

    /// `{apiRoot}/nudr-dr/v2/policy-data/ues/{supi}`
    async fn base(&self, supi: &str) -> Result<String, String> {
        Ok(format!("{}/ues/{}", self.policy_data().await?, percent(supi)))
    }

    /// `{apiRoot}/nudr-dr/v2/policy-data`
    async fn policy_data(&self) -> Result<String, String> {
        let root = match &self.location {
            Location::Fixed(root) => root.clone(),
            Location::Discovered(nrf) => nrf
                .discover_api_root("UDR", "PCF", "nudr-dr")
                .await
                .map_err(|e| e.to_string())?
                .ok_or("no UDR found through the NRF")?,
        };
        Ok(format!("{root}/nudr-dr/v2/policy-data"))
    }

    /// Subscribe to changes of the UE's `resource` (`am-data`, `sm-data`):
    /// the subscription's URI, or `None` if the UDR did not take it.
    pub async fn subscribe(&self, supi: &str, resource: &str, notification_uri: &str) -> Option<String> {
        let result = async {
            let monitored = format!("{}/{resource}", self.base(supi).await?);
            let url = format!("{}/subs-to-notify", self.policy_data().await?);
            let body = json!({ "notificationUri": notification_uri, "monitoredResourceUris": [monitored] });
            let response = self
                .client
                .post::<_, Value>(&url, &body)
                .await
                .map_err(|e| e.to_string())?;
            response
                .headers
                .get(http::header::LOCATION)
                .and_then(|l| l.to_str().ok())
                .map(str::to_string)
                .ok_or_else(|| "no Location".to_string())
        }
        .await;
        match result {
            Ok(location) => Some(location),
            Err(e) => {
                tracing::warn!(%supi, resource, error = %e, "subscribing to policy data changes failed");
                None
            }
        }
    }

    /// End a subscription to policy data changes.
    pub async fn unsubscribe(&self, subscription: &str) {
        if let Err(e) = self.client.delete::<Value>(subscription).await {
            tracing::warn!(%subscription, error = %e, "unsubscribing from policy data changes failed");
        }
    }

    /// `ReadAccessAndMobilityPolicyData`: the UE's subscriber categories.
    pub async fn am_categories(&self, supi: &str) -> Vec<String> {
        self.categories(supi, "am-data", |doc| doc["subscCats"].clone()).await
    }

    /// `ReadUEPolicySet`: the UE's subscriber categories for UE policy.
    pub async fn ue_categories(&self, supi: &str) -> Vec<String> {
        self.categories(supi, "ue-policy-set", |doc| doc["subscCats"].clone())
            .await
    }

    /// `ReadSessionManagementPolicyData` for one slice and DNN: the UE's
    /// subscriber categories there.
    pub async fn sm_categories(&self, supi: &str, sst: u8, sd: Option<&str>, dnn: &str) -> Vec<String> {
        let snssai = match sd {
            Some(sd) => json!({ "sst": sst, "sd": sd }),
            None => json!({ "sst": sst }),
        };
        let query = format!("sm-data?snssai={}&dnn={}", percent(&snssai.to_string()), percent(dnn));
        self.categories(supi, &query, |doc| {
            // Filtered by the UDR to the slice and DNN asked for.
            let slices = doc["smPolicySnssaiData"].as_object().cloned().unwrap_or_default();
            let cats = slices
                .values()
                .flat_map(|s| s["smPolicyDnnData"].as_object().cloned().unwrap_or_default())
                .flat_map(|(_, d)| d["subscCats"].as_array().cloned().unwrap_or_default())
                .collect();
            Value::Array(cats)
        })
        .await
    }

    async fn categories(&self, supi: &str, path: &str, pick: impl Fn(&Value) -> Value) -> Vec<String> {
        let url = match self.base(supi).await {
            Ok(base) => format!("{base}/{path}"),
            Err(e) => {
                tracing::warn!(%supi, error = %e, "policy data unavailable; deciding without it");
                return Vec::new();
            }
        };
        match self.client.get::<Value>(&url).await {
            Ok(response) => {
                let doc = response.body.unwrap_or_default();
                pick(&doc)
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|c| c.as_str().map(str::to_string))
                    .collect()
            }
            Err(ClientError::Problem(p)) if p.status == StatusCode::NOT_FOUND => Vec::new(),
            Err(e) => {
                tracing::warn!(%supi, error = %e, "policy data unavailable; deciding without it");
                Vec::new()
            }
        }
    }
}

/// Percent-encode a query or path value.
fn percent(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}
