//! The HSS over N71 (TS 29.562 `Nhss_imsSDM`): the users' service
//! settings as repository data, and subscriptions to changes of them.

use base64::Engine;
use chrono::{DateTime, Utc};
use corus_cscf::hss::{HssClient, HssError};
use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::nrf::NrfClient;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::services::ServiceData;

const SDM: &str = "nhss-ims-sdm";

/// A subscription to changes of a user's settings.
#[derive(Debug, Clone)]
pub struct Subscription {
    /// The subscription's URI, to delete it by.
    pub uri: String,
    /// The resource it watches, as notifications name it.
    pub monitored: String,
    pub expires: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct Hss {
    client: SbiClient,
    hss: HssClient,
    service_indication: String,
}

fn unavailable(e: ClientError) -> HssError {
    HssError::Unavailable(e.to_string())
}

impl Hss {
    pub fn new(client: SbiClient, nrf: Option<NrfClient>, api_root: Option<String>, service_indication: String) -> Hss {
        Hss {
            hss: HssClient::new(client.clone(), nrf, api_root, "IMS_AS"),
            client,
            service_indication,
        }
    }

    fn resource(&self, root: &str, impu: &str) -> String {
        format!(
            "{root}/{SDM}/v1/{impu}/repository-data/{}",
            corus_sbi::nrf::percent(&self.service_indication)
        )
    }

    /// The user's settings; None if it has none (or is unknown to the
    /// HSS).
    pub async fn settings(&self, impu: &str) -> Result<Option<ServiceData>, HssError> {
        let root = self.hss.root(SDM, impu).await?;
        match self.client.get::<Value>(&self.resource(&root, impu)).await {
            Ok(r) => Ok(r.body.as_ref().and_then(service_data)),
            Err(ClientError::Problem(p)) if p.status == http::StatusCode::NOT_FOUND => Ok(None),
            Err(e) => Err(unavailable(e)),
        }
    }

    /// Subscribes to changes of the user's settings, notified to
    /// `callback`.
    pub async fn subscribe(&self, impu: &str, callback: &str, me: Uuid) -> Result<Subscription, HssError> {
        let root = self.hss.root(SDM, impu).await?;
        let monitored = self.resource(&root, impu);
        let body = json!({
            "nfInstanceId": me,
            "callbackReference": callback,
            "monitoredResourceUris": [monitored],
        });
        let r = self
            .client
            .post::<_, Value>(&format!("{root}/{SDM}/v1/{impu}/subscriptions"), &body)
            .await
            .map_err(unavailable)?;
        let uri = r
            .headers
            .get(http::header::LOCATION)
            .and_then(|l| l.to_str().ok())
            .ok_or_else(|| HssError::Unavailable("a subscription without a Location".into()))?
            .to_owned();
        let expires = r
            .body
            .as_ref()
            .and_then(|b| b["expires"].as_str())
            .and_then(|e| DateTime::parse_from_rfc3339(e).ok())
            .map(|e| e.with_timezone(&Utc));
        Ok(Subscription {
            uri,
            monitored,
            expires,
        })
    }

    /// Stores the user's settings as version `sequence`: `Ok(false)` if
    /// the HSS holds another version than the one before `sequence`
    /// (`OUT_OF_SYNC`).
    pub async fn put_settings(&self, impu: &str, sequence: u64, document: &str) -> Result<bool, HssError> {
        let root = self.hss.root(SDM, impu).await?;
        let body = json!({
            "sequenceNumber": sequence,
            "serviceData": base64::engine::general_purpose::STANDARD.encode(document),
        });
        match self.client.put::<_, Value>(&self.resource(&root, impu), &body).await {
            Ok(_) => Ok(true),
            Err(ClientError::Problem(p)) if p.status == http::StatusCode::CONFLICT => Ok(false),
            Err(e) => Err(unavailable(e)),
        }
    }

    /// Deletes the user's settings; `Ok(false)` if it had none.
    pub async fn delete_settings(&self, impu: &str) -> Result<bool, HssError> {
        let root = self.hss.root(SDM, impu).await?;
        match self.client.delete::<Value>(&self.resource(&root, impu)).await {
            Ok(_) => Ok(true),
            Err(ClientError::Problem(p)) if p.status == http::StatusCode::NOT_FOUND => Ok(false),
            Err(e) => Err(unavailable(e)),
        }
    }

    /// Whether the public identity belongs to the subscription of `supi`:
    /// the IMSI among its private identities (TS 29.562 §5.3.2.2.2.3).
    pub async fn belongs_to(&self, impu: &str, supi: &str) -> Result<bool, HssError> {
        let Some(imsi) = supi.strip_prefix("imsi-") else {
            return Ok(false);
        };
        let root = self.hss.root(SDM, impu).await?;
        let url = format!("{root}/{SDM}/v1/{impu}/identities/private-identities");
        match self.client.get::<Value>(&url).await {
            Ok(r) => Ok(r.body.as_ref().is_some_and(|b| {
                b["privateIdentities"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|i| i["privateIdentityType"] == "IMSI" && i["privateIdentity"].as_str() == Some(imsi))
            })),
            Err(ClientError::Problem(p)) if p.status == http::StatusCode::NOT_FOUND => Ok(false),
            Err(e) => Err(unavailable(e)),
        }
    }

    pub async fn unsubscribe(&self, subscription: &Subscription) {
        if let Err(e) = self.client.delete::<Value>(&subscription.uri).await {
            tracing::debug!(uri = subscription.uri, error = %e, "unsubscribing failed");
        }
    }
}

/// A `RepositoryData`'s settings: the sequence number and the document.
pub fn service_data(data: &Value) -> Option<ServiceData> {
    let sequence = data["sequenceNumber"].as_u64()?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(data["serviceData"].as_str()?)
        .ok()?;
    Some(ServiceData {
        sequence,
        document: String::from_utf8_lossy(&bytes).into_owned(),
    })
}
