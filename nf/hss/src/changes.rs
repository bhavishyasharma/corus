//! Subscriptions to changes of a subscriber's IMS data (TS 29.562
//! `Nhss_imsSDM` Subscribe and Unsubscribe), for IMS ASs over N71, and
//! the notifications (TS 29.503 `ModificationNotification`).
//!
//! The HSS keeps no state: subscriptions are documents in the UDR, under
//! the subscriber. A subscription lasts at most [`MAX_LIFETIME`]; one that
//! has expired is dropped when a change would have notified it.
//!
//! What can be watched (`monitoredResourceUris`, by the path after
//! `nhss-ims-sdm/v1/`):
//! - `{imsUeId}/repository-data/{serviceIndication}`, or
//!   `{imsUeId}/repository-data` for every service indication;
//! - `{imsUeId}/ims-data/registration-status`: the IMS user state, as an
//!   Sh subscription to `IMSUserState` gave it.
//!
//! Changes made through this HSS are notified. Changes the provisioning
//! makes in the UDR directly are not yet.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, post};
use chrono::{Duration, Utc};
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::ImsSdmSubscription;
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::Hss;
use crate::repository::resource;
use crate::sdm::{BASE_PATH, subscriber};

/// The longest a subscription lasts before it is renewed.
pub const MAX_LIFETIME: Duration = Duration::hours(24);

pub fn router(hss: Arc<Hss>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/{{imsUeId}}/subscriptions"), post(subscribe))
        .route(
            &format!("{BASE_PATH}/{{imsUeId}}/subscriptions/{{subscriptionId}}"),
            delete(unsubscribe),
        )
        .with_state(hss)
}

/// What changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Watched {
    /// The repository data of a service indication.
    RepositoryData(String),
    RegistrationStatus,
}

impl Watched {
    /// Whether a monitored resource URI covers this.
    fn covered_by(&self, monitored: &str) -> bool {
        let Some(rest) = watched_path(monitored) else {
            return false;
        };
        match self {
            Watched::RepositoryData(si) => {
                rest == "repository-data" || rest.strip_prefix("repository-data/").is_some_and(|s| decode(s) == *si)
            }
            Watched::RegistrationStatus => rest == "ims-data/registration-status",
        }
    }
}

/// The part of a monitored resource URI after `{imsUeId}/`.
fn watched_path(uri: &str) -> Option<&str> {
    let path = match uri.find("/nhss-ims-sdm/v1/") {
        Some(i) => &uri[i + "/nhss-ims-sdm/v1/".len()..],
        None => uri.trim_start_matches('/'),
    };
    let path = path.split(['?', '#']).next()?;
    // An imsUeId has no '/': IMPUs and IMPIs are sip:, tel: or NAI.
    path.split_once('/').map(|(_, rest)| rest.trim_end_matches('/'))
}

fn supported(uri: &str) -> bool {
    matches!(watched_path(uri), Some(r) if r == "repository-data" || r.starts_with("repository-data/") || r == "ims-data/registration-status")
}

/// Percent-decoding (RFC 3986 §2.1); a malformed escape is kept as is.
fn decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(hex) = s.get(i + 1..i + 3)
            && let Ok(b) = u8::from_str_radix(hex, 16)
        {
            out.push(b);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn subscription_not_found() -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "SUBSCRIPTION_NOT_FOUND".into()),
        "no such subscription",
    )
}

/// `POST /{imsUeId}/subscriptions`: 201 with the subscription, its expiry
/// as granted.
async fn subscribe(
    State(hss): State<Arc<Hss>>,
    Path(ims_ue_id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    Json(mut request): Json<ImsSdmSubscription>,
) -> Result<Response, SbiError> {
    let (_, subscriber) = subscriber(&hss, &ims_ue_id).await?;
    if request.monitored_resource_uris.is_empty() || !request.monitored_resource_uris.iter().all(|u| supported(u)) {
        return Err(
            SbiError::new(Cause::InvalidMsgFormat, "monitoredResourceUris").with_invalid_param(
                "/monitoredResourceUris",
                "repository-data or ims-data/registration-status only",
            ),
        );
    }
    let latest = Utc::now() + MAX_LIFETIME;
    request.expires = Some(request.expires.map_or(latest, |e| e.min(latest)));
    let id = uuid::Uuid::new_v4().to_string();
    let document = serde_json::to_value(&request).expect("models serialise");
    hss.repository
        .put(&subscriber.supi, resource::SDM_SUBSCRIPTIONS, &id, false, &document)
        .await?;
    tracing::info!(supi = %subscriber.supi, subscription = %id, "IMS data subscription");
    let location = format!(
        "{}://{}{BASE_PATH}/{ims_ue_id}/subscriptions/{id}",
        corus_sbi::tls::scheme(),
        crate::uecm::authority(&uri, &headers)
    );
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(document)).into_response())
}

/// `DELETE /{imsUeId}/subscriptions/{subscriptionId}`.
async fn unsubscribe(
    State(hss): State<Arc<Hss>>,
    Path((ims_ue_id, id)): Path<(String, String)>,
) -> Result<StatusCode, SbiError> {
    let (_, subscriber) = subscriber(&hss, &ims_ue_id).await?;
    let all = hss
        .repository
        .documents(&subscriber.supi, resource::SDM_SUBSCRIPTIONS)
        .await?;
    if !all.iter().any(|(k, _)| *k == id) {
        return Err(subscription_not_found());
    }
    hss.repository
        .delete(&subscriber.supi, resource::SDM_SUBSCRIPTIONS, &id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Notifies the subscriptions that watch `what` of the subscriber's of
/// `change` (a TS 29.571 `ChangeItem`), in the background.
pub fn notify(hss: &Arc<Hss>, supi: &str, what: Watched, change: Value) {
    let (hss, supi) = (hss.clone(), supi.to_owned());
    tokio::spawn(async move {
        let subscriptions = match hss.repository.documents(&supi, resource::SDM_SUBSCRIPTIONS).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(%supi, error = %e, "subscriptions not read; no notifications");
                return;
            }
        };
        let now = Utc::now();
        for (id, doc) in subscriptions {
            let Ok(s) = serde_json::from_value::<ImsSdmSubscription>(doc) else {
                continue;
            };
            if s.expires.is_some_and(|e| e <= now) {
                tracing::debug!(%supi, subscription = %id, "subscription expired");
                let _ = hss.repository.delete(&supi, resource::SDM_SUBSCRIPTIONS, &id).await;
                continue;
            }
            let items: Vec<Value> = s
                .monitored_resource_uris
                .iter()
                .filter(|u| what.covered_by(u))
                .map(|u| json!({ "resourceId": u, "changes": [change] }))
                .collect();
            if items.is_empty() {
                continue;
            }
            let body = json!({ "notifyItems": items });
            if let Err(e) = hss.client.post::<_, Value>(&s.callback_reference, &body).await {
                tracing::info!(%supi, subscription = %id, error = %e, "notification not delivered");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monitored_resources() {
        let si = Watched::RepositoryData("mmtel services".into());
        let root = "https://hss.example/nhss-ims-sdm/v1/sip:a@ims";
        assert!(si.covered_by(&format!("{root}/repository-data/mmtel%20services")));
        assert!(si.covered_by(&format!("{root}/repository-data")));
        assert!(si.covered_by("sip:a@ims/repository-data/mmtel services"));
        assert!(!si.covered_by(&format!("{root}/repository-data/other")));
        assert!(!si.covered_by(&format!("{root}/ims-data/registration-status")));
        assert!(Watched::RegistrationStatus.covered_by(&format!("{root}/ims-data/registration-status")));
        assert!(supported(&format!("{root}/repository-data/x")));
        assert!(!supported(&format!("{root}/ims-data/profile-data")));
    }
}
