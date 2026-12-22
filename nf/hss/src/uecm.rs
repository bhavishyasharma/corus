//! The `Nhss_imsUEContextManagement` service (TS 29.562 §5.2, §6.1):
//! Authorize, for the I-CSCF, and S-CSCF registration and deregistration.
//!
//! The S-CSCF assignment is one `ScscfRegistration` document per
//! subscriber in the UDR, for its implicit registration set (provisioning
//! gives each subscriber one). Its `imsRegistrationType` gives the IMS
//! registration state (TS 29.562 `ImsRegistrationState`):
//!
//! | stored                                | state                         |
//! | ------------------------------------- | ----------------------------- |
//! | none                                  | `NOT_REGISTERED`              |
//! | `INITIAL_REGISTRATION`, `RE_REGISTRATION` | `REGISTERED`              |
//! | `UNREGISTERED_USER`                   | `REGISTERED_UNREG_SERVICES`   |
//!
//! Not yet: restoration information, IMS AS registrations, and the
//! S-CSCF reassignment pending flag.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{AuthorizationRequest, ScscfRegistration};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::repository::{Identity, Subscriber, resource};
use crate::{Hss, identities_do_not_match, user_not_found};

/// API name and version in request paths.
pub const BASE_PATH: &str = "/nhss-ims-uecm/v1";

pub fn router(hss: Arc<Hss>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/{{impu}}/authorize"), post(authorize))
        .route(
            &format!("{BASE_PATH}/{{imsUeId}}/scscf-registration"),
            put(scscf_registration),
        )
        .with_state(hss)
}

/// The IMS registration state of a subscriber's IRS, from its stored
/// `ScscfRegistration` (see the module documentation).
pub fn registration_state(registration: Option<&Value>) -> &'static str {
    match registration.and_then(|r| r["imsRegistrationType"].as_str()) {
        None => "NOT_REGISTERED",
        Some("UNREGISTERED_USER") => "REGISTERED_UNREG_SERVICES",
        Some(_) => "REGISTERED",
    }
}

fn registered(registration: Option<&Value>) -> bool {
    registration_state(registration) == "REGISTERED"
}

fn assigned_scscf(subscriber: &Subscriber) -> Option<&str> {
    subscriber.registration.as_ref()?["cscfServerName"].as_str()
}

/// `POST /{impu}/authorize` (§5.2.2.5): may the UE register, or be
/// served, and is an S-CSCF already assigned (TS 23.228 §5.2.2.3, the Cx
/// UAR of TS 29.228 §6.1.1). With an S-CSCF assigned, the result is
/// `SUBSEQUENT_REGISTRATION` with its name; without, `FIRST_REGISTRATION`
/// with what the I-CSCF selects one by. An empty selection assistance
/// means any S-CSCF will do.
///
/// Roaming and barring are not restricted yet: the profile has neither.
async fn authorize(
    State(hss): State<Arc<Hss>>,
    Path(impu): Path<String>,
    Json(request): Json<AuthorizationRequest>,
) -> Result<Json<Value>, SbiError> {
    let identity = Identity::Impu(impu.clone());
    let subscriber = hss
        .repository
        .subscriber(&identity)
        .await?
        .ok_or_else(|| user_not_found(&identity))?;
    if let Some(impi) = &request.impi
        && !subscriber.impis.iter().any(|i| i == impi.as_str())
    {
        return Err(identities_do_not_match(impi.as_str()));
    }
    let scscf = assigned_scscf(&subscriber);
    let result = match (request.authorization_type.to_string().as_str(), scscf) {
        ("REGISTRATION" | "DEREGISTRATION", Some(name)) => json!({
            "authorizationResult": "SUBSEQUENT_REGISTRATION",
            "cscfServerName": name,
        }),
        ("REGISTRATION", None) => json!({
            "authorizationResult": "FIRST_REGISTRATION",
            "scscfSelectionAssistanceInfo": selection_assistance(&hss),
        }),
        ("DEREGISTRATION", None) => {
            return Err(SbiError::new(
                Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
                format!("{identity} has no S-CSCF assigned"),
            ));
        }
        (other, _) => return Err(error_in_registration_type(other)),
    };
    tracing::debug!(%impu, ?scscf, "authorized");
    Ok(Json(result))
}

pub(crate) fn selection_assistance(hss: &Hss) -> Value {
    let s = &hss.config.scscf_selection;
    let mut info = json!({});
    if !s.scscf_names.is_empty() {
        info["scscfNames"] = json!(s.scscf_names);
    }
    let mut capabilities = json!({});
    if !s.mandatory_capabilities.is_empty() {
        capabilities["mandatoryCapabilityList"] = json!(s.mandatory_capabilities);
    }
    if !s.optional_capabilities.is_empty() {
        capabilities["optionalCapabilityList"] = json!(s.optional_capabilities);
    }
    if capabilities.as_object().is_some_and(|c| !c.is_empty()) {
        info["scscfCapabilityList"] = capabilities;
    }
    info
}

/// `PUT /{imsUeId}/scscf-registration` (§5.2.2.2.2, §5.2.2.4.2): the
/// S-CSCF registers, re-registers or deregisters the UE (the Cx SAR of
/// TS 29.228 §6.1.2).
///
/// - Registration (`INITIAL_REGISTRATION`, `RE_REGISTRATION`,
///   `UNREGISTERED_USER`) is by IMPU, and stores the assignment: 201 with
///   the stored registration when there was none, else 200. A UE
///   registered by this S-CSCF stays registered on `UNREGISTERED_USER`.
/// - Deregistration (`*_DEREGISTRATION`) is by IMPU or IMPI, and clears
///   it: 204.
/// - `AUTHENTICATION_FAILURE` and `AUTHENTICATION_TIMEOUT` clear it
///   unless the UE is registered: 204.
///
/// Another S-CSCF may take over only with `scscfReselectionIndicator`;
/// the old one is then told (`NEW_SERVER_ASSIGNED`). Otherwise 403
/// `IDENTITY_ALREADY_REGISTERED`, naming the assigned S-CSCF.
///
/// With `pcscfRestorationIndicator` (only on `UNREGISTERED_USER` or
/// `ADMINISTRATIVE_DEREGISTRATION`), the UE's P-CSCF failed: the HSS has
/// the UDM trigger P-CSCF restoration (TS 23.380 §5.8.4.2, §5.4.2.1 step
/// 5), then makes the change, so a registered UE becomes
/// `REGISTERED_UNREG_SERVICES` on `UNREGISTERED_USER`. If no NF takes the
/// restoration, the UDM's error, and nothing changes.
async fn scscf_registration(
    State(hss): State<Arc<Hss>>,
    Path(ims_ue_id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    Json(request): Json<ScscfRegistration>,
) -> Result<Response, SbiError> {
    let identity = Identity::from_ims_ue_id(&ims_ue_id);
    let found = hss
        .repository
        .subscriber(&identity)
        .await?
        .ok_or_else(|| user_not_found(&identity))?;
    let _turn = hss.ue_lock(&found.supi).lock().await;
    // Read again: the state may have changed while waiting.
    let subscriber = hss
        .repository
        .subscriber(&identity)
        .await?
        .ok_or_else(|| user_not_found(&identity))?;
    if let Some(impi) = &request.impi
        && !subscriber.impis.iter().any(|i| i == impi.as_str())
    {
        return Err(identities_do_not_match(impi.as_str()));
    }

    let stored = subscriber.registration.as_ref();
    let scscf = request.cscf_server_name.as_str();
    let previous = assigned_scscf(&subscriber).filter(|s| *s != scscf);
    if let Some(previous) = previous
        && request.scscf_reselection_indicator != Some(true)
    {
        return Ok(identity_already_registered(previous));
    }

    let registration_type = request.ims_registration_type.to_string();
    let restoring = request.pcscf_restoration_indicator == Some(true);
    if restoring {
        if !matches!(
            registration_type.as_str(),
            "UNREGISTERED_USER" | "ADMINISTRATIVE_DEREGISTRATION"
        ) {
            return Err(SbiError::new(
                Cause::MandatoryIeIncorrect,
                format!("P-CSCF restoration on {registration_type}"),
            )
            .with_invalid_param("/pcscfRestorationIndicator", "not with this imsRegistrationType"));
        }
        crate::udm::restore_pcscf(&hss, &subscriber.supi).await?;
        tracing::info!(supi = %subscriber.supi, %identity, scscf, "P-CSCF restoration triggered");
    }
    match registration_type.as_str() {
        "INITIAL_REGISTRATION" | "RE_REGISTRATION" | "UNREGISTERED_USER" => {
            let Identity::Impu(impu) = &identity else {
                return Err(error_in_registration_type(&registration_type));
            };
            if registration_type == "UNREGISTERED_USER" && previous.is_none() && registered(stored) && !restoring {
                return Ok(Json(stored.cloned()).into_response());
            }
            let mut document = serde_json::to_value(&request).expect("models serialise");
            // A request, not state.
            if let Some(d) = document.as_object_mut() {
                d.remove("pcscfRestorationIndicator");
            }
            if request.impi.is_none()
                && let Some(impi) = subscriber.impis.first()
            {
                document["impi"] = json!(impi);
            }
            let irs: Vec<Value> = subscriber
                .service_profile(impu)
                .and_then(|p| p["publicIdentifierList"].as_array())
                .into_iter()
                .flatten()
                .map(|i| i["publicIdentity"]["imsPublicId"].clone())
                .collect();
            if !irs.is_empty() {
                document["irsImpus"] = json!(irs);
            }
            hss.repository
                .put(
                    &subscriber.supi,
                    resource::SCSCF_REGISTRATION,
                    "",
                    stored.is_some(),
                    &document,
                )
                .await?;
            tracing::info!(supi = %subscriber.supi, %impu, scscf, %registration_type, "S-CSCF registration");
            status_changed(&hss, &subscriber.supi, stored, Some(&document));
            if previous.is_some() {
                notify_new_server_assigned(&hss, stored, &subscriber);
            }
            if stored.is_some() {
                return Ok(Json(document).into_response());
            }
            let location = format!(
                "{}://{}{BASE_PATH}/{ims_ue_id}/scscf-registration",
                corus_sbi::tls::scheme(),
                authority(&uri, &headers)
            );
            Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(document)).into_response())
        }
        "TIMEOUT_DEREGISTRATION"
        | "USER_DEREGISTRATION"
        | "ADMINISTRATIVE_DEREGISTRATION"
        | "AUTHENTICATION_FAILURE"
        | "AUTHENTICATION_TIMEOUT" => {
            let keep = registration_type.starts_with("AUTHENTICATION_") && registered(stored);
            if stored.is_some() && !keep {
                hss.repository
                    .delete(&subscriber.supi, resource::SCSCF_REGISTRATION, "")
                    .await?;
                tracing::info!(supi = %subscriber.supi, %identity, scscf, %registration_type, "S-CSCF deregistration");
                status_changed(&hss, &subscriber.supi, stored, None);
            }
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        other => Err(error_in_registration_type(other)),
    }
}

/// Notifies the subscribers to the registration status of a change of it.
fn status_changed(hss: &Arc<Hss>, supi: &str, old: Option<&Value>, new: Option<&Value>) {
    let (old, new) = (registration_state(old), registration_state(new));
    if old != new {
        crate::changes::notify(
            hss,
            supi,
            crate::changes::Watched::RegistrationStatus,
            json!({ "op": "REPLACE", "path": "/imsUserStatus", "origValue": old, "newValue": new }),
        );
    }
}

/// Tell the S-CSCF that was assigned that another took over (§5.2.2.3.2).
fn notify_new_server_assigned(hss: &Arc<Hss>, old: Option<&Value>, subscriber: &Subscriber) {
    let Some(old) = old else { return };
    let Some(uri) = old["deregCallbackUri"].as_str().map(str::to_string) else {
        return;
    };
    let impi = old["impi"]
        .as_str()
        .or(subscriber.impis.first().map(String::as_str))
        .unwrap_or_default()
        .to_string();
    let data = json!({
        "deregReason": { "reasonCode": "NEW_SERVER_ASSIGNED", "reasonText": "another S-CSCF serves the user" },
        "impi": impi,
    });
    let hss = hss.clone();
    tokio::spawn(async move {
        if let Err(e) = hss.client.post::<_, Value>(&uri, &data).await {
            tracing::warn!(%uri, error = %e, "deregistration notification failed");
        }
    });
}

pub(crate) fn authority(uri: &Uri, headers: &HeaderMap) -> String {
    uri.authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default()
}

fn error_in_registration_type(registration_type: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::FORBIDDEN, "ERROR_IN_REGISTRATION_TYPE".into()),
        format!("{registration_type} is not allowed here"),
    )
}

/// 403 `IDENTITY_ALREADY_REGISTERED`, with the assigned S-CSCF in the
/// `ExtendedProblemDetails`.
fn identity_already_registered(scscf: &str) -> Response {
    let error = SbiError::new(
        Cause::Other(StatusCode::FORBIDDEN, "IDENTITY_ALREADY_REGISTERED".into()),
        "another S-CSCF is assigned",
    );
    let mut body = serde_json::to_value(&error.problem).expect("models serialise");
    body["scscfServerName"] = json!(scscf);
    (
        StatusCode::FORBIDDEN,
        [(header::CONTENT_TYPE, corus_sbi::APPLICATION_PROBLEM_JSON)],
        serde_json::to_vec(&body).expect("JSON values serialise"),
    )
        .into_response()
}
