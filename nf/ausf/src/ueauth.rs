//! The `Nausf_UEAuthentication` service (TS 29.509 §5.2, §6.1) for 5G-AKA
//! (TS 33.501 §6.1.3.2): the AUSF's part between the SEAF (AMF) and the UDM.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use corus_crypto::kdf;
use corus_sbi::client::ClientError;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{AuthenticationInfo, ConfirmationData, ConfirmationDataResponse, UeAuthenticationCtx};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::Ausf;

/// API name and version in request paths.
pub const BASE_PATH: &str = "/nausf-auth/v1";

/// How long an authentication context waits for its confirmation.
const CONTEXT_LIFETIME: Duration = Duration::from_secs(300);

/// An authentication in progress or confirmed.
#[derive(Debug)]
struct AuthContext {
    supi: String,
    serving_network_name: String,
    xres_star: [u8; 16],
    kausf: [u8; 32],
    created: Instant,
    /// Set once the UE's RES* is checked: the result, and the UDM's
    /// auth-event URI if the UDM recorded it.
    confirmed: Option<(bool, Option<String>)>,
}

/// Authentication contexts by `authCtxId`.
#[derive(Debug, Default)]
pub struct Contexts(Mutex<HashMap<Uuid, AuthContext>>);

pub fn router(ausf: Arc<Ausf>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/ue-authentications"), post(authenticate))
        .route(
            &format!("{BASE_PATH}/ue-authentications/{{authCtxId}}/5g-aka-confirmation"),
            put(confirm).delete(remove),
        )
        .with_state(ausf)
}

/// `POST /ue-authentications`: get a 5G HE AV from the UDM and return the
/// 5G SE AV (RAND, AUTN, HXRES*) to the SEAF (TS 33.501 §6.1.3.2 steps 5–6).
async fn authenticate(
    State(ausf): State<Arc<Ausf>>,
    headers: HeaderMap,
    uri: Uri,
    Json(info): Json<AuthenticationInfo>,
) -> Result<Response, SbiError> {
    let serving_network_name = info.serving_network_name.to_string();
    let supi_or_suci = info.supi_or_suci.to_string();
    let udm = ausf.udm_api_root().await?;

    let mut request = json!({
        "servingNetworkName": serving_network_name,
        "ausfInstanceId": ausf.nf_instance_id,
    });
    if let Some(resync) = &info.resynchronization_info {
        request["resynchronizationInfo"] = json!(resync);
    }
    let url = format!("{udm}/nudm-ueau/v1/{supi_or_suci}/security-information/generate-auth-data");
    // The UDM's errors (such as 404 USER_NOT_FOUND) go back to the SEAF as is.
    let result = ausf
        .client
        .post::<_, Value>(&url, &request)
        .await
        .map_err(udm_error)?
        .body
        .unwrap_or_default();

    let av = &result["authenticationVector"];
    if result["authType"] != "5G_AKA" || av["avType"] != "5G_HE_AKA" {
        return Err(SbiError::without_cause(
            StatusCode::NOT_IMPLEMENTED,
            "the UDM chose an authentication method other than 5G-AKA, which is not supported yet",
        ));
    }
    let field = |name: &str| av[name].as_str().unwrap_or_default().to_string();
    let (rand, autn) = (field("rand"), field("autn"));
    let (Some(rand_bytes), Some(xres_star), Some(kausf), Some(supi)) = (
        hex_array::<16>(&rand),
        hex_array::<16>(&field("xresStar")),
        hex_array::<32>(&field("kausf")),
        result["supi"].as_str(),
    ) else {
        tracing::error!(%supi_or_suci, "the UDM returned an incomplete vector");
        return Err(SbiError::new(
            Cause::SystemFailure,
            "the UDM returned an incomplete vector",
        ));
    };
    let hxres_star = kdf::hres_star(&rand_bytes, &xres_star);

    let id = Uuid::new_v4();
    {
        let mut contexts = ausf.contexts.0.lock().await;
        contexts.retain(|_, ctx| ctx.created.elapsed() < CONTEXT_LIFETIME);
        contexts.insert(
            id,
            AuthContext {
                supi: supi.to_string(),
                serving_network_name: serving_network_name.clone(),
                xres_star,
                kausf,
                created: Instant::now(),
                confirmed: None,
            },
        );
    }
    tracing::info!(%supi, auth_ctx_id = %id, "5G-AKA started");

    let resource = format!("{}{BASE_PATH}/ue-authentications/{id}", api_root(&headers, &uri));
    let ctx = json!({
        "authType": "5G_AKA",
        "5gAuthData": { "rand": rand, "autn": autn, "hxresStar": hex::encode(hxres_star) },
        "_links": { "5g-aka": { "href": format!("{resource}/5g-aka-confirmation") } },
        "servingNetworkName": serving_network_name,
    });
    let ctx: UeAuthenticationCtx = serde_json::from_value(ctx)
        .map_err(|e| SbiError::new(Cause::SystemFailure, format!("building the context: {e}")))?;
    Ok((StatusCode::CREATED, [(header::LOCATION, resource)], Json(ctx)).into_response())
}

/// `PUT /ue-authentications/{authCtxId}/5g-aka-confirmation`: check the UE's
/// RES* against XRES*; on success return K_SEAF and the SUPI (TS 33.501
/// §6.1.3.2 steps 10–12). The result is reported to the UDM.
async fn confirm(
    State(ausf): State<Arc<Ausf>>,
    Path(id): Path<String>,
    Json(data): Json<ConfirmationData>,
) -> Result<Json<ConfirmationDataResponse>, SbiError> {
    let id = parse_id(&id)?;
    let res_star = hex_array::<16>(&data.res_star.to_string());

    let mut contexts = ausf.contexts.0.lock().await;
    let ctx = contexts
        .get_mut(&id)
        .filter(|ctx| ctx.created.elapsed() < CONTEXT_LIFETIME && ctx.confirmed.is_none())
        .ok_or_else(|| not_found(id))?;
    let success = res_star.is_some_and(|r| bool::from(r.ct_eq(&ctx.xres_star)));
    let (supi, serving_network_name, kausf) = (ctx.supi.clone(), ctx.serving_network_name.clone(), ctx.kausf);
    ctx.confirmed = Some((success, None));
    drop(contexts);

    let event_uri = ausf.report_to_udm(&supi, &serving_network_name, success).await;
    if let Some(ctx) = ausf.contexts.0.lock().await.get_mut(&id) {
        ctx.confirmed = Some((success, event_uri));
    }

    let response = if success {
        tracing::info!(%supi, auth_ctx_id = %id, "5G-AKA succeeded");
        json!({
            "authResult": "AUTHENTICATION_SUCCESS",
            "supi": supi,
            "kseaf": hex::encode(kdf::kseaf(&kausf, &serving_network_name)),
        })
    } else {
        tracing::warn!(%supi, auth_ctx_id = %id, "5G-AKA failed: RES* does not match");
        json!({ "authResult": "AUTHENTICATION_FAILURE" })
    };
    serde_json::from_value(response)
        .map(Json)
        .map_err(|e| SbiError::new(Cause::SystemFailure, format!("building the response: {e}")))
}

/// `DELETE /ue-authentications/{authCtxId}/5g-aka-confirmation`: the SEAF
/// withdraws a result (TS 29.509 §5.2.2.2.3), which is withdrawn at the UDM too.
async fn remove(State(ausf): State<Arc<Ausf>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    let id = parse_id(&id)?;
    let ctx = ausf.contexts.0.lock().await.remove(&id).ok_or_else(|| not_found(id))?;
    if let (Some((_, Some(event_uri))), supi) = (&ctx.confirmed, &ctx.supi) {
        ausf.withdraw_at_udm(supi, event_uri, &ctx.serving_network_name).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

impl Ausf {
    /// Record the result at the UDM (TS 29.503 §5.4.2.3). Failure to do so
    /// does not change the result for the SEAF; it is logged. Returns the
    /// auth-event's URI.
    async fn report_to_udm(&self, supi: &str, serving_network_name: &str, success: bool) -> Option<String> {
        let udm = self.udm_api_root().await.ok()?;
        let event = self.auth_event(serving_network_name, success, false);
        match self
            .client
            .post::<_, Value>(&format!("{udm}/nudm-ueau/v1/{supi}/auth-events"), &event)
            .await
        {
            Ok(response) => response
                .headers
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
            Err(e) => {
                tracing::warn!(%supi, error = %e, "reporting the authentication result to the UDM failed");
                None
            }
        }
    }

    async fn withdraw_at_udm(&self, supi: &str, event_uri: &str, serving_network_name: &str) {
        let event = self.auth_event(serving_network_name, true, true);
        if let Err(e) = self.client.put::<_, Value>(event_uri, &event).await {
            tracing::warn!(%supi, error = %e, "withdrawing the authentication result at the UDM failed");
        }
    }

    fn auth_event(&self, serving_network_name: &str, success: bool, removal: bool) -> Value {
        let mut event = json!({
            "nfInstanceId": self.nf_instance_id,
            "success": success,
            "timeStamp": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "authType": "5G_AKA",
            "servingNetworkName": serving_network_name,
        });
        if removal {
            event["authRemovalInd"] = json!(true);
        }
        event
    }
}

fn udm_error(e: ClientError) -> SbiError {
    match e {
        ClientError::Problem(problem) => problem,
        other => {
            tracing::error!(error = %other, "UDM request failed");
            SbiError::new(Cause::SystemFailure, "the UDM request failed")
        }
    }
}

/// `{scheme}://{authority}` this request was sent to.
fn api_root(headers: &HeaderMap, uri: &Uri) -> String {
    let authority = uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default();
    format!("{}://{authority}", corus_sbi::tls::scheme())
}

fn parse_id(id: &str) -> Result<Uuid, SbiError> {
    id.parse()
        .map_err(|_| SbiError::without_cause(StatusCode::NOT_FOUND, format!("no authentication {id}")))
}

fn not_found(id: Uuid) -> SbiError {
    SbiError::without_cause(StatusCode::NOT_FOUND, format!("no pending authentication {id}"))
}

fn hex_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    hex::decode(s).ok()?.try_into().ok()
}
