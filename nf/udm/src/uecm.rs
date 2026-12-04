//! The `Nudm_UEContextManagement` service (TS 29.503 §5.3) for 3GPP
//! access: the AMF that serves the UE registers itself (§5.3.2.2.2), and
//! the UDM keeps the registration in the UDR. A new registration takes the
//! UE's event exposure subscriptions to that AMF ([`crate::ee`]).

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::NudmUecmAmf3GppAccessRegistration;
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::Value;

use crate::Udm;

pub const BASE_PATH: &str = "/nudm-uecm/v1";

pub fn router(udm: Arc<Udm>) -> Router {
    Router::new()
        .route(
            &format!("{BASE_PATH}/{{ueId}}/registrations/amf-3gpp-access"),
            get(get_registration).put(register),
        )
        .with_state(udm)
}

fn user_not_found(ue_id: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "USER_NOT_FOUND".into()),
        format!("no subscription for {ue_id}"),
    )
}

/// `3GppRegistration` (§5.3.2.2.2): 201 for a new registration, 200 when
/// it replaces one.
async fn register(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<Value>,
) -> Result<Response, SbiError> {
    let registration: NudmUecmAmf3GppAccessRegistration = serde_json::from_value(body.clone()).map_err(|e| {
        let cause = if e.to_string().starts_with("missing field") {
            Cause::MandatoryIeMissing
        } else {
            Cause::MandatoryIeIncorrect
        };
        SbiError::new(cause, format!("Amf3GppAccessRegistration: {e}"))
    })?;
    if udm.udr.get(&format!("{supi}/identity-data")).await?.is_none() {
        return Err(user_not_found(&supi));
    }
    let created = udm
        .udr
        .put(&format!("{supi}/context-data/amf-3gpp-access"), &body)
        .await?;
    let amf = registration.amf_instance_id.to_string();
    tracing::info!(%supi, %amf, "AMF registered for 3GPP access");
    tokio::spawn(crate::ee::follow_ue(udm.clone(), supi.clone(), amf));
    if created {
        let authority = uri
            .authority()
            .map(ToString::to_string)
            .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
            .unwrap_or_default();
        let location = format!(
            "{}://{authority}{BASE_PATH}/{supi}/registrations/amf-3gpp-access",
            corus_sbi::tls::scheme()
        );
        Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
    } else {
        Ok((StatusCode::OK, Json(body)).into_response())
    }
}

/// `Get3GppRegistration` (§5.3.2.5.2).
async fn get_registration(State(udm): State<Arc<Udm>>, Path(supi): Path<String>) -> Result<Json<Value>, SbiError> {
    udm.udr
        .get(&format!("{supi}/context-data/amf-3gpp-access"))
        .await?
        .map(Json)
        .ok_or_else(|| {
            SbiError::new(
                Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
                format!("no AMF registration for {supi}"),
            )
        })
}
