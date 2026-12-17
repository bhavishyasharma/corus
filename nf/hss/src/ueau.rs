//! The `Nhss_imsUEAuthentication` service (TS 29.562 §5.4, §6.3): the
//! S-CSCF asks for IMS AKA vectors to challenge a REGISTER with
//! (TS 33.203 §6.1, TS 24.229 §5.4.1.2). The UDM makes them.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::routing::post;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::SipAuthenticationInfoRequest;
use http::StatusCode;
use serde_json::{Value, json};

use crate::repository::Identity;
use crate::{Hss, udm, user_not_found};

/// API name and version in request paths.
pub const BASE_PATH: &str = "/nhss-ims-ueau/v1";

/// The scheme of IMS AKA (TS 33.203 §6.1, RFC 3310).
const AKA: &str = "DIGEST-AKAV1-MD5";

pub fn router(hss: Arc<Hss>) -> Router {
    Router::new()
        .route(
            &format!("{BASE_PATH}/{{impi}}/security-information/generate-sip-auth-data"),
            post(generate_sip_auth_data),
        )
        .with_state(hss)
}

/// `POST /{impi}/security-information/generate-sip-auth-data`
/// (§5.4.2.2.2). `UNKNOWN` lets the HSS choose, and IMS AKA is the one
/// scheme it has. Up to five vectors, however many are asked for.
async fn generate_sip_auth_data(
    State(hss): State<Arc<Hss>>,
    Path(impi): Path<String>,
    Json(request): Json<SipAuthenticationInfoRequest>,
) -> Result<Json<Value>, SbiError> {
    let scheme = request.sip_authentication_scheme.to_string();
    if scheme != AKA && scheme != "UNKNOWN" {
        return Err(SbiError::new(
            Cause::Other(
                StatusCode::NOT_IMPLEMENTED,
                "UNSUPPORTED_SIP_AUTHENTICATION_SCHEME".into(),
            ),
            format!("{scheme} is not supported; {AKA} is"),
        ));
    }
    let identity = Identity::Impi(impi.clone());
    let subscriber = hss
        .repository
        .subscriber(&identity)
        .await?
        .ok_or_else(|| user_not_found(&identity))?;

    let count = request.sip_number_auth_items.map_or(1, |n| n.get());
    let resync = request
        .resynchronization_info
        .as_ref()
        .map(|r| (r.rand.to_string(), r.auts.to_string()));
    let resynchronising = resync.is_some();
    let vectors = udm::ims_aka_vectors(&hss, &subscriber.supi, count, resync).await?;
    let avs: Vec<Value> = vectors
        .iter()
        .map(|v| json!({ "rand": v["rand"], "xres": v["xres"], "autn": v["autn"], "ck": v["ck"], "ik": v["ik"] }))
        .collect();
    tracing::info!(
        %impi,
        scscf = request.cscf_server_name,
        vectors = avs.len(),
        resynchronising,
        "IMS AKA vectors issued"
    );
    Ok(Json(json!({
        "impi": impi,
        "3gAkaAvs": avs,
    })))
}
