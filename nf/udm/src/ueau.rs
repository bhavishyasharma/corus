//! The `Nudm_UEAuthentication` service (TS 29.503 §5.4, §6.3): generating
//! authentication vectors, for 5G-AKA or EAP-AKA' as the subscription says
//! (`authenticationMethod`), and recording authentication results.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use corus_crypto::aka::{self, next_sqn, sqn_bytes, sqn_from_bytes};
use corus_crypto::milenage::Milenage;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{AuthEvent, AuthenticationInfoRequest, AuthenticationInfoResult, AuthenticationSubscription};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::json;

use crate::udr::Update;
use crate::{Udm, suci};

/// API name and version in request paths.
pub const BASE_PATH: &str = "/nudm-ueau/v1";

/// How many times to retry claiming an SQN when another request claimed one
/// for the same UE first.
const SQN_ATTEMPTS: usize = 5;

pub fn router(udm: Arc<Udm>) -> Router {
    Router::new()
        .route(
            &format!("{BASE_PATH}/{{supiOrSuci}}/security-information/generate-auth-data"),
            post(generate_auth_data),
        )
        .route(&format!("{BASE_PATH}/{{supi}}/auth-events"), post(confirm_auth))
        .route(
            &format!("{BASE_PATH}/{{supi}}/auth-events/{{authEventId}}"),
            put(update_auth_event),
        )
        .with_state(udm)
}

/// `POST /{supiOrSuci}/security-information/generate-auth-data`: a 5G HE AV
/// (TS 33.501 §6.1.3.2 steps 3–4), or for EAP-AKA' a transformed AV with
/// CK' and IK' (§6.1.3.1 step 2), with resynchronisation if the AUSF sends
/// AUTS (TS 33.501 §6.1.3.3).
async fn generate_auth_data(
    State(udm): State<Arc<Udm>>,
    Path(supi_or_suci): Path<String>,
    Json(request): Json<AuthenticationInfoRequest>,
) -> Result<Json<AuthenticationInfoResult>, SbiError> {
    let supi = suci::resolve(&supi_or_suci)?;
    let serving_network_name = request.serving_network_name.to_string();

    let (credentials, sqn) = claim_sqn(&udm, &supi, &request).await?;

    let mut rand = [0u8; 16];
    getrandom::fill(&mut rand).map_err(|e| SbiError::new(Cause::SystemFailure, format!("no randomness: {e}")))?;
    if credentials.eap_aka_prime {
        let av = aka::generate_eap_av(
            &credentials.milenage,
            &sqn_bytes(sqn),
            &credentials.amf,
            &rand,
            &serving_network_name,
        );
        tracing::info!(%supi, serving_network_name, sqn, "EAP-AKA' AV generated");
        let result = json!({
            "authType": "EAP_AKA_PRIME",
            "authenticationVector": {
                "avType": "EAP_AKA_PRIME",
                "rand": hex::encode(av.rand),
                "autn": hex::encode(av.autn),
                "xres": hex::encode(&av.xres),
                "ckPrime": hex::encode(av.ck_prime),
                "ikPrime": hex::encode(av.ik_prime),
            },
            "supi": supi,
        });
        return serde_json::from_value(result)
            .map(Json)
            .map_err(|e| SbiError::new(Cause::SystemFailure, format!("building the result: {e}")));
    }
    let av = aka::generate_he_av(
        &credentials.milenage,
        &sqn_bytes(sqn),
        &credentials.amf,
        &rand,
        &serving_network_name,
    );
    tracing::info!(%supi, serving_network_name, sqn, "5G HE AV generated");

    let result = json!({
        "authType": "5G_AKA",
        "authenticationVector": {
            "avType": "5G_HE_AKA",
            "rand": hex::encode(av.rand),
            "autn": hex::encode(av.autn),
            "xresStar": hex::encode(av.xres_star),
            "kausf": hex::encode(av.kausf),
        },
        "supi": supi,
    });
    serde_json::from_value(result)
        .map(Json)
        .map_err(|e| SbiError::new(Cause::SystemFailure, format!("building the result: {e}")))
}

struct Credentials {
    milenage: Milenage,
    amf: [u8; 2],
    /// EAP-AKA', not 5G-AKA.
    eap_aka_prime: bool,
}

/// Read the subscription and claim the next SQN in the UDR. The claim is a
/// JSON Patch that `test`s the SQN it read, so two concurrent requests through
/// different UDMs never hand out the same SQN; the loser re-reads and tries
/// again after a short random pause. Requests through this UDM take turns
/// per UE, so they do not contend at all.
async fn claim_sqn(udm: &Udm, supi: &str, request: &AuthenticationInfoRequest) -> Result<(Credentials, u64), SbiError> {
    let _turn = udm.ue_lock(supi).lock().await;
    for attempt in 0..SQN_ATTEMPTS {
        if attempt > 0 {
            let mut jitter = [0u8; 1];
            let _ = getrandom::fill(&mut jitter);
            let millis = u64::from(jitter[0] % 20) + 5 * attempt as u64;
            tokio::time::sleep(std::time::Duration::from_millis(millis)).await;
        }
        let subscription = udm
            .udr
            .authentication_subscription(supi)
            .await?
            .ok_or_else(|| user_not_found(supi))?;
        let credentials = credentials(supi, &subscription)?;
        let stored = subscription
            .sequence_number
            .as_ref()
            .and_then(|s| s.sqn.as_ref())
            .map(|s| s.to_string());
        let stored_sqn = match &stored {
            Some(s) => sqn_from_bytes(&hex_array(s).ok_or_else(|| bad_subscription(supi, "invalid SQN"))?),
            None => 0,
        };

        let base = match &request.resynchronization_info {
            None => stored_sqn,
            Some(resync) => {
                let rand = hex_array(&resync.rand.to_string());
                let auts = hex_array(&resync.auts.to_string());
                let (Some(rand), Some(auts)) = (rand, auts) else {
                    return Err(SbiError::new(Cause::MandatoryIeIncorrect, "invalid RAND or AUTS")
                        .with_invalid_param("/resynchronizationInfo", "invalid RAND or AUTS"));
                };
                let sqn_ms = aka::resync(&credentials.milenage, &rand, &auts).map_err(|_| {
                    tracing::warn!(%supi, "AUTS does not verify");
                    authentication_rejected("AUTS does not verify")
                })?;
                tracing::info!(%supi, sqn_ms = sqn_from_bytes(&sqn_ms), "SQN resynchronised");
                sqn_from_bytes(&sqn_ms)
            }
        };
        let sqn = next_sqn(base);
        let new = hex::encode(sqn_bytes(sqn));

        let ops = match &stored {
            Some(old) => json!([
                { "op": "test", "path": "/sequenceNumber/sqn", "value": old },
                { "op": "replace", "path": "/sequenceNumber/sqn", "value": new },
            ]),
            None => json!([{
                "op": "add",
                "path": "/sequenceNumber",
                "value": { "sqnScheme": "NON_TIME_BASED", "sqn": new },
            }]),
        };
        match udm.udr.patch_authentication_subscription(supi, &ops).await? {
            Update::Applied => return Ok((credentials, sqn)),
            Update::Conflict => tracing::debug!(%supi, "SQN changed concurrently; retrying"),
        }
    }
    Err(SbiError::new(Cause::SystemFailure, "could not claim an SQN"))
}

fn credentials(supi: &str, subscription: &AuthenticationSubscription) -> Result<Credentials, SbiError> {
    let method = subscription.authentication_method.to_string();
    let eap_aka_prime = method == "EAP_AKA_PRIME";
    if method != "5G_AKA" && !eap_aka_prime {
        return Err(SbiError::without_cause(
            StatusCode::NOT_IMPLEMENTED,
            format!("authentication method {method} is not supported yet"),
        ));
    }
    if let Some(algorithm) = &subscription.algorithm_id
        && !algorithm.eq_ignore_ascii_case("milenage")
    {
        return Err(SbiError::without_cause(
            StatusCode::NOT_IMPLEMENTED,
            format!("algorithm {algorithm} is not supported; only MILENAGE is"),
        ));
    }
    // Keys are stored in the clear for now (no protectionParameterId).
    let k = subscription.enc_permanent_key.as_deref().and_then(hex_array::<16>);
    let opc = subscription.enc_opc_key.as_deref().and_then(hex_array::<16>);
    let (Some(k), Some(opc)) = (k, opc) else {
        return Err(bad_subscription(supi, "missing or invalid K or OPc"));
    };
    let amf = match &subscription.authentication_management_field {
        Some(amf) => hex_array(&amf.to_string()).ok_or_else(|| bad_subscription(supi, "invalid AMF"))?,
        None => [0x80, 0x00],
    };
    Ok(Credentials {
        milenage: Milenage::new(&k, &opc),
        amf,
        eap_aka_prime,
    })
}

/// `POST /{supi}/auth-events`: the AUSF reports the result of an
/// authentication (TS 29.503 §5.4.2.3). Stored in the UDR as the UE's
/// authentication status.
async fn confirm_auth(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    Json(event): Json<AuthEvent>,
) -> Result<Response, SbiError> {
    udm.udr.put_authentication_status(&supi, &event).await?;
    tracing::info!(%supi, success = *event.success, "authentication result recorded");
    let id = uuid::Uuid::new_v4();
    let authority = uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default();
    let location = format!(
        "{}://{authority}{BASE_PATH}/{supi}/auth-events/{id}",
        corus_sbi::tls::scheme()
    );
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(event)).into_response())
}

/// `PUT /{supi}/auth-events/{authEventId}`: with `authRemovalInd`, the AUSF
/// withdraws the result (TS 29.503 §5.4.2.4). There is one stored status per
/// UE, so the event ID only identifies it to the AUSF.
async fn update_auth_event(
    State(udm): State<Arc<Udm>>,
    Path((supi, _auth_event_id)): Path<(String, String)>,
    Json(event): Json<AuthEvent>,
) -> Result<StatusCode, SbiError> {
    if event.auth_removal_ind == Some(true) {
        udm.udr.delete_authentication_status(&supi).await?;
        tracing::info!(%supi, "authentication result removed");
    } else {
        udm.udr.put_authentication_status(&supi, &event).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

fn hex_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    hex::decode(s).ok()?.try_into().ok()
}

fn user_not_found(supi: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "USER_NOT_FOUND".into()),
        format!("no authentication subscription for {supi}"),
    )
}

fn authentication_rejected(detail: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::FORBIDDEN, "AUTHENTICATION_REJECTED".into()),
        detail,
    )
}

/// The subscription exists but cannot be used: an operator data problem.
fn bad_subscription(supi: &str, reason: &str) -> SbiError {
    tracing::error!(%supi, reason, "unusable authentication subscription");
    SbiError::new(Cause::SystemFailure, "the authentication subscription is unusable")
}
