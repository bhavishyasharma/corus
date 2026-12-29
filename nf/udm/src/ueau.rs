//! The `Nudm_UEAuthentication` service (TS 29.503 §5.4, §6.3): generating
//! authentication vectors, for 5G-AKA or EAP-AKA' as the subscription says
//! (`authenticationMethod`), and recording authentication results; and
//! for the HSS, IMS AKA vectors (GetHssAv, TS 23.632 §5.5.1), so the
//! subscriber's keys and SQN stay in one place for 5G and IMS.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use corus_crypto::aka::{self, AkaFunctions, next_sqn, sqn_bytes, sqn_from_bytes};
use corus_crypto::milenage::Milenage;
use corus_crypto::tuak::Tuak;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{
    AuthEvent, AuthenticationInfoRequest, AuthenticationInfoResult, AuthenticationSubscription, AvImsGbaEapAka,
    HssAuthType, HssAuthTypeKnown, HssAuthenticationInfoRequest, HssAuthenticationInfoResult,
};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::json;

use crate::udr::Update;
use crate::{Keys, Udm, suci};

/// API name and version in request paths.
pub const BASE_PATH: &str = "/nudm-ueau/v1";

/// How many times to retry claiming an SQN when another request claimed one
/// for the same UE first.
const SQN_ATTEMPTS: usize = 5;

/// The most vectors one GetHssAv request may ask for (TS 29.503
/// `NumOfRequestedVectors`).
const MAX_HSS_VECTORS: u64 = 5;

pub fn router(udm: Arc<Udm>) -> Router {
    Router::new()
        .route(
            &format!("{BASE_PATH}/{{supiOrSuci}}/security-information/generate-auth-data"),
            post(generate_auth_data),
        )
        .route(
            &format!("{BASE_PATH}/{{supi}}/hss-security-information/{{hssAuthType}}/generate-av"),
            post(generate_hss_av),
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
    let supi = suci::resolve(&supi_or_suci, &udm.keys.suci)?;
    let serving_network_name = request.serving_network_name.to_string();

    let resync = request
        .resynchronization_info
        .as_ref()
        .map(|r| (r.rand.to_string(), r.auts.to_string()));
    let (credentials, sqns) = claim_sqns(&udm, &supi, resync, 1, Use::FiveG).await?;
    let sqn = sqns[0];
    let rand = fresh_rand()?;
    // The AMF separation bit is 1 for 5G (TS 33.501 §6.1.3.1 step 1,
    // §6.1.3.2 step 1; TS 33.102 Annex H): the UE rejects an AUTN without
    // it, whatever the subscription's AMF says.
    let amf = [credentials.amf[0] | 0x80, credentials.amf[1]];
    if credentials.eap_aka_prime {
        let av = aka::generate_eap_av(
            &*credentials.functions,
            &sqn_bytes(sqn),
            &amf,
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
        let result = with_akma(result, &credentials);
        return serde_json::from_value(result)
            .map(Json)
            .map_err(|e| SbiError::new(Cause::SystemFailure, format!("building the result: {e}")));
    }
    let av = aka::generate_he_av(
        &*credentials.functions,
        &sqn_bytes(sqn),
        &amf,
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
    serde_json::from_value(with_akma(result, &credentials))
        .map(Json)
        .map_err(|e| SbiError::new(Cause::SystemFailure, format!("building the result: {e}")))
}

/// The AKMA indication and routing indicator, for a subscriber allowed
/// AKMA (TS 33.535 §6.1 step 2).
fn with_akma(mut result: serde_json::Value, credentials: &Credentials) -> serde_json::Value {
    if let Some(rid) = &credentials.akma {
        result["akmaInd"] = json!(true);
        result["routingId"] = json!(rid);
    }
    result
}

/// `POST /{supi}/hss-security-information/{hssAuthType}/generate-av`: the
/// HSS asks for IMS AKA vectors (TS 29.503 §5.4.2.4, TS 33.203 §6.1): RAND,
/// XRES, CK, IK and AUTN, as UMTS AKA computes them (TS 33.102 §6.3.2),
/// with the AMF separation bit 0 since the access is not E-UTRAN or NR
/// (TS 33.102 Annex H). With `resynchronizationInfo`, the SQN is first
/// resynchronised from the UE's AUTS, as for 5G.
async fn generate_hss_av(
    State(udm): State<Arc<Udm>>,
    Path((supi, auth_type)): Path<(String, String)>,
    Json(request): Json<HssAuthenticationInfoRequest>,
) -> Result<Json<HssAuthenticationInfoResult>, SbiError> {
    if request.hss_auth_type.to_string() != auth_type {
        return Err(
            SbiError::new(Cause::MandatoryIeIncorrect, "hssAuthType differs from the path")
                .with_invalid_param("/hssAuthType", "differs from the path"),
        );
    }
    if !matches!(request.hss_auth_type, HssAuthType::Known(HssAuthTypeKnown::ImsAka)) {
        return Err(SbiError::without_cause(
            StatusCode::NOT_IMPLEMENTED,
            format!("{auth_type} vectors are not supported; only IMS_AKA is"),
        ));
    }
    let count = request.num_of_requested_vectors.get();
    if count > MAX_HSS_VECTORS {
        return Err(SbiError::new(Cause::MandatoryIeIncorrect, "too many vectors requested")
            .with_invalid_param("/numOfRequestedVectors", "at most 5"));
    }
    let resync = request
        .resynchronization_info
        .as_ref()
        .map(|r| (r.rand.to_string(), r.auts.to_string()));
    let (credentials, sqns) = claim_sqns(&udm, &supi, resync, count as usize, Use::Ims).await?;

    let amf = [credentials.amf[0] & 0x7f, credentials.amf[1]];
    let mut vectors = Vec::with_capacity(sqns.len());
    for &sqn in &sqns {
        let av = aka::generate_umts_av(&*credentials.functions, &sqn_bytes(sqn), &amf, &fresh_rand()?);
        let av = json!({
            "avType": "IMS_AKA",
            "rand": hex::encode(av.rand),
            "xres": hex::encode(av.xres),
            "autn": hex::encode(av.autn),
            "ck": hex::encode(av.ck),
            "ik": hex::encode(av.ik),
        });
        vectors.push(
            serde_json::from_value::<AvImsGbaEapAka>(av)
                .map_err(|e| SbiError::new(Cause::SystemFailure, format!("building the result: {e}")))?,
        );
    }
    tracing::info!(%supi, count, last_sqn = sqns.last().copied(), "IMS AKA vectors generated");
    Ok(Json(HssAuthenticationInfoResult {
        hss_authentication_vectors: vectors.into(),
        supported_features: None,
    }))
}

fn fresh_rand() -> Result<[u8; 16], SbiError> {
    let mut rand = [0u8; 16];
    getrandom::fill(&mut rand).map_err(|e| SbiError::new(Cause::SystemFailure, format!("no randomness: {e}")))?;
    Ok(rand)
}

/// What the vectors are for, which decides the authentication methods a
/// subscription may have.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    /// 5G-AKA or EAP-AKA', as `authenticationMethod` says.
    FiveG,
    /// IMS AKA, from the same K, OPc and SQN whatever the 5G method.
    Ims,
}

struct Credentials {
    /// MILENAGE or TUAK, with the subscriber's keys.
    functions: Box<dyn AkaFunctions>,
    amf: [u8; 2],
    /// EAP-AKA', not 5G-AKA.
    eap_aka_prime: bool,
    /// The routing indicator, if the AUSF is to derive AKMA keys
    /// (TS 33.535 §6.1 step 2).
    akma: Option<String>,
}

/// Read the subscription and claim the next `count` SQNs in the UDR. The claim is a
/// JSON Patch that `test`s the SQN it read, so two concurrent requests through
/// different UDMs never hand out the same SQN; the loser re-reads and tries
/// again after a short random pause. Requests through this UDM take turns
/// per UE, so they do not contend at all.
/// `resync` is the RAND and AUTS of a resynchronisation request.
async fn claim_sqns(
    udm: &Udm,
    supi: &str,
    resync: Option<(String, String)>,
    count: usize,
    usage: Use,
) -> Result<(Credentials, Vec<u64>), SbiError> {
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
        let credentials = credentials(supi, &subscription, usage, &udm.keys)?;
        let stored = subscription
            .sequence_number
            .as_ref()
            .and_then(|s| s.sqn.as_ref())
            .map(|s| s.to_string());
        let stored_sqn = match &stored {
            Some(s) => sqn_from_bytes(&hex_array(s).ok_or_else(|| bad_subscription(supi, "invalid SQN"))?),
            None => 0,
        };

        let base = match &resync {
            None => stored_sqn,
            Some((rand, auts)) => {
                let rand = hex_array(rand);
                let auts = hex_array(auts);
                let (Some(rand), Some(auts)) = (rand, auts) else {
                    return Err(SbiError::new(Cause::MandatoryIeIncorrect, "invalid RAND or AUTS")
                        .with_invalid_param("/resynchronizationInfo", "invalid RAND or AUTS"));
                };
                let sqn_ms = aka::resync(&*credentials.functions, &rand, &auts).map_err(|_| {
                    tracing::warn!(%supi, "AUTS does not verify");
                    authentication_rejected("AUTS does not verify")
                })?;
                tracing::info!(%supi, sqn_ms = sqn_from_bytes(&sqn_ms), "SQN resynchronised");
                sqn_from_bytes(&sqn_ms)
            }
        };
        let sqns: Vec<u64> = std::iter::successors(Some(next_sqn(base)), |&s| Some(next_sqn(s)))
            .take(count)
            .collect();
        let new = hex::encode(sqn_bytes(*sqns.last().expect("count is at least 1")));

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
            Update::Applied => return Ok((credentials, sqns)),
            Update::Conflict => tracing::debug!(%supi, "SQN changed concurrently; retrying"),
        }
    }
    Err(SbiError::new(Cause::SystemFailure, "could not claim an SQN"))
}

/// A key of the subscription, decrypted if it is protected
/// (`protectionParameterId`).
fn long_term_key(
    supi: &str,
    subscription: &AuthenticationSubscription,
    name: &str,
    value: Option<&str>,
    keys: &Keys,
) -> Result<Vec<u8>, SbiError> {
    let value = value.ok_or_else(|| bad_subscription(supi, &format!("no {name}")))?;
    let Some(id) = &subscription.protection_parameter_id else {
        return hex::decode(value).map_err(|_| bad_subscription(supi, &format!("invalid {name}")));
    };
    let key = keys
        .protection
        .get(id)
        .ok_or_else(|| bad_subscription(supi, &format!("protected with {id}, a key this UDM does not have")))?;
    key.open(supi, name, value)
        .map_err(|e| bad_subscription(supi, &format!("{name}: {e}")))
}

/// The authentication functions that the subscription's `algorithmId`
/// names, with its keys: MILENAGE, also without one, or TUAK with a set of
/// parameters.
fn functions(
    supi: &str,
    subscription: &AuthenticationSubscription,
    keys: &Keys,
) -> Result<Box<dyn AkaFunctions>, SbiError> {
    let key = |name, value: &Option<String>| long_term_key(supi, subscription, name, value.as_deref(), keys);
    let wrong_length = |name: &str, bits| bad_subscription(supi, &format!("{name} is not {bits} bits"));
    let algorithm = subscription.algorithm_id.as_deref().unwrap_or("milenage");
    let algorithm = algorithm.to_ascii_lowercase();
    if algorithm == "milenage" {
        let k = key("encPermanentKey", &subscription.enc_permanent_key)?;
        let opc = key("encOpcKey", &subscription.enc_opc_key)?;
        return Ok(Box::new(Milenage::new(
            &k.try_into().map_err(|_| wrong_length("encPermanentKey", "128"))?,
            &opc.try_into().map_err(|_| wrong_length("encOpcKey", "128"))?,
        )));
    }
    let parameters = keys
        .tuak
        .get(&algorithm)
        .ok_or_else(|| unsupported_method(format!("algorithm {algorithm} is not MILENAGE or a TUAK of this UDM")))?;
    let k = key("encPermanentKey", &subscription.enc_permanent_key)?;
    let topc = key("encTopcKey", &subscription.enc_topc_key)?;
    let topc = topc.try_into().map_err(|_| wrong_length("encTopcKey", "256"))?;
    Tuak::new(&k, &topc, *parameters)
        .map(|tuak| Box::new(tuak) as _)
        .map_err(|_| wrong_length("encPermanentKey", "128 or 256"))
}

fn credentials(
    supi: &str,
    subscription: &AuthenticationSubscription,
    usage: Use,
    keys: &Keys,
) -> Result<Credentials, SbiError> {
    let method = subscription.authentication_method.to_string();
    let eap_aka_prime = method == "EAP_AKA_PRIME";
    if usage == Use::FiveG && method != "5G_AKA" && !eap_aka_prime {
        return Err(unsupported_method(format!(
            "authentication method {method} is not supported yet"
        )));
    }
    let functions = functions(supi, subscription, keys)?;
    let amf = match &subscription.authentication_management_field {
        Some(amf) => hex_array(&amf.to_string()).ok_or_else(|| bad_subscription(supi, "invalid AMF"))?,
        None => [0x80, 0x00],
    };
    // The default routing indicator is 0 (TS 23.003 §2.2B).
    let akma = (subscription.akma_allowed == Some(true)).then(|| {
        subscription
            .routing_id
            .as_ref()
            .map_or_else(|| "0".to_string(), |r| r.to_string())
    });
    Ok(Credentials {
        functions,
        amf,
        eap_aka_prime,
        akma,
    })
}

/// `POST /{supi}/auth-events`: the AUSF reports the result of an
/// authentication (TS 29.503 §5.4.2.3). Stored in the UDR as the UE's
/// authentication status; its `authEventId` is derived from the event, so
/// that no UDM instance needs to remember it. After a success from another
/// AUSF than the last one, that AUSF is asked to drop its stale K_AUSF and
/// counters (TS 33.501 §6.1.4.1).
async fn confirm_auth(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    Json(event): Json<AuthEvent>,
) -> Result<Response, SbiError> {
    let previous = {
        let _guard = udm.ue_lock(&supi).lock().await;
        // Only to find the old AUSF: an unreadable status is no reason to
        // lose the new one.
        let previous = udm.udr.authentication_status(&supi).await.ok().flatten();
        udm.udr.put_authentication_status(&supi, &event).await?;
        previous
    };
    tracing::info!(%supi, success = *event.success, "authentication result recorded");
    if let Some(old) = previous.filter(|old| replaced_ausf(old, &event)) {
        let (old, new) = (old.nf_instance_id.to_string(), event.nf_instance_id.to_string());
        tokio::spawn(clear_old_ausf(udm.clone(), supi.clone(), old, new));
    }
    let authority = uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default();
    let location = format!(
        "{}://{authority}{BASE_PATH}/{supi}/auth-events/{}",
        corus_sbi::tls::scheme(),
        auth_event_id(&event)
    );
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(event)).into_response())
}

/// `PUT /{supi}/auth-events/{authEventId}`: replaces the result, or with
/// `authRemovalInd` withdraws it (TS 29.503 §5.4.2.3.3). 404
/// `DATA_NOT_FOUND` unless `authEventId` names the stored result, so that
/// an AUSF withdrawing an older result leaves a newer one alone.
async fn update_auth_event(
    State(udm): State<Arc<Udm>>,
    Path((supi, wanted)): Path<(String, String)>,
    Json(event): Json<AuthEvent>,
) -> Result<StatusCode, SbiError> {
    let _guard = udm.ue_lock(&supi).lock().await;
    udm.udr
        .authentication_status(&supi)
        .await?
        .filter(|stored| auth_event_id(stored) == wanted)
        .ok_or_else(|| {
            SbiError::new(
                Cause::Other(StatusCode::NOT_FOUND, "DATA_NOT_FOUND".into()),
                format!("no authentication event {wanted} for {supi}"),
            )
        })?;
    if event.auth_removal_ind == Some(true) {
        udm.udr.delete_authentication_status(&supi).await?;
        tracing::info!(%supi, "authentication result removed");
    } else {
        udm.udr.put_authentication_status(&supi, &event).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The `authEventId` of a stored result: a digest of what tells one result
/// from another (the AUSF instance, its time, the serving network, the
/// method), so every UDM instance names it the same.
fn auth_event_id(event: &AuthEvent) -> String {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    for part in [
        event.nf_instance_id.to_string(),
        event.time_stamp.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
        event.serving_network_name.to_string(),
        serde_json::to_string(&event.auth_type).unwrap_or_default(),
    ] {
        digest.update(part.as_bytes());
        digest.update([0]);
    }
    hex::encode(&digest.finalize()[..16])
}

/// Whether a success from `new` may leave stale keys in the AUSF of
/// `old`: another instance, and not one of the same NF set.
fn replaced_ausf(old: &AuthEvent, new: &AuthEvent) -> bool {
    let same_set = matches!((&old.nf_set_id, &new.nf_set_id), (Some(a), Some(b)) if a == b);
    *new.success && *old.success && *old.nf_instance_id != *new.nf_instance_id && !same_set
}

/// Nausf_UEAuthentication_Deregister (TS 33.501 §14.1.2.2, TS 29.509) to
/// the AUSF that last authenticated the UE, found through the NRF. Without
/// an NRF there is only the configured AUSF, so nothing to clear. AUSFs
/// that share their state keep one K_AUSF per SUPI between them, so the
/// old one is asked only if neither profile says they share it.
async fn clear_old_ausf(udm: Arc<Udm>, supi: String, old: String, new: String) {
    let Some(nrf) = &udm.nrf else { return };
    let (old_profile, new_profile) = match tokio::try_join!(nrf.instance_profile(&old), nrf.instance_profile(&new)) {
        Ok(profiles) => profiles,
        Err(e) => {
            tracing::debug!(%supi, ausf = %old, error = %e, "AUSF profiles not found: old K_AUSF left");
            return;
        }
    };
    if share_state(&old_profile, &new_profile) {
        return;
    }
    let Some(root) = corus_sbi::nrf::service_api_root(&old_profile, "nausf-auth") else {
        return;
    };
    let url = format!("{root}/nausf-auth/v1/ue-authentications/deregister");
    match udm
        .client
        .post::<_, serde_json::Value>(&url, &json!({ "supi": supi }))
        .await
    {
        Ok(_) => tracing::info!(%supi, ausf = %old, "old AUSF cleared its K_AUSF"),
        // It no longer had any: nothing was stale.
        Err(corus_sbi::client::ClientError::Problem(p)) if p.status == StatusCode::NOT_FOUND => {}
        Err(e) => tracing::warn!(%supi, ausf = %old, error = %e, "clearing the old AUSF failed"),
    }
}

/// Whether two AUSF profiles say their instances share state: the same
/// group (`ausfInfo.groupId`, none for both included, as the AUSFs keep
/// state per group), or a common NF set.
fn share_state(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    let group = |p: &serde_json::Value| p["ausfInfo"]["groupId"].as_str().map(str::to_string);
    let sets = |p: &serde_json::Value| {
        p["nfSetIdList"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str().map(str::to_lowercase))
            .collect::<Vec<_>>()
    };
    let b_sets = sets(b);
    group(a) == group(b) || sets(a).iter().any(|s| b_sets.contains(s))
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

/// 501 `UNSUPPORTED_AUTHENTICATION_METHOD` (TS 29.503 Table 6.3.7.3-1).
fn unsupported_method(detail: String) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_IMPLEMENTED, "UNSUPPORTED_AUTHENTICATION_METHOD".into()),
        detail,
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
