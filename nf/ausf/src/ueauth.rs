//! The `Nausf_UEAuthentication` service (TS 29.509 §5.2, §6.1) for 5G-AKA
//! (TS 33.501 §6.1.3.2) and EAP-AKA' (§6.1.3.1): the AUSF's part between
//! the SEAF (AMF) and the UDM. The UDM chooses the method; for EAP-AKA' the
//! AUSF is the EAP server, and the SEAF relays its packets
//! (`eap-session`).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use base64::Engine;
use corus_crypto::eap_aka_prime::{self as eap, Packet};
use corus_crypto::kdf;
use corus_sbi::client::ClientError;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{
    AuthenticationInfo, ConfirmationData, ConfirmationDataResponse, DeregistrationInfo, EapSession, UeAuthenticationCtx,
};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::Ausf;

/// API name and version in request paths.
pub const BASE_PATH: &str = "/nausf-auth/v1";

/// An authentication in progress or confirmed.
#[derive(Debug)]
struct AuthContext {
    supi: String,
    /// The apiRoot of the UDM that gave the vector, which gets the result
    /// and any resynchronisation.
    udm: String,
    serving_network_name: String,
    method: Method,
    created: Instant,
    /// Set once the UE's answer is checked: the result, and the UDM's
    /// auth-event URI if the UDM recorded it.
    confirmed: Option<(bool, Option<String>)>,
    /// The routing indicator, if the UDM asked for AKMA keys.
    akma: Option<String>,
}

#[derive(Debug)]
enum Method {
    FiveGAka { xres_star: [u8; 16], kausf: [u8; 32] },
    EapAkaPrime(Box<EapState>),
}

impl Method {
    fn auth_type(&self) -> &'static str {
        match self {
            Method::FiveGAka { .. } => "5G_AKA",
            Method::EapAkaPrime(_) => "EAP_AKA_PRIME",
        }
    }
}

/// The EAP server's state: the challenge sent, and what answers it.
#[derive(Debug)]
struct EapState {
    identifier: u8,
    rand: [u8; 16],
    xres: Vec<u8>,
    keys: eap::Keys,
    /// The UE has resynchronised once: a second failure ends it.
    resynchronised: bool,
}

/// An EAP-AKA' vector from the UDM.
struct EapVector {
    rand: [u8; 16],
    autn: [u8; 16],
    xres: Vec<u8>,
    ck_prime: [u8; 16],
    ik_prime: [u8; 16],
}

impl EapVector {
    fn from_json(av: &Value) -> Option<EapVector> {
        let field = |name: &str| av[name].as_str().unwrap_or_default();
        Some(EapVector {
            rand: hex_array(field("rand"))?,
            autn: hex_array(field("autn"))?,
            xres: hex::decode(field("xres"))
                .ok()
                .filter(|x| (4..=16).contains(&x.len()))?,
            ck_prime: hex_array(field("ckPrime"))?,
            ik_prime: hex_array(field("ikPrime"))?,
        })
    }

    /// The keys and the AKA'-Challenge for it (identity: the SUPI's value,
    /// TS 33.501 Annex F.3).
    fn challenge(self, supi: &str, serving_network_name: &str, identifier: u8) -> (EapState, Packet) {
        let identity = supi.split_once('-').map_or(supi, |(_, value)| value);
        let keys = eap::Keys::derive(&self.ik_prime, &self.ck_prime, identity);
        let packet = eap::challenge(identifier, &self.rand, &self.autn, serving_network_name, &keys.k_aut);
        let state = EapState {
            identifier,
            rand: self.rand,
            xres: self.xres,
            keys,
            resynchronised: false,
        };
        (state, packet)
    }
}

fn b64(octets: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(octets)
}

/// Authentication contexts by `authCtxId`.
#[derive(Debug, Default)]
pub struct Contexts(Mutex<HashMap<Uuid, AuthContext>>);

pub fn router(ausf: Arc<Ausf>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/ue-authentications"), post(authenticate))
        .route(&format!("{BASE_PATH}/ue-authentications/deregister"), post(deregister))
        .route(
            &format!("{BASE_PATH}/ue-authentications/{{authCtxId}}/5g-aka-confirmation"),
            put(confirm).delete(remove),
        )
        .route(
            &format!("{BASE_PATH}/ue-authentications/{{authCtxId}}/eap-session"),
            post(eap_session).delete(remove),
        )
        .with_state(ausf)
}

/// `POST /ue-authentications`: check the SEAF may use the serving network
/// name (TS 33.501 §6.1.2), get a vector from the UDM and return the 5G SE
/// AV (RAND, AUTN, HXRES*) or the EAP-AKA' challenge to the SEAF (TS 33.501
/// §6.1.3.2 steps 5–6, §6.1.3.1 step 4).
async fn authenticate(
    State(ausf): State<Arc<Ausf>>,
    headers: HeaderMap,
    uri: Uri,
    Json(info): Json<AuthenticationInfo>,
) -> Result<Response, SbiError> {
    let serving_network_name = info.serving_network_name.to_string();
    let supi_or_suci = info.supi_or_suci.to_string();
    if let Err(e) = crate::serving_network::authorize(&ausf.config.plmn_list, &headers, &serving_network_name) {
        tracing::warn!(%supi_or_suci, serving_network_name, "serving network not authorized");
        return Err(e);
    }
    let udm = ausf
        .udm_api_root(&crate::Subscriber {
            supi_or_suci: &supi_or_suci,
            routing_indicator: info.routing_indicator.as_deref().map(String::as_str),
            udm_group_id: info.udm_group_id.as_deref().map(String::as_str),
        })
        .await?;
    let result = ausf
        .generate_auth_data(
            &udm,
            &supi_or_suci,
            &serving_network_name,
            info.resynchronization_info.as_ref().map(|r| json!(r)),
        )
        .await?;
    let Some(supi) = result["supi"].as_str().map(str::to_string) else {
        return Err(incomplete(&supi_or_suci));
    };
    let av = &result["authenticationVector"];
    let akma = (result["akmaInd"] == json!(true)).then(|| result["routingId"].as_str().unwrap_or("0").to_string());
    let id = Uuid::new_v4();
    let resource = format!("{}{BASE_PATH}/ue-authentications/{id}", api_root(&headers, &uri));

    let (method, ctx) = match (result["authType"].as_str(), av["avType"].as_str()) {
        (Some("5G_AKA"), Some("5G_HE_AKA")) => {
            let field = |name: &str| av[name].as_str().unwrap_or_default().to_string();
            let (rand, autn) = (field("rand"), field("autn"));
            let (Some(rand_bytes), Some(xres_star), Some(kausf)) = (
                hex_array::<16>(&rand),
                hex_array::<16>(&field("xresStar")),
                hex_array::<32>(&field("kausf")),
            ) else {
                return Err(incomplete(&supi_or_suci));
            };
            let hxres_star = kdf::hres_star(&rand_bytes, &xres_star);
            let ctx = json!({
                "authType": "5G_AKA",
                "5gAuthData": { "rand": rand, "autn": autn, "hxresStar": hex::encode(hxres_star) },
                "_links": { "5g-aka": { "href": format!("{resource}/5g-aka-confirmation") } },
                "servingNetworkName": serving_network_name,
            });
            (Method::FiveGAka { xres_star, kausf }, ctx)
        }
        (Some("EAP_AKA_PRIME"), Some("EAP_AKA_PRIME")) => {
            let vector = EapVector::from_json(av).ok_or_else(|| incomplete(&supi_or_suci))?;
            let (state, challenge) = vector.challenge(&supi, &serving_network_name, random_identifier());
            let ctx = json!({
                "authType": "EAP_AKA_PRIME",
                "5gAuthData": b64(&challenge.encode()),
                "_links": { "eap-session": { "href": format!("{resource}/eap-session") } },
                "servingNetworkName": serving_network_name,
            });
            (Method::EapAkaPrime(Box::new(state)), ctx)
        }
        _ => {
            return Err(SbiError::without_cause(
                StatusCode::NOT_IMPLEMENTED,
                "the UDM chose an authentication method other than 5G-AKA and EAP-AKA'",
            ));
        }
    };
    let auth_type = method.auth_type();
    {
        let mut contexts = ausf.contexts.0.lock().await;
        // Kept past their lifetime for a while, so that a late answer is
        // a failure rather than unknown.
        let keep = 2 * ausf.config.context_lifetime();
        contexts.retain(|_, ctx| ctx.created.elapsed() < keep);
        contexts.insert(
            id,
            AuthContext {
                supi: supi.clone(),
                udm,
                serving_network_name: serving_network_name.clone(),
                method,
                created: Instant::now(),
                confirmed: None,
                akma,
            },
        );
    }
    tracing::info!(%supi, auth_ctx_id = %id, auth_type, "authentication started");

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
        .filter(|ctx| ctx.confirmed.is_none())
        .ok_or_else(|| not_found(id))?;
    let Method::FiveGAka { xres_star, kausf } = &ctx.method else {
        return Err(not_found(id));
    };
    let expired = ctx.created.elapsed() >= ausf.config.context_lifetime();
    let success = !expired && res_star.is_some_and(|r| bool::from(r.ct_eq(xres_star)));
    let (supi, udm, serving_network_name, kausf) = (
        ctx.supi.clone(),
        ctx.udm.clone(),
        ctx.serving_network_name.clone(),
        *kausf,
    );
    let akma = ctx.akma.clone();
    ctx.confirmed = Some((success, None));
    drop(contexts);

    let event_uri = ausf
        .report_to_udm(&udm, &supi, &serving_network_name, "5G_AKA", success)
        .await;
    if let Some(ctx) = ausf.contexts.0.lock().await.get_mut(&id) {
        ctx.confirmed = Some((success, event_uri));
    }

    let response = if success {
        ausf.keys.keep(&supi, kausf, &serving_network_name, id).await;
        tracing::info!(%supi, auth_ctx_id = %id, "5G-AKA succeeded");
        if let Some(rid) = &akma {
            ausf.register_akma(&supi, &kausf, rid, &serving_network_name).await;
        }
        json!({
            "authResult": "AUTHENTICATION_SUCCESS",
            "supi": supi,
            "kseaf": hex::encode(kdf::kseaf(&kausf, &serving_network_name)),
        })
    } else {
        let why = if expired {
            "the authentication expired"
        } else {
            "RES* does not match"
        };
        tracing::warn!(%supi, auth_ctx_id = %id, "5G-AKA failed: {why}");
        json!({ "authResult": "AUTHENTICATION_FAILURE" })
    };
    serde_json::from_value(response)
        .map(Json)
        .map_err(|e| SbiError::new(Cause::SystemFailure, format!("building the response: {e}")))
}

/// `POST /ue-authentications/{authCtxId}/eap-session`: the UE's EAP
/// packet, relayed by the SEAF (TS 29.509 §5.2.2.2.3, TS 33.501 §6.1.3.1
/// steps 7–11). The AKA'-Challenge response is checked (AT_MAC, RES
/// against XRES): EAP-Success with K_SEAF and the SUPI, or EAP-Failure.
/// A synchronization failure gets a new challenge after resynchronising
/// at the UDM, once.
async fn eap_session(
    State(ausf): State<Arc<Ausf>>,
    Path(id): Path<String>,
    Json(session): Json<EapSession>,
) -> Result<Json<EapSession>, SbiError> {
    let id = parse_id(&id)?;
    let packet = base64::engine::general_purpose::STANDARD
        .decode(session.eap_payload.to_string())
        .ok()
        .and_then(|octets| Packet::decode(&octets).ok());

    let mut contexts = ausf.contexts.0.lock().await;
    let ctx = contexts
        .get_mut(&id)
        .filter(|ctx| ctx.confirmed.is_none())
        .ok_or_else(|| not_found(id))?;
    let expired = ctx.created.elapsed() >= ausf.config.context_lifetime();
    let Method::EapAkaPrime(state) = &mut ctx.method else {
        return Err(not_found(id));
    };
    let (supi, udm, serving_network_name) = (ctx.supi.clone(), ctx.udm.clone(), ctx.serving_network_name.clone());
    let answer = packet.filter(|p| p.code == eap::code::RESPONSE && p.identifier == state.identifier);
    let subtype = answer.as_ref().and_then(Packet::subtype);

    // Out of sync: a new vector from the UDM, and a new challenge.
    if subtype == Some(eap::subtype::SYNCHRONIZATION_FAILURE)
        && !expired
        && !state.resynchronised
        && let Some(auts) = answer.as_ref().and_then(eap::auts)
    {
        let rand = state.rand;
        drop(contexts);
        tracing::info!(%supi, auth_ctx_id = %id, "EAP-AKA' synchronization failure; resynchronising");
        let resync = json!({ "rand": hex::encode(rand), "auts": hex::encode(auts) });
        let result = ausf
            .generate_auth_data(&udm, &supi, &serving_network_name, Some(resync))
            .await?;
        let vector = EapVector::from_json(&result["authenticationVector"]).ok_or_else(|| incomplete(&supi))?;
        let mut contexts = ausf.contexts.0.lock().await;
        let Some(AuthContext {
            method: Method::EapAkaPrime(state),
            ..
        }) = contexts.get_mut(&id)
        else {
            return Err(not_found(id));
        };
        let (next, challenge) = vector.challenge(&supi, &serving_network_name, state.identifier.wrapping_add(1));
        **state = EapState {
            resynchronised: true,
            ..next
        };
        return eap_answer(json!({
            "eapPayload": b64(&challenge.encode()),
            "authResult": "AUTHENTICATION_ONGOING",
        }));
    }

    let success = !expired
        && answer.as_ref().is_some_and(|p| {
            subtype == Some(eap::subtype::CHALLENGE)
                && eap::mac_verifies(&state.keys.k_aut, p)
                && eap::res(p).is_some_and(|res| bool::from(res.ct_eq(state.xres.as_slice())))
        });
    let (identifier, kausf) = (state.identifier, state.keys.kausf());
    let akma = ctx.akma.clone();
    ctx.confirmed = Some((success, None));
    drop(contexts);

    let event_uri = ausf
        .report_to_udm(&udm, &supi, &serving_network_name, "EAP_AKA_PRIME", success)
        .await;
    if let Some(ctx) = ausf.contexts.0.lock().await.get_mut(&id) {
        ctx.confirmed = Some((success, event_uri));
    }
    if success {
        ausf.keys.keep(&supi, kausf, &serving_network_name, id).await;
        tracing::info!(%supi, auth_ctx_id = %id, "EAP-AKA' succeeded");
        if let Some(rid) = &akma {
            ausf.register_akma(&supi, &kausf, rid, &serving_network_name).await;
        }
        eap_answer(json!({
            "eapPayload": b64(&Packet::success(identifier).encode()),
            "authResult": "AUTHENTICATION_SUCCESS",
            "supi": supi,
            "kSeaf": hex::encode(kdf::kseaf(&kausf, &serving_network_name)),
        }))
    } else {
        tracing::warn!(%supi, auth_ctx_id = %id, ?subtype, expired, "EAP-AKA' failed");
        eap_answer(json!({
            "eapPayload": b64(&Packet::failure(identifier).encode()),
            "authResult": "AUTHENTICATION_FAILURE",
        }))
    }
}

fn eap_answer(session: Value) -> Result<Json<EapSession>, SbiError> {
    serde_json::from_value(session)
        .map(Json)
        .map_err(|e| SbiError::new(Cause::SystemFailure, format!("building the response: {e}")))
}

/// A fresh EAP Identifier.
fn random_identifier() -> u8 {
    let mut b = [0u8; 1];
    let _ = getrandom::fill(&mut b);
    b[0]
}

fn incomplete(who: &str) -> SbiError {
    tracing::error!(%who, "the UDM returned an incomplete vector");
    SbiError::new(Cause::SystemFailure, "the UDM returned an incomplete vector")
}

/// `DELETE /ue-authentications/{authCtxId}/5g-aka-confirmation` or
/// `/eap-session`: the SEAF withdraws a result (TS 29.509 §5.2.2.2.3),
/// which is withdrawn at the UDM too, with the K_AUSF it gave.
async fn remove(State(ausf): State<Arc<Ausf>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    let id = parse_id(&id)?;
    let ctx = ausf.contexts.0.lock().await.remove(&id).ok_or_else(|| not_found(id))?;
    ausf.keys.withdraw(&ctx.supi, id).await;
    if let (Some((_, Some(event_uri))), supi) = (&ctx.confirmed, &ctx.supi) {
        ausf.withdraw_at_udm(supi, event_uri, &ctx.serving_network_name, ctx.method.auth_type())
            .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /ue-authentications/deregister` (Nausf_UEAuthentication_Deregister,
/// TS 29.509): the UE is deregistered; the AUSF drops its K_AUSF and its
/// authentications in progress. 404 when it has neither.
async fn deregister(
    State(ausf): State<Arc<Ausf>>,
    Json(info): Json<DeregistrationInfo>,
) -> Result<StatusCode, SbiError> {
    let supi = info.supi.to_string();
    let had_key = ausf.keys.forget(&supi).await;
    let mut contexts = ausf.contexts.0.lock().await;
    let before = contexts.len();
    contexts.retain(|_, ctx| ctx.supi != supi);
    let had_contexts = contexts.len() < before;
    drop(contexts);
    if !(had_key || had_contexts) {
        return Err(SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
            format!("no security context for {supi}"),
        ));
    }
    tracing::info!(%supi, "deregistered: K_AUSF dropped");
    Ok(StatusCode::NO_CONTENT)
}

impl Ausf {
    /// An authentication vector from the UDM (TS 29.503 §5.4.2.2), with
    /// resynchronisation info if there is some. The UDM's errors (such as
    /// 404 USER_NOT_FOUND) go back to the SEAF as is.
    async fn generate_auth_data(
        &self,
        udm: &str,
        supi_or_suci: &str,
        serving_network_name: &str,
        resync: Option<Value>,
    ) -> Result<Value, SbiError> {
        let mut request = json!({
            "servingNetworkName": serving_network_name,
            "ausfInstanceId": self.nf_instance_id,
        });
        if let Some(resync) = resync {
            request["resynchronizationInfo"] = resync;
        }
        let url = format!("{udm}/nudm-ueau/v1/{supi_or_suci}/security-information/generate-auth-data");
        Ok(self
            .client
            .post::<_, Value>(&url, &request)
            .await
            .map_err(udm_error)?
            .body
            .unwrap_or_default())
    }

    /// Record the result at the UDM (TS 29.503 §5.4.2.3). Failure to do so
    /// does not change the result for the SEAF; it is logged. Returns the
    /// auth-event's URI.
    async fn report_to_udm(
        &self,
        udm: &str,
        supi: &str,
        serving_network_name: &str,
        auth_type: &str,
        success: bool,
    ) -> Option<String> {
        let event = self.auth_event(serving_network_name, auth_type, success, false);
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

    async fn withdraw_at_udm(&self, supi: &str, event_uri: &str, serving_network_name: &str, auth_type: &str) {
        let event = self.auth_event(serving_network_name, auth_type, true, true);
        if let Err(e) = self.client.put::<_, Value>(event_uri, &event).await {
            tracing::warn!(%supi, error = %e, "withdrawing the authentication result at the UDM failed");
        }
    }

    fn auth_event(&self, serving_network_name: &str, auth_type: &str, success: bool, removal: bool) -> Value {
        let mut event = json!({
            "nfInstanceId": self.nf_instance_id,
            "success": success,
            "timeStamp": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "authType": auth_type,
            "servingNetworkName": serving_network_name,
        });
        if removal {
            event["authRemovalInd"] = json!(true);
        }
        event
    }
}

/// The UDM's refusals (4xx, such as 404 USER_NOT_FOUND) go to the SEAF as
/// they are; its failures, and no answer, are 504 UPSTREAM_SERVER_ERROR
/// (as TS 29.524 lists the AUSF's causes).
fn udm_error(e: ClientError) -> SbiError {
    match e {
        ClientError::Problem(problem) if !problem.status.is_server_error() => problem,
        other => {
            tracing::error!(error = %other, "UDM request failed");
            SbiError::new(
                Cause::Other(StatusCode::GATEWAY_TIMEOUT, "UPSTREAM_SERVER_ERROR".into()),
                "the UDM request failed",
            )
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
    id.parse().map_err(|_| {
        SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
            format!("no authentication {id}"),
        )
    })
}

fn not_found(id: Uuid) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
        format!("no pending authentication {id}"),
    )
}

fn hex_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    hex::decode(s).ok()?.try_into().ok()
}
