//! The `Nsmf_PDUSession` service (TS 29.502 §5.2.2, §6.1) for PDU sessions
//! established, updated and released through the AMF.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use corus_nas::gsm::{GsmBody, GsmMessage};
use corus_nas::types::SNssai;
use corus_sbi::multipart::{Multipart, NAS, NGAP, Part};
use corus_sbi::{Cause, SbiError};
use corus_sbi_models::{HoState, HoStateKnown, SmContextCreateData, SmContextUpdateData, UpCnxState, UpCnxStateKnown};
use http::{HeaderMap, Method, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::Smf;
use crate::gsm::{self, cause};
use crate::n2::{self, info_type};
use crate::qos::SessionQos;
use crate::session::{self, Pending, PendingKind, SmContext};

pub const BASE_PATH: &str = "/nsmf-pdusession/v1";

pub fn router(smf: Arc<Smf>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/sm-contexts"), post(create))
        .route(
            &format!("{BASE_PATH}/sm-contexts/{{smContextRef}}/modify"),
            post(update),
        )
        .route(
            &format!("{BASE_PATH}/sm-contexts/{{smContextRef}}/release"),
            post(release),
        )
        .route(
            "/nsmf-callback/v1/sm-policy-notify/{smContextRef}/update",
            post(sm_policy_update),
        )
        .route(
            "/nsmf-callback/v1/sm-policy-notify/{smContextRef}/terminate",
            post(sm_policy_terminate),
        )
        .route(
            "/nsmf-callback/v1/charging-notify/{smContextRef}",
            post(charging_notify),
        )
        .route("/nsmf-callback/v1/sdm-notify/{smContextRef}", post(sdm_notify))
        .route(
            "/nsmf-callback/v1/udm-dereg-notify/{smContextRef}",
            post(udm_dereg_notify),
        )
        .route(
            "/nsmf-callback/v1/pcscf-restoration/{smContextRef}",
            post(pcscf_restoration),
        )
        .route(
            "/nsmf-callback/v1/ladn-notify/{smContextRef}",
            post(crate::ladn::notify),
        )
        .route("/nsmf-callback/v1/n1n2-failure/{smContextRef}", post(n1n2_failure))
        .route("/nsmf-callback/v1/up-path-ack/{ackId}", post(up_path_ack))
        .with_state(smf)
}

/// `POST /sm-contexts` (TS 29.502 §5.2.2.2): a PDU SESSION ESTABLISHMENT
/// REQUEST from the UE. On success the SM context is created (201), and
/// the accept goes to the UE and the gNB with an N1N2 message transfer.
async fn create(
    State(smf): State<Arc<Smf>>,
    headers: HeaderMap,
    uri: Uri,
    Multipart { json: data, parts }: Multipart<SmContextCreateData>,
) -> Result<Response, SbiError> {
    // A home-routed session: this SMF is its V-SMF (ADR 0019).
    if data.h_smf_uri.is_some() {
        return crate::visited::create(&smf, api_root(&headers, &uri), data, &parts, amf_set(&headers)).await;
    }
    let mut e = match admit(&smf, api_root(&headers, &uri), data, &parts, None).await? {
        Ok(e) => e,
        Err(Rejected(psi, pti, gsm_cause, sbi_cause)) => return Ok(create_error(psi, pti, gsm_cause, sbi_cause)),
    };
    // The AMF's set, should another AMF of it take the UE (TS 29.500
    // §6.12; ADR 0024).
    e.amf_set = amf_set(&headers);
    let (psi, pti) = (e.psi, e.pti);
    let answer = created(&e);
    // Secondary authentication by the DN-AAA first (TS 23.502 §4.3.2.3):
    // the AMF is answered now, and the session set up once the UE is
    // authenticated.
    if let Some(aaa) = smf.dnn(&e.dnn, &e.s_nssai).and_then(|d| d.config.dn_aaa.clone()) {
        smf.authenticate(e, &aaa);
        return Ok(answer);
    }
    match establish(&smf, e).await {
        Ok(_) => Ok(answer),
        Err((gsm_cause, sbi_cause)) => Ok(create_error(psi, pti, gsm_cause, sbi_cause)),
    }
}

/// Why a PDU session is rejected: its PDU session ID and PTI, the 5GSM
/// cause for the UE and the SBI cause.
pub(crate) struct Rejected(pub u8, pub u8, pub u8, pub &'static str);

/// The checks of a PDU SESSION ESTABLISHMENT REQUEST before the session is
/// set up (TS 23.502 §4.3.2.2.1 steps 1 to 6): its DNN and slice, the
/// subscription, the PDU session type, the SSC mode and the user plane
/// security. From the AMF, or from a V-SMF (`home`, ADR 0019).
pub(crate) async fn admit(
    smf: &Arc<Smf>,
    api_root: String,
    data: SmContextCreateData,
    parts: &[Part],
    home: Option<session::HomeRouted>,
) -> Result<Result<Establishing, Rejected>, SbiError> {
    let n1 = data
        .n1_sm_msg
        .as_ref()
        .and_then(|r| parts.iter().find(|p| p.content_id == r.content_id))
        .ok_or_else(|| {
            SbiError::new(Cause::MandatoryIeMissing, "no n1SmMsg part").with_invalid_param("/n1SmMsg", "missing")
        })?;
    let request = GsmMessage::decode(&n1.body).map_err(|e| {
        SbiError::new(Cause::InvalidMsgFormat, format!("n1SmMsg: {e}")).with_invalid_param("/n1SmMsg", "not 5GSM")
    })?;
    let requested_at = chrono::Utc::now();
    let (psi, pti) = (request.pdu_session_id, request.pti);
    let GsmBody::EstablishmentRequest {
        integrity_protection_max_data_rate,
    } = request.body
    else {
        return Err(SbiError::new(
            Cause::MandatoryIeIncorrect,
            "n1SmMsg is not a PDU session establishment request",
        ));
    };
    // The UE's SUPI; for an emergency session of a UE without one (an
    // unauthenticated emergency registration), its PEI (TS 29.502
    // SmContextCreateData, TS 23.501 §5.16.4).
    let emergency_request = data
        .request_type
        .as_ref()
        .is_some_and(|t| t.to_string() == "INITIAL_EMERGENCY_REQUEST");
    let supi = match (&data.supi, &data.pei) {
        (Some(supi), _) => supi.to_string(),
        (None, Some(pei)) if emergency_request => pei.to_string(),
        _ => {
            return Err(SbiError::new(Cause::MandatoryIeMissing, "no SUPI").with_invalid_param("/supi", "missing"));
        }
    };
    let dnn_name = data.dnn.as_ref().map(|d| d.to_string());

    // An existing SM context for the SUPI and PDU session ID is stale (the
    // UE asks for the session anew): release it locally first (TS 23.502
    // §4.3.2.2.1 step 3).
    let stale: Vec<String> = smf
        .contexts
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|(_, c)| c.supi == supi && c.pdu_session_id == psi)
        .map(|(r, _)| r.clone())
        .collect();
    for reference in stale {
        tracing::info!(%supi, psi, "a new establishment for the PDU session; the old SM context is released");
        smf.remove(&reference, false).await;
    }
    // The slice the AMF chose; without one, the DNN's first.
    let requested_slice = serde_json::to_value(&data.s_nssai).ok().and_then(|v| snssai_from(&v));
    // An emergency session: to the emergency DNN, whatever the UE asked
    // for, and not by subscription (TS 23.501 §5.16.4).
    let emergency = data
        .request_type
        .as_ref()
        .is_some_and(|t| t.to_string() == "INITIAL_EMERGENCY_REQUEST");
    let (dnn_name, requested_slice) = if emergency {
        let Some(d) = smf.emergency_dnn(dnn_name.as_deref(), requested_slice) else {
            tracing::warn!(%supi, "emergency session asked for, and no emergency DNN");
            return Ok(Err(Rejected(
                psi,
                pti,
                cause::SERVICE_OPTION_NOT_SUPPORTED,
                "DNN_DENIED",
            )));
        };
        tracing::info!(%supi, psi, dnn = %d.config.dnn, "emergency PDU session");
        (Some(d.config.dnn.clone()), Some(d.s_nssai))
    } else {
        (dnn_name, requested_slice)
    };
    // The DNN: the requested one, or the UE's default in the slice (the AMF
    // normally gives it, TS 23.502 §4.3.2.2.1 step 2).
    let dnn_name = match (dnn_name, requested_slice) {
        (Some(name), _) => name,
        (None, Some(slice)) => match smf.default_dnn(&supi, &slice).await {
            Ok(Some(name)) => name,
            Ok(None) | Err(_) => {
                tracing::warn!(%supi, "no DNN requested and no default DNN");
                return Ok(Err(Rejected(psi, pti, cause::MISSING_OR_UNKNOWN_DNN, "DNN_DENIED")));
            }
        },
        (None, None) => {
            tracing::warn!(%supi, "no DNN and no slice requested");
            return Ok(Err(Rejected(psi, pti, cause::MISSING_OR_UNKNOWN_DNN, "DNN_DENIED")));
        }
    };
    let s_nssai = requested_slice.or_else(|| {
        smf.dnns
            .iter()
            .find(|d| d.config.dnn.eq_ignore_ascii_case(&dnn_name))
            .map(|d| d.s_nssai)
    });
    // Served only in the slices it is configured for.
    let Some(dnn) = s_nssai.and_then(|s| smf.dnn(&dnn_name, &s)) else {
        let in_another_slice = smf.serves_dnn(&dnn_name);
        tracing::warn!(%supi, dnn = %dnn_name, slice = ?s_nssai, in_another_slice, "DNN not served in the slice");
        let gsm_cause = if in_another_slice {
            cause::MISSING_OR_UNKNOWN_DNN_IN_A_SLICE
        } else {
            cause::MISSING_OR_UNKNOWN_DNN
        };
        return Ok(Err(Rejected(psi, pti, gsm_cause, "DNN_DENIED")));
    };
    let s_nssai = dnn.s_nssai;
    // The emergency DNN only for emergency sessions.
    if dnn.config.emergency && !emergency {
        tracing::warn!(%supi, dnn = %dnn.config.dnn, "the emergency DNN asked for in a session not for emergency");
        return Ok(Err(Rejected(psi, pti, cause::MISSING_OR_UNKNOWN_DNN, "DNN_DENIED")));
    }
    // An LADN only in its service area (TS 23.501 §5.6.5).
    if dnn.config.ladn && !in_ladn(data.presence_in_ladn.as_ref()) {
        tracing::warn!(%supi, dnn = %dnn.config.dnn, "the UE is out of the LADN area");
        return Ok(Err(Rejected(
            psi,
            pti,
            cause::OUT_OF_LADN_SERVICE_AREA,
            "OUT_OF_LADN_SERVICE_AREA",
        )));
    }
    // The UE must be subscribed to the DNN in the slice (TS 23.502 §4.3.2.2.1).
    let subscription = if emergency {
        None
    } else {
        match smf.subscription(&supi, &s_nssai, &dnn.config).await {
            Ok(Some(subscription)) => Some(subscription),
            Ok(None) => {
                tracing::warn!(%supi, dnn = %dnn.config.dnn, "DNN not subscribed");
                return Ok(Err(Rejected(
                    psi,
                    pti,
                    cause::REQUESTED_SERVICE_OPTION_NOT_SUBSCRIBED,
                    "DNN_DENIED",
                )));
            }
            Err(e) if dnn.config.local_subscription => {
                tracing::warn!(%supi, error = %e, "no session subscription data; using the DNN's configuration");
                None
            }
            Err(e) => {
                tracing::warn!(%supi, error = %e, "no session subscription data; session rejected");
                return Ok(Err(Rejected(psi, pti, cause::NETWORK_FAILURE, "NETWORK_FAILURE")));
            }
        }
    };
    // The PDU session type: what the UE asks for, as the DNN (its address
    // families, Ethernet, Unstructured) and the subscription allow (TS
    // 24.501 §6.4.1, ADR 0010).
    let requested = request
        .ies
        .half(corus_nas::gsm::iei::PDU_SESSION_TYPE)
        .map(|t| t & 0x07);
    let types = subscription.as_ref().map(|s| s.types.clone()).unwrap_or_default();
    let (pdu_session_type, type_cause) = match gsm::session_type(
        requested,
        types.of(&dnn.config, dnn.pool.is_some(), dnn.pool6.is_some()),
    ) {
        Ok(t) => t,
        Err(c) => {
            tracing::warn!(%supi, ?requested, dnn = %dnn.config.dnn, "PDU session type not allowed");
            return Ok(Err(Rejected(psi, pti, c, "PDUTYPE_DENIED")));
        }
    };
    // The SSC mode: the UE's if subscribed, else the subscription's
    // default (ADR 0018).
    let ssc_mode = gsm::select_ssc_mode(
        gsm::requested_ssc_mode(&request),
        &subscription.as_ref().map(|s| s.ssc_mode_numbers()).unwrap_or_default(),
        emergency,
    );
    let subscribed = subscription.as_ref().map(|s| s.policy);
    // The user plane security policy, which the UE must be able to meet
    // (TS 23.501 §5.10.3).
    let wanted = subscribed
        .and_then(|p| p.up_security)
        .unwrap_or((dnn.config.up_integrity, dnn.config.up_confidentiality));
    let Some(up_security) = crate::security::UpSecurity::for_ue(wanted, integrity_protection_max_data_rate) else {
        tracing::warn!(%supi, "user plane integrity protection required, and the UE cannot");
        return Ok(Err(Rejected(
            psi,
            pti,
            cause::REQUEST_REJECTED_UNSPECIFIED,
            "SUBSCRIPTION_DENIED",
        )));
    };
    let e = Establishing {
        reference: uuid::Uuid::new_v4().to_string(),
        api_root,
        data,
        request,
        supi,
        psi,
        pti,
        dnn: dnn.config.dnn.clone(),
        s_nssai,
        subscription,
        up_security,
        pdu_session_type,
        type_cause,
        ssc_mode,
        emergency,
        eap: None,
        framed_ip: None,
        aaa_identity: None,
        home,
        requested_at,
        amf_set: None,
    };
    Ok(Ok(e))
}

/// Where N1N2 messages for a PDU session go: the UE, its session, and the
/// AMF serving it.
#[derive(Debug, Clone)]
pub(crate) struct UeSession {
    pub supi: String,
    pub psi: u8,
    pub amf_instance_id: String,
    /// The AMF's set, for another AMF of it when that one is gone.
    pub amf_set: Option<String>,
    pub s_nssai: SNssai,
    /// A home-routed session's: no AMF to send to, its V-SMF relays
    /// (ADR 0019).
    pub via_vsmf: bool,
}

impl From<&SmContext> for UeSession {
    fn from(c: &SmContext) -> Self {
        UeSession {
            supi: c.supi.clone(),
            psi: c.pdu_session_id,
            amf_instance_id: c.amf_instance_id.clone(),
            amf_set: c.amf_set.clone(),
            s_nssai: c.s_nssai,
            via_vsmf: c.home.is_some(),
        }
    }
}

/// The UE's request, checked: what setting the session up needs.
#[derive(Debug)]
pub(crate) struct Establishing {
    pub reference: String,
    /// This SMF's API root, as the AMF reached it.
    pub api_root: String,
    pub data: SmContextCreateData,
    pub request: GsmMessage,
    pub supi: String,
    pub psi: u8,
    pub pti: u8,
    pub dnn: String,
    pub s_nssai: SNssai,
    pub subscription: Option<crate::subscription::Subscription>,
    pub up_security: crate::security::UpSecurity,
    pub pdu_session_type: u8,
    pub type_cause: Option<u8>,
    pub ssc_mode: u8,
    pub emergency: bool,
    /// The DN-AAA's EAP-Success, for the accept.
    pub eap: Option<Vec<u8>>,
    /// The address the DN-AAA gave the UE.
    pub framed_ip: Option<std::net::Ipv4Addr>,
    /// The identity the DN-AAA authenticated, for accounting and its
    /// Disconnect-Requests.
    pub aaa_identity: Option<Vec<u8>>,
    /// The V-SMF, for a home-routed session (ADR 0019).
    pub home: Option<session::HomeRouted>,
    /// When the PDU SESSION ESTABLISHMENT REQUEST came (SIGNALLING_INFO).
    pub requested_at: chrono::DateTime<chrono::Utc>,
    /// The AMF's set, from its binding indication.
    pub amf_set: Option<String>,
}

/// The 201 for a new SM context.
fn created(e: &Establishing) -> Response {
    let location = format!("{}{BASE_PATH}/sm-contexts/{}", e.api_root, e.reference);
    let body = json!({ "pduSessionId": e.psi, "sNssai": snssai_json(&e.s_nssai), "upCnxState": "ACTIVATING" });
    (
        StatusCode::CREATED,
        [(header::LOCATION, location)],
        Multipart::new(body, vec![]),
    )
        .into_response()
}

/// Set the session up (TS 23.502 §4.3.2.2.1 steps 7 to 11): the UPF, the
/// UE's address, the PCF, the CHF and the PFCP session; then the accept to
/// the UE and the setup request to the gNB. Or the 5GSM and SBI causes to
/// reject it with. For a home-routed session (ADR 0019) the accept is
/// returned instead, for the V-SMF.
pub(crate) async fn establish(smf: &Arc<Smf>, e: Establishing) -> Result<Option<Vec<u8>>, (u8, &'static str)> {
    let Establishing {
        reference,
        api_root: root,
        data,
        request,
        supi,
        psi,
        pti,
        dnn: dnn_name,
        s_nssai,
        subscription,
        up_security,
        pdu_session_type,
        type_cause,
        ssc_mode,
        emergency,
        eap,
        framed_ip,
        aaa_identity,
        home,
        requested_at,
        amf_set,
    } = e;
    let Some(dnn) = smf.dnn(&dnn_name, &s_nssai) else {
        return Err((cause::NETWORK_FAILURE, "NETWORK_FAILURE"));
    };
    let amf_instance_id = data.serving_nf_id.to_string();
    let subscribed = subscription.as_ref().map(|s| s.policy);
    let framed_routes = subscription
        .as_ref()
        .map(|s| s.framed_routes.clone())
        .unwrap_or_default();
    // The UPF (step 8): by DNN, slice and the UE's tracking area, then
    // load. Where no UPF for the DNN serves the tracking area, one for the
    // DNN anywhere is the anchor, and one serving the area an intermediate
    // UPF in front of it (ADR 0016).
    let tac = serde_json::to_value(&data.ue_location)
        .ok()
        .and_then(|l| l["nrLocation"]["tai"]["tac"].as_str().map(str::to_string));
    // A home-routed session's tracking area is the visited network's, and
    // its V-UPF the edge (ADR 0019): any anchor for the DNN.
    let near = tac.as_deref().filter(|_| home.is_none());
    // A new SSC mode 3 session for an old one (ADR 0018): another anchor
    // than the old one's, if another serves.
    let old_psi = data
        .old_pdu_session_id
        .as_ref()
        .and_then(|old| u8::try_from(serde_json::to_value(old).ok()?.as_u64()?).ok());
    let old_anchor = old_psi.and_then(|old| {
        smf.contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .find(|c| c.supi == supi && c.pdu_session_id == old)
            .map(|c| c.upf)
    });
    let load = |i| smf.sessions_on(i);
    let elsewhere = old_anchor.and_then(|old| {
        crate::upf::select(&smf.upfs, &dnn.config.dnn, &s_nssai, near, |i| {
            if i == old { usize::MAX } else { load(i) }
        })
        .filter(|u| *u != old)
    });
    let selected = match elsewhere.or_else(|| crate::upf::select(&smf.upfs, &dnn.config.dnn, &s_nssai, near, load)) {
        Some(upf) => Some((upf, None)),
        None => near.and_then(|tac| {
            let edge = crate::upf::select_edge(&smf.upfs, &s_nssai, tac, load)?;
            let anchor = crate::upf::select(&smf.upfs, &dnn.config.dnn, &s_nssai, None, load)?;
            Some((anchor, Some(edge)))
        }),
    };
    let Some((upf, edge_upf)) = selected else {
        tracing::warn!(%supi, dnn = %dnn.config.dnn, ?tac, "no UPF for the session");
        return Err((cause::NETWORK_FAILURE, "NETWORK_FAILURE"));
    };
    // An overloaded UPF asks for fewer new sessions (TS 29.244 §6.2.9,
    // ADR 0012).
    if !smf.n4(upf).admits_session() {
        tracing::warn!(%supi, "PDU session refused: the UPF is overloaded");
        return Err((cause::INSUFFICIENT_RESOURCES, "INSUFFICIENT_RESOURCES_SLICE_DNN"));
    }
    // The UE's addresses (step 8), which the PCF learns too: IPv4, an IPv6
    // /64 (ADR 0007), or both. The IPv4 one is the static one of its
    // subscription (or the DN-AAA's), or one from the pool (the UPF's own,
    // if it has one for the DNN). Ethernet and Unstructured sessions have
    // none; an Unstructured session has an IPv6 /64 the UE does not see:
    // its end of the N6 tunnel to the data network's server.
    let unstructured = pdu_session_type == gsm::PDU_SESSION_TYPE_UNSTRUCTURED;
    let wants_v4 = matches!(
        pdu_session_type,
        gsm::PDU_SESSION_TYPE_IPV4 | gsm::PDU_SESSION_TYPE_IPV4V6
    );
    let wants_v6 = matches!(
        pdu_session_type,
        gsm::PDU_SESSION_TYPE_IPV6 | gsm::PDU_SESSION_TYPE_IPV4V6 | gsm::PDU_SESSION_TYPE_UNSTRUCTURED
    );
    let pool = smf.pool(upf, dnn);
    let ue_ipv4 = match (wants_v4, pool.as_ref()) {
        (true, Some(pool)) => match framed_ip.or_else(|| subscription.as_ref().and_then(|s| s.static_ipv4)) {
            Some(addr) => pool.claim(addr).then_some(addr),
            None => pool.allocate(),
        },
        _ => None,
    };
    // The IPv6 /64: the subscription's static one (F1b), or one from the
    // pool.
    let ue_ipv6 = match (wants_v6, dnn.pool6.as_ref()) {
        (true, Some(pool)) => match subscription
            .as_ref()
            .and_then(|s| s.static_ipv6)
            .filter(|_| !unstructured)
        {
            Some(prefix) => pool.claim_static(prefix).then_some(prefix),
            None => pool.allocate(),
        },
        _ => None,
    };
    let release = |v4: Option<std::net::Ipv4Addr>, v6: Option<std::net::Ipv6Addr>| {
        if let (Some(a), Some(p)) = (v4, pool.as_ref()) {
            p.release(a);
        }
        if let (Some(a), Some(p)) = (v6, dnn.pool6.as_ref()) {
            p.release(a);
        }
    };
    if (wants_v4 && ue_ipv4.is_none()) || (wants_v6 && ue_ipv6.is_none()) {
        tracing::warn!(%supi, dnn = %dnn.config.dnn, "no address for the UE");
        release(ue_ipv4, ue_ipv6);
        return Err((cause::INSUFFICIENT_RESOURCES, "INSUFFICIENT_RESOURCES"));
    }
    // The PCF authorises the session's policy, if there is one (step 7).
    let session_info = crate::policy::SessionInfo {
        supi: &supi,
        pdu_session_id: psi,
        dnn: &dnn.config.dnn,
        slice: s_nssai,
        ue_ipv4,
        ue_ipv6,
        pdu_session_type: crate::policy::pdu_session_type_name(pdu_session_type),
        framed_routes: &framed_routes,
        serving_network: json!(data.serving_network),
        notification_uri: format!("{}/nsmf-callback/v1/sm-policy-notify/{reference}", root.clone()),
    };
    let mut qos = match pdu_session_type {
        gsm::PDU_SESSION_TYPE_ETHERNET => SessionQos::ethernet(),
        gsm::PDU_SESSION_TYPE_UNSTRUCTURED => SessionQos::unstructured(),
        _ => SessionQos::default(),
    };
    qos.set_default_rating_group(smf.config.default_rating_group);
    let mut control = crate::policy::PolicyControl::default();
    let mut failures = Vec::new();
    // No PCF for a UE without a SUPI: the DNN's configured policy.
    let identified = data.supi.is_some();
    let created_policy = if identified {
        smf.create_sm_policy(&session_info, subscribed).await
    } else {
        None
    };
    let (sm_policy, policy, decision) = match created_policy {
        Some((uri, policy, decision)) => {
            let decision = control.take(&decision, chrono::Utc::now());
            failures = qos.apply_reporting(&decision).1;
            (Some(uri), policy, decision)
        }
        None => (
            None,
            subscribed.unwrap_or_else(|| crate::subscription::SessionPolicy::configured(&dnn.config)),
            Value::Null,
        ),
    };
    let asked = |trigger| crate::policy::requests(&decision, trigger).unwrap_or(false);
    let local_seid = smf.next_seid();
    // An IMS session: the UE asked for P-CSCFs (TS 23.380 §5.8).
    let containers = request
        .ies
        .get(corus_nas::gsm::iei::EXTENDED_PCO)
        .map(gsm::requested_containers)
        .unwrap_or_default();
    let (asks_v4, asks_v6) = gsm::p_cscf_families(&containers);
    let mut context = SmContext {
        supi: supi.clone(),
        pdu_session_id: psi,
        dnn: dnn.config.dnn.clone(),
        s_nssai,
        pdu_session_type,
        ue_ipv4,
        ue_ipv6,
        amf_instance_id,
        amf_set,
        status_uri: data.sm_context_status_uri.to_string(),
        local_seid,
        upf_seid: 0,
        upf_n3: session::Tunnel::default(),
        upf_n3_redundant: None,
        upf_cp: None,
        gnb_n3: None,
        extra_tunnels: Vec::new(),
        handover_target: None,
        handover_access: None,
        tac: tac.clone(),
        handover_tac: None,
        breakout: None,
        handover_failed: Vec::new(),
        direct_forwarding: false,
        indirect_forwarding: None,
        sm_policy,
        control,
        ue_mac_ch: asked("UE_MAC_CH"),
        tsn_bridge_info: asked("TSN_BRIDGE_INFO"),
        charging: None,
        policy,
        qos_at_ue: qos.clone(),
        policy_at_ue: policy,
        qos: qos.clone(),
        usage: Default::default(),
        up_security,
        pending: None,
        pfcp_released: false,
        final_usage: None,
        address_released: false,
        charging_urrs: true,
        monitored: Default::default(),
        framed_routes: framed_routes.iter().map(ToString::to_string).collect(),
        delegated: None,
        ssc_mode,
        relocating: None,
        successor: None,
        p_cscf_asked: (asks_v4 && ue_ipv4.is_some(), asks_v6 && ue_ipv6.is_some()),
        p_cscf_reselection: gsm::supports_p_cscf_reselection(&containers),
        home: home.clone(),
        visited: None,
        upf,
        subscribed,
        internal_group_ids: subscription
            .as_ref()
            .map(|s| s.internal_group_ids.clone())
            .unwrap_or_default(),
        downlink_buffered: None,
        callback_root: root.clone(),
        route_outcomes: Default::default(),
        charging_characteristics: subscription.and_then(|s| s.charging_characteristics),
        sdm_subscription: None,
        udm_registered: false,
        gpsi: data.gpsi.as_ref().map(|g| g.to_string()),
        ladn_subscription: None,
        emergency,
        requested_pti: None,
        asking_pcf: false,
        dn_aaa: aaa_identity.map(|user_name| crate::secondary::AaaSession {
            user_name,
            session_id: format!("{local_seid:016x}"),
            started: chrono::Utc::now(),
        }),
        access: crate::events::Access {
            an_type: serde_json::to_value(data.an_type).ok(),
            rat_type: data.rat_type.as_ref().and_then(|r| serde_json::to_value(r).ok()),
            plmn: serde_json::to_value(&data.serving_network).ok(),
        },
        buffering: false,
        // An MA PDU session, if the UE asked, the SMF does ATSSS and the
        // subscription allows (TS 23.502 §4.22.2.1); else a single-access
        // one.
        // Not behind an intermediate UPF, which relays one N3 tunnel.
        multi_access: (data.ma_request_ind == Some(true)
            && smf.config.atsss
            && policy.atsss_allowed
            && edge_upf.is_none()
            && home.is_none())
        .then(|| session::MultiAccess {
            mode: smf.config.atsss_steering_mode.value(),
            pmf: smf.config.atsss_pmf,
        }),
        atsss: None,
        bridge: None,
        edge: None,
    };
    if data.ma_request_ind == Some(true) && context.multi_access.is_none() {
        tracing::info!(%supi, psi, "MA PDU session not allowed: a single-access one instead");
    }
    // Charging (TS 32.255 §5.2.2): the first grants become the quotas of
    // their rating groups' URRs (ADR 0017).
    let mut granted = Vec::new();
    let mut quotas = std::collections::BTreeMap::new();
    let notify_uri = format!("{}/nsmf-callback/v1/charging-notify/{reference}", root.clone());
    let online: Vec<u32> = qos.online_rating_groups().into_iter().collect();
    // Not charged without a SUPI (TS 32.255 identifies the subscriber by it).
    let opened = if identified {
        smf.open_charging(&context, &notify_uri, &online).await
    } else {
        crate::charging::Opened::NotCharged
    };
    let refused = match opened {
        crate::charging::Opened::NotCharged => false,
        crate::charging::Opened::Refused => true,
        crate::charging::Opened::Charged(charging, grants)
            if grants
                .iter()
                .any(|(rg, g)| *rg == qos.default_rating_group() && *g == crate::charging::Grant::Terminate) =>
        {
            smf.close_charging(&context, &charging, &[]).await;
            true
        }
        crate::charging::Opened::Charged(mut charging, grants) => {
            for (rg, g) in grants {
                let Some(urr) = qos.quota_urr(rg) else { continue };
                match g {
                    crate::charging::Grant::Units(v) => {
                        granted.push((rg, v));
                        quotas.insert(urr, v.at_upf());
                        charging.quotas.insert(rg, crate::charging::Quota::new(v, 1));
                    }
                    // Nothing for this rating group: its traffic stops.
                    crate::charging::Grant::Terminate => {
                        quotas.insert(
                            urr,
                            session::UrrQuota {
                                volume: Some(0),
                                ..Default::default()
                            },
                        );
                        charging.stopped.insert(rg);
                    }
                    crate::charging::Grant::Unlimited => {}
                }
            }
            context.charging = Some(charging);
            false
        }
    };
    if refused {
        tracing::warn!(%supi, psi, "the CHF granted nothing; session refused");
        release(ue_ipv4, ue_ipv6);
        if let Some(uri) = &context.sm_policy {
            smf.delete_sm_policy(uri, &[]).await;
        }
        return Err((cause::INSUFFICIENT_RESOURCES, "INSUFFICIENT_RESOURCES"));
    }
    let established = match session::establish(
        smf.n4(upf),
        local_seid,
        ue_ipv4,
        &dnn.config.dnn,
        session::Rules {
            usage_period: smf.config.usage_report_period,
            ambr_kbps: Some((u64::from(policy.ambr_uplink_kbps), u64::from(policy.ambr_downlink_kbps))),
            qos: qos.clone(),
            quotas,
            // An Unstructured session's address: its /64's ::1.
            ue_ipv6: match ue_ipv6 {
                Some(p) if unstructured => Some(std::net::Ipv6Addr::from(u128::from(p) | 1)),
                other => other,
            },
            pdn_type: pdu_session_type,
            framed_routes: framed_routes.clone(),
            proxying: dnn.config.proxying,
            ethernet_inactivity: dnn.config.ethernet_inactivity,
            smf_tunnel: ue_ipv6.filter(|_| !unstructured).and(smf.gtpu_tunnel(local_seid)),
            redundant: smf.config.redundant_5qis.contains(&policy.five_qi) && edge_upf.is_none() && home.is_none(),
            multi_access: context.multi_access,
            tsc: dnn.config.tsc && pdu_session_type == gsm::PDU_SESSION_TYPE_ETHERNET,
            n6_tunnel: dnn
                .config
                .unstructured_server
                .filter(|_| unstructured)
                .map(|s| corus_pfcp::ies::N6Tunnel {
                    address: std::net::IpAddr::V6(*s.ip()),
                    port: Some(s.port()),
                }),
            ..Default::default()
        },
    )
    .await
    {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(%supi, error = %e, "PFCP session establishment failed");
            release(ue_ipv4, ue_ipv6);
            if let Some(uri) = &context.sm_policy {
                smf.delete_sm_policy(uri, &[]).await;
            }
            if let Some(charging) = &context.charging {
                smf.close_charging(&context, charging, &[]).await;
            }
            return Err((cause::NETWORK_FAILURE, "NETWORK_FAILURE"));
        }
    };
    // The intermediate UPF, and the anchor's downlink to it.
    if let Some(edge_upf) = edge_upf {
        let edge = match session::establish_edge(smf.n4(edge_upf), edge_upf, smf.next_seid(), established.upf_n3).await
        {
            Ok(edge) => match session::forward_downlink(smf.n4(upf), established.upf_seid, edge.n9, None).await {
                Ok(()) => Ok(edge),
                Err(e) => {
                    let _ = session::delete(smf.n4(edge_upf), edge.upf_seid).await;
                    smf.n4(edge_upf).set_remote_seid(edge.local_seid, None);
                    Err(e)
                }
            },
            Err(e) => Err(e),
        };
        match edge {
            Ok(edge) => {
                tracing::info!(%supi, psi, anchor = upf, edge = edge_upf, edge_n3 = %edge.n3, "intermediate UPF in front of the anchor");
                context.edge = Some(edge);
            }
            Err(e) => {
                tracing::warn!(%supi, error = %e, "PFCP session establishment at the intermediate UPF failed");
                let _ = session::delete(smf.n4(upf), established.upf_seid).await;
                smf.n4(upf).set_remote_seid(local_seid, None);
                release(ue_ipv4, ue_ipv6);
                if let Some(uri) = &context.sm_policy {
                    smf.delete_sm_policy(uri, &[]).await;
                }
                if let Some(charging) = &context.charging {
                    smf.close_charging(&context, charging, &[]).await;
                }
                return Err((cause::NETWORK_FAILURE, "NETWORK_FAILURE"));
            }
        }
    }
    // A home-routed session's downlink: over N9 to the V-UPF (ADR 0019),
    // which stands where the gNB would.
    if let Some(home) = &home {
        if let Err(e) = session::forward_downlink(smf.n4(upf), established.upf_seid, home.v_upf, None).await {
            tracing::warn!(%supi, error = %e, "the anchor's downlink to the V-UPF failed");
            let _ = session::delete(smf.n4(upf), established.upf_seid).await;
            smf.n4(upf).set_remote_seid(local_seid, None);
            release(ue_ipv4, ue_ipv6);
            if let Some(uri) = &context.sm_policy {
                smf.delete_sm_policy(uri, &[]).await;
            }
            if let Some(charging) = &context.charging {
                smf.close_charging(&context, charging, &[]).await;
            }
            return Err((cause::NETWORK_FAILURE, "NETWORK_FAILURE"));
        }
        context.gnb_n3 = Some(home.v_upf);
    }
    context.upf_seid = established.upf_seid;
    context.upf_n3 = established.upf_n3;
    context.upf_n3_redundant = established.upf_n3_redundant;
    context.upf_cp = established.upf_cp;
    context.atsss = established.atsss.clone();
    context.bridge = established.bridge;
    if let Some(b) = established.bridge {
        tracing::info!(%supi, psi, bridge_id = b.bridge_id, ds_tt_port = b.port, "DS-TT port on the UPF's TSN bridge");
    }
    smf.contexts
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(reference.clone(), context.clone());
    smf.keep(&reference);
    smf.events.established(&(&context).into());
    smf.events.happened(
        &crate::events::Session::from(&context).with_sm_nas_from_ue(gsm::ue_message_name(&request), requested_at),
        &[crate::events::Happened::Signalling],
    );
    // The old session of an SSC mode 3 move has its successor: the UE has
    // both at once (ADR 0018).
    if let Some(old) = old_psi {
        let old_reference = smf
            .contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter_mut()
            .find(|(_, c)| c.supi == supi && c.pdu_session_id == old)
            .map(|(r, c)| {
                c.successor = Some(psi);
                r.clone()
            });
        if let Some(r) = old_reference {
            smf.keep(&r);
        }
    }
    tracing::info!(%supi, psi, ue = ?ue_ipv4, ue_ipv6 = ?ue_ipv6, upf_n3 = %established.upf_n3, "PDU session created");
    if context.dn_aaa.is_some() {
        let (smf, context) = (smf.clone(), context.clone());
        tokio::spawn(async move { smf.account(&context, None).await });
    }
    // At the UDM (step 4); not for a UE whose SUPI is not authenticated.
    if data.unauthenticated_supi != Some(true) && identified {
        let (smf, reference, root) = (smf.clone(), reference.clone(), root.clone());
        let plmn = json!({ "mcc": data.serving_network.mcc, "mnc": data.serving_network.mnc });
        tokio::spawn(async move { smf.join_udm(&reference, &root, plmn).await });
    }
    if dnn.config.ladn && home.is_none() {
        let (smf, reference, root) = (smf.clone(), reference.clone(), root.clone());
        tokio::spawn(async move { smf.watch_ladn(&reference, &root).await });
    }
    // Revalidation and conditions; PCC rules that could not be enforced
    // are reported (TS 29.512 §4.2.4).
    smf.schedule(&reference);
    for (rg, g) in granted {
        smf.watch_validity(&reference, rg, g, 1);
    }
    smf.monitoring_started(&reference);
    // Local breakout for traffic routed to a DNAI (ADR 0016): the gNB is
    // to send to the uplink classifier from the start.
    if home.is_none() {
        failures.extend(smf.steer(&reference, true).await);
    }
    if let Ok(steered) = smf.context(&reference) {
        context = steered;
    }
    if !failures.is_empty() {
        let (smf, reference) = (smf.clone(), reference.clone());
        let data = json!({ "ruleReports": crate::policy::rule_reports(&failures) });
        tokio::spawn(async move { smf.update_sm_policy(&reference, data, false).await });
    }

    // P-CSCFs, for a UE that asks (TS 24.501 §6.4.1.2).
    let requested = request
        .ies
        .get(corus_nas::gsm::iei::EXTENDED_PCO)
        .map(gsm::requested_containers);
    let p_cscfs = match &requested {
        Some(r) if gsm::asks_for_p_cscf(r) => smf.p_cscfs(&dnn.config).await,
        _ => Default::default(),
    };
    let on_ipv6 = ue_ipv6.is_some() && !unstructured;

    // Accept to the UE, setup request to the gNB (after answering the AMF).
    let accept = gsm::establishment_accept(gsm::Accept {
        pdu_session_id: psi,
        pti,
        pdu_session_type,
        cause: type_cause,
        ssc_mode,
        ue_ipv4,
        // The interface identifier the UE uses for its link-local address:
        // any, the link being the session's own; the router's is ::1.
        ue_ipv6_iid: ue_ipv6
            .filter(|_| !unstructured)
            .map(|_| (local_seid.max(2)).to_be_bytes()),
        s_nssai,
        dnn: &dnn.config.dnn,
        ambr: gsm::session_ambr(policy.ambr_uplink_kbps, policy.ambr_downlink_kbps),
        five_qi: policy.five_qi,
        epco: requested.as_ref().and_then(|requested| {
            gsm::extended_pco(
                requested,
                &gsm::PcoAnswers {
                    dns: if ue_ipv4.is_some() { &dnn.config.dns } else { &[] },
                    dns6: if on_ipv6 { &dnn.config.dns6 } else { &[] },
                    p_cscf: if ue_ipv4.is_some() { &p_cscfs.v4 } else { &[] },
                    p_cscf6: if on_ipv6 { &p_cscfs.v6 } else { &[] },
                    mtu: dnn.config.mtu,
                },
            )
        }),
        always_on_requested: gsm::always_on_requested(&request),
        qos: &context.qos,
        eap,
    });
    // The bridge to the PCF, and its containers to the UPF (ADR 0015).
    if context.sm_policy.is_some() && context.bridge.is_some() {
        tokio::spawn(smf.clone().tsn_bridge(reference.clone(), decision));
    }
    // The V-SMF builds the N2 from the QoS flows in the answer.
    if home.is_some() {
        return Ok(Some(accept));
    }

    let n2 = context.setup_transfer();
    let smf2 = smf.clone();
    tokio::spawn(async move {
        if let Err(e) = smf2
            .n1n2_transfer(&context, Some(accept), Some((info_type::PDU_RES_SETUP_REQ, n2)))
            .await
        {
            tracing::warn!(supi = %context.supi, error = %e, "N1N2 message transfer failed");
        }
    });

    Ok(None)
}

/// A Nudm_SDM `ModificationNotification`: the session's subscription data
/// changed. Answered at once; the change is applied after.
async fn sdm_notify(
    State(smf): State<Arc<Smf>>,
    Path(reference): Path<String>,
    corus_sbi::Json(notification): corus_sbi::Json<Value>,
) -> Result<StatusCode, SbiError> {
    smf.context(&reference)?;
    tokio::spawn(async move { smf.subscription_changed(&reference, notification).await });
    Ok(StatusCode::NO_CONTENT)
}

/// The UDM's `DeregistrationData` (Nudm_UECM DeregistrationNotification,
/// TS 29.503 §5.3.2.3.2), at the `deregCallbackUri` the SMF registered for
/// the session. Answered at once; the session is released after.
async fn udm_dereg_notify(
    State(smf): State<Arc<Smf>>,
    Path(reference): Path<String>,
    corus_sbi::Json(notification): corus_sbi::Json<Value>,
) -> Result<StatusCode, SbiError> {
    let c = smf.context(&reference)?;
    if notification["deregReason"].is_null() {
        return Err(
            SbiError::new(Cause::MandatoryIeMissing, "DeregistrationData: no deregReason")
                .with_invalid_param("/deregReason", "missing"),
        );
    }
    let data = serde_json::from_value::<corus_sbi_models::NudmUecmDeregistrationData>(notification)
        .map_err(|e| SbiError::new(Cause::MandatoryIeIncorrect, format!("DeregistrationData: {e}")))?;
    if data
        .pdu_session_id
        .as_ref()
        .is_some_and(|p| p.to_string() != c.pdu_session_id.to_string())
    {
        return Err(
            SbiError::new(Cause::MandatoryIeIncorrect, "not the session's PDU session ID")
                .with_invalid_param("/pduSessionId", "another session's"),
        );
    }
    tokio::spawn(async move { smf.deregistered_by_udm(&reference, data).await });
    Ok(StatusCode::NO_CONTENT)
}

/// The UDM's `PcscfRestorationNotification` (Nudm_UECM, TS 29.503; TS
/// 23.380 §5.8.4.2 step 6), at the callback URI the SMF registered for an
/// IMS session: the session's P-CSCF failed.
async fn pcscf_restoration(
    State(smf): State<Arc<Smf>>,
    Path(reference): Path<String>,
    corus_sbi::Json(notification): corus_sbi::Json<Value>,
) -> Result<StatusCode, SbiError> {
    let c = smf.context(&reference)?;
    let parsed = serde_json::from_value::<corus_sbi_models::PcscfRestorationNotification>(notification.clone())
        .map_err(|e| {
            SbiError::new(
                Cause::MandatoryIeIncorrect,
                format!("PcscfRestorationNotification: {e}"),
            )
        })?;
    if parsed.supi.to_string() != c.supi {
        return Err(SbiError::new(Cause::MandatoryIeIncorrect, "not the session's SUPI")
            .with_invalid_param("/supi", "another UE's"));
    }
    let failed = notification["failedPcscf"].clone();
    tokio::spawn(async move { smf.restore_p_cscf(&reference, failed).await });
    Ok(StatusCode::NO_CONTENT)
}

/// Why the SMF reports usage to the CHF (the used unit container's
/// trigger).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Charged {
    /// A quota is used up (QUOTA_EXHAUSTED).
    Exhausted,
    /// A report from the UPF: periodic, or a quota threshold reached.
    Report,
    /// The validity time of a rating group's quota is over
    /// (VALIDITY_TIME).
    Validity(u32),
    /// A quota's holding time passed with no traffic (QHT, H6b): the
    /// quota goes back.
    Holding,
    /// The CHF asked (FORCED_REAUTHORISATION).
    Reauthorization,
    /// A charging condition changed (as QOS_CHANGE): usage closed, no units
    /// asked for.
    Condition(&'static str),
}

/// 403 with the PDU SESSION ESTABLISHMENT REJECT (TS 29.502 §5.2.2.2.1).
/// How long the UE has to come back after downlink data before the UPF is
/// asked to notify again.
const PAGING_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

pub(crate) fn create_error(psi: u8, pti: u8, gsm_cause: u8, sbi_cause: &str) -> Response {
    create_error_with(sbi_cause, gsm::establishment_reject(psi, pti, gsm_cause))
}

/// [`create_error`] with a reject made elsewhere (an H-SMF's, ADR 0019).
pub(crate) fn create_error_with(sbi_cause: &str, reject: Vec<u8>) -> Response {
    let body = json!({
        "error": { "status": 403, "cause": sbi_cause },
        "n1SmMsg": { "contentId": "n1SmMsg" },
    });
    let (content_type, body) = corus_sbi::multipart::encode(
        &serde_json::to_vec(&body).expect("json"),
        &[Part::new("n1SmMsg", NAS, reject)],
    );
    (StatusCode::FORBIDDEN, [(header::CONTENT_TYPE, content_type)], body).into_response()
}

/// `POST /sm-contexts/{ref}/modify` (TS 29.502 §5.2.2.3): N2 SM information
/// from the gNB, or N1 SM messages from the UE.
async fn update(
    State(smf): State<Arc<Smf>>,
    Path(reference): Path<String>,
    Multipart { json: data, parts }: Multipart<SmContextUpdateData>,
) -> Result<Response, SbiError> {
    // A session still being authenticated by the DN-AAA.
    if smf.authenticating(&reference) {
        let n1 = data
            .n1_sm_msg
            .as_ref()
            .and_then(|r| parts.iter().find(|p| p.content_id == r.content_id))
            .map(|p| p.body.clone());
        smf.authentication_update(&reference, n1.as_deref());
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let mut context = smf.context(&reference)?;
    // Another AMF serves the UE now (TS 29.502 §5.2.2.3.1, as after an AMF
    // change): N1N2 transfers and status notifications go to it.
    let new_amf = data.serving_nf_id.as_ref().map(ToString::to_string);
    let new_status_uri = data.sm_context_status_uri.as_ref().map(ToString::to_string);
    if new_amf.is_some() || new_status_uri.is_some() {
        smf.with_context(&reference, |c| {
            if let Some(amf) = &new_amf
                && *amf != c.amf_instance_id
            {
                tracing::info!(supi = %c.supi, psi = c.pdu_session_id, amf = %amf, "the UE has a new AMF");
                c.amf_instance_id = amf.clone();
            }
            if let Some(uri) = &new_status_uri {
                c.status_uri = uri.clone();
            }
        });
        context = smf.context(&reference)?;
        // A new serving CN node, if the PCF wants to hear (SCNN_CH).
        if let Some(amf) = new_amf.filter(|_| context.control.armed("SCNN_CH")) {
            let data = json!({
                "repPolicyCtrlReqTriggers": ["SCNN_CH"],
                "servNfId": { "servNfInstId": amf },
            });
            let (smf, reference) = (smf.clone(), reference.clone());
            tokio::spawn(async move { smf.update_sm_policy(&reference, data, true).await });
        }
    }
    // Where the UE has the session now (the AMF tells after a mobility
    // event): subscribers to PLMN_CH, AC_TY_CH and RAT_TY_CH hear.
    let value = |v: Option<Value>| v.filter(|v| !v.is_null());
    let access = crate::events::Access {
        an_type: value(data.an_type.as_ref().and_then(|a| serde_json::to_value(a).ok())),
        rat_type: value(data.rat_type.as_ref().and_then(|r| serde_json::to_value(r).ok())),
        plmn: value(data.serving_network.as_ref().and_then(|p| serde_json::to_value(p).ok())),
    };
    if smf.access_changed(&reference, access) {
        context = smf.context(&reference)?;
    }
    // A visited session: the H-SMF hears where the UE is at its next
    // update (ADR 0019).
    if context.visited.is_some()
        && let Some(location) = value(data.ue_location.as_ref().and_then(|l| serde_json::to_value(l).ok()))
    {
        smf.with_context(&reference, |c| {
            if let Some(v) = &mut c.visited {
                v.ue_location = Some(location);
            }
        });
        context = smf.context(&reference)?;
    }
    let part = |r: Option<&corus_sbi_models::RefToBinaryData>| {
        r.and_then(|r| parts.iter().find(|p| p.content_id == r.content_id))
    };

    if let Some(HoState::Known(state)) = data.ho_state.as_ref() {
        let n2 = part(data.n2_sm_info.as_ref()).map(|p| p.body.as_slice());
        let tac = serde_json::to_value(&data.target_id)
            .ok()
            .and_then(|t| t["tai"]["tac"].as_str().map(str::to_string));
        return smf.handover(&reference, &context, *state, n2, tac.as_deref()).await;
    }

    // The AMF deactivates the user plane when the UE leaves CM-CONNECTED,
    // and asks for it again on a Service Request (TS 23.502 §4.2.6,
    // §4.2.3.2).
    match data.up_cnx_state.as_ref() {
        Some(UpCnxState::Known(UpCnxStateKnown::Deactivated)) => {
            smf.set_extra_tunnels(&reference, Vec::new()).await;
            session::buffer_downlink(smf.n4(context.access().0), context.access().1)
                .await
                .map_err(|e| {
                    tracing::warn!(supi = %context.supi, error = %e, "PFCP session modification failed");
                    SbiError::new(Cause::SystemFailure, "the UPF did not update the session")
                })?;
            if let Some(c) = smf
                .contexts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_mut(&reference)
            {
                c.gnb_n3 = None;
            }
            smf.keep(&reference);
            tracing::info!(supi = %context.supi, psi = context.pdu_session_id, "user plane deactivated");
            // The access network's cause, if it gave one (COMM_FAIL), and
            // the user plane's status.
            if let Ok(after) = smf.context(&reference) {
                let cause = data.ng_ap_cause.as_ref().and_then(|c| {
                    let c = serde_json::to_value(c).ok()?;
                    Some((
                        u8::try_from(c["group"].as_u64()?).ok()?,
                        u8::try_from(c["value"].as_u64()?).ok()?,
                    ))
                });
                smf.up_status(&after, cause);
            }
            return Ok(Multipart::new(json!({ "upCnxState": "DEACTIVATED" }), vec![]).into_response());
        }
        Some(UpCnxState::Known(UpCnxStateKnown::Activating)) => {
            // Not for an LADN out of its service area: the session goes.
            if smf.dnn(&context.dnn, &context.s_nssai).is_some_and(|d| d.config.ladn)
                && data.presence_in_ladn.is_some()
                && !in_ladn(data.presence_in_ladn.as_ref())
            {
                tracing::info!(supi = %context.supi, psi = context.pdu_session_id, "user plane not activated: out of the LADN area");
                let (smf, reference) = (smf.clone(), reference.clone());
                tokio::spawn(async move {
                    smf.release_by_network(&reference, cause::OUT_OF_LADN_SERVICE_AREA)
                        .await
                });
                return Err(SbiError::new(
                    Cause::Other(StatusCode::FORBIDDEN, "OUT_OF_LADN_SERVICE_AREA".into()),
                    "the UE is out of the LADN service area",
                ));
            }
            let transfer = context.setup_transfer();
            tracing::info!(supi = %context.supi, psi = context.pdu_session_id, "user plane activating");
            let body = json!({
                "upCnxState": "ACTIVATING",
                "n2SmInfo": { "contentId": "n2SmInfo" },
                "n2SmInfoType": info_type::PDU_RES_SETUP_REQ,
            });
            return Ok(Multipart::new(body, vec![Part::new("n2SmInfo", NGAP, transfer)]).into_response());
        }
        _ => {}
    }

    if let Some(n2) = part(data.n2_sm_info.as_ref()) {
        let kind = data.n2_sm_info_type.as_ref().map(|t| t.to_string()).unwrap_or_default();
        match kind.as_str() {
            info_type::PDU_RES_SETUP_RSP => {
                let gnb = n2::setup_response_tunnel(&n2.body).ok_or_else(|| {
                    SbiError::new(
                        Cause::MandatoryIeIncorrect,
                        "no gNB tunnel in the setup response transfer",
                    )
                })?;
                // Redundant transmission: the gNB's second tunnel, if it
                // gave one; without, the session goes on over one.
                let second =
                    n2::setup_response_redundant_tunnel(&n2.body).filter(|_| context.upf_n3_redundant.is_some());
                if context.upf_n3_redundant.is_some() && second.is_none() {
                    tracing::info!(supi = %context.supi, "no second gNB tunnel: no redundant transmission");
                }
                session::forward_downlink(smf.n4(context.access().0), context.access().1, gnb, second)
                    .await
                    .map_err(|e| {
                        tracing::warn!(supi = %context.supi, error = %e, "PFCP session modification failed");
                        SbiError::new(Cause::SystemFailure, "the UPF did not update the session")
                    })?;
                if let Some(c) = smf
                    .contexts
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_mut(&reference)
                {
                    c.gnb_n3 = Some(gnb);
                    c.buffering = false;
                    c.downlink_buffered = None;
                }
                smf.keep(&reference);
                tracing::info!(supi = %context.supi, psi = context.pdu_session_id, gnb = %gnb, "user plane active");
                if let Ok(after) = smf.context(&reference) {
                    smf.up_status(&after, None);
                }
                // An IPv6 UE learns its prefix (ADR 0007).
                smf.router_advertisement(&context).await;
                // The data buffered for the UE goes to it now.
                if context.buffering {
                    smf.events
                        .happened(&(&context).into(), &[crate::events::Happened::Delivery("TRANSMITTED")]);
                }
                // QoS flows the gNB could not set up go (TS 23.502
                // §4.3.2.2.1); then a policy change made while the user
                // plane was down.
                smf.set_extra_tunnels(&reference, n2::setup_response_extra(&n2.body))
                    .await;
                let failed = n2::setup_response_failed(&n2.body);
                let smf2 = smf.clone();
                tokio::spawn(async move {
                    if !failed.is_empty() {
                        smf2.clone().flows_failed(reference.clone(), failed).await;
                    }
                    smf2.tell_ue(&reference, false).await;
                    smf2.report_allocated(&reference).await;
                });
                let mut body = json!({ "upCnxState": "ACTIVATED" });
                // The network accepted the MA PDU session (TS 29.502
                // §6.1.6.2.3).
                if context.multi_access.is_some() {
                    body["maAcceptedInd"] = json!(true);
                }
                return Ok(Multipart::new(body, vec![]).into_response());
            }
            // The gNB could not set the session up, and the UE may have
            // got the ACCEPT all the same: the session is released towards
            // the UE (a UE without it completes the release too), and goes
            // once it answers.
            info_type::PDU_RES_SETUP_FAIL => {
                tracing::warn!(supi = %context.supi, psi = context.pdu_session_id, "the gNB could not set up the PDU session; releasing it");
                if let Some(cause) = n2::setup_failure_cause(&n2.body) {
                    smf.events.happened(
                        &crate::events::Session::from(&context).with_comm_failure(cause),
                        &[crate::events::Happened::CommFailure],
                    );
                }
                let smf = smf.clone();
                tokio::spawn(async move { smf.release_by_network(&reference, cause::INSUFFICIENT_RESOURCES).await });
                return Ok(StatusCode::NO_CONTENT.into_response());
            }
            info_type::PDU_RES_REL_RSP => return Ok(StatusCode::NO_CONTENT.into_response()),
            // The gNB could not apply a modification (TS 23.502 §4.3.3.2):
            // the UE did not get the command inside it either. Undone, and
            // the PCF told (M5).
            info_type::PDU_RES_MOD_FAIL => {
                tracing::warn!(supi = %context.supi, psi = context.pdu_session_id, "the gNB could not modify the PDU session");
                let smf = smf.clone();
                tokio::spawn(async move { smf.modification_refused(&reference, false).await });
                return Ok(StatusCode::NO_CONTENT.into_response());
            }
            // The gNB's notice about QoS flows (TS 23.502 §4.3.3.2, AN
            // initiated): released flows go; GBR (not) fulfilled goes to
            // the PCF.
            // Data volumes on a secondary RAT (TS 23.502 §4.21): noted;
            // not charged yet (H7).
            info_type::SECONDARY_RAT_USAGE => {
                let (ul, dl) = n2::secondary_rat_usage(&n2.body).ok_or_else(|| {
                    SbiError::new(
                        Cause::MandatoryIeIncorrect,
                        "the secondary RAT usage transfer does not decode",
                    )
                })?;
                tracing::info!(supi = %context.supi, psi = context.pdu_session_id, ul, dl, "secondary RAT data usage");
                return Ok(StatusCode::NO_CONTENT.into_response());
            }
            info_type::PDU_RES_NTY => {
                let notified = n2::notify(&n2.body)
                    .ok_or_else(|| SbiError::new(Cause::MandatoryIeIncorrect, "the notify transfer does not decode"))?;
                tracing::info!(supi = %context.supi, psi = context.pdu_session_id, ?notified, "QoS flows notified by the gNB");
                // GBR (not) guaranteed, if the PCF wants to hear
                // (QOS_NOTIF, TS 29.512 §4.2.4).
                if context.control.armed("QOS_NOTIF") {
                    let mut reports = Vec::new();
                    for (qfis, kind) in [
                        (&notified.not_fulfilled, "NOT_GUARANTEED"),
                        (&notified.fulfilled, "GUARANTEED"),
                    ] {
                        let rules = context.qos.pcc_rules_on(qfis);
                        if !rules.is_empty() {
                            reports.push(json!({ "refPccRuleIds": rules, "notifType": kind }));
                        }
                    }
                    if !reports.is_empty() {
                        let data = json!({ "repPolicyCtrlReqTriggers": ["QOS_NOTIF"], "qncReports": reports });
                        let (smf, reference) = (smf.clone(), reference.clone());
                        tokio::spawn(async move { smf.update_sm_policy(&reference, data, true).await });
                    }
                }
                if !notified.released.is_empty() {
                    tokio::spawn(smf.clone().flows_failed(reference, notified.released));
                }
                return Ok(StatusCode::NO_CONTENT.into_response());
            }
            // The gNB released the session's resources (TS 23.502
            // §4.3.4.2, AN initiated): the session is released.
            info_type::PDU_RES_NTY_REL => {
                tracing::warn!(supi = %context.supi, psi = context.pdu_session_id, "the gNB released the PDU session's resources");
                smf.with_context(&reference, |c| c.gnb_n3 = None);
                if let Ok(after) = smf.context(&reference) {
                    smf.up_status(&after, n2::notify_released_cause(&n2.body));
                }
                let smf = smf.clone();
                tokio::spawn(async move { smf.release_by_network(&reference, cause::REGULAR_DEACTIVATION).await });
                return Ok(StatusCode::NO_CONTENT.into_response());
            }
            // gNB-initiated modification (TS 23.502 §4.3.3.2, as for dual
            // connectivity): its new downlink tunnel, confirmed.
            info_type::PDU_RES_MOD_IND => {
                let answer = match n2::modify_indication(&n2.body) {
                    Some(((gnb, flows), extra)) => {
                        let moved = context.gnb_n3 == Some(gnb)
                            || match session::switch_downlink(
                                smf.n4(context.access().0),
                                context.access().1,
                                gnb,
                                context.upf_n3_redundant.is_some(),
                            )
                            .await
                            {
                                Ok(()) => {
                                    smf.with_context(&reference, |c| c.gnb_n3 = Some(gnb));
                                    tracing::info!(supi = %context.supi, psi = context.pdu_session_id, gnb = %gnb, "downlink moved by the gNB");
                                    true
                                }
                                Err(e) => {
                                    tracing::warn!(supi = %context.supi, error = %e, "PFCP session modification failed");
                                    false
                                }
                            };
                        let all: Vec<u8> = flows.iter().chain(extra.iter().flat_map(|(_, f)| f)).copied().collect();
                        if moved {
                            smf.set_extra_tunnels(&reference, extra).await;
                        }
                        moved.then_some(all)
                    }
                    None => None,
                };
                let (kind, transfer) = match answer {
                    Some(flows) => (
                        info_type::PDU_RES_MOD_CFM,
                        n2::modify_confirm_transfer(&flows, context.n3()),
                    ),
                    None => (
                        info_type::PDU_RES_MOD_IND_FAIL,
                        n2::modify_indication_unsuccessful_transfer(),
                    ),
                };
                let body = json!({ "n2SmInfo": { "contentId": "n2SmInfo" }, "n2SmInfoType": kind });
                return Ok(Multipart::new(body, vec![Part::new("n2SmInfo", NGAP, transfer)]).into_response());
            }
            // The target could not take the session at a handover (TS
            // 23.502 §4.9.1.2.2, §4.9.1.3.2): it stays, without a user
            // plane until the UE asks or downlink data comes.
            info_type::PATH_SWITCH_SETUP_FAIL | info_type::HANDOVER_RES_ALLOC_FAIL => {
                tracing::warn!(supi = %context.supi, psi = context.pdu_session_id, kind, "the handover's target could not take the session; user plane deactivated");
                if context.indirect_forwarding.is_some() {
                    smf.end_forwarding(&reference, context.access().0, context.access().1)
                        .await;
                }
                smf.set_extra_tunnels(&reference, Vec::new()).await;
                session::buffer_downlink(smf.n4(context.access().0), context.access().1)
                    .await
                    .map_err(|e| {
                        tracing::warn!(supi = %context.supi, error = %e, "PFCP session modification failed");
                        SbiError::new(Cause::SystemFailure, "the UPF did not update the session")
                    })?;
                smf.with_context(&reference, |c| {
                    c.gnb_n3 = None;
                    c.handover_target = None;
                    c.handover_failed.clear();
                });
                if let Ok(after) = smf.context(&reference) {
                    smf.up_status(&after, None);
                }
                return Ok(Multipart::new(json!({ "upCnxState": "DEACTIVATED" }), vec![]).into_response());
            }
            info_type::PDU_RES_MOD_RSP => {
                tracing::info!(supi = %context.supi, psi = context.pdu_session_id, "PDU session modified at the gNB");
                if let Some(extra) = n2::modify_response_extra(&n2.body) {
                    smf.set_extra_tunnels(&reference, extra).await;
                }
                let failed = n2::modify_response_failed(&n2.body);
                if !failed.is_empty() {
                    tokio::spawn(smf.clone().flows_failed(reference, failed));
                }
                return Ok(StatusCode::NO_CONTENT.into_response());
            }
            // Xn handover (TS 23.502 §4.9.1.2.2): the target gNB's tunnel.
            info_type::PATH_SWITCH_REQ => {
                let gnb = n2::path_switch_tunnel(&n2.body).ok_or_else(|| {
                    SbiError::new(Cause::MandatoryIeIncorrect, "no gNB tunnel in the path switch transfer")
                })?;
                let tac = serde_json::to_value(&data.ue_location)
                    .ok()
                    .and_then(|l| l["nrLocation"]["tai"]["tac"].as_str().map(str::to_string));
                if tac.is_some() {
                    smf.with_context(&reference, |c| c.tac = tac.clone());
                }
                let context = smf.switch_path(&reference, &context, gnb, tac.as_deref()).await?;
                // Local breakout where the UE is now, and a nearer anchor
                // for SSC modes 2 and 3 (ADR 0018).
                let (smf2, reference2) = (smf.clone(), reference.clone());
                tokio::spawn(async move {
                    smf2.clone().steer_and_report(&reference2).await;
                    smf2.relocate_anchor(&reference2).await;
                });
                tracing::info!(supi = %context.supi, psi = context.pdu_session_id, gnb = %gnb, "path switched");
                // The flows the target did not accept go.
                let accepted = n2::path_switch_accepted(&n2.body);
                let failed: Vec<u8> = std::iter::once(gsm::DEFAULT_QFI)
                    .chain(context.qos.flows().iter().map(|f| f.qfi))
                    .filter(|q| !accepted.contains(q))
                    .collect();
                if !failed.is_empty() {
                    tokio::spawn(smf.clone().flows_failed(reference.clone(), failed));
                }
                let body = json!({
                    "n2SmInfo": { "contentId": "n2SmInfo" },
                    "n2SmInfoType": info_type::PATH_SWITCH_REQ_ACK,
                });
                let transfer = n2::path_switch_acknowledge_transfer(context.n3());
                return Ok(Multipart::new(body, vec![Part::new("n2SmInfo", NGAP, transfer)]).into_response());
            }
            other => {
                return Err(SbiError::new(
                    Cause::MandatoryIeIncorrect,
                    format!("N2 SM information {other:?} not handled"),
                ));
            }
        }
    }

    if let Some(n1) = part(data.n1_sm_msg.as_ref()) {
        let message = GsmMessage::decode(&n1.body)
            .map_err(|e| SbiError::new(Cause::InvalidMsgFormat, format!("n1SmMsg: {e}")))?;
        let session = crate::events::Session::from(&context);
        // A modification ends with the UE's answer to the command
        // (DISPERSION's PDU_SES_MODIF).
        if matches!(
            message.body,
            GsmBody::ModificationComplete | GsmBody::ModificationCommandReject { .. }
        ) {
            smf.events
                .dispersed(&session, crate::events::Dispersed::Transaction("PDU_SES_MODIF"));
        }
        smf.events.happened(
            &session.with_sm_nas_from_ue(gsm::ue_message_name(&message), chrono::Utc::now()),
            &[crate::events::Happened::Signalling],
        );
        // A visited session's H-SMF answers the UE (ADR 0019).
        if context.visited.is_some() {
            let answer = crate::visited::from_ue(&smf, reference, &context, n1.body.clone(), message).await;
            return Ok(answer_response(answer));
        }
        return Ok(answer_response(ue_message(&smf, reference, &context, message).await));
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// The answer to a 5GSM message from the UE, for the AMF.
pub(crate) fn answer_response(answer: UeAnswer) -> Response {
    match answer {
        UeAnswer::None => StatusCode::NO_CONTENT.into_response(),
        UeAnswer::N1(n1) => Multipart::new(
            json!({ "n1SmMsg": { "contentId": "n1SmMsg" } }),
            vec![Part::new("n1SmMsg", NAS, n1)],
        )
        .into_response(),
        // With the gNB's part of the release.
        UeAnswer::Release(command) => {
            let body = json!({
                "n1SmMsg": { "contentId": "n1SmMsg" },
                "n2SmInfo": { "contentId": "n2SmInfo" },
                "n2SmInfoType": info_type::PDU_RES_REL_CMD,
            });
            let parts = vec![
                Part::new("n1SmMsg", NAS, command),
                Part::new("n2SmInfo", NGAP, n2::release_command_transfer()),
            ];
            Multipart::new(body, parts).into_response()
        }
    }
}

/// What the SMF answers a 5GSM message from the UE with.
pub(crate) enum UeAnswer {
    None,
    N1(Vec<u8>),
    /// A PDU SESSION RELEASE COMMAND: the user plane goes too.
    Release(Vec<u8>),
}

/// A 5GSM message from the UE for an established session, through the AMF
/// or a V-SMF (ADR 0019).
pub(crate) async fn ue_message(
    smf: &Arc<Smf>,
    reference: String,
    context: &SmContext,
    message: GsmMessage,
) -> UeAnswer {
    match &message.body {
        // UE-requested release (TS 23.502 §4.3.4.2): the command to the
        // UE and the gNB in the answer.
        GsmBody::ReleaseRequest => {
            smf.release_user_plane(&reference).await;
            let command = gsm::release_command(context.pdu_session_id, message.pti, cause::REGULAR_DEACTIVATION);
            let id = smf.expect_answer(&reference, PendingKind::Release, command.clone());
            smf.watch(&reference, id);
            UeAnswer::Release(command)
        }
        // UE-requested modification (TS 24.501 §6.4.2, TS 23.502
        // §4.3.3.2): what the UE only reports is accepted with a
        // MODIFICATION COMMAND that changes nothing; QoS it asks for
        // goes to the PCF ([`crate::ue_qos`]), and is answered later.
        GsmBody::ModificationRequest => {
            let (psi, pti) = (context.pdu_session_id, message.pti);
            let n1 = if gsm::requests_qos(&message) {
                match smf.ue_requested_qos(&reference, &message) {
                    Some(reject) => reject,
                    None => return UeAnswer::None,
                }
            } else {
                tracing::info!(supi = %context.supi, psi, "UE-requested PDU session modification accepted");
                gsm::modification_command(psi, pti, None, Vec::new(), Vec::new())
            };
            UeAnswer::N1(n1)
        }
        GsmBody::ModificationComplete => {
            tracing::info!(supi = %context.supi, psi = context.pdu_session_id, "PDU session modified at the UE");
            if smf.answered(&reference, false).is_some() {
                // Rules now in place; changes made meanwhile.
                let (smf, n2) = (smf.clone(), context.gnb_n3.is_some());
                tokio::spawn(async move {
                    smf.report_allocated(&reference).await;
                    smf.tell_ue(&reference, n2).await;
                });
            }
            UeAnswer::None
        }
        GsmBody::ModificationCommandReject { cause } => {
            tracing::warn!(supi = %context.supi, psi = context.pdu_session_id, cause, "the UE rejected the PDU session modification");
            // The UE keeps what it had; so does the session. A V-SMF
            // undoes its own access network (ADR 0019).
            let (smf, gnb_applied) = (smf.clone(), context.home.is_none());
            tokio::spawn(async move { smf.modification_refused(&reference, gnb_applied).await });
            UeAnswer::None
        }
        GsmBody::ReleaseComplete => {
            tracing::info!(supi = %context.supi, psi = context.pdu_session_id, "PDU session released");
            // A V-SMF that relayed the complete knows (ADR 0019).
            smf.remove(&reference, context.home.is_none()).await;
            UeAnswer::None
        }
        // 5GSM STATUS from the UE (TS 24.501 §6.5.3): #43, it has no
        // such PDU session, which is then released here.
        &GsmBody::Status { cause: c } => {
            tracing::warn!(supi = %context.supi, psi = context.pdu_session_id, cause = c, "5GSM STATUS from the UE");
            if c == cause::INVALID_PDU_SESSION_IDENTITY {
                smf.remove(&reference, true).await;
            }
            UeAnswer::None
        }
        // Anything else gets 5GSM STATUS (TS 24.501 §7.4): #97 for a
        // message type unknown, #98 for one the SMF does not expect.
        other => {
            let c = if matches!(other, GsmBody::Other { .. }) {
                cause::MESSAGE_TYPE_NON_EXISTENT
            } else {
                cause::MESSAGE_TYPE_NOT_COMPATIBLE
            };
            tracing::warn!(supi = %context.supi, message_type = message.message_type(), cause = c, "unexpected 5GSM message");
            let status = gsm::status(context.pdu_session_id, message.pti, c);
            UeAnswer::N1(status)
        }
    }
}

/// `UpdateNotify` from the PCF (TS 29.512 §4.2.3.2): an
/// `SmPolicyNotification` with the session's new decision. The SMF
/// enforces it at the UPF and answers with what it could not enforce: 200
/// with a `PartialSuccessReport` and its rule reports, or 204. The UE and
/// the gNB hear of it after; what they do not take is reported in an
/// update (Npcf_SMPolicyControl_Update).
async fn sm_policy_update(
    State(smf): State<Arc<Smf>>,
    Path(reference): Path<String>,
    corus_sbi::Json(notification): corus_sbi::Json<Value>,
) -> Result<Response, SbiError> {
    smf.context(&reference)?;
    let decision = &notification["smPolicyDecision"];
    if !decision.is_object() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    if let Some(asked) = crate::policy::requests(decision, "UE_MAC_CH") {
        smf.with_context(&reference, |c| c.ue_mac_ch = asked);
    }
    smf.tsn_asked(&reference, decision);
    // P-CSCF restoration, the PCF's way (TS 23.380 §5.8.5.2 step 4).
    if decision["pcscfRestIndication"] == json!(true) {
        let (smf, reference) = (smf.clone(), reference.clone());
        tokio::spawn(async move { smf.restore_p_cscf(&reference, Value::Null).await });
    }
    if !crate::policy::tsc_containers(decision).is_empty() {
        tokio::spawn(smf.clone().tsc_relay(reference.clone(), decision.clone()));
    }
    let failures = smf.enforce(&reference, decision).await;
    if failures.is_empty() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let report = json!([{
        "failureCause": "PCC_RULE_EVENT",
        "ruleReports": crate::policy::rule_reports(&failures),
    }]);
    Ok((StatusCode::OK, axum::Json(report)).into_response())
}

/// The PCF ends the SM policy association (`TerminationNotification`, TS
/// 29.512 §4.2.3; TS 23.502 §4.3.4.2): the SMF releases the PDU session,
/// which deletes the association as it ends.
async fn sm_policy_terminate(
    State(smf): State<Arc<Smf>>,
    Path(reference): Path<String>,
    corus_sbi::Json(notification): corus_sbi::Json<Value>,
) -> Result<StatusCode, SbiError> {
    let context = smf.context(&reference)?;
    tracing::info!(
        supi = %context.supi,
        psi = context.pdu_session_id,
        cause = %notification["cause"],
        "the PCF ended the SM policy association; PDU session released"
    );
    tokio::spawn(async move {
        smf.release_by_network(&reference, cause::REGULAR_DEACTIVATION).await;
    });
    Ok(StatusCode::NO_CONTENT)
}

/// The CHF's `ChargingNotifyRequest` at `notifyUri` (TS 32.291): with
/// REAUTHORIZATION the SMF reports the usage so far and asks for quota
/// again; with ABORT_CHARGING the charging session is gone and the PDU
/// session is released.
async fn charging_notify(
    State(smf): State<Arc<Smf>>,
    Path(reference): Path<String>,
    corus_sbi::Json(notification): corus_sbi::Json<Value>,
) -> Result<StatusCode, SbiError> {
    let context = smf.context(&reference)?;
    if context.charging.is_none() {
        return Err(SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
            "the session is not charged",
        ));
    }
    let kind = notification["notificationType"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    tracing::info!(supi = %context.supi, psi = context.pdu_session_id, %kind, "charging notification");
    match kind.as_str() {
        "REAUTHORIZATION" => {
            tokio::spawn(async move { smf.charge_now(&reference, Charged::Reauthorization).await });
        }
        "ABORT_CHARGING" => {
            smf.with_context(&reference, |c| c.charging = None);
            tokio::spawn(async move { smf.release_by_network(&reference, cause::REGULAR_DEACTIVATION).await });
        }
        _ => {
            return Err(SbiError::new(
                Cause::Other(StatusCode::BAD_REQUEST, "INVALID_MSG_FORMAT".into()),
                format!("notificationType {kind:?}"),
            ));
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

/// How long indirect data forwarding stays after a handover completes.
const FORWARDING_HOLD: std::time::Duration = std::time::Duration::from_secs(2);

impl Smf {
    pub(crate) fn with_context(&self, reference: &str, f: impl FnOnce(&mut SmContext)) {
        if let Some(c) = self
            .contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(reference)
        {
            f(c);
        }
        self.keep(reference);
    }

    /// An Xn handover (path switch) to a gNB in tracking area `tac`, with
    /// the intermediate UPF it needs (ADR 0016): none if the UPF on the
    /// gNB's side serves the area, or the anchor does; else a new one
    /// serving it, set up with its downlink to the target before the
    /// anchor's downlink moves to it. The anchor's End Marker goes down the
    /// old path; an old intermediate UPF goes a little later, as the source
    /// may still be sending uplink through it. Without a UPF for the area,
    /// the UPFs stay. Returns the context after.
    async fn switch_path(
        self: &Arc<Self>,
        reference: &str,
        context: &SmContext,
        gnb: session::Tunnel,
        tac: Option<&str>,
    ) -> Result<SmContext, SbiError> {
        let supi = &context.supi;
        let failed = |e: crate::n4::N4Error| {
            tracing::warn!(%supi, error = %e, "PFCP session modification failed");
            SbiError::new(Cause::SystemFailure, "the UPF did not update the session")
        };
        let new_edge = match self.prepare_access(context, tac).await {
            None => {
                self.switch_downlink(reference, context, gnb).await?;
                return self.context(reference);
            }
            Some(access) => access.edge(),
        };
        if let Some(edge) = &new_edge
            && let Err(e) = session::forward_downlink(self.n4(edge.upf), edge.upf_seid, gnb, None).await
        {
            self.delete_edge(edge).await;
            return Err(failed(e));
        }
        self.change_access(reference, context, gnb, new_edge).await?;
        if let Some(old) = context.edge.or_else(|| new_edge.and(context.v_upf())) {
            let (smf, reference) = (self.clone(), reference.to_string());
            tokio::spawn(async move {
                tokio::time::sleep(FORWARDING_HOLD).await;
                smf.retire_edge(&reference, &old).await;
            });
        }
        let after = self.context(reference)?;
        self.router_advertisement(&after).await;
        Ok(after)
    }

    /// The gNB-side UPF a session needs for its UE in tracking area `tac`
    /// (ADR 0016), a new intermediate UPF set up (its downlink still
    /// dropped); `None` to keep the current one, also when the new one
    /// cannot be set up.
    async fn prepare_access(&self, context: &SmContext, tac: Option<&str>) -> Option<session::Access> {
        let (supi, psi) = (&context.supi, context.pdu_session_id);
        // A visited session's V-UPF is its only UPF here (ADR 0019): a new
        // one, its uplink already to the H-UPF, if the current one does not
        // serve the area.
        if let Some(v) = &context.visited {
            let tac = tac?;
            if self.upfs[context.upf].serves_access(&context.s_nssai, Some(tac)) {
                return None;
            }
            let upf = crate::upf::select_access(&self.upfs, &context.s_nssai, Some(tac), |i| self.sessions_on(i))
                .filter(|u| *u != context.upf)?;
            return match session::establish_edge_to(self.n4(upf), upf, self.next_seid(), Some(v.h_upf)).await {
                Ok(edge) => Some(session::Access::Edge(edge)),
                Err(e) => {
                    tracing::warn!(%supi, psi, error = %e, "no new V-UPF; the V-UPF stays");
                    None
                }
            };
        }
        match tac.and_then(|tac| self.access_change(context, tac))? {
            None => Some(session::Access::Anchor),
            Some(upf) => match session::establish_edge(self.n4(upf), upf, self.next_seid(), context.upf_n3).await {
                Ok(edge) => Some(session::Access::Edge(edge)),
                Err(e) => {
                    tracing::warn!(%supi, psi, error = %e, "no new intermediate UPF; the UPFs stay");
                    None
                }
            },
        }
    }

    /// Move the session to a new gNB-side UPF (ADR 0016), the downlink to
    /// the gNB at `gnb` already set there: the anchor's downlink goes to
    /// the new intermediate UPF (or the gNB), with an End Marker down the
    /// old path. The old intermediate UPF stays for the caller to delete,
    /// a little later, as the source may still be sending through it.
    async fn change_access(
        &self,
        reference: &str,
        context: &SmContext,
        gnb: session::Tunnel,
        new_edge: Option<session::Edge>,
    ) -> Result<(), SbiError> {
        let (supi, psi) = (&context.supi, context.pdu_session_id);
        self.set_extra_tunnels(reference, Vec::new()).await;
        if context.visited.is_some()
            && let Some(edge) = new_edge
        {
            return self.change_v_upf(reference, context, gnb, edge).await;
        }
        let downlink = new_edge.map_or(gnb, |e| e.n9);
        if let Err(e) = session::switch_downlink(self.n4(context.upf), context.upf_seid, downlink, false).await {
            tracing::warn!(%supi, error = %e, "PFCP session modification failed");
            if let Some(edge) = &new_edge {
                self.delete_edge(edge).await;
            }
            self.with_context(reference, |c| c.handover_access = None);
            return Err(SbiError::new(
                Cause::SystemFailure,
                "the UPF did not update the session",
            ));
        }
        let mut dnai_gone = None;
        self.with_context(reference, |c| {
            if c.edge.map(|e| e.upf) != new_edge.map(|e| e.upf) {
                dnai_gone = c.breakout.take().map(|b| b.dnai);
            }
            c.edge = new_edge;
            c.gnb_n3 = Some(gnb);
            c.handover_target = None;
            c.handover_access = None;
        });
        if let Some(dnai) = dnai_gone
            && let Ok(after) = self.context(reference)
        {
            self.up_path_changed(&after, Some(dnai), None);
        }
        match &new_edge {
            Some(e) => {
                tracing::info!(%supi, psi, edge = e.upf, edge_n3 = %e.n3, "intermediate UPF for the new tracking area")
            }
            None => tracing::info!(%supi, psi, "the anchor serves the new tracking area: no intermediate UPF"),
        }
        Ok(())
    }

    /// Where the session's PCC rules route their traffic (ADR 0016): the
    /// DNAI it breaks out at, with the UPF there (`None`: the anchor, whose
    /// N6 is already there) and the QoS rules routed to it; and the PCC
    /// rules whose DNAIs cannot be reached from where the UE is. One DNAI
    /// at a time, the most preferred of the rule with the highest
    /// precedence; a UPF serving it must serve the DNN, the slice and the
    /// UE's tracking area. The current edge is kept if it can.
    fn breakout_wanted(&self, c: &SmContext) -> (Option<Wanted>, Vec<crate::qos::Failure>) {
        // A gated rule, or one without IP filters, stays at the anchor
        // (which gates it).
        let mut rules: Vec<crate::qos::Rule> = c
            .qos
            .rules()
            .into_iter()
            .filter(|r| !r.dnais.is_empty() && r.gate == crate::qos::Gate::OPEN)
            .filter(|r| r.filters.iter().any(|(f, _)| matches!(f, crate::qos::Filter::Ip(_))))
            .collect();
        rules.sort_by_key(|r| (r.precedence, r.id));
        let tac = c.tac.as_deref();
        let has = |u: usize, d: &str| self.upfs[u].config.dnais.iter().any(|x| x == d);
        // Behind no edge: redundant transmission and MA PDU sessions.
        let edges_allowed = c.multi_access.is_none() && c.upf_n3_redundant.is_none();
        let ip = c.ue_ipv4.is_some() || c.ue_ipv6.is_some();
        let at = |d: &str| -> Option<Option<usize>> {
            if has(c.upf, d) {
                return Some(None);
            }
            if !edges_allowed || !ip {
                return None;
            }
            let fits = |u: usize| {
                u != c.upf
                    && self.upfs[u].n4.is_associated()
                    && has(u, d)
                    && self.upfs[u].serves(&c.dnn, &c.s_nssai, tac)
            };
            if let Some(e) = c.edge.filter(|e| fits(e.upf)) {
                return Some(Some(e.upf));
            }
            (0..self.upfs.len())
                .filter(|u| fits(*u))
                .min_by_key(|u| (self.sessions_on(*u), *u))
                .map(Some)
        };
        let mut chosen: Option<Wanted> = None;
        let mut failures = Vec::new();
        let mut fail = |rule: &crate::qos::Rule, reason: &str| {
            if let Some((id, _)) = c.qos.pcc_rule_of(rule.id) {
                failures.push(crate::qos::Failure {
                    rule: id.to_string(),
                    code: "DNAI_STEERING_ERROR",
                    reason: reason.to_string(),
                });
            }
        };
        for rule in rules {
            match &mut chosen {
                Some((d, _, routed)) if rule.dnais.contains(d) => routed.push(rule),
                Some(_) => fail(&rule, "its traffic is routed to another DNAI"),
                None => match rule.dnais.iter().find_map(|d| Some((d.clone(), at(d)?))) {
                    Some((d, upf)) => chosen = Some((d, upf, vec![rule])),
                    None => fail(&rule, "no UPF reaches its DNAIs where the UE is"),
                },
            }
        }
        for f in &failures {
            tracing::warn!(supi = %c.supi, pcc_rule = %f.rule, reason = %f.reason, "traffic not routed to its DNAI");
        }
        (chosen, failures)
    }

    /// Steer the session's traffic to the DNAI its PCC rules route it to
    /// (ADR 0016): break out at the edge if it is at the DNAI's UPF;
    /// else put an uplink classifier there in front of the anchor (the
    /// edge it replaces goes); with no more breakout, the edge goes back
    /// to a plain intermediate UPF if the UE's tracking area needs one, or
    /// goes. `fresh`: at establishment, before the user plane was ever
    /// set up. Returns the PCC rules not routed to their DNAIs.
    pub(crate) async fn steer(self: &Arc<Self>, reference: &str, fresh: bool) -> Vec<crate::qos::Failure> {
        let Ok(c) = self.context(reference) else {
            return Vec::new();
        };
        // Not during a handover; after it.
        if c.pfcp_released || c.handover_target.is_some() || c.handover_access.is_some() {
            return Vec::new();
        }
        let failures = self.steer_now(reference, c, fresh).await;
        self.route_outcome(reference, &failures);
        failures
    }

    /// The outcome of installing the session's traffic routing
    /// (TRAFF_ROUTE_REQ_OUTCOME, `TraffRouteReqOutcome`), to the AFs whose
    /// traffic control data asks (`outcomeEvent`) and to event
    /// subscribers: the flows of the PCC rules routed to their DNAIs, and
    /// of those `failures` says are not. Only when it changed since last
    /// reported.
    fn route_outcome(&self, reference: &str, failures: &[crate::qos::Failure]) {
        use crate::events::{Happened, Session};
        let Ok(c) = self.context(reference) else { return };
        let requests = c.qos.route_requests();
        let failed = |rule: &str| {
            failures
                .iter()
                .any(|f| f.rule == rule && f.code == "DNAI_STEERING_ERROR")
        };
        let outcome = |requests: &[&crate::qos::RouteRequest]| {
            let mut o = serde_json::Map::new();
            for (key, failed_ones) in [("succTrafficFlows", false), ("failedTrafficFlows", true)] {
                let flows: Vec<&String> = requests
                    .iter()
                    .filter(|r| failed(&r.rule) == failed_ones)
                    .flat_map(|r| &r.flows)
                    .collect();
                if !flows.is_empty() {
                    o.insert(key.into(), json!(flows));
                }
            }
            (!o.is_empty()).then_some(Value::Object(o))
        };
        // By AF (keyed `uri id`), and all of it for the subscribers ("").
        let mut by: std::collections::BTreeMap<String, Vec<&crate::qos::RouteRequest>> = Default::default();
        let mut afs = std::collections::BTreeMap::new();
        for r in &requests {
            by.entry(String::new()).or_default().push(r);
            if let Some((uri, id)) = &r.outcome {
                let key = format!("{uri} {id}");
                afs.insert(key.clone(), (uri, id));
                by.entry(key).or_default().push(r);
            }
        }
        let mut reported = std::collections::BTreeMap::new();
        for (key, requests) in by {
            let Some(o) = outcome(&requests) else { continue };
            reported.insert(key.clone(), o.clone());
            if c.route_outcomes.get(&key) == Some(&o) {
                continue;
            }
            let session = Session::from(&c).with_route_outcome(o);
            match afs.get(&key) {
                Some((uri, id)) => self.events.notify(uri, id, &session, Happened::RouteOutcome, None),
                None => self.events.happened(&session, &[Happened::RouteOutcome]),
            }
        }
        self.with_context(reference, |x| x.route_outcomes = reported);
    }

    async fn steer_now(self: &Arc<Self>, reference: &str, c: SmContext, fresh: bool) -> Vec<crate::qos::Failure> {
        let (wanted, mut failures) = self.breakout_wanted(&c);
        let before = c.breakout.as_ref().map(|b| b.dnai.clone());
        // Where the path goes: a DNAI broken out at an edge UPF, or none
        // (the anchor's own N6).
        let target = match &wanted {
            Some((d, Some(_), _)) => Some(d.clone()),
            _ => None,
        };
        if !fresh && target != before && !self.up_path_changing(&c, before.clone(), target.clone()).await {
            // The path stays as it was: the rules that wanted it moved,
            // and those left where they were, are not routed as decided.
            let mut ids: Vec<u8> = wanted
                .iter()
                .flat_map(|(_, _, rules)| rules.iter().map(|r| r.id))
                .collect();
            ids.extend(c.breakout.iter().flat_map(|b| b.rules.iter().copied()));
            ids.sort_unstable();
            ids.dedup();
            for rule in ids {
                if let Some((id, _)) = c.qos.pcc_rule_of(rule) {
                    failures.push(crate::qos::Failure {
                        rule: id.to_string(),
                        code: "DNAI_STEERING_ERROR",
                        reason: "an AF refused the UP path change".into(),
                    });
                }
            }
            return failures;
        }
        let flows = c.qos.flows();
        let ambr_kbps = (
            u64::from(c.policy.ambr_uplink_kbps),
            u64::from(c.policy.ambr_downlink_kbps),
        );
        let mut not_routed = |rules: &[crate::qos::Rule], e: &dyn std::fmt::Display| {
            for r in rules {
                if let Some((id, _)) = c.qos.pcc_rule_of(r.id) {
                    failures.push(crate::qos::Failure {
                        rule: id.to_string(),
                        code: "DNAI_STEERING_ERROR",
                        reason: format!("local breakout failed: {e}"),
                    });
                }
            }
        };
        let old = c.breakout.clone().unwrap_or_default();
        let old_rules = old.rules.clone();
        macro_rules! breaking {
            ($rules:expr) => {
                session::BreakoutRules {
                    rules: $rules,
                    default_urrs: c.qos.default_urrs(),
                    flows: &flows,
                    ambr_kbps,
                    usage_period: self.config.usage_report_period,
                    ue: (c.ue_ipv4, c.ue_ipv6),
                    dnn: &c.dnn,
                }
            };
        }
        match wanted {
            // At the edge's UPF: its rules updated.
            Some((dnai, Some(upf), rules)) if c.edge.is_some_and(|e| e.upf == upf) => {
                let edge = c.edge.expect("checked");
                match session::set_breakout(self.n4(upf), &edge, &old, &breaking!(&rules)).await {
                    Ok((breakout, last, charged)) => {
                        self.edge_usage(reference, last, charged);
                        self.with_context(reference, |x| {
                            x.breakout = Some(session::Breakout { dnai, ..breakout });
                        });
                    }
                    Err(e) => {
                        tracing::warn!(supi = %c.supi, error = %e, "local breakout not set at the uplink classifier");
                        not_routed(&rules, &e);
                    }
                }
            }
            // Elsewhere: a new uplink classifier there.
            Some((dnai, Some(upf), rules)) => {
                let edge = match session::establish_edge(self.n4(upf), upf, self.next_seid(), c.upf_n3).await {
                    Ok(edge) => edge,
                    Err(e) => {
                        tracing::warn!(supi = %c.supi, error = %e, "no uplink classifier");
                        not_routed(&rules, &e);
                        return failures;
                    }
                };
                let breakout = match session::set_breakout(self.n4(upf), &edge, &Default::default(), &breaking!(&rules))
                    .await
                {
                    Ok((breakout, _, _)) => breakout,
                    Err(e) => {
                        tracing::warn!(supi = %c.supi, error = %e, "local breakout not set at the uplink classifier");
                        self.delete_edge(&edge).await;
                        not_routed(&rules, &e);
                        return failures;
                    }
                };
                if let Err(e) = self
                    .move_access(
                        reference,
                        &c,
                        Some(edge),
                        Some(session::Breakout { dnai, ..breakout }),
                        fresh,
                    )
                    .await
                {
                    not_routed(&rules, &e);
                }
            }
            // No breakout at an edge.
            _ => {
                if let (Some(edge), false) = (c.edge, old_rules.is_empty()) {
                    let tac = c.tac.as_deref();
                    let needed = !self.upfs[c.upf].serves(&c.dnn, &c.s_nssai, tac)
                        && self.upfs[edge.upf].serves_access(&c.s_nssai, tac);
                    if needed {
                        match session::set_breakout(self.n4(edge.upf), &edge, &old, &breaking!(&[])).await {
                            Ok((_, last, charged)) => self.edge_usage(reference, last, charged),
                            Err(e) => tracing::warn!(supi = %c.supi, error = %e, "local breakout not removed"),
                        }
                        self.with_context(reference, |x| x.breakout = None);
                    } else if let Err(e) = self.move_access(reference, &c, None, None, fresh).await {
                        tracing::warn!(supi = %c.supi, error = %e, "the uplink classifier stays");
                    }
                }
            }
        }
        let after = self.context(reference).ok();
        let now = after.as_ref().and_then(|a| a.breakout.as_ref().map(|b| b.dnai.clone()));
        if let Some(after) = after.filter(|_| now != before) {
            tracing::info!(supi = %after.supi, psi = after.pdu_session_id, from = ?before, to = ?now, "user plane path changed");
            self.keep(reference);
            self.up_path_changed(&after, before, now);
        }
        failures
    }

    /// The UP path of session `c` changed from DNAI `source` to `target`
    /// (late notification): to `UP_PATH_CH` subscribers, and to the AFs
    /// whose traffic control data asks (`upPathChgEvent`).
    fn up_path_changed(&self, c: &SmContext, source: Option<String>, target: Option<String>) {
        use crate::events::{Happened, Session};
        let session = Session::from(c).with_dnai_change(source, target);
        self.events.happened(&session, &[Happened::UpPath]);
        for e in c.qos.up_path_events().into_iter().filter(|e| e.late) {
            self.events
                .notify(&e.uri, &e.correlation, &session, Happened::UpPath, None);
        }
    }

    /// The UP path of session `c` is about to change from DNAI `source` to
    /// `target` (early notification): to `UP_PATH_CH` subscribers, and to
    /// the AFs whose traffic control data asks. The AFs that are to
    /// acknowledge (`afAckInd`) are waited for, up to `up-path-ack-wait`.
    /// Whether the change goes ahead: not if an AF answers other than
    /// `SUCCESS`; an AF that does not answer in time is not waited for.
    async fn up_path_changing(&self, c: &SmContext, source: Option<String>, target: Option<String>) -> bool {
        use crate::events::{Happened, Session};
        let session = Session::from(c).with_dnai_change(source, target);
        self.events.happened(&session, &[Happened::UpPathEarly]);
        let mut waiting = Vec::new();
        for e in c.qos.up_path_events().into_iter().filter(|e| e.early) {
            let ack_uri = e.ack.then(|| {
                let id = uuid::Uuid::new_v4().to_string();
                let (tx, rx) = tokio::sync::oneshot::channel();
                self.up_path_acks
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(id.clone(), tx);
                waiting.push((id.clone(), e.uri.clone(), rx));
                format!("{}/nsmf-callback/v1/up-path-ack/{id}", c.callback_root)
            });
            self.events.notify(
                &e.uri,
                &e.correlation,
                &session,
                Happened::UpPathEarly,
                ack_uri.as_deref(),
            );
        }
        let deadline =
            tokio::time::Instant::now() + std::time::Duration::from_secs(u64::from(self.config.up_path_ack_wait));
        let mut go = true;
        for (id, uri, rx) in waiting {
            match tokio::time::timeout_at(deadline, rx).await {
                Ok(Ok(ack)) if ack["ackResult"]["afStatus"] == "SUCCESS" => {}
                Ok(Ok(ack)) => {
                    tracing::warn!(supi = %c.supi, %uri, status = %ack["ackResult"]["afStatus"], "the AF refuses the UP path change");
                    go = false;
                }
                _ => tracing::warn!(supi = %c.supi, %uri, "no acknowledgement of the UP path change in time"),
            }
            self.up_path_acks.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
        }
        go
    }

    /// [`Smf::steer`] after a handover: what cannot be routed is reported
    /// to the PCF.
    async fn steer_and_report(self: Arc<Self>, reference: &str) {
        let failures = self.steer(reference, false).await;
        if !failures.is_empty() {
            let data = json!({ "ruleReports": crate::policy::rule_reports(&failures) });
            self.update_sm_policy(reference, data, false).await;
        }
    }

    /// Move the session to a new gNB-side UPF outside a handover (ADR
    /// 0016): `new_edge` (already set up, with its `breakout`) or the
    /// anchor. With the user plane up, the new UPF's downlink goes to the
    /// gNB, the anchor's to it, and the gNB gets the new uplink tunnel in a
    /// PDU SESSION RESOURCE MODIFY REQUEST; the old edge goes a little
    /// later, as the gNB may still be sending to it. With the user plane
    /// down, the new UPF buffers (`fresh`: it drops, as nothing was ever
    /// set up), and the next setup names it.
    async fn move_access(
        self: &Arc<Self>,
        reference: &str,
        c: &SmContext,
        new_edge: Option<session::Edge>,
        breakout: Option<session::Breakout>,
        fresh: bool,
    ) -> Result<(), crate::n4::N4Error> {
        let (supi, psi) = (&c.supi, c.pdu_session_id);
        let undo = |e: crate::n4::N4Error| async move {
            if let Some(edge) = &new_edge {
                self.delete_edge(edge).await;
            }
            Err(e)
        };
        let n3 = new_edge.map_or(c.upf_n3, |e| e.n3);
        match c.gnb_n3 {
            Some(gnb) => {
                if let Some(edge) = &new_edge
                    && let Err(e) = session::forward_downlink(self.n4(edge.upf), edge.upf_seid, gnb, None).await
                {
                    return undo(e).await;
                }
                let downlink = new_edge.map_or(gnb, |e| e.n9);
                if let Err(e) = session::switch_downlink(self.n4(c.upf), c.upf_seid, downlink, false).await {
                    return undo(e).await;
                }
            }
            None => {
                if let Some(edge) = &new_edge
                    && !fresh
                    && let Err(e) = session::buffer_downlink(self.n4(edge.upf), edge.upf_seid).await
                {
                    return undo(e).await;
                }
                let anchor = match new_edge {
                    Some(edge) => session::forward_downlink(self.n4(c.upf), c.upf_seid, edge.n9, None).await,
                    None if fresh => Ok(()),
                    None => session::buffer_downlink(self.n4(c.upf), c.upf_seid).await,
                };
                if let Err(e) = anchor {
                    return undo(e).await;
                }
            }
        }
        self.with_context(reference, |x| {
            x.edge = new_edge;
            x.breakout = breakout;
        });
        self.keep(reference);
        tracing::info!(%supi, psi, edge = ?new_edge.map(|e| e.upf), uplink = %n3, "the session's gNB-side UPF changed");
        if let Some(gnb) = c.gnb_n3 {
            let transfer = n2::uplink_tunnel_transfer(n3, gnb);
            let after = self.context(reference).unwrap_or_else(|_| c.clone());
            if let Err(e) = self
                .n1n2_transfer(&after, None, Some((info_type::PDU_RES_MOD_REQ, transfer)))
                .await
            {
                tracing::warn!(%supi, psi, error = %e, "the gNB's new uplink tunnel: N1N2 transfer failed");
            }
        }
        if let Some(old) = c.edge {
            let (smf, reference) = (self.clone(), reference.to_string());
            tokio::spawn(async move {
                tokio::time::sleep(FORWARDING_HOLD).await;
                smf.retire_edge(&reference, &old).await;
            });
        }
        Ok(())
    }

    /// The change of intermediate UPF a session needs for its UE in
    /// tracking area `tac`: none (`None`) if the UPF on the gNB's side
    /// serves it; no more intermediate UPF (`Some(None)`) if the anchor
    /// does; else another serving it, if there is one. A session that
    /// cannot be behind one (redundant transmission, MA PDU) stays.
    fn access_change(&self, c: &SmContext, tac: &str) -> Option<Option<usize>> {
        let anchor_serves = self.upfs[c.upf].serves(&c.dnn, &c.s_nssai, Some(tac));
        let served = match c.edge {
            Some(e) => self.upfs[e.upf].serves_access(&c.s_nssai, Some(tac)),
            None => anchor_serves,
        };
        if served {
            return None;
        }
        if anchor_serves {
            return Some(None);
        }
        if c.multi_access.is_some() || c.upf_n3_redundant.is_some() {
            return None;
        }
        crate::upf::select_edge(&self.upfs, &c.s_nssai, tac, |i| self.sessions_on(i))
            .filter(|u| *u != c.upf && Some(*u) != c.edge.map(|e| e.upf))
            .map(Some)
    }

    /// Move the session's downlink to a gNB tunnel at the end of a
    /// handover, with an End Marker down the old one.
    async fn switch_downlink(
        &self,
        reference: &str,
        context: &SmContext,
        gnb: session::Tunnel,
    ) -> Result<(), SbiError> {
        // The target has its own tunnels: the source's additional ones go.
        self.set_extra_tunnels(reference, Vec::new()).await;
        session::switch_downlink(
            self.n4(context.access().0),
            context.access().1,
            gnb,
            context.upf_n3_redundant.is_some(),
        )
        .await
        .map_err(|e| {
            tracing::warn!(supi = %context.supi, error = %e, "PFCP session modification failed");
            SbiError::new(Cause::SystemFailure, "the UPF did not update the session")
        })?;
        self.with_context(reference, |c| {
            c.gnb_n3 = Some(gnb);
            c.handover_target = None;
        });
        self.router_advertisement(context).await;
        Ok(())
    }

    /// Enforce a decision from the PCF (all of it, or the changes):
    /// network-requested PDU session modification (TS 23.502 §4.3.3.2).
    /// The UPF gets the new Session-AMBR and the PCC rules' PDRs and QERs
    /// before this returns the PCC rules that cannot be enforced. Then, with
    /// the user plane up, the UE gets a PDU SESSION MODIFICATION COMMAND
    /// inside the gNB's PDU SESSION RESOURCE MODIFY REQUEST; with it down,
    /// the next setup of the user plane carries the new policy to the gNB,
    /// and the UE gets the command once it is up ([`Smf::tell_ue`]).
    pub(crate) async fn enforce(self: &Arc<Self>, reference: &str, decision: &Value) -> Vec<crate::qos::Failure> {
        let Ok(context) = self.context(reference) else {
            return Vec::new();
        };
        let mut control = context.control.clone();
        let decision = control.take(decision, chrono::Utc::now());
        let new = crate::policy::decided(&decision, context.policy);
        let mut qos = context.qos.clone();
        let (diff, mut failures) = qos.apply_reporting(&decision);
        let old = context.policy;
        let (supi, psi) = (&context.supi, context.pdu_session_id);
        // Usage monitoring keys armed again, and a report asked for (ADR
        // 0017).
        let provided = crate::qos::monitoring_provided(&decision);
        let requested = crate::qos::monitoring_requested(&decision);
        if old == new && diff.is_empty() && qos == context.qos && provided.is_empty() && requested.is_none() {
            self.with_context(reference, |c| c.control = control);
            self.schedule(reference);
            return failures;
        }
        let ambr_changed =
            (old.ambr_uplink_kbps, old.ambr_downlink_kbps) != (new.ambr_uplink_kbps, new.ambr_downlink_kbps);
        // A charging condition change (TS 32.255): the usage under the old
        // conditions closes.
        let condition = if old.five_qi != new.five_qi || old.arp != new.arp {
            Some("QOS_CHANGE")
        } else {
            ambr_changed.then_some("SESSION_AMBR_CHANGE")
        };
        if let Some(trigger) = condition.filter(|_| context.charging.is_some()) {
            let usage = self.usage_now(reference).await;
            let (smf, reference) = (self.clone(), reference.to_string());
            tokio::spawn(async move { smf.charge_usage(&reference, usage, Charged::Condition(trigger)).await });
        }
        if ambr_changed {
            let ambr = (u64::from(new.ambr_uplink_kbps), u64::from(new.ambr_downlink_kbps));
            if let Err(e) = session::update_ambr(self.n4(context.upf), context.upf_seid, ambr).await {
                tracing::warn!(%supi, error = %e, "PFCP session modification failed");
            }
            // An uplink classifier's QER 1 too (ADR 0016).
            if let (Some(edge), Some(_)) = (context.edge, &context.breakout)
                && let Err(e) = session::update_ambr(self.n4(edge.upf), edge.upf_seid, ambr).await
            {
                tracing::warn!(%supi, error = %e, "PFCP session modification at the classifier failed");
            }
        }
        // New charging and monitoring keys' URRs before the PDRs that use
        // them (ADR 0017).
        let old_urrs = context.qos.urr_ids();
        let created: Vec<u32> = qos.urr_ids().into_iter().filter(|id| !old_urrs.contains(id)).collect();
        let (monitoring, charging): (Vec<u32>, Vec<u32>) =
            created.iter().partition(|id| qos.monitoring_urrs().contains_key(id));
        if let Err(e) = session::create_charging_urrs(
            self.n4(context.upf),
            context.upf_seid,
            &charging,
            self.config.usage_report_period,
        )
        .await
        {
            tracing::warn!(%supi, error = %e, "creating the charging URRs failed");
        }
        if let Err(e) = session::create_monitoring_urrs(
            self.n4(context.upf),
            context.upf_seid,
            &crate::monitoring::thresholds(&qos, &monitoring),
        )
        .await
        {
            tracing::warn!(%supi, error = %e, "creating the monitoring URRs failed");
        }
        if !diff.is_empty()
            && let Err(e) = session::update_flows(
                self.n4(context.upf),
                context.upf_seid,
                (context.upf_n3, context.upf_n3_redundant),
                (context.ue_ipv4, context.ue_ipv6),
                &context.dnn,
                &context.qos,
                &qos,
            )
            .await
        {
            // The UPF did not take the rules: they are not enforced.
            tracing::warn!(%supi, error = %e, "updating the QoS flows on the UPF failed");
            failures.extend(
                qos.pcc_rules_unlike(&context.qos)
                    .into_iter()
                    .map(|rule| crate::qos::Failure {
                        rule,
                        code: "RES_ALLO_FAIL",
                        reason: e.to_string(),
                    }),
            );
            let (kept, _) = qos.refuse(&context.qos, &qos);
            qos = kept;
        }
        // QoS monitoring (ADR 0008).
        if let Err(e) = session::update_qos_monitoring(
            self.n4(context.upf),
            context.upf_seid,
            &context.qos.qos_monitoring(),
            &qos.qos_monitoring(),
        )
        .await
        {
            tracing::warn!(%supi, error = %e, "updating the QoS monitoring on the UPF failed");
        }
        // The session-level monitoring key on the default PDRs.
        if qos.default_urrs() != context.qos.default_urrs()
            && let Err(e) = session::set_default_urrs(self.n4(context.upf), context.upf_seid, &qos.default_urrs()).await
        {
            tracing::warn!(%supi, error = %e, "updating the default PDRs' URRs failed");
        }
        // Keys no longer used: their URRs go. What a charging one measured
        // last waits for the next request to the CHF; a monitoring one's
        // is reported to the PCF.
        let kept_urrs = qos.urr_ids();
        let gone: Vec<u32> = old_urrs
            .iter()
            .chain(&created)
            .filter(|id| !kept_urrs.contains(id))
            .copied()
            .collect();
        let gone_usage = match session::remove_urrs(self.n4(context.upf), context.upf_seid, &gone).await {
            Ok(usage) => usage,
            Err(e) => {
                tracing::warn!(%supi, error = %e, "removing the charging URRs failed");
                Vec::new()
            }
        };
        self.with_context(reference, |c| {
            c.policy = new;
            c.qos = qos.clone();
            c.control = control;
        });
        self.hold_charged(reference, &context.qos, &gone_usage);
        self.monitoring_changed(reference, &context.qos, &gone_usage, &provided, requested)
            .await;
        // Online rating groups that came: units asked for them; those that
        // went: their quotas with them (ADR 0017).
        if context.charging.is_some() {
            let (before, now) = (context.qos.online_rating_groups(), qos.online_rating_groups());
            self.with_context(reference, |c| {
                if let Some(ch) = c.charging.as_mut() {
                    ch.quotas.retain(|rg, _| now.contains(rg));
                    ch.stopped.retain(|rg| now.contains(rg));
                }
            });
            let came: Vec<u32> = now.difference(&before).copied().collect();
            if !came.is_empty() {
                let (smf, reference) = (self.clone(), reference.to_string());
                tokio::spawn(async move { smf.ask_units(&reference, came).await });
            }
        }
        self.flows_changed(reference, &context);
        self.schedule(reference);
        if !diff.is_empty() {
            failures.extend(self.steer(reference, false).await);
        }
        tracing::info!(
            %supi,
            psi,
            ambr_uplink_kbps = new.ambr_uplink_kbps,
            ambr_downlink_kbps = new.ambr_downlink_kbps,
            five_qi = new.five_qi,
            qos_flows = qos.flows().len(),
            "SM policy updated"
        );
        let (smf, reference, up) = (self.clone(), reference.to_string(), context.gnb_n3.is_some());
        tokio::spawn(async move {
            // New rules' downlink PDRs to their flows' additional tunnels.
            smf.repoint_extra(&reference).await;
            if up {
                smf.tell_ue(&reference, true).await;
            } else {
                tracing::info!(psi, "user plane down; its next setup carries the new policy");
            }
        });
        failures
    }

    /// Enforce a decision that no one waits on (a condition's time came):
    /// what cannot be enforced is reported to the PCF.
    pub(crate) async fn policy_decided(self: Arc<Self>, reference: String, decision: Value) {
        let failures = self.enforce(&reference, &decision).await;
        if !failures.is_empty() {
            let data = json!({ "ruleReports": crate::policy::rule_reports(&failures) });
            self.update_sm_policy(&reference, data, false).await;
        }
    }

    /// Tell the UE (and with `n2`, the gNB) what changed in the session's
    /// policy since it was last told: PDU SESSION MODIFICATION COMMAND, in
    /// PDU SESSION RESOURCE MODIFY REQUEST with `n2`. Without `n2` (the
    /// gNB had the whole policy in the setup of the user plane), the
    /// command goes alone.
    /// One command at a time: changes made while one is pending go once the
    /// UE has answered it.
    pub(crate) async fn tell_ue(self: &Arc<Self>, reference: &str, n2: bool) {
        let Ok(c) = self.context(reference) else { return };
        let (old, new) = (c.policy_at_ue, c.policy);
        if (old == new && c.qos_at_ue == c.qos) || c.pending.is_some() || c.asking_pcf {
            return;
        }
        let diff = c.qos_at_ue.diff(&c.qos);
        let old_rules: Vec<u8> = c.qos_at_ue.rules().iter().map(|r| r.id).collect();
        let old_flows: Vec<u8> = c.qos_at_ue.flows().iter().map(|f| f.qfi).collect();
        let replaced: Vec<u8> = diff
            .rules
            .iter()
            .map(|r| r.id)
            .filter(|id| old_rules.contains(id))
            .collect();
        let modified: Vec<u8> = diff
            .flows
            .iter()
            .map(|f| f.qfi)
            .filter(|q| old_flows.contains(q))
            .collect();
        let rules = crate::qos::qos_rules(&diff.rules, &replaced, &diff.removed_rules);
        let mut flows = if old.five_qi != new.five_qi {
            gsm::modified_qos_flow_descriptions(new.five_qi)
        } else {
            Vec::new()
        };
        flows.extend(crate::qos::flow_descriptions(
            &diff.flows,
            &modified,
            &diff.removed_flows,
        ));
        let ambr = ((old.ambr_uplink_kbps, old.ambr_downlink_kbps) != (new.ambr_uplink_kbps, new.ambr_downlink_kbps))
            .then(|| gsm::session_ambr(new.ambr_uplink_kbps, new.ambr_downlink_kbps));
        // An answer to the UE's own request carries its PTI.
        let pti = c.requested_pti.unwrap_or(0);
        let command = gsm::modification_command(c.pdu_session_id, pti, ambr, rules, flows);
        let transfer = n2.then(|| {
            n2::modify_request_transfer(
                u64::from(new.ambr_uplink_kbps) * 1000,
                u64::from(new.ambr_downlink_kbps) * 1000,
                new.five_qi,
                new.arp,
                &diff.flows,
                &diff.removed_flows,
            )
        });
        let (supi, psi) = (&c.supi, c.pdu_session_id);
        // What the UE has once it takes the command (and had before).
        let before = PendingKind::Modification {
            policy: old,
            qos: Box::new(c.qos_at_ue.clone()),
        };
        let id = self.expect_answer(reference, before, command.clone());
        self.with_context(reference, |x| {
            x.policy_at_ue = new;
            x.qos_at_ue = c.qos.clone();
            x.requested_pti = None;
        });
        // A home-routed session's V-SMF builds the N2 from the flows
        // (ADR 0019), and answers with the UE's answer.
        if c.home.is_some() {
            let Ok(now) = self.context(reference) else { return };
            let request = crate::home::modification_request(&now, old, &diff, &replaced, &modified);
            match self.to_vsmf(reference, request, command).await {
                Ok(true) => tracing::info!(%supi, psi, "PDU session modification answered through the V-SMF"),
                Ok(false) => {
                    tracing::warn!(%supi, psi, "no answer from the UE through the V-SMF; modification aborted");
                    Box::pin(self.modification_refused(reference, false)).await;
                }
                Err(e) => {
                    tracing::warn!(%supi, psi, error = %e, "PDU session modification: the V-SMF failed");
                    Box::pin(self.modification_refused(reference, false)).await;
                }
            }
            return;
        }
        match self
            .n1n2_transfer(&c, Some(command), transfer.map(|t| (info_type::PDU_RES_MOD_REQ, t)))
            .await
        {
            Ok(cause) => {
                tracing::info!(%supi, psi, %cause, "PDU session modification sent");
                self.watch(reference, id);
            }
            Err(e) => {
                tracing::warn!(%supi, psi, error = %e, "PDU session modification: N1N2 transfer failed");
                Box::pin(self.modification_refused(reference, false)).await;
            }
        }
    }

    /// Remember a command for the UE, which it is to answer: its ID.
    pub(crate) fn expect_answer(&self, reference: &str, kind: PendingKind, n1: Vec<u8>) -> u64 {
        let id = self.next_command.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.with_context(reference, |c| c.pending = Some(Pending { id, n1, kind }));
        id
    }

    /// The UE answered the pending command (or it is given up): it is
    /// forgotten, and with `undo`, a modification's change of what the UE
    /// has is undone. The command, if there was one.
    pub(crate) fn answered(&self, reference: &str, undo: bool) -> Option<Pending> {
        let mut pending = None;
        self.with_context(reference, |c| {
            pending = c.pending.take();
            if let (
                true,
                Some(Pending {
                    kind: PendingKind::Modification { policy, qos },
                    ..
                }),
            ) = (undo, &pending)
            {
                c.policy_at_ue = *policy;
                c.qos_at_ue = (**qos).clone();
            }
        });
        pending
    }

    /// Send command `id` again each time T3591 or T3592 expires, at most
    /// four times (TS 24.501 §6.3.2.5, §6.3.3.5); then give up: a
    /// modification is aborted, a release done here. A UE that went to
    /// CM-IDLE meanwhile is not paged for it (skip indicator).
    pub(crate) fn watch(self: &Arc<Self>, reference: &str, id: u64) {
        const MAX_RETRANSMISSIONS: u32 = 4;
        // A home-routed session's V-SMF sends again (ADR 0019).
        if self.context(reference).is_ok_and(|c| c.home.is_some()) {
            return;
        }
        let (smf, reference) = (self.clone(), reference.to_string());
        tokio::spawn(async move {
            let still = |smf: &Smf| {
                let c = smf.context(&reference).ok()?;
                let p = c.pending.clone().filter(|p| p.id == id)?;
                Some((c, p))
            };
            let Some((_, p)) = still(&smf) else { return };
            let release = matches!(p.kind, PendingKind::Release);
            let timer = if release { smf.config.t3592 } else { smf.config.t3591 };
            let timer = std::time::Duration::from_secs(u64::from(timer.max(1)));
            for sent in 1.. {
                tokio::time::sleep(timer).await;
                let Some((c, p)) = still(&smf) else { return };
                let (supi, psi) = (&c.supi, c.pdu_session_id);
                let delivered = if sent > MAX_RETRANSMISSIONS {
                    false
                } else {
                    tracing::info!(%supi, psi, sent, release, "no answer from the UE; the command is sent again");
                    match smf
                        .n1n2_transfer_with(&(&c).into(), Some(p.n1.clone()), None, true)
                        .await
                    {
                        Ok(cause) => cause != "N1_MSG_NOT_TRANSFERRED",
                        Err(e) => {
                            tracing::warn!(%supi, error = %e, "N1N2 transfer failed");
                            true
                        }
                    }
                };
                if !delivered {
                    if release {
                        tracing::warn!(%supi, psi, "no PDU SESSION RELEASE COMPLETE; released here");
                        smf.remove(&reference, true).await;
                    } else {
                        tracing::warn!(%supi, psi, "no answer to the PDU SESSION MODIFICATION COMMAND; aborted");
                        smf.modification_refused(&reference, true).await;
                    }
                    return;
                }
            }
        });
    }

    /// The session's additional downlink tunnels are now `extra`: the UPF
    /// sends each QoS flow down its tunnel.
    async fn set_extra_tunnels(&self, reference: &str, extra: Vec<session::ExtraTunnel>) {
        let Ok(c) = self.context(reference) else { return };
        if c.extra_tunnels == extra {
            return;
        }
        // An intermediate UPF relays the downlink in one tunnel, whatever
        // the QoS flow: the flows stay on the gNB's main tunnel.
        if c.edge.is_some() {
            tracing::info!(supi = %c.supi, "additional downlink tunnels not used behind an intermediate UPF");
            return;
        }
        match session::set_extra_tunnels(self.n4(c.upf), c.upf_seid, &c.qos, &c.extra_tunnels, &extra).await {
            Ok(()) => {
                tracing::info!(supi = %c.supi, psi = c.pdu_session_id, tunnels = extra.len(), "additional downlink tunnels");
                self.with_context(reference, |x| x.extra_tunnels = extra);
            }
            Err(e) => tracing::warn!(supi = %c.supi, error = %e, "PFCP session modification failed"),
        }
    }

    /// Point PDRs created since (new PCC rules) at their flows' additional
    /// tunnels.
    async fn repoint_extra(&self, reference: &str) {
        let Ok(c) = self.context(reference) else { return };
        if c.extra_tunnels.is_empty() {
            return;
        }
        if let Err(e) =
            session::set_extra_tunnels(self.n4(c.upf), c.upf_seid, &c.qos, &c.extra_tunnels, &c.extra_tunnels).await
        {
            tracing::warn!(supi = %c.supi, error = %e, "PFCP session modification failed");
        }
    }

    /// QoS flows the gNB could not set up or keep (TS 23.502 §4.3.2.2.1,
    /// §4.3.3.2, §4.9.1): their PCC rules go, from the UPF and, by a
    /// PDU SESSION MODIFICATION COMMAND, from the UE. Without its default
    /// QoS flow the session cannot go on and is released.
    pub(crate) async fn flows_failed(self: Arc<Self>, reference: String, qfis: Vec<u8>) {
        let Ok(c) = self.context(&reference) else { return };
        let (supi, psi) = (&c.supi, c.pdu_session_id);
        // A visited session's flows are the H-SMF's: it hears (ADR 0019).
        if c.visited.is_some() && !qfis.contains(&gsm::DEFAULT_QFI) {
            self.flows_failed_at_h_smf(&reference, &c, &qfis).await;
            return;
        }
        if qfis.contains(&gsm::DEFAULT_QFI) {
            tracing::warn!(%supi, psi, "the gNB could not set up the default QoS flow; session released");
            self.release_by_network(&reference, cause::INSUFFICIENT_RESOURCES).await;
            return;
        }
        let new = c.qos.without_flows(&qfis);
        if new == c.qos {
            return;
        }
        tracing::warn!(%supi, psi, ?qfis, "QoS flows the gNB could not set up are removed");
        if let Err(e) = session::update_flows(
            self.n4(c.upf),
            c.upf_seid,
            (c.upf_n3, c.upf_n3_redundant),
            (c.ue_ipv4, c.ue_ipv6),
            &c.dnn,
            &c.qos,
            &new,
        )
        .await
        {
            tracing::warn!(%supi, error = %e, "removing the QoS flows from the UPF failed");
        }
        self.with_context(&reference, |x| x.qos = new.clone());
        self.flows_changed(&reference, &c);
        self.repoint_extra(&reference).await;
        // The PCF hears which of its rules are gone (TS 29.512 §4.2.4).
        let gone = c.qos.pcc_rules_on(&qfis);
        let smf = self.clone();
        let r = reference.clone();
        tokio::spawn(async move { smf.report_rules_failed(&r, gone).await });
        self.tell_ue(&reference, false).await;
    }

    /// The UE or the gNB did not take the pending PDU SESSION MODIFICATION
    /// (the UE rejected it, did not answer, could not be reached, or the
    /// gNB could not apply it): the UE keeps what it had, and so does the
    /// session (M5). The PCC rules it created or changed go back to what
    /// they were, at the UPF and, if `gnb_applied`, at the gNB (the
    /// modification having reached it); the PCF hears which rules failed.
    async fn modification_refused(self: &Arc<Self>, reference: &str, gnb_applied: bool) {
        let Ok(c) = self.context(reference) else { return };
        let (sent_qos, sent_policy) = (c.qos_at_ue.clone(), c.policy_at_ue);
        let Some(Pending {
            kind:
                PendingKind::Modification {
                    policy: old_policy,
                    qos: old_qos,
                },
            ..
        }) = self.answered(reference, true)
        else {
            return;
        };
        let (supi, psi) = (&c.supi, c.pdu_session_id);
        let (qos, undone) = c.qos.refuse(&old_qos, &sent_qos);
        let policy_refused = sent_policy != old_policy && c.policy == sent_policy;
        if undone.is_empty() && !policy_refused {
            return;
        }
        tracing::warn!(%supi, psi, rules = ?undone, policy_refused, "modification not taken; undone");
        let policy = if policy_refused {
            crate::subscription::SessionPolicy {
                up_security: c.policy.up_security,
                ..old_policy
            }
        } else {
            c.policy
        };
        if (policy.ambr_uplink_kbps, policy.ambr_downlink_kbps)
            != (c.policy.ambr_uplink_kbps, c.policy.ambr_downlink_kbps)
        {
            let ambr = (u64::from(policy.ambr_uplink_kbps), u64::from(policy.ambr_downlink_kbps));
            if let Err(e) = session::update_ambr(self.n4(c.upf), c.upf_seid, ambr).await {
                tracing::warn!(%supi, error = %e, "PFCP session modification failed");
            }
        }
        if let Err(e) = session::update_flows(
            self.n4(c.upf),
            c.upf_seid,
            (c.upf_n3, c.upf_n3_redundant),
            (c.ue_ipv4, c.ue_ipv6),
            &c.dnn,
            &c.qos,
            &qos,
        )
        .await
        {
            tracing::warn!(%supi, error = %e, "undoing the QoS flows on the UPF failed");
        }
        self.with_context(reference, |x| {
            x.qos = qos.clone();
            x.policy = policy;
        });
        self.flows_changed(reference, &c);
        self.repoint_extra(reference).await;
        // The gNB back to what the UE has.
        if gnb_applied && c.gnb_n3.is_some() {
            let diff = sent_qos.diff(&old_qos);
            let transfer = n2::modify_request_transfer(
                u64::from(old_policy.ambr_uplink_kbps) * 1000,
                u64::from(old_policy.ambr_downlink_kbps) * 1000,
                old_policy.five_qi,
                old_policy.arp,
                &diff.flows,
                &diff.removed_flows,
            );
            if let Err(e) = self
                .n1n2_transfer(&c, None, Some((info_type::PDU_RES_MOD_REQ, transfer)))
                .await
            {
                tracing::warn!(%supi, error = %e, "N1N2 transfer failed");
            }
        }
        // Rules that were new are inactive; changed ones stay as they were.
        let mut reports = Vec::new();
        let (new_rules, changed): (Vec<String>, Vec<String>) =
            undone.into_iter().partition(|id| !old_qos.pcc_rule_ids().contains(id));
        if !new_rules.is_empty() {
            reports.push(json!({ "pccRuleIds": new_rules, "ruleStatus": "INACTIVE", "failureCode": "RES_ALLO_FAIL" }));
        }
        if !changed.is_empty() {
            reports.push(json!({ "pccRuleIds": changed, "ruleStatus": "ACTIVE", "failureCode": "RES_ALLO_FAIL" }));
        }
        let mut data = json!({});
        if !reports.is_empty() {
            data["ruleReports"] = json!(reports);
        }
        if policy_refused && let Some(rule) = &c.control.session_rule {
            let code = if sent_policy.five_qi != old_policy.five_qi || sent_policy.arp != old_policy.arp {
                "DEFAULT_QOS_MODIFICATION_FAILURE"
            } else {
                "SESSION_AMBR_MODIFICATION_FAILURE"
            };
            data["sessRuleReports"] = json!([{ "ruleIds": [rule], "sessRuleFailureCode": code }]);
        }
        if data.as_object().is_some_and(|d| !d.is_empty()) {
            let (smf, reference) = (self.clone(), reference.to_string());
            tokio::spawn(async move { smf.update_sm_policy(&reference, data, true).await });
        }
    }

    /// Report to the PCF the PCC rules whose resources the PCF asked to
    /// hear about once allocated (SUCC_RES_ALLO, `lastReqRuleData`) and
    /// that now are: enforced, at the UE, with the user plane up.
    async fn report_allocated(self: &Arc<Self>, reference: &str) {
        let Ok(c) = self.context(reference) else { return };
        if !c.control.armed("SUCC_RES_ALLO") || c.gnb_n3.is_none() || c.pending.is_some() {
            return;
        }
        let unlike = c.qos.pcc_rules_unlike(&c.qos_at_ue);
        let allocated: Vec<String> = c
            .qos
            .pcc_rule_ids()
            .into_iter()
            .filter(|r| c.control.allocation_wanted.contains(r) && !unlike.contains(r))
            .collect();
        if allocated.is_empty() {
            return;
        }
        self.with_context(reference, |x| {
            for r in &allocated {
                x.control.allocation_wanted.remove(r);
            }
        });
        let data = json!({
            "repPolicyCtrlReqTriggers": ["SUCC_RES_ALLO"],
            "ruleReports": [{ "pccRuleIds": allocated, "ruleStatus": "ACTIVE" }],
        });
        self.update_sm_policy(reference, data, true).await;
    }

    /// Remove the UPF's indirect data forwarding.
    async fn end_forwarding(&self, reference: &str, upf: usize, upf_seid: u64) {
        match session::remove_forwarding(self.n4(upf), upf_seid).await {
            Ok(()) => tracing::info!(reference, "indirect data forwarding removed"),
            Err(e) => tracing::warn!(reference, error = %e, "removing indirect data forwarding failed"),
        }
        let mut relay = None;
        self.with_context(reference, |c| relay = c.indirect_forwarding.take());
        if let Some(teid) = relay {
            self.n4(upf).release_teid(teid);
        }
    }

    /// N2 handover (TS 23.502 §4.9.1.3): the session's setup information
    /// for the target; the target's tunnel, and where the source forwards
    /// downlink data (straight to the target, or through the UPF), in the
    /// command for the source; then the switch of the downlink when the UE
    /// arrives, and the end of forwarding. If the target's tracking area
    /// (`tac`) needs another gNB-side UPF (ADR 0016), the target is
    /// prepared with it, and the anchor's downlink moves to it when the UE
    /// arrives; forwarding goes through the source's.
    async fn handover(
        self: &Arc<Self>,
        reference: &str,
        context: &SmContext,
        state: HoStateKnown,
        n2: Option<&[u8]>,
        tac: Option<&str>,
    ) -> Result<Response, SbiError> {
        let (psi, supi) = (context.pdu_session_id, &context.supi);
        match state {
            HoStateKnown::Preparing => {
                let direct = n2.is_some_and(n2::direct_forwarding);
                // A preparation again: the one before is dropped.
                if let Some(edge) = context.handover_access.and_then(session::Access::edge) {
                    self.delete_edge(&edge).await;
                }
                let access = self.prepare_access(context, tac).await;
                self.with_context(reference, |c| {
                    c.direct_forwarding = direct;
                    c.handover_access = access;
                    c.handover_tac = tac.map(str::to_string);
                });
                // The target's uplink goes to the UPF it is prepared with.
                let mut prepared = context.clone();
                if let Some(access) = access {
                    prepared.edge = access.edge();
                }
                let transfer = prepared.setup_transfer();
                tracing::info!(
                    %supi,
                    psi,
                    direct_forwarding = direct,
                    edge = ?access.map(|a| a.edge().map(|e| e.upf)),
                    "handover preparing"
                );
                let body = json!({
                    "hoState": "PREPARING",
                    "n2SmInfo": { "contentId": "n2SmInfo" },
                    "n2SmInfoType": info_type::PDU_RES_SETUP_REQ,
                });
                Ok(Multipart::new(body, vec![Part::new("n2SmInfo", NGAP, transfer)]).into_response())
            }
            HoStateKnown::Prepared => {
                let admitted = n2.and_then(n2::handover_acknowledge).ok_or_else(|| {
                    SbiError::new(
                        Cause::MandatoryIeIncorrect,
                        "no target tunnel in the handover request acknowledge transfer",
                    )
                })?;
                let target = admitted.tunnel;
                // A new intermediate UPF's downlink: to the target.
                if let Some(edge) = context.handover_access.and_then(session::Access::edge)
                    && let Err(e) = session::forward_downlink(self.n4(edge.upf), edge.upf_seid, target, None).await
                {
                    tracing::warn!(%supi, psi, error = %e, "PFCP session modification failed");
                    return Err(SbiError::new(
                        Cause::SystemFailure,
                        "the UPF did not update the session",
                    ));
                }
                // Data forwarding (TS 23.502 §4.9.1.3.2), if the target
                // accepts it: straight to its forwarding tunnel, or through
                // the UPF.
                let forwarding = match &admitted.forwarding {
                    Some((tunnel, flows)) if context.direct_forwarding => Some((*tunnel, flows.as_slice())),
                    Some((tunnel, flows)) => {
                        match session::create_forwarding(self.n4(context.access().0), context.access().1, *tunnel).await
                        {
                            Ok(relay) => {
                                self.with_context(reference, |c| c.indirect_forwarding = Some(relay.teid));
                                Some((relay, flows.as_slice()))
                            }
                            Err(e) => {
                                tracing::warn!(%supi, psi, error = %e, "indirect data forwarding not set up");
                                None
                            }
                        }
                    }
                    None => None,
                };
                self.with_context(reference, |c| {
                    c.handover_target = Some(target);
                    c.handover_failed = admitted.failed.clone();
                });
                tracing::info!(
                    %supi,
                    psi,
                    target = %target,
                    forwarding = ?forwarding.map(|(t, _)| t.to_string()),
                    "handover prepared"
                );
                let body = json!({
                    "hoState": "PREPARED",
                    "n2SmInfo": { "contentId": "n2SmInfo" },
                    "n2SmInfoType": info_type::HANDOVER_CMD,
                });
                let transfer = n2::handover_command_transfer(forwarding);
                Ok(Multipart::new(body, vec![Part::new("n2SmInfo", NGAP, transfer)]).into_response())
            }
            HoStateKnown::Completed => {
                let target = context.handover_target.ok_or_else(|| {
                    SbiError::new(Cause::MandatoryIeIncorrect, "no handover prepared for the session")
                })?;
                match context.handover_access {
                    None => self.switch_downlink(reference, context, target).await?,
                    Some(access) => {
                        self.change_access(reference, context, target, access.edge()).await?;
                        self.router_advertisement(context).await;
                    }
                }
                self.with_context(reference, |c| {
                    if let Some(tac) = c.handover_tac.take() {
                        c.tac = Some(tac);
                    }
                });
                // Local breakout where the UE is now, and a nearer anchor
                // for SSC modes 2 and 3 (ADR 0018).
                let (smf, reference2) = (self.clone(), reference.to_string());
                tokio::spawn(async move {
                    smf.clone().steer_and_report(&reference2).await;
                    smf.relocate_anchor(&reference2).await;
                });
                if !context.handover_failed.is_empty() {
                    tokio::spawn(
                        self.clone()
                            .flows_failed(reference.to_string(), context.handover_failed.clone()),
                    );
                }
                // The source may still be forwarding, or sending uplink: the
                // relay, and an intermediate UPF no longer used, go a little
                // later (TS 23.502 §4.9.1.3.3).
                let old_edge = match context.handover_access {
                    // A new V-UPF: the old one goes (ADR 0019).
                    Some(session::Access::Edge(_)) if context.visited.is_some() => context.v_upf(),
                    Some(_) => context.edge,
                    None => None,
                };
                if context.indirect_forwarding.is_some() || old_edge.is_some() {
                    let smf = self.clone();
                    let (reference, (upf, seid)) = (reference.to_string(), context.access());
                    let relay = context.indirect_forwarding.is_some();
                    tokio::spawn(async move {
                        tokio::time::sleep(FORWARDING_HOLD).await;
                        if relay {
                            smf.end_forwarding(&reference, upf, seid).await;
                        }
                        if let Some(edge) = old_edge {
                            smf.retire_edge(&reference, &edge).await;
                        }
                    });
                }
                tracing::info!(%supi, psi, gnb = %target, "handover completed");
                Ok(Multipart::new(json!({ "hoState": "COMPLETED" }), vec![]).into_response())
            }
            HoStateKnown::Cancelled => {
                self.with_context(reference, |c| {
                    c.handover_target = None;
                    c.handover_failed.clear();
                    c.handover_access = None;
                    c.handover_tac = None;
                });
                if let Some(edge) = context.handover_access.and_then(session::Access::edge) {
                    self.delete_edge(&edge).await;
                }
                if context.indirect_forwarding.is_some() {
                    self.end_forwarding(reference, context.access().0, context.access().1)
                        .await;
                }
                tracing::info!(%supi, psi, "handover cancelled");
                Ok(Multipart::new(json!({ "hoState": "CANCELLED" }), vec![]).into_response())
            }
            HoStateKnown::None => Ok(Multipart::new(json!({ "hoState": "NONE" }), vec![]).into_response()),
        }
    }
}

/// Charging URRs' usage under their keys in `qos` (ADR 0017); URRs it no
/// longer has are left out. Its time goes with keys charged by time, or
/// whose rating group has a time quota in `charging` (H6b).
fn used_of(
    qos: &SessionQos,
    charging: Option<&crate::charging::Charging>,
    charged: &[session::UrrUsage],
) -> Vec<crate::charging::Used> {
    let keys = qos.charging_urrs();
    charged
        .iter()
        .filter_map(|(id, m)| {
            let key = *keys.get(id)?;
            let timed = qos.time_metered(&key)
                || charging
                    .and_then(|c| c.quotas.get(&key.rating_group))
                    .is_some_and(|q| q.granted.time.is_some());
            Some(crate::charging::Used {
                key,
                usage: m.volume,
                seconds: timed.then(|| m.seconds.unwrap_or(0)),
            })
        })
        .collect()
}

/// The sum of two usages, either of which may be missing.
fn sum_usage(
    a: Option<corus_pfcp::ies::VolumeMeasurement>,
    b: Option<corus_pfcp::ies::VolumeMeasurement>,
) -> Option<corus_pfcp::ies::VolumeMeasurement> {
    match (a, b) {
        (Some(a), Some(b)) => Some(session::add(&a, &b)),
        (a, b) => a.or(b),
    }
}

/// Where a session's traffic breaks out: the DNAI, its UPF (`None`: the
/// anchor) and the QoS rules routed there.
type Wanted = (String, Option<usize>, Vec<crate::qos::Rule>);

/// `POST /sm-contexts/{ref}/release` (TS 29.502 §5.2.2.4): the AMF releases
/// the session, as when the UE deregisters.
async fn release(State(smf): State<Arc<Smf>>, Path(reference): Path<String>) -> Result<StatusCode, SbiError> {
    if smf.authentication_released(&reference) {
        return Ok(StatusCode::NO_CONTENT);
    }
    let context = smf.context(&reference)?;
    tracing::info!(supi = %context.supi, psi = context.pdu_session_id, "PDU session released by the AMF");
    smf.release_at_h_smf(&context).await;
    smf.remove(&reference, false).await;
    Ok(StatusCode::NO_CONTENT)
}

impl Smf {
    /// The session's user plane went up or down (UP_STATUS_INFO); with the
    /// access network's NGAP cause, if it gave one (COMM_FAIL).
    pub(crate) fn up_status(&self, context: &SmContext, cause: Option<(u8, u8)>) {
        let mut session = crate::events::Session::from(context);
        let mut happened = vec![crate::events::Happened::UpStatus];
        if let Some(cause) = cause {
            session = session.with_comm_failure(cause);
            happened.push(crate::events::Happened::CommFailure);
        }
        self.events.happened(&session, &happened);
    }

    /// Where the UE has the session now (the AMF or V-SMF tells after a
    /// mobility event): subscribers to PLMN_CH, AC_TY_CH and RAT_TY_CH
    /// hear. Whether anything changed.
    pub(crate) fn access_changed(&self, reference: &str, access: crate::events::Access) -> bool {
        if access == crate::events::Access::default() {
            return false;
        }
        let mut happened = Vec::new();
        self.with_context(reference, |c| {
            let changed = |old: &mut Option<Value>, new: Option<Value>, h| {
                if let Some(new) = new.filter(|n| old.as_ref() != Some(n)) {
                    *old = Some(new);
                    Some(h)
                } else {
                    None
                }
            };
            use crate::events::Happened;
            happened.extend(changed(&mut c.access.plmn, access.plmn.clone(), Happened::Plmn));
            happened.extend(changed(
                &mut c.access.an_type,
                access.an_type.clone(),
                Happened::AccessType,
            ));
            happened.extend(changed(
                &mut c.access.rat_type,
                access.rat_type.clone(),
                Happened::RatType,
            ));
        });
        if !happened.is_empty() {
            let Ok(context) = self.context(reference) else {
                return false;
            };
            self.keep(reference);
            tracing::info!(supi = %context.supi, psi = context.pdu_session_id, ?happened, "the UE's access changed");
            self.events.happened(&(&context).into(), &happened);
        }
        !happened.is_empty()
    }

    pub(crate) fn context(&self, reference: &str) -> Result<SmContext, SbiError> {
        self.contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(reference)
            .cloned()
            .ok_or_else(|| {
                SbiError::new(
                    Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
                    format!("no SM context {reference}"),
                )
            })
    }

    /// Delete an intermediate UPF's PFCP session (ADR 0016).
    /// Delete an intermediate UPF's PFCP session (ADR 0016): what it
    /// measured last, the total and the charging URRs'.
    pub(crate) async fn delete_edge(
        &self,
        edge: &session::Edge,
    ) -> (Option<corus_pfcp::ies::VolumeMeasurement>, Vec<session::UrrUsage>) {
        let last = match session::delete_all(self.n4(edge.upf), edge.upf_seid).await {
            Ok(last) => last,
            Err(e) => {
                tracing::warn!(upf = edge.upf, error = %e, "PFCP session deletion at the intermediate UPF failed");
                (None, Vec::new())
            }
        };
        self.forget_edge(edge);
        last
    }

    /// Delete an edge the session no longer uses: what it measured last
    /// (an uplink classifier's breakout) goes in the session's usage.
    async fn retire_edge(self: &Arc<Self>, reference: &str, edge: &session::Edge) {
        let (total, charged) = self.delete_edge(edge).await;
        self.edge_usage(reference, total, charged);
    }

    /// Usage an uplink classifier measured (ADR 0016), from its last
    /// report: in the session's usage, and charged (ADR 0017).
    fn edge_usage(
        self: &Arc<Self>,
        reference: &str,
        total: Option<corus_pfcp::ies::VolumeMeasurement>,
        charged: Vec<session::UrrUsage>,
    ) {
        let Ok(c) = self.context(reference) else { return };
        self.add_monitored(reference, &charged);
        if let Some(total) = total.filter(|u| u.uplink_octets + u.downlink_octets > 0) {
            self.add_usage(c.local_seid, &total);
        }
        let charged: Vec<session::UrrUsage> = charged.into_iter().filter(|(_, u)| !u.is_empty()).collect();
        if c.charging.is_some() && !charged.is_empty() {
            let (smf, reference) = (self.clone(), reference.to_string());
            tokio::spawn(async move { smf.charge_usage(&reference, charged, Charged::Report).await });
        }
    }

    /// Hold charging URRs' last usage (of URRs removed) for the next
    /// request to the CHF (ADR 0017), under their keys in `qos`.
    fn hold_charged(&self, reference: &str, qos: &SessionQos, charged: &[session::UrrUsage]) {
        if charged.is_empty() {
            return;
        }
        self.with_context(reference, |c| {
            if let Some(ch) = c.charging.as_mut() {
                let used = used_of(qos, Some(ch), charged);
                ch.unreported.extend(used);
            }
        });
    }

    /// Forget an intermediate UPF's PFCP session: its SEID and TEIDs.
    pub(crate) fn forget_edge(&self, edge: &session::Edge) {
        let n4 = self.n4(edge.upf);
        n4.set_remote_seid(edge.local_seid, None);
        n4.release_teid(edge.n3.teid);
        n4.release_teid(edge.n9.teid);
    }

    /// Release the session's user plane and address ahead of its SM
    /// context, as at a UE-requested release (TS 23.502 §4.3.4.2 step 2):
    /// the PFCP session is deleted (its last usage kept for charging) and
    /// the UE's address freed.
    async fn release_user_plane(&self, reference: &str) {
        let Ok(context) = self.context(reference) else { return };
        if context.pfcp_released {
            return;
        }
        // What an uplink classifier measured last counts too (ADR 0016).
        let (mut at_edges, mut charged) = (None, Vec::new());
        for edge in context.edges() {
            let (total, more) = self.delete_edge(&edge).await;
            at_edges = sum_usage(at_edges, total);
            charged.extend(more);
        }
        self.with_context(reference, |c| {
            c.edge = None;
            c.handover_access = None;
            c.breakout = None;
        });
        self.n4(context.upf).set_remote_seid(context.local_seid, None);
        let last = match session::delete_all(self.n4(context.upf), context.upf_seid).await {
            Ok((last, more)) => {
                charged.extend(more);
                sum_usage(last, at_edges)
            }
            Err(e) => {
                tracing::warn!(supi = %context.supi, error = %e, "PFCP session deletion failed");
                at_edges
            }
        };
        // The charging URRs' last usage, for when the context goes; the
        // monitoring URRs' with their keys.
        self.hold_charged(reference, &context.qos, &charged);
        self.with_context(reference, |c| {
            crate::monitoring::add(c, &charged);
        });
        if let Some(dnn) = self.dnn(&context.dnn, &context.s_nssai) {
            if let (Some(a), Some(p)) = (context.ue_ipv4, self.pool(context.upf, dnn)) {
                p.release(a);
            }
            if let (Some(a), Some(p)) = (context.ue_ipv6, dnn.pool6.as_ref()) {
                p.release(a);
            }
            if let (Some(d), Some(p)) = (&context.delegated, dnn.delegation.as_ref()) {
                p.release(d.prefix);
            }
        }
        self.with_context(reference, |c| {
            c.pfcp_released = true;
            c.final_usage = last;
            c.address_released = true;
        });
    }

    /// Delete the PFCP session, free the address and forget the context.
    /// (The N4 side forgets the UPF's SEID with it.) With `tell_amf` (the
    /// SMF released it, not the AMF), the AMF is notified (TS 29.502
    /// §5.2.2.5).
    pub(crate) async fn remove(&self, reference: &str, tell_amf: bool) {
        let Some(context) = self
            .contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(reference)
        else {
            return;
        };
        self.keep(reference);
        // Data buffered for the UE goes with the session.
        if context.buffering {
            self.events
                .happened(&(&context).into(), &[crate::events::Happened::Delivery("DISCARDED")]);
        }
        self.events.released(&(&context).into());
        // An SSC mode 3 session released, before its lifetime ended, with
        // no new session in its place (ADR 0018).
        if let Some(session::Relocating::Until(until)) = context.relocating
            && context.successor.is_none()
            && chrono::Utc::now() < until
        {
            self.sim_conn_failed(&context);
        }
        // What an uplink classifier measured last counts too (ADR 0016).
        let (mut at_edges, mut charged) = (None, Vec::new());
        for edge in context.edges() {
            let (total, more) = self.delete_edge(&edge).await;
            at_edges = sum_usage(at_edges, total);
            charged.extend(more);
        }
        self.n4(context.upf).set_remote_seid(context.local_seid, None);
        let last = if context.pfcp_released {
            Ok(context.final_usage)
        } else {
            session::delete_all(self.n4(context.upf), context.upf_seid)
                .await
                .map(|(last, more)| {
                    charged.extend(more);
                    sum_usage(last, at_edges)
                })
        };
        if let Some(charging) = &context.charging {
            // Per charging key (ADR 0017), with what was held.
            let mut used = charging.unreported.clone();
            used.extend(used_of(&context.qos, Some(charging), &charged));
            self.close_charging(&context, charging, &used).await;
        }
        let total = match &last {
            Ok(last) => session::add(&context.usage, &last.unwrap_or_default()),
            Err(_) => context.usage,
        };
        if context.dn_aaa.is_some() {
            self.account(&context, Some(&total)).await;
        }
        match last {
            Ok(_) => {
                tracing::info!(
                    supi = %context.supi,
                    psi = context.pdu_session_id,
                    uplink_octets = total.uplink_octets,
                    downlink_octets = total.downlink_octets,
                    uplink_packets = total.uplink_packets,
                    downlink_packets = total.downlink_packets,
                    "PDU session usage"
                );
            }
            Err(e) => tracing::warn!(supi = %context.supi, error = %e, "PFCP session deletion failed"),
        }
        if !context.address_released
            && let Some(dnn) = self.dnn(&context.dnn, &context.s_nssai)
        {
            if let (Some(a), Some(p)) = (context.ue_ipv4, self.pool(context.upf, dnn)) {
                p.release(a);
            }
            if let (Some(a), Some(p)) = (context.ue_ipv6, dnn.pool6.as_ref()) {
                p.release(a);
            }
            if let (Some(d), Some(p)) = (&context.delegated, dnn.delegation.as_ref()) {
                p.release(d.prefix);
            }
        }
        self.n4(context.upf).release_teid(context.upf_n3.teid);
        if let Some(v) = &context.visited {
            self.n4(context.upf).release_teid(v.n9.teid);
        }
        if let Some(teid) = context.indirect_forwarding {
            self.n4(context.access().0).release_teid(teid);
        }
        if let Some(uri) = &context.sm_policy {
            // Every monitoring key's last usage (ADR 0017).
            let reports = crate::monitoring::final_reports(&context, &charged);
            self.delete_sm_policy(uri, &reports).await;
        }
        self.leave_udm(&context).await;
        if let Some(subscription) = &context.ladn_subscription {
            self.unwatch_ladn(subscription).await;
        }
        if tell_amf {
            self.notify_released(&context).await;
        }
    }

    /// Nsmf_PDUSession_SMContextStatusNotify (TS 29.502 §5.2.2.5): the SM
    /// context is released.
    async fn notify_released(&self, context: &SmContext) {
        if context.status_uri.is_empty() {
            return;
        }
        let body = json!({ "statusInfo": { "resourceStatus": "RELEASED" } });
        let client = self.client.callback(status_callback(context.home.is_some()), 1);
        match client.post::<_, Value>(&context.status_uri, &body).await {
            Ok(_) => {
                tracing::debug!(supi = %context.supi, psi = context.pdu_session_id, "the AMF knows the SM context is released")
            }
            Err(e) => tracing::warn!(supi = %context.supi, error = %e, "SM context status notification failed"),
        }
    }

    /// A usage report from the UPF for a charged session: to the CHF.
    pub async fn usage_charged(self: Arc<Self>, local_seid: u64, usage: Vec<session::UrrUsage>, triggers: u32) {
        let reference = {
            let contexts = self.contexts.lock().unwrap_or_else(|e| e.into_inner());
            contexts
                .iter()
                .find(|(_, c)| c.has_seid(local_seid) && c.charging.is_some())
                .map(|(r, _)| r.clone())
        };
        let Some(reference) = reference else { return };
        use corus_pfcp::ies::report_trigger as rt;
        // Rating groups whose quota went back at its holding time and whose
        // traffic started again: units asked for them (H6b).
        let started: Vec<u32> = self.context(&reference).map_or_else(
            |_| Vec::new(),
            |c| {
                let held = c.charging.map(|ch| ch.held).unwrap_or_default();
                held.into_iter()
                    .filter(|rg| {
                        let urr = c.qos.quota_urr(*rg);
                        usage
                            .iter()
                            .any(|(id, m)| Some(*id) == urr && m.triggers & rt::START != 0)
                    })
                    .collect()
            },
        );
        if !started.is_empty() {
            self.with_context(&reference, |c| {
                if let Some(ch) = c.charging.as_mut() {
                    ch.held.retain(|rg| !started.contains(rg));
                }
            });
            let (smf, r) = (self.clone(), reference.clone());
            tokio::spawn(async move { smf.ask_units(&r, started).await });
        }
        let why = if triggers & (rt::VOLQU | rt::TIMQU) != 0 {
            Charged::Exhausted
        } else if triggers & rt::QUHTI != 0 {
            Charged::Holding
        } else {
            Charged::Report
        };
        self.charge_usage(&reference, usage, why).await;
    }

    /// Report `usage` (the traffic since the last reports, per URR) to
    /// the CHF, for `why`, and act on what it grants (ADR 0017).
    ///
    /// A quota's threshold reached, its quota used up, or its validity
    /// over concerns its rating group alone: only its usage goes, with
    /// units asked for it; the rest is held for the next request. A
    /// re-authorisation asks for every online rating group. Thresholds not
    /// asked about are armed again: the UPF counts them from its last
    /// report.
    async fn charge_usage(self: &Arc<Self>, reference: &str, usage: Vec<session::UrrUsage>, why: Charged) {
        use std::collections::BTreeSet;
        let measured = |urr: u32| -> session::Measured {
            usage
                .iter()
                .filter(|(id, _)| *id == urr)
                .fold(session::Measured::default(), |sum, (_, m)| sum.add(m))
        };
        let found = {
            let mut contexts = self.contexts.lock().unwrap_or_else(|e| e.into_inner());
            contexts.get_mut(reference).and_then(|c| {
                let snapshot = c.clone();
                let qos = c.qos.clone();
                let charging = c.charging.as_mut()?;
                // Each quota's traffic and time since its grant.
                let (mut crossed, mut exhausted, mut reported, mut holding) =
                    (BTreeSet::new(), BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
                for (rg, q) in charging.quotas.iter_mut() {
                    let Some(m) = qos.quota_urr(*rg).map(measured) else {
                        continue;
                    };
                    if m.triggers & corus_pfcp::ies::report_trigger::QUHTI != 0 {
                        holding.insert(*rg);
                    }
                    if m.is_empty() {
                        continue;
                    }
                    reported.insert(*rg);
                    if q.count(m.octets(), m.seconds.unwrap_or(0)) {
                        crossed.insert(*rg);
                    }
                    if q.exhausted() {
                        exhausted.insert(*rg);
                    }
                }
                // The rating groups this concerns alone, if any.
                let focus = match why {
                    // The UPF's word for it, if the counts fall short.
                    Charged::Exhausted if exhausted.is_empty() => Some(reported.clone()),
                    Charged::Exhausted => Some(exhausted),
                    Charged::Report if !crossed.is_empty() => Some(crossed.clone()),
                    Charged::Validity(rg) => Some(BTreeSet::from([rg])),
                    Charged::Holding => Some(holding.clone()),
                    _ => None,
                };
                let mut used = std::mem::take(&mut charging.unreported);
                used.extend(used_of(&qos, Some(charging), &usage));
                if let Some(focus) = &focus {
                    let later;
                    (used, later) = used.into_iter().partition(|u| focus.contains(&u.key.rating_group));
                    charging.unreported = later;
                }
                let ask: Vec<u32> = match (why, &focus) {
                    (Charged::Reauthorization, _) => {
                        charging.stopped.clear();
                        qos.online_rating_groups().into_iter().collect()
                    }
                    (Charged::Condition(_) | Charged::Report, None) | (Charged::Holding, _) => Vec::new(),
                    (_, Some(focus)) => focus.difference(&charging.stopped).copied().collect(),
                    (_, None) => Vec::new(),
                };
                // Nothing this concerns is left to ask about: no request.
                if focus.is_some() && ask.is_empty() && used.is_empty() {
                    return Some(None);
                }
                let current = charging.clone();
                charging.sequence += 1;
                Some(Some((
                    snapshot,
                    current,
                    charging.quotas.clone(),
                    used,
                    ask,
                    !crossed.is_empty(),
                    reported,
                    holding,
                )))
            })
        };
        let Some(Some((context, charging, quotas, used, ask, threshold_reached, reported, holding))) = found else {
            return;
        };
        self.keep(reference);
        let trigger = match why {
            Charged::Exhausted => "QUOTA_EXHAUSTED",
            Charged::Validity(_) => "VALIDITY_TIME",
            Charged::Holding => "QHT",
            Charged::Reauthorization => "FORCED_REAUTHORISATION",
            Charged::Condition(t) => t,
            Charged::Report if threshold_reached => "QUOTA_THRESHOLD",
            Charged::Report => "TIME_LIMIT",
        };
        let grants = self.charge(&context, &charging, Some((&used, trigger)), &ask).await;
        // Thresholds counted from this report, of quotas not granted anew.
        for (rg, q) in &quotas {
            if !reported.contains(rg) || grants.iter().any(|(g, _)| g == rg) {
                continue;
            }
            let (volume, time) = (q.to_threshold(), q.to_time_threshold());
            if let Some(urr) = context.qos.quota_urr(*rg)
                && (volume.is_some() || time.is_some())
                && let Err(e) = session::set_threshold(self.n4(context.upf), context.upf_seid, urr, volume, time).await
            {
                tracing::warn!(supi = %context.supi, error = %e, "PFCP session modification failed");
            }
        }
        let regranted: Vec<u32> = grants.iter().map(|(rg, _)| *rg).collect();
        for (rg, g) in grants {
            self.granted(reference, &context, rg, g).await;
        }
        // Quotas given back at their holding time (unless the CHF granted
        // anew anyway): none at the UPF, which reports when traffic starts
        // again, and units are asked then.
        if matches!(why, Charged::Holding) {
            for rg in holding.into_iter().filter(|rg| !regranted.contains(rg)) {
                let Some(urr) = context.qos.quota_urr(rg) else { continue };
                let quota = session::UrrQuota {
                    start: true,
                    ..Default::default()
                };
                if let Err(e) = session::set_quota(
                    self.n4(context.upf),
                    context.upf_seid,
                    urr,
                    self.config.usage_report_period,
                    &quota,
                )
                .await
                {
                    tracing::warn!(supi = %context.supi, error = %e, "PFCP session modification failed");
                }
                self.with_context(reference, |c| {
                    if let Some(ch) = c.charging.as_mut() {
                        ch.quotas.remove(&rg);
                        ch.held.insert(rg);
                    }
                });
            }
        }
    }

    /// Ask the CHF for units for rating groups `ask` (online ones that
    /// came with new PCC rules), with no usage, and apply its grants.
    async fn ask_units(self: &Arc<Self>, reference: &str, ask: Vec<u32>) {
        let found = {
            let mut contexts = self.contexts.lock().unwrap_or_else(|e| e.into_inner());
            contexts.get_mut(reference).and_then(|c| {
                let snapshot = c.clone();
                let charging = c.charging.as_mut()?;
                let current = charging.clone();
                charging.sequence += 1;
                Some((snapshot, current))
            })
        };
        let Some((context, charging)) = found else { return };
        self.keep(reference);
        for (rg, g) in self.charge(&context, &charging, None, &ask).await {
            self.granted(reference, &context, rg, g).await;
        }
    }

    /// What the CHF granted rating group `rating_group`, to its URR: a new
    /// quota (and threshold), none, or nothing more: the session's end for
    /// the default rating group, a zero quota for another.
    async fn granted(
        self: &Arc<Self>,
        reference: &str,
        context: &SmContext,
        rating_group: u32,
        g: crate::charging::Grant,
    ) {
        let (supi, psi) = (&context.supi, context.pdu_session_id);
        let default = rating_group == context.qos.default_rating_group();
        if default && g == crate::charging::Grant::Terminate {
            tracing::info!(%supi, psi, "no more quota from the CHF; releasing the session");
            self.release_by_network(reference, cause::REGULAR_DEACTIVATION).await;
            return;
        }
        let Some(urr) = context.qos.quota_urr(rating_group) else {
            tracing::info!(%supi, rating_group, "a grant for a rating group not in use; ignored");
            return;
        };
        let quota = match g {
            crate::charging::Grant::Units(v) => v.at_upf(),
            crate::charging::Grant::Unlimited => session::UrrQuota::default(),
            crate::charging::Grant::Terminate => session::UrrQuota {
                volume: Some(0),
                ..Default::default()
            },
        };
        tracing::info!(%supi, psi, rating_group, grant = ?g, "from the CHF");
        if let Err(e) = session::set_quota(
            self.n4(context.upf),
            context.upf_seid,
            urr,
            self.config.usage_report_period,
            &quota,
        )
        .await
        {
            tracing::warn!(%supi, error = %e, "PFCP session modification failed");
        }
        let mut generation = 0;
        self.with_context(reference, |c| {
            let Some(ch) = c.charging.as_mut() else { return };
            match g {
                crate::charging::Grant::Units(v) => {
                    generation = ch.quotas.get(&rating_group).map_or(0, |q| q.generation) + 1;
                    ch.quotas
                        .insert(rating_group, crate::charging::Quota::new(v, generation));
                    ch.stopped.remove(&rating_group);
                }
                crate::charging::Grant::Unlimited => {
                    ch.quotas.remove(&rating_group);
                    ch.stopped.remove(&rating_group);
                }
                crate::charging::Grant::Terminate => {
                    ch.quotas.remove(&rating_group);
                    ch.stopped.insert(rating_group);
                }
            }
        });
        if let crate::charging::Grant::Units(v) = g {
            self.watch_validity(reference, rating_group, v, generation);
        }
        self.with_context(reference, |c| {
            if let Some(ch) = c.charging.as_mut() {
                ch.held.remove(&rating_group);
            }
        });
    }

    /// The traffic since the UPF's last reports, now (Query URR): the
    /// total counted in the session's usage, and the charging URRs' (ADR
    /// 0017) returned.
    async fn usage_now(self: &Arc<Self>, reference: &str) -> Vec<session::UrrUsage> {
        let Ok(c) = self.context(reference) else {
            return Vec::new();
        };
        let ids: Vec<u32> = c.qos.charging_urrs().keys().copied().collect();
        let (mut total, mut charged) = match session::query_all(self.n4(c.upf), c.upf_seid, &ids).await {
            Ok(usage) => usage,
            Err(e) => {
                tracing::warn!(supi = %c.supi, error = %e, "querying the usage failed");
                Default::default()
            }
        };
        // An uplink classifier's breakout too (ADR 0016).
        if let (Some(edge), Some(b)) = (c.edge, &c.breakout) {
            match session::query_all(self.n4(edge.upf), edge.upf_seid, &b.urrs).await {
                Ok((more, more_charged)) => {
                    total = session::add(&total, &more);
                    charged.extend(more_charged);
                }
                Err(e) => tracing::warn!(supi = %c.supi, error = %e, "querying the classifier's usage failed"),
            }
        }
        self.add_usage(c.local_seid, &total);
        // The classifier's monitoring URRs' usage, to their keys.
        self.add_monitored(reference, &charged);
        charged
    }

    /// Report the usage so far and ask the CHF again (validity time,
    /// re-authorisation, a charging condition change).
    pub(crate) async fn charge_now(self: &Arc<Self>, reference: &str, why: Charged) {
        if !self.context(reference).is_ok_and(|c| c.charging.is_some()) {
            return;
        }
        let usage = self.usage_now(reference).await;
        self.charge_usage(reference, usage, why).await;
    }

    /// At the end of rating group `rating_group`'s grant `generation`'s
    /// validity time, report and ask again, unless another grant came
    /// meanwhile.
    pub(crate) fn watch_validity(
        self: &Arc<Self>,
        reference: &str,
        rating_group: u32,
        g: crate::charging::Granted,
        generation: u64,
    ) {
        let Some(validity) = g.validity else { return };
        let (smf, reference) = (self.clone(), reference.to_string());
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(u64::from(validity))).await;
            let current = smf.context(&reference).is_ok_and(|c| {
                c.charging
                    .as_ref()
                    .and_then(|ch| ch.quotas.get(&rating_group))
                    .is_some_and(|q| q.generation == generation)
            });
            if current {
                smf.charge_now(&reference, Charged::Validity(rating_group)).await;
            }
        });
    }

    /// The UPF restarted or failed, and its PDU sessions with it (TS 23.527
    /// §4.4.2): each is released, with cause #39 so that the UE
    /// establishes it again.
    pub async fn upf_lost(self: Arc<Self>, upf: usize) {
        let mut lost_edges = Vec::new();
        let references: Vec<String> = {
            let mut contexts = self.contexts.lock().unwrap_or_else(|e| e.into_inner());
            contexts
                .iter_mut()
                .filter(|(_, c)| c.uses_upf(upf))
                .map(|(r, c)| {
                    if c.upf == upf {
                        c.pfcp_released = true;
                    }
                    // A lost intermediate UPF: nothing there to delete.
                    if let Some(edge) = c.edge.take_if(|e| e.upf == upf) {
                        lost_edges.push(edge);
                    }
                    if let Some(session::Access::Edge(edge)) = c
                        .handover_access
                        .take_if(|a| matches!(a, session::Access::Edge(e) if e.upf == upf))
                    {
                        lost_edges.push(edge);
                    }
                    r.clone()
                })
                .collect()
        };
        for edge in lost_edges {
            self.forget_edge(&edge);
        }
        for reference in &references {
            self.keep(reference);
        }
        tracing::warn!(upf = %self.n4(upf).upf(), sessions = references.len(), "the UPF lost its sessions; releasing them");
        for reference in references {
            let smf = self.clone();
            tokio::spawn(async move { smf.release_by_network(&reference, cause::REACTIVATION_REQUESTED).await });
        }
    }

    /// Network-requested PDU session release (TS 23.502 §4.3.4.2): PDU
    /// SESSION RELEASE COMMAND to the UE, with the user plane up inside the
    /// gNB's PDU SESSION RESOURCE RELEASE COMMAND, and the UE's RELEASE
    /// COMPLETE ends it. With the user plane down, the command goes alone
    /// with the skip indicator (step 3b): a UE in CM-IDLE is not paged, the
    /// session is released here and the AMF told, and the UE learns it from
    /// the PDU session status at its next contact. If the AMF cannot take
    /// the command at all, the session is released here too.
    pub(crate) async fn release_by_network(self: &Arc<Self>, reference: &str, gsm_cause: u8) {
        let Ok(context) = self.context(reference) else { return };
        // A visited session goes at its H-SMF too (ADR 0019).
        self.release_at_h_smf(&context).await;
        let command = gsm::release_command(context.pdu_session_id, 0, gsm_cause);
        let n2 = context
            .gnb_n3
            .map(|_| (info_type::PDU_RES_REL_CMD, n2::release_command_transfer()));
        let skip_ind = n2.is_none();
        let id = self.expect_answer(reference, PendingKind::Release, command.clone());
        // Through a home-routed session's V-SMF (ADR 0019): it answers once
        // the UE has, and knows the session is gone. If it cannot be
        // reached, the session goes here and it is told.
        if context.home.is_some() {
            let request = json!({
                "requestIndication": "NW_REQ_PDU_SES_REL",
                "n1smCause": format!("{gsm_cause:02X}"),
            });
            match self.to_vsmf(reference, request, command).await {
                Ok(_) => {
                    if self.context(reference).is_ok() {
                        self.remove(reference, false).await;
                    }
                }
                Err(e) => {
                    tracing::warn!(supi = %context.supi, error = %e, "PDU session release: the V-SMF failed; releasing here");
                    self.remove(reference, true).await;
                }
            }
            return;
        }
        match self
            .n1n2_transfer_with(&(&context).into(), Some(command), n2, skip_ind)
            .await
        {
            Ok(cause) if cause == "N1_MSG_NOT_TRANSFERRED" => {
                tracing::info!(supi = %context.supi, psi = context.pdu_session_id, "UE in CM-IDLE; PDU session released here");
                self.remove(reference, true).await;
            }
            Ok(_) => self.watch(reference, id),
            Err(e) => {
                tracing::warn!(supi = %context.supi, error = %e, "PDU session release: N1N2 transfer failed; releasing here");
                self.remove(reference, true).await;
            }
        }
    }

    /// Namf_Communication N1N2MessageTransfer (TS 29.518 §5.2.2.3.1).
    pub(crate) async fn n1n2_transfer(
        &self,
        context: &SmContext,
        n1: Option<Vec<u8>>,
        n2: Option<(&str, Vec<u8>)>,
    ) -> anyhow::Result<Value> {
        self.n1n2_transfer_with(&context.into(), n1, n2, false).await
    }

    /// [`Smf::n1n2_transfer`] for a session that has no SM context yet.
    pub(crate) async fn n1n2_to(
        &self,
        to: &UeSession,
        n1: Option<Vec<u8>>,
        n2: Option<(&str, Vec<u8>)>,
    ) -> anyhow::Result<Value> {
        self.n1n2_transfer_with(to, n1, n2, false).await
    }

    /// [`Smf::n1n2_transfer`], with the skip indicator if `skip_ind`: the
    /// AMF does not page a UE in CM-IDLE for the N1 message, and answers
    /// `N1_MSG_NOT_TRANSFERRED`.
    pub(crate) async fn n1n2_transfer_with(
        &self,
        context: &UeSession,
        n1: Option<Vec<u8>>,
        n2: Option<(&str, Vec<u8>)>,
        skip_ind: bool,
    ) -> anyhow::Result<Value> {
        self.n1n2_transfer_full(context, n1, n2, skip_ind, None).await
    }

    /// [`Smf::n1n2_transfer_with`], with where the AMF is to say if it
    /// cannot reach the UE (`n1n2FailureTxfNotifURI`).
    async fn n1n2_transfer_full(
        &self,
        context: &UeSession,
        n1: Option<Vec<u8>>,
        n2: Option<(&str, Vec<u8>)>,
        skip_ind: bool,
        failure_uri: Option<&str>,
    ) -> anyhow::Result<Value> {
        if context.via_vsmf {
            anyhow::bail!("a home-routed session: N1 and N2 go through the V-SMF");
        }
        let mut body = json!({ "pduSessionId": context.psi });
        if skip_ind {
            body["skipInd"] = json!(true);
        }
        if let Some(uri) = failure_uri {
            body["n1n2FailureTxfNotifURI"] = json!(uri);
        }
        let mut parts = Vec::new();
        if let Some(n1) = n1 {
            body["n1MessageContainer"] = json!({ "n1MessageClass": "SM", "n1MessageContent": { "contentId": "n1" } });
            parts.push(Part::new("n1", NAS, n1));
        }
        if let Some((kind, n2)) = n2 {
            body["n2InfoContainer"] = json!({
                "n2InformationClass": "SM",
                "smInfo": {
                    "pduSessionId": context.psi,
                    "n2InfoContent": { "ngapIeType": kind, "ngapData": { "contentId": "n2" } },
                    "sNssai": snssai_json(&context.s_nssai),
                },
            });
            parts.push(Part::new("n2", NGAP, n2));
        }
        let path = format!("/namf-comm/v1/ue-contexts/{}/n1-n2-messages", context.supi);
        let binding = corus_sbi::binding::bound(&context.amf_instance_id, context.amf_set.as_deref());
        let client = self.client.routed(binding.as_ref());
        let send = |amf: String| {
            let url = format!("{amf}{path}");
            let (client, body, parts) = (&client, &body, &parts);
            async move { client.send_multipart::<_, Value>(Method::POST, &url, body, parts).await }
        };
        let response = match (&self.config.amf_api_root, &self.nrf) {
            (Some(root), _) => send(root.trim_end_matches('/').to_string()).await,
            (None, Some(nrf)) => {
                // Another AMF of the set, should this one be gone (ADR 0024):
                // it has the UE's context from the set's UDSF, and pages it.
                let to = corus_sbi::nrf::Bound {
                    nf_instance_id: &context.amf_instance_id,
                    nf_set: context.amf_set.as_deref(),
                    target_nf_type: "AMF",
                    requester_nf_type: "SMF",
                    service: "namf-comm",
                };
                nrf.send_bound(&to, send).await.map(|(_, response)| response)
            }
            (None, None) => anyhow::bail!("no AMF configured and no NRF"),
        }
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(response
            .body
            .and_then(|m| m.json.get("cause").cloned())
            .unwrap_or(Value::Null))
    }

    /// Add a usage report to the session's totals.
    pub fn add_usage(&self, local_seid: u64, usage: &corus_pfcp::ies::VolumeMeasurement) {
        let (reference, session, upf) = {
            let mut contexts = self.contexts.lock().unwrap_or_else(|e| e.into_inner());
            // The anchor's, or an uplink classifier's (ADR 0016).
            let Some((reference, c)) = contexts.iter_mut().find(|(_, c)| c.has_seid(local_seid)) else {
                return;
            };
            c.usage = session::add(&c.usage, usage);
            let upf = c.edges().find(|e| e.local_seid == local_seid).map_or(c.upf, |e| e.upf);
            tracing::debug!(
                supi = %c.supi,
                psi = c.pdu_session_id,
                uplink_octets = c.usage.uplink_octets,
                downlink_octets = c.usage.downlink_octets,
                "usage report"
            );
            (reference.clone(), crate::events::Session::from(&*c), upf)
        };
        self.keep(&reference);
        self.events.dispersed(
            &session,
            crate::events::Dispersed::Volume {
                uplink: usage.uplink_octets,
                downlink: usage.downlink_octets,
                upf,
            },
        );
    }

    /// The gNB has no context for the session's tunnel (GTP-U Error
    /// Indication, reported by the UPF, TS 29.244 §5.2.2.3): if it is the
    /// session's current tunnel, the downlink is buffered and the tunnel
    /// forgotten, so the next downlink data sets the user plane up again
    /// through the AMF ([`Smf::downlink_data`]), paging the UE if need be.
    /// A report for an older tunnel (as before a handover) changes nothing.
    pub async fn error_indication(self: &Arc<Self>, local_seid: u64, teid: u32, gnb: std::net::IpAddr) {
        let found = self
            .contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(_, c)| c.has_seid(local_seid))
            .map(|(r, c)| (r.clone(), c.clone()));
        let Some((reference, context)) = found else { return };
        let current = |t: &session::Tunnel| {
            t.teid == teid && (t.ipv4.map(Into::into) == Some(gnb) || t.ipv6.map(Into::into) == Some(gnb))
        };
        let Some(tunnel) = context.gnb_n3.filter(current) else {
            tracing::info!(supi = %context.supi, %gnb, teid, "error indication for an old tunnel; ignored");
            return;
        };
        tracing::warn!(supi = %context.supi, psi = context.pdu_session_id, %gnb, teid, "the gNB lost the session's tunnel; user plane deactivated");
        self.set_extra_tunnels(&reference, Vec::new()).await;
        if let Err(e) = session::buffer_downlink(self.n4(context.access().0), context.access().1).await {
            tracing::warn!(supi = %context.supi, error = %e, "PFCP session modification failed");
            return;
        }
        self.with_context(&reference, |c| {
            if c.gnb_n3 == Some(tunnel) {
                c.gnb_n3 = None;
            }
        });
    }

    /// The session's QoS flows changed from what they were in `before`:
    /// QFI_ALLOC and QFI_DEALLOCATION subscribers hear.
    fn flows_changed(&self, reference: &str, before: &SmContext) {
        let Ok(now) = self.context(reference) else { return };
        let old = crate::events::Session::from(before);
        self.events.flows_changed(&(&now).into(), &old);
    }

    /// QoS monitoring reports from the UPF (ADR 0008). Each QoS monitoring
    /// data measuring the flow has what it asked for: at its `notifyUri`
    /// (`QOS_MON`, with its `notifyCorreId`), or else at the PCF
    /// (`qosMonReports`, if it asked for `QOS_MONITORING`). `QOS_MON`
    /// subscribers have all of it.
    pub async fn qos_measured(
        self: Arc<Self>,
        local_seid: u64,
        results: Vec<(u8, u8, corus_pfcp::ies::QosMeasurement)>,
    ) {
        use crate::events::{Happened, Session};
        let Some((reference, context)) = self
            .contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(_, c)| c.local_seid == local_seid)
            .map(|(r, c)| (r.clone(), c.clone()))
        else {
            return;
        };
        let (supi, psi) = (&context.supi, context.pdu_session_id);
        let mut to_pcf = Vec::new();
        for (srr, qfi, m) in results {
            tracing::info!(%supi, psi, srr, qfi, measurement = ?m, "QoS monitoring report");
            let mut all = serde_json::Map::new();
            for (data, rules) in context.qos.qos_monitoring_on(qfi) {
                let measured = data.measured(&m);
                if measured.is_empty() {
                    continue;
                }
                all.extend(measured.clone());
                if let Some(uri) = &data.notify_uri {
                    let session = Session::from(&context).with_qos_measurement(qfi, measured);
                    let id = data.notify_correlation.as_deref().unwrap_or_default();
                    self.events.notify(uri, id, &session, Happened::QosMon, None);
                } else {
                    let mut report = measured;
                    report.insert("refPccRuleIds".into(), json!(rules));
                    to_pcf.push(Value::Object(report));
                }
            }
            if !all.is_empty() {
                let session = Session::from(&context).with_qos_measurement(qfi, all);
                self.events.happened(&session, &[Happened::QosMon]);
            }
        }
        if !to_pcf.is_empty() && context.control.armed("QOS_MONITORING") {
            let data = json!({ "repPolicyCtrlReqTriggers": ["QOS_MONITORING"], "qosMonReports": to_pcf });
            self.update_sm_policy(&reference, data, true).await;
        }
    }

    /// MAC addresses detected behind an Ethernet session's UE, or removed
    /// (TS 29.244 §5.13.5): logged, and reported to the PCF if it asked
    /// (`UE_MAC_CH`), an address an update (`ueMac`, `relUeMac`; TS 29.512
    /// §4.2.4.2). The PCF's new decision, if any, is applied.
    pub async fn mac_addresses(self: Arc<Self>, local_seid: u64, report: crate::n4::MacReport) {
        let Some((reference, context)) = self
            .contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(_, c)| c.local_seid == local_seid)
            .map(|(r, c)| (r.clone(), c.clone()))
        else {
            return;
        };
        let (supi, psi) = (&context.supi, context.pdu_session_id);
        let changes = [("ueMac", &report.detected), ("relUeMac", &report.removed)];
        for (field, lists) in changes {
            for list in lists.iter() {
                for mac in &list.macs {
                    let mac = crate::policy::mac_addr48(*mac);
                    let vlan = list.s_vid.or(list.c_vid);
                    if field == "ueMac" {
                        tracing::info!(%supi, psi, %mac, ?vlan, "MAC address detected behind the UE");
                    } else {
                        tracing::info!(%supi, psi, %mac, ?vlan, "MAC address removed from the UE");
                    }
                }
            }
        }
        let Some(uri) = context.sm_policy.as_deref().filter(|_| context.ue_mac_ch) else {
            return;
        };
        for (field, lists) in changes {
            for mac in lists.iter().flat_map(|l| &l.macs) {
                let update = json!({
                    "repPolicyCtrlReqTriggers": ["UE_MAC_CH"],
                    field: crate::policy::mac_addr48(*mac),
                });
                let Some(decision) = self.update_sm_policy_at(uri, &update).await else {
                    continue;
                };
                if let Some(asked) = crate::policy::requests(&decision, "UE_MAC_CH") {
                    self.with_context(&reference, |c| c.ue_mac_ch = asked);
                }
                self.tsn_asked(&reference, &decision);
                self.enforce_reporting(&reference, &decision).await;
            }
        }
    }

    /// Enforce a decision the PCF answered an update with, and report the
    /// PCC rules that cannot be (TS 29.512 §4.2.4).
    async fn enforce_reporting(self: &Arc<Self>, reference: &str, decision: &Value) {
        let failures = self.enforce(reference, decision).await;
        if !failures.is_empty() {
            let report = json!({ "ruleReports": crate::policy::rule_reports(&failures) });
            self.update_sm_policy(reference, report, false).await;
        }
    }

    /// Whether the PCF's `decision` asks for TSN bridge information
    /// (`TSN_BRIDGE_INFO`), if it says.
    fn tsn_asked(&self, reference: &str, decision: &Value) {
        if let Some(asked) = crate::policy::requests(decision, "TSN_BRIDGE_INFO") {
            self.with_context(reference, |c| c.tsn_bridge_info = asked);
        }
    }

    /// After a session's establishment: its TSN bridge and DS-TT port to
    /// the PCF, if it asked, then the creation decision's containers to
    /// the UPF.
    async fn tsn_bridge(self: Arc<Self>, reference: String, decision: Value) {
        self.clone().tsn_report(&reference, &[]).await;
        self.tsc_relay(reference, decision).await;
    }

    /// The session's bridge information and the UPF's containers, `answers`,
    /// to the PCF (TSN_BRIDGE_INFO), if it asked and the session has a
    /// bridge. The PCF's new decision, if any, is applied, its containers
    /// going to the UPF.
    async fn tsn_report(self: Arc<Self>, reference: &str, answers: &[corus_pfcp::tsn::TscContainer]) {
        let Ok(context) = self.context(reference) else { return };
        let (Some(bridge), Some(uri)) = (context.bridge, context.sm_policy.as_deref()) else {
            return;
        };
        if !context.tsn_bridge_info {
            if !answers.is_empty() {
                tracing::info!(supi = %context.supi, "TSN containers from the UPF, but the PCF did not ask; dropped");
            }
            return;
        }
        let update = crate::policy::tsn_bridge_update(bridge, answers);
        let Some(decision) = self.update_sm_policy_at(uri, &update).await else {
            return;
        };
        if let Some(asked) = crate::policy::requests(&decision, "UE_MAC_CH") {
            self.with_context(reference, |c| c.ue_mac_ch = asked);
        }
        self.tsn_asked(reference, &decision);
        let containers = crate::policy::tsc_containers(&decision);
        self.enforce_reporting(reference, &decision).await;
        if !containers.is_empty() {
            Box::pin(self.relay_to_upf(reference, &context, &containers)).await;
        }
    }

    /// The TSN containers in a PCF decision to the UPF, and its answers
    /// back to the PCF.
    async fn tsc_relay(self: Arc<Self>, reference: String, decision: Value) {
        let containers = crate::policy::tsc_containers(&decision);
        let Ok(context) = self.context(&reference) else { return };
        if !containers.is_empty() {
            self.relay_to_upf(&reference, &context, &containers).await;
        }
    }

    async fn relay_to_upf(
        self: Arc<Self>,
        reference: &str,
        context: &SmContext,
        containers: &[corus_pfcp::tsn::TscContainer],
    ) {
        if context.bridge.is_none() {
            tracing::info!(supi = %context.supi, "TSN containers from the PCF for a session without a bridge; dropped");
            return;
        }
        match session::tsc_management(self.n4(context.upf), context.upf_seid, containers).await {
            Ok(answers) if !answers.is_empty() => self.tsn_report(reference, &answers).await,
            Ok(_) => {}
            Err(e) => tracing::warn!(supi = %context.supi, error = %e, "TSC management on the UPF failed"),
        }
    }

    /// TSC management information the UPF reported (TMIR, TS 29.244
    /// §5.26.2): its NW-TT's notifications, to the PCF.
    pub async fn tsc_report(self: Arc<Self>, local_seid: u64, containers: Vec<corus_pfcp::tsn::TscContainer>) {
        let reference = self
            .contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(_, c)| c.local_seid == local_seid)
            .map(|(r, _)| r.clone());
        if let Some(reference) = reference {
            self.tsn_report(&reference, &containers).await;
        }
    }

    /// Downlink data for a session whose user plane is down (the UE is in
    /// CM-IDLE): have the AMF reach the UE with the session's N2
    /// information (TS 23.502 §4.2.3.3). If the user plane is not back
    /// within [`PAGING_WAIT`], the UPF is asked to notify again.
    pub async fn downlink_data(self: &Arc<Self>, local_seid: u64, pdrs: Vec<u16>) {
        let Some(context) = self
            .contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .find(|c| c.has_seid(local_seid))
            .cloned()
        else {
            return;
        };
        if context.gnb_n3.is_some() {
            return;
        }
        let mut context = context;
        if !context.buffering {
            let downlink = downlink_of(&context, &pdrs);
            let reference = self
                .contexts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter_mut()
                .find(|(_, c)| c.has_seid(local_seid))
                .map(|(r, c)| {
                    c.buffering = true;
                    c.downlink_buffered = Some(downlink.clone());
                    r.clone()
                });
            if let Some(reference) = reference {
                self.keep(&reference);
            }
            context.buffering = true;
            context.downlink_buffered = Some(downlink);
            self.events
                .happened(&(&context).into(), &[crate::events::Happened::Delivery("BUFFERED")]);
        }
        let transfer = context.setup_transfer();
        // If paging gets no answer, the AMF says so: the data is
        // discarded.
        let reference = self
            .contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(_, c)| c.has_seid(local_seid))
            .map(|(r, _)| r.clone())
            .unwrap_or_default();
        let failure = (!context.callback_root.is_empty())
            .then(|| format!("{}/nsmf-callback/v1/n1n2-failure/{reference}", context.callback_root));
        match self
            .n1n2_transfer_full(
                &(&context).into(),
                None,
                Some((info_type::PDU_RES_SETUP_REQ, transfer)),
                false,
                failure.as_deref(),
            )
            .await
        {
            Ok(cause) => {
                tracing::info!(supi = %context.supi, psi = context.pdu_session_id, %cause, "downlink data; the AMF is to reach the UE")
            }
            Err(e) => tracing::warn!(supi = %context.supi, error = %e, "downlink data; N1N2 transfer failed"),
        }
        let smf = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(PAGING_WAIT).await;
            let still_down = smf
                .contexts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .any(|c| c.has_seid(local_seid) && c.gnb_n3.is_none());
            if still_down {
                let _ = session::buffer_downlink(smf.n4(context.access().0), context.access().1).await;
            }
        });
    }

    pub(crate) async fn amf_api_root(&self, amf_instance_id: &str, service: &str) -> anyhow::Result<String> {
        if let Some(root) = &self.config.amf_api_root {
            return Ok(root.trim_end_matches('/').to_string());
        }
        let nrf = self
            .nrf
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no AMF configured and no NRF"))?;
        nrf.instance_api_root(amf_instance_id, service)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .ok_or_else(|| anyhow::anyhow!("AMF {amf_instance_id} not found through the NRF"))
    }
}

/// An AF's acknowledgement of an early UP path change notification
/// (`AckOfNotify`, TS 29.508): to the change waiting on it.
async fn up_path_ack(
    State(smf): State<Arc<Smf>>,
    Path(id): Path<String>,
    corus_sbi::Json(body): corus_sbi::Json<Value>,
) -> Result<StatusCode, SbiError> {
    if body["ackResult"]["afStatus"].as_str().is_none() {
        return Err(SbiError::new(Cause::MandatoryIeMissing, "no ackResult.afStatus")
            .with_invalid_param("/ackResult/afStatus", "missing"));
    }
    let waiting = smf.up_path_acks.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    match waiting {
        Some(tx) => {
            let _ = tx.send(body);
            Ok(StatusCode::NO_CONTENT)
        }
        None => Err(SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "RESOURCE_NOT_FOUND".into()),
            format!("no notification {id} waits for an acknowledgement"),
        )),
    }
}

/// `POST {n1n2FailureTxfNotifURI}` (N1N2MsgTxfrFailureNotification, TS
/// 29.518): the AMF could not reach the UE for its downlink data. What the
/// UPF buffered is discarded (DDDS `DISCARDED`), and it buffers anew,
/// reporting the next downlink data.
async fn n1n2_failure(
    State(smf): State<Arc<Smf>>,
    Path(reference): Path<String>,
    corus_sbi::Json(body): corus_sbi::Json<Value>,
) -> Result<StatusCode, SbiError> {
    let context = smf.context(&reference)?;
    let cause = body["cause"].as_str().unwrap_or_default();
    tracing::info!(supi = %context.supi, psi = context.pdu_session_id, %cause, "the AMF could not reach the UE for its downlink data");
    if !context.buffering || context.gnb_n3.is_some() {
        return Ok(StatusCode::NO_CONTENT);
    }
    let (upf, seid) = context.access();
    if let Err(e) = session::discard_downlink(smf.n4(upf), seid).await {
        tracing::warn!(supi = %context.supi, error = %e, "discarding the buffered downlink data failed");
    }
    smf.with_context(&reference, |c| {
        c.buffering = false;
        c.downlink_buffered = None;
    });
    smf.events
        .happened(&(&context).into(), &[crate::events::Happened::Delivery("DISCARDED")]);
    Ok(StatusCode::NO_CONTENT)
}

/// What came for a UE in CM-IDLE, from the downlink PDRs the UPF reported:
/// the QoS flow (the default one for PDR 2, else the PCC rule's), and for
/// a PCC rule's the remote address and port of its downlink filter
/// (`DddTrafficDescriptor`, where it names one of each).
fn downlink_of(context: &SmContext, pdrs: &[u16]) -> crate::events::Downlink {
    let rules = context.qos.rules();
    let rule = pdrs.iter().find_map(|p| rules.iter().find(|r| r.pdr_ids().1 == *p));
    let Some(rule) = rule else {
        return crate::events::Downlink {
            qfi: gsm::DEFAULT_QFI,
            descriptor: None,
        };
    };
    let descriptor = rule.filters.iter().find_map(|(filter, direction)| {
        let crate::qos::Filter::Ip(f) = filter else { return None };
        if matches!(direction, corus_types::flow::FlowDirection::Uplink) {
            return None;
        }
        let mut d = serde_json::Map::new();
        match f.remote {
            Some((std::net::IpAddr::V4(a), 32)) => {
                d.insert("ipv4Addr".into(), json!(a.to_string()));
            }
            Some((std::net::IpAddr::V6(a), 128)) => {
                d.insert("ipv6Addr".into(), json!(a.to_string()));
            }
            _ => {}
        }
        if let Some((low, high)) = f.remote_ports
            && low == high
        {
            d.insert("portNumber".into(), json!(low));
        }
        (!d.is_empty()).then_some(Value::Object(d))
    });
    crate::events::Downlink {
        qfi: rule.qfi,
        descriptor,
    }
}

/// Whether the AMF says the UE is in the LADN's service area.
fn in_ladn(presence: Option<&corus_sbi_models::PresenceState>) -> bool {
    presence
        .and_then(|p| serde_json::to_value(p).ok())
        .is_some_and(|p| p == "IN_AREA")
}

/// A TS 29.571 `Snssai`.
pub(crate) fn snssai_from(v: &Value) -> Option<SNssai> {
    let sst = u8::try_from(v["sst"].as_u64()?).ok()?;
    let sd = match v["sd"].as_str() {
        Some(sd) => Some(hex::decode(sd).ok()?.try_into().ok()?),
        None => None,
    };
    Some(SNssai::new(sst, sd))
}

pub(crate) fn snssai_json(s: &SNssai) -> Value {
    match s.sd {
        Some(sd) => json!({ "sst": s.sst, "sd": hex::encode(sd) }),
        None => json!({ "sst": s.sst }),
    }
}

/// The callback type (TS 29.500 Annex B) of a session's status
/// notifications: to the V-SMF of a home-routed session (TS 29.502
/// §5.2.2.10), else to the AMF (§5.2.2.5).
pub(crate) fn status_callback(home_routed: bool) -> &'static str {
    if home_routed {
        "Nsmf_PDUSession_StatusNotify"
    } else {
        "Nsmf_PDUSession_smContextStatusNotification"
    }
}

/// The NF set of the AMF that sent a request, from its binding indication
/// for requests to its other services (TS 29.500 §6.12.1).
pub(crate) fn amf_set(headers: &HeaderMap) -> Option<String> {
    use corus_sbi::binding::{Binding, OTHER_SERVICE};
    Binding::for_scope(&Binding::from_headers(headers), OTHER_SERVICE)?
        .nf_set()
        .map(str::to_string)
}

pub(crate) fn api_root(headers: &HeaderMap, uri: &Uri) -> String {
    let authority = uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default();
    format!("{}://{authority}", corus_sbi::tls::scheme())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Downlink data's QoS flow and traffic descriptor, from the PDR the
    /// UPF reported: a PCC rule's, or the default flow's.
    #[test]
    fn downlink_data_of_a_rule() {
        let mut context = SmContext::default();
        context.qos.apply(&json!({
            "pccRules": { "voice": {
                "pccRuleId": "voice",
                "flowInfos": [{ "flowDescription": "permit out 17 from 10.201.0.2 5000 to assigned", "flowDirection": "BIDIRECTIONAL" }],
                "precedence": 10,
                "refQosData": ["qos-voice"],
            } },
            "qosDecs": { "qos-voice": { "qosId": "qos-voice", "5qi": 1, "arp": { "priorityLevel": 2 },
                "maxbrUl": "128 Kbps", "maxbrDl": "128 Kbps", "gbrUl": "64 Kbps", "gbrDl": "64 Kbps" } },
        }));
        let rule = &context.qos.rules()[0];
        let d = downlink_of(&context, &[rule.pdr_ids().1]);
        assert_eq!(d.qfi, rule.qfi);
        assert_eq!(
            d.descriptor,
            Some(json!({ "ipv4Addr": "10.201.0.2", "portNumber": 5000 }))
        );
        let d = downlink_of(&context, &[2]);
        assert_eq!(d.qfi, gsm::DEFAULT_QFI);
        assert_eq!(d.descriptor, None);
    }

    pub(crate) fn context(amf: &str) -> SmContext {
        let policy = crate::subscription::SessionPolicy::configured(&crate::config::DnnConfig::default());
        SmContext {
            supi: "imsi-001010000000001".into(),
            pdu_session_id: 1,
            dnn: "internet".into(),
            s_nssai: SNssai::new(1, None),
            pdu_session_type: crate::gsm::PDU_SESSION_TYPE_IPV4,
            ue_ipv4: Some(std::net::Ipv4Addr::new(10, 45, 0, 2)),
            ue_ipv6: None,
            amf_instance_id: amf.into(),
            amf_set: None,
            status_uri: "http://amf.invalid/status".into(),
            local_seid: 1,
            upf_seid: 2,
            upf_n3: session::Tunnel::v4(std::net::Ipv4Addr::new(10, 0, 0, 2), 1),
            upf_n3_redundant: None,
            upf_cp: None,
            gnb_n3: None,
            extra_tunnels: Vec::new(),
            handover_target: None,
            handover_access: None,
            tac: None,
            handover_tac: None,
            breakout: None,
            handover_failed: Vec::new(),
            direct_forwarding: false,
            indirect_forwarding: None,
            sm_policy: None,
            control: Default::default(),
            ue_mac_ch: false,
            tsn_bridge_info: false,
            charging: None,
            qos: Default::default(),
            qos_at_ue: Default::default(),
            policy_at_ue: policy,
            policy,
            usage: Default::default(),
            up_security: Default::default(),
            pending: None,
            pfcp_released: false,
            final_usage: None,
            address_released: false,
            charging_urrs: true,
            monitored: Default::default(),
            framed_routes: Vec::new(),
            delegated: None,
            ssc_mode: gsm::SSC_MODE_1,
            relocating: None,
            successor: None,
            p_cscf_asked: (false, false),
            p_cscf_reselection: false,
            home: None,
            visited: None,
            internal_group_ids: Vec::new(),
            downlink_buffered: None,
            callback_root: String::new(),
            route_outcomes: Default::default(),
            upf: 0,
            subscribed: None,
            charging_characteristics: None,
            sdm_subscription: None,
            udm_registered: false,
            gpsi: None,
            ladn_subscription: None,
            emergency: false,
            requested_pti: None,
            asking_pcf: false,
            dn_aaa: None,
            access: Default::default(),
            buffering: false,
            multi_access: None,
            atsss: None,
            bridge: None,
            edge: None,
        }
    }

    /// An UpdateSMContext with a new servingNfId and smContextStatusUri:
    /// the SMF uses the new AMF from then on.
    #[tokio::test]
    async fn a_new_amf_takes_over() {
        let upf = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let config = crate::Config {
            n4: crate::config::N4Config {
                bind: "127.0.0.1:0".parse().unwrap(),
                ..Default::default()
            },
            upfs: vec![crate::config::UpfConfig {
                n4: upf.local_addr().unwrap(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (smf, serving) = crate::start(listener, config).await.unwrap();
        tokio::spawn(serving.serve(smf.clone(), std::future::pending()));
        let old = "c1a5a2f0-0000-4000-8000-000000000001";
        let new = "c1a5a2f0-0000-4000-8000-000000000002";
        smf.contexts.lock().unwrap().insert("ref".into(), context(old));

        let url = format!(
            "{}://{addr}{BASE_PATH}/sm-contexts/ref/modify",
            corus_sbi::tls::scheme()
        );
        let body = json!({ "servingNfId": new, "smContextStatusUri": "http://new-amf.invalid/status" });
        smf.client
            .send_multipart::<_, Value>(Method::POST, &url, &body, &[])
            .await
            .unwrap();
        let c = smf.context("ref").unwrap();
        assert_eq!(c.amf_instance_id, new);
        assert_eq!(c.status_uri, "http://new-amf.invalid/status");
    }

    /// An UpdateSMContext with another serving PLMN and RAT type: the
    /// context takes them, and PLMN_CH and RAT_TY_CH subscribers hear; the
    /// access type, unchanged, is not reported.
    #[tokio::test]
    async fn the_ues_access_changes() {
        let upf = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let config = crate::Config {
            n4: crate::config::N4Config {
                bind: "127.0.0.1:0".parse().unwrap(),
                ..Default::default()
            },
            upfs: vec![crate::config::UpfConfig {
                n4: upf.local_addr().unwrap(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (smf, serving) = crate::start(listener, config).await.unwrap();
        tokio::spawn(serving.serve(smf.clone(), std::future::pending()));
        let mut c = context("c1a5a2f0-0000-4000-8000-000000000001");
        c.access = crate::events::Access {
            an_type: Some(json!("3GPP_ACCESS")),
            rat_type: Some(json!("NR")),
            plmn: Some(json!({ "mcc": "001", "mnc": "01" })),
        };
        smf.contexts.lock().unwrap().insert("ref".into(), c);

        // A sink for the notifications.
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Value>();
        let sink = axum::Router::new().route(
            "/notify",
            axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
                let tx = tx.clone();
                async move {
                    let _ = tx.send(body);
                    StatusCode::NO_CONTENT
                }
            }),
        );
        let sink_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink_listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(sink_listener, sink).await });

        let root = format!("{}://{addr}", corus_sbi::tls::scheme());
        let subscription = json!({
            "anyUeInd": true,
            "notifId": "n",
            "notifUri": format!("http://{sink_addr}/notify"),
            "eventSubs": [{ "event": "PLMN_CH" }, { "event": "AC_TY_CH" }, { "event": "RAT_TY_CH" }],
        });
        smf.client
            .post::<_, Value>(&format!("{root}/nsmf-event-exposure/v1/subscriptions"), &subscription)
            .await
            .unwrap();

        let body = json!({
            "servingNetwork": { "mcc": "001", "mnc": "02" },
            "anType": "3GPP_ACCESS",
            "ratType": "EUTRA",
        });
        smf.client
            .send_multipart::<_, Value>(
                Method::POST,
                &format!("{root}{BASE_PATH}/sm-contexts/ref/modify"),
                &body,
                &[],
            )
            .await
            .unwrap();
        let c = smf.context("ref").unwrap();
        assert_eq!(c.access.plmn, Some(json!({ "mcc": "001", "mnc": "02" })));
        assert_eq!(c.access.rat_type, Some(json!("EUTRA")));

        let n = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let reports = n["eventNotifs"].as_array().unwrap();
        assert_eq!(reports.len(), 2);
        assert_eq!(reports[0]["event"], "PLMN_CH");
        assert_eq!(reports[0]["plmnId"]["mnc"], "02");
        assert_eq!(reports[1]["event"], "RAT_TY_CH");
        assert_eq!(reports[1]["ratType"], "EUTRA");
    }
}
