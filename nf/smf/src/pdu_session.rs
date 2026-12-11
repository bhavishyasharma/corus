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
use crate::session::{self, SmContext};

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
    let (psi, pti) = (request.pdu_session_id, request.pti);
    if !matches!(request.body, GsmBody::EstablishmentRequest { .. }) {
        return Err(SbiError::new(
            Cause::MandatoryIeIncorrect,
            "n1SmMsg is not a PDU session establishment request",
        ));
    }
    let supi =
        data.supi.as_ref().map(|s| s.to_string()).ok_or_else(|| {
            SbiError::new(Cause::MandatoryIeMissing, "no SUPI").with_invalid_param("/supi", "missing")
        })?;
    let amf_instance_id = data.serving_nf_id.to_string();
    let dnn_name = data.dnn.as_ref().map(|d| d.to_string());

    // The DNN: the requested one if served, or the first configured.
    let Some(dnn) = smf.dnn(dnn_name.as_deref()) else {
        tracing::warn!(%supi, dnn = ?dnn_name, "unknown DNN");
        return Ok(create_error(psi, pti, cause::MISSING_OR_UNKNOWN_DNN, "DNN_DENIED"));
    };
    // An overloaded UPF asks for fewer new sessions (TS 29.244 §6.2.9,
    // ADR 0012).
    if !smf.n4.admits_session() {
        tracing::warn!(%supi, "PDU session refused: the UPF is overloaded");
        return Ok(create_error(
            psi,
            pti,
            cause::INSUFFICIENT_RESOURCES,
            "INSUFFICIENT_RESOURCES_SLICE_DNN",
        ));
    }
    // The slice the AMF chose, or the DNN's.
    let s_nssai = serde_json::to_value(&data.s_nssai)
        .ok()
        .and_then(|v| {
            let sst = u8::try_from(v["sst"].as_u64()?).ok()?;
            let sd = match v["sd"].as_str() {
                Some(sd) => Some(hex::decode(sd).ok()?.try_into().ok()?),
                None => None,
            };
            Some(SNssai::new(sst, sd))
        })
        .unwrap_or(dnn.s_nssai);
    // The UE must be subscribed to the DNN in the slice (TS 23.502 §4.3.2.2.1).
    let (subscribed, subscribed_types, framed_routes) = match smf.session_policy(&supi, &s_nssai, &dnn.config).await {
        Ok(Some((policy, types, routes))) => (Some(policy), types, routes),
        Ok(None) => {
            tracing::warn!(%supi, dnn = %dnn.config.dnn, "DNN not subscribed");
            return Ok(create_error(
                psi,
                pti,
                cause::REQUESTED_SERVICE_OPTION_NOT_SUBSCRIBED,
                "DNN_DENIED",
            ));
        }
        Err(e) => {
            tracing::warn!(%supi, error = %e, "no session subscription data; using the DNN's configuration");
            (None, Default::default(), Vec::new())
        }
    };
    // The PDU session type: what the UE asks for, as the DNN (its address
    // families, Ethernet, Unstructured) and the subscription allow (TS
    // 24.501 §6.4.1, ADR 0010).
    let requested = request
        .ies
        .half(corus_nas::gsm::iei::PDU_SESSION_TYPE)
        .map(|t| t & 0x07);
    let (pdu_session_type, type_cause) = match gsm::session_type(
        requested,
        subscribed_types.of(&dnn.config, dnn.pool.is_some(), dnn.pool6.is_some()),
    ) {
        Ok(t) => t,
        Err(c) => {
            tracing::warn!(%supi, ?requested, dnn = %dnn.config.dnn, "PDU session type not allowed");
            return Ok(create_error(psi, pti, c, "PDU_SESSION_TYPE_NOT_ALLOWED"));
        }
    };
    // The UE's addresses (step 8), which the PCF learns too: IPv4, an IPv6
    // /64 (ADR 0007), or both.
    // Ethernet and Unstructured sessions have none.
    let wants_v4 = matches!(
        pdu_session_type,
        gsm::PDU_SESSION_TYPE_IPV4 | gsm::PDU_SESSION_TYPE_IPV4V6
    );
    // An Unstructured session has an IPv6 /64 too, which the UE does not
    // see: its end of the N6 tunnel to the data network's server.
    let unstructured = pdu_session_type == gsm::PDU_SESSION_TYPE_UNSTRUCTURED;
    let wants_v6 = matches!(
        pdu_session_type,
        gsm::PDU_SESSION_TYPE_IPV6 | gsm::PDU_SESSION_TYPE_IPV4V6 | gsm::PDU_SESSION_TYPE_UNSTRUCTURED
    );
    let ue_ipv4 = if wants_v4 {
        dnn.pool.as_ref().and_then(|p| p.allocate())
    } else {
        None
    };
    let ue_ipv6 = if wants_v6 {
        dnn.pool6.as_ref().and_then(|p| p.allocate())
    } else {
        None
    };
    let release = |v4: Option<std::net::Ipv4Addr>, v6: Option<std::net::Ipv6Addr>| {
        if let (Some(a), Some(p)) = (v4, dnn.pool.as_ref()) {
            p.release(a);
        }
        if let (Some(a), Some(p)) = (v6, dnn.pool6.as_ref()) {
            p.release(a);
        }
    };
    if (wants_v4 && ue_ipv4.is_none()) || (wants_v6 && ue_ipv6.is_none()) {
        release(ue_ipv4, ue_ipv6);
        return Ok(create_error(
            psi,
            pti,
            cause::INSUFFICIENT_RESOURCES,
            "INSUFFICIENT_RESOURCES",
        ));
    }
    // The PCF authorises the session's policy, if there is one (step 7).
    let reference = uuid::Uuid::new_v4().to_string();
    let session_info = crate::policy::SessionInfo {
        supi: &supi,
        pdu_session_id: psi,
        dnn: &dnn.config.dnn,
        slice: s_nssai,
        ue_ipv4,
        ue_ipv6,
        pdu_session_type: crate::policy::pdu_session_type_name(pdu_session_type),
        framed_routes: &framed_routes,
        notification_uri: format!(
            "{}/nsmf-callback/v1/sm-policy-notify/{reference}",
            api_root(&headers, &uri)
        ),
    };
    let mut qos = match pdu_session_type {
        gsm::PDU_SESSION_TYPE_ETHERNET => SessionQos::ethernet(),
        gsm::PDU_SESSION_TYPE_UNSTRUCTURED => SessionQos::unstructured(),
        _ => SessionQos::default(),
    };
    let (sm_policy, policy, decision) = match smf.create_sm_policy(&session_info, subscribed).await {
        Some((uri, policy, decision)) => {
            qos.apply(&decision);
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
    let mut context = SmContext {
        supi: supi.clone(),
        pdu_session_id: psi,
        dnn: dnn.config.dnn.clone(),
        s_nssai,
        pdu_session_type,
        ue_ipv4,
        ue_ipv6,
        amf_instance_id,
        local_seid,
        upf_seid: 0,
        upf_n3: session::Tunnel::default(),
        upf_n3_redundant: None,
        upf_cp: None,
        gnb_n3: None,
        handover_target: None,
        direct_forwarding: false,
        indirect_forwarding: false,
        sm_policy,
        ue_mac_ch: asked("UE_MAC_CH"),
        tsn_bridge_info: asked("TSN_BRIDGE_INFO"),
        charging: None,
        policy,
        qos_at_ue: qos.clone(),
        policy_at_ue: policy,
        qos: qos.clone(),
        usage: Default::default(),
        // An MA PDU session, if the UE asked, the SMF does ATSSS and the
        // subscription allows (TS 23.502 §4.22.2.1); else a single-access
        // one.
        multi_access: (data.ma_request_ind == Some(true) && smf.config.atsss && policy.atsss_allowed).then(|| {
            session::MultiAccess {
                mode: smf.config.atsss_steering_mode.value(),
                pmf: smf.config.atsss_pmf,
            }
        }),
        atsss: None,
        bridge: None,
    };
    if data.ma_request_ind == Some(true) && context.multi_access.is_none() {
        tracing::info!(%supi, psi, "MA PDU session not allowed: a single-access one instead");
    }
    // Charging (TS 32.255 §5.2.2): the first grant becomes the UPF's quota.
    let mut volume_quota = None;
    if let Some((charging, grant)) = smf.open_charging(&context).await {
        context.charging = Some(charging.clone());
        match grant {
            crate::charging::Grant::Volume(v) => volume_quota = Some(v),
            crate::charging::Grant::Unlimited => {}
            crate::charging::Grant::Terminate => {
                tracing::warn!(%supi, psi, "the CHF granted no quota; session refused");
                smf.close_charging(&context, &charging, &Default::default()).await;
                release(ue_ipv4, ue_ipv6);
                if let Some(uri) = &context.sm_policy {
                    smf.delete_sm_policy(uri).await;
                }
                return Ok(create_error(
                    psi,
                    pti,
                    cause::INSUFFICIENT_RESOURCES,
                    "INSUFFICIENT_RESOURCES",
                ));
            }
        }
    }
    let established = match session::establish(
        &smf.n4,
        local_seid,
        ue_ipv4,
        &dnn.config.dnn,
        session::Rules {
            usage_period: smf.config.usage_report_period,
            ambr_kbps: Some((u64::from(policy.ambr_uplink_kbps), u64::from(policy.ambr_downlink_kbps))),
            qos: qos.clone(),
            volume_quota,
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
            redundant: smf.config.redundant_5qis.contains(&policy.five_qi),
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
                smf.delete_sm_policy(uri).await;
            }
            if let Some(charging) = &context.charging {
                smf.close_charging(&context, charging, &Default::default()).await;
            }
            return Ok(create_error(psi, pti, cause::NETWORK_FAILURE, "NETWORK_FAILURE"));
        }
    };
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
    tracing::info!(%supi, psi, ue = ?ue_ipv4, ue_ipv6 = ?ue_ipv6, upf_n3 = %established.upf_n3, "PDU session created");

    // Accept to the UE, setup request to the gNB (after answering the AMF).
    let accept = gsm::establishment_accept(gsm::Accept {
        pdu_session_id: psi,
        pti,
        pdu_session_type,
        cause: type_cause,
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
        dns: if ue_ipv4.is_some() { &dnn.config.dns } else { &[] },
        dns6: if ue_ipv6.is_some() && !unstructured {
            &dnn.config.dns6
        } else {
            &[]
        },
        qos: &context.qos,
    });
    // The bridge to the PCF, and its containers to the UPF (ADR 0015).
    if context.sm_policy.is_some() && context.bridge.is_some() {
        tokio::spawn(smf.clone().tsn_bridge(reference.clone(), decision));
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

    let location = format!("{}{BASE_PATH}/sm-contexts/{reference}", api_root(&headers, &uri));
    let body = json!({ "pduSessionId": psi, "sNssai": snssai_json(&s_nssai), "upCnxState": "ACTIVATING" });
    Ok((
        StatusCode::CREATED,
        [(header::LOCATION, location)],
        Multipart::new(body, vec![]),
    )
        .into_response())
}

/// 403 with the PDU SESSION ESTABLISHMENT REJECT (TS 29.502 §5.2.2.2.1).
/// How long the UE has to come back after downlink data before the UPF is
/// asked to notify again.
const PAGING_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

fn create_error(psi: u8, pti: u8, gsm_cause: u8, sbi_cause: &str) -> Response {
    let reject = gsm::establishment_reject(psi, pti, gsm_cause);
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
    let context = smf.context(&reference)?;
    let part = |r: Option<&corus_sbi_models::RefToBinaryData>| {
        r.and_then(|r| parts.iter().find(|p| p.content_id == r.content_id))
    };

    if let Some(HoState::Known(state)) = data.ho_state.as_ref() {
        let n2 = part(data.n2_sm_info.as_ref()).map(|p| p.body.as_slice());
        return smf.handover(&reference, &context, *state, n2).await;
    }

    // The AMF deactivates the user plane when the UE leaves CM-CONNECTED,
    // and asks for it again on a Service Request (TS 23.502 §4.2.6,
    // §4.2.3.2).
    match data.up_cnx_state.as_ref() {
        Some(UpCnxState::Known(UpCnxStateKnown::Deactivated)) => {
            session::buffer_downlink(&smf.n4, context.upf_seid).await.map_err(|e| {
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
            tracing::info!(supi = %context.supi, psi = context.pdu_session_id, "user plane deactivated");
            return Ok(Multipart::new(json!({ "upCnxState": "DEACTIVATED" }), vec![]).into_response());
        }
        Some(UpCnxState::Known(UpCnxStateKnown::Activating)) => {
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
                session::forward_downlink(&smf.n4, context.upf_seid, gnb, second)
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
                }
                tracing::info!(supi = %context.supi, psi = context.pdu_session_id, gnb = %gnb, "user plane active");
                // An IPv6 UE learns its prefix (ADR 0007).
                smf.router_advertisement(&context).await;
                // A policy change made while the user plane was down.
                let smf2 = smf.clone();
                tokio::spawn(async move { smf2.tell_ue(&reference, false).await });
                let mut body = json!({ "upCnxState": "ACTIVATED" });
                // The network accepted the MA PDU session (TS 29.502
                // §6.1.6.2.3).
                if context.multi_access.is_some() {
                    body["maAcceptedInd"] = json!(true);
                }
                return Ok(Multipart::new(body, vec![]).into_response());
            }
            info_type::PDU_RES_SETUP_FAIL => {
                tracing::warn!(supi = %context.supi, "the gNB could not set up the PDU session");
                smf.remove(&reference).await;
                return Ok(StatusCode::NO_CONTENT.into_response());
            }
            info_type::PDU_RES_REL_RSP => return Ok(StatusCode::NO_CONTENT.into_response()),
            info_type::PDU_RES_MOD_RSP => {
                tracing::info!(supi = %context.supi, psi = context.pdu_session_id, "PDU session modified at the gNB");
                return Ok(StatusCode::NO_CONTENT.into_response());
            }
            // Xn handover (TS 23.502 §4.9.1.2.2): the target gNB's tunnel.
            info_type::PATH_SWITCH_REQ => {
                let gnb = n2::path_switch_tunnel(&n2.body).ok_or_else(|| {
                    SbiError::new(Cause::MandatoryIeIncorrect, "no gNB tunnel in the path switch transfer")
                })?;
                smf.switch_downlink(&reference, &context, gnb).await?;
                tracing::info!(supi = %context.supi, psi = context.pdu_session_id, gnb = %gnb, "path switched");
                let body = json!({
                    "n2SmInfo": { "contentId": "n2SmInfo" },
                    "n2SmInfoType": info_type::PATH_SWITCH_REQ_ACK,
                });
                let transfer = n2::path_switch_acknowledge_transfer(context.upf_n3);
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
        match message.body {
            // UE-requested release (TS 23.502 §4.3.4.2): the command to the
            // UE and the gNB in the answer.
            GsmBody::ReleaseRequest => {
                let command = gsm::release_command(context.pdu_session_id, message.pti, cause::REGULAR_DEACTIVATION);
                let body = json!({
                    "n1SmMsg": { "contentId": "n1SmMsg" },
                    "n2SmInfo": { "contentId": "n2SmInfo" },
                    "n2SmInfoType": info_type::PDU_RES_REL_CMD,
                });
                let parts = vec![
                    Part::new("n1SmMsg", NAS, command),
                    Part::new("n2SmInfo", NGAP, n2::release_command_transfer()),
                ];
                return Ok(Multipart::new(body, parts).into_response());
            }
            GsmBody::ModificationComplete => {
                tracing::info!(supi = %context.supi, psi = context.pdu_session_id, "PDU session modified at the UE");
                return Ok(StatusCode::NO_CONTENT.into_response());
            }
            GsmBody::ModificationCommandReject { cause } => {
                tracing::warn!(supi = %context.supi, psi = context.pdu_session_id, cause, "the UE rejected the PDU session modification");
                return Ok(StatusCode::NO_CONTENT.into_response());
            }
            GsmBody::ReleaseComplete => {
                tracing::info!(supi = %context.supi, psi = context.pdu_session_id, "PDU session released by the UE");
                smf.remove(&reference).await;
                return Ok(StatusCode::NO_CONTENT.into_response());
            }
            _ => {
                return Err(SbiError::new(
                    Cause::MandatoryIeIncorrect,
                    format!("5GSM message type {:#04x} not handled", message.message_type()),
                ));
            }
        }
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `UpdateNotify` from the PCF (TS 29.512 §4.2.3.2): an
/// `SmPolicyNotification` with the session's new decision. The SMF answers
/// at once and applies it in the background.
async fn sm_policy_update(
    State(smf): State<Arc<Smf>>,
    Path(reference): Path<String>,
    corus_sbi::Json(notification): corus_sbi::Json<Value>,
) -> Result<StatusCode, SbiError> {
    let context = smf.context(&reference)?;
    let decision = &notification["smPolicyDecision"];
    if decision.is_object() {
        if let Some(asked) = crate::policy::requests(decision, "UE_MAC_CH") {
            smf.with_context(&reference, |c| c.ue_mac_ch = asked);
        }
        smf.tsn_asked(&reference, decision);
        if !crate::policy::tsc_containers(decision).is_empty() {
            tokio::spawn(smf.clone().tsc_relay(reference.clone(), decision.clone()));
        }
        let policy = crate::policy::decided(decision, context.policy);
        tokio::spawn(smf.clone().apply_policy(reference, policy, decision.clone()));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// How long indirect data forwarding stays after a handover completes.
const FORWARDING_HOLD: std::time::Duration = std::time::Duration::from_secs(2);

impl Smf {
    fn with_context(&self, reference: &str, f: impl FnOnce(&mut SmContext)) {
        if let Some(c) = self
            .contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(reference)
        {
            f(c);
        }
    }

    /// Move the session's downlink to a gNB tunnel at the end of a
    /// handover, with an End Marker down the old one.
    async fn switch_downlink(
        &self,
        reference: &str,
        context: &SmContext,
        gnb: session::Tunnel,
    ) -> Result<(), SbiError> {
        session::switch_downlink(&self.n4, context.upf_seid, gnb, context.upf_n3_redundant.is_some())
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

    /// A new decision for the session from the PCF: network-requested PDU
    /// session modification (TS 23.502 §4.3.3.2). The UPF gets the new
    /// Session-AMBR and the PCC rules' PDRs and QERs. With the user plane
    /// up, the UE gets a PDU SESSION MODIFICATION COMMAND inside the gNB's
    /// PDU SESSION RESOURCE MODIFY REQUEST; with it down, the next setup of
    /// the user plane carries the new policy to the gNB, and the UE gets the
    /// command once it is up ([`Smf::tell_ue`]).
    async fn apply_policy(
        self: Arc<Self>,
        reference: String,
        new: crate::subscription::SessionPolicy,
        decision: Value,
    ) {
        let Ok(context) = self.context(&reference) else { return };
        let mut qos = context.qos.clone();
        let diff = qos.apply(&decision);
        let old = context.policy;
        if old == new && diff.is_empty() {
            return;
        }
        let (supi, psi) = (&context.supi, context.pdu_session_id);
        self.with_context(&reference, |c| {
            c.policy = new;
            c.qos = qos.clone();
        });
        tracing::info!(
            %supi,
            psi,
            ambr_uplink_kbps = new.ambr_uplink_kbps,
            ambr_downlink_kbps = new.ambr_downlink_kbps,
            five_qi = new.five_qi,
            qos_flows = qos.flows().len(),
            "SM policy updated by the PCF"
        );
        if (old.ambr_uplink_kbps, old.ambr_downlink_kbps) != (new.ambr_uplink_kbps, new.ambr_downlink_kbps) {
            let ambr = (u64::from(new.ambr_uplink_kbps), u64::from(new.ambr_downlink_kbps));
            if let Err(e) = session::update_ambr(&self.n4, context.upf_seid, ambr).await {
                tracing::warn!(%supi, error = %e, "PFCP session modification failed");
            }
        }
        if !diff.is_empty()
            && let Err(e) = session::update_flows(
                &self.n4,
                context.upf_seid,
                (context.upf_n3, context.upf_n3_redundant),
                (context.ue_ipv4, context.ue_ipv6),
                &context.dnn,
                &context.qos,
                &qos,
            )
            .await
        {
            tracing::warn!(%supi, error = %e, "updating the QoS flows on the UPF failed");
        }
        if context.gnb_n3.is_none() {
            tracing::info!(%supi, psi, "user plane down; its next setup carries the new policy");
            return;
        }
        self.tell_ue(&reference, true).await;
    }

    /// Tell the UE (and with `n2`, the gNB) what changed in the session's
    /// policy since it was last told: PDU SESSION MODIFICATION COMMAND, in
    /// PDU SESSION RESOURCE MODIFY REQUEST with `n2`. Without `n2` (the
    /// gNB had the whole policy in the setup of the user plane), the
    /// command goes alone.
    async fn tell_ue(&self, reference: &str, n2: bool) {
        let Ok(c) = self.context(reference) else { return };
        let (old, new) = (c.policy_at_ue, c.policy);
        if old == new && c.qos_at_ue == c.qos {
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
        let command = gsm::modification_command(c.pdu_session_id, ambr, rules, flows);
        let transfer = n2.then(|| {
            n2::modify_request_transfer(
                u64::from(new.ambr_uplink_kbps) * 1000,
                u64::from(new.ambr_downlink_kbps) * 1000,
                new.five_qi,
                new.arp_priority,
                &diff.flows,
                &diff.removed_flows,
            )
        });
        let (supi, psi) = (&c.supi, c.pdu_session_id);
        match self
            .n1n2_transfer(&c, Some(command), transfer.map(|t| (info_type::PDU_RES_MOD_REQ, t)))
            .await
        {
            Ok(cause) => {
                tracing::info!(%supi, psi, %cause, "PDU session modification sent");
                self.with_context(reference, |x| {
                    x.policy_at_ue = new;
                    x.qos_at_ue = c.qos.clone();
                });
            }
            Err(e) => tracing::warn!(%supi, psi, error = %e, "PDU session modification: N1N2 transfer failed"),
        }
    }

    /// Remove the UPF's indirect data forwarding.
    async fn end_forwarding(&self, reference: &str, upf_seid: u64) {
        match session::remove_forwarding(&self.n4, upf_seid).await {
            Ok(()) => tracing::info!(reference, "indirect data forwarding removed"),
            Err(e) => tracing::warn!(reference, error = %e, "removing indirect data forwarding failed"),
        }
        self.with_context(reference, |c| c.indirect_forwarding = false);
    }

    /// N2 handover without a UPF change (TS 23.502 §4.9.1.3): the session's
    /// setup information for the target; the target's tunnel, and where the
    /// source forwards downlink data (straight to the target, or through the
    /// UPF), in the command for the source; then the switch of the downlink
    /// when the UE arrives, and the end of forwarding.
    async fn handover(
        self: &Arc<Self>,
        reference: &str,
        context: &SmContext,
        state: HoStateKnown,
        n2: Option<&[u8]>,
    ) -> Result<Response, SbiError> {
        let (psi, supi) = (context.pdu_session_id, &context.supi);
        match state {
            HoStateKnown::Preparing => {
                let direct = n2.is_some_and(n2::direct_forwarding);
                self.with_context(reference, |c| c.direct_forwarding = direct);
                let transfer = context.setup_transfer();
                tracing::info!(%supi, psi, direct_forwarding = direct, "handover preparing");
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
                // Data forwarding (TS 23.502 §4.9.1.3.2), if the target
                // accepts it: straight to its forwarding tunnel, or through
                // the UPF.
                let forwarding = match &admitted.forwarding {
                    Some((tunnel, flows)) if context.direct_forwarding => Some((*tunnel, flows.as_slice())),
                    Some((tunnel, flows)) => {
                        match session::create_forwarding(&self.n4, context.upf_seid, *tunnel).await {
                            Ok(relay) => {
                                self.with_context(reference, |c| c.indirect_forwarding = true);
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
                self.with_context(reference, |c| c.handover_target = Some(target));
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
                self.switch_downlink(reference, context, target).await?;
                if context.indirect_forwarding {
                    // The source may still be forwarding: the relay goes a
                    // little later (TS 23.502 §4.9.1.3.3).
                    let smf = self.clone();
                    let (reference, seid) = (reference.to_string(), context.upf_seid);
                    tokio::spawn(async move {
                        tokio::time::sleep(FORWARDING_HOLD).await;
                        smf.end_forwarding(&reference, seid).await;
                    });
                }
                tracing::info!(%supi, psi, gnb = %target, "handover completed");
                Ok(Multipart::new(json!({ "hoState": "COMPLETED" }), vec![]).into_response())
            }
            HoStateKnown::Cancelled => {
                self.with_context(reference, |c| c.handover_target = None);
                if context.indirect_forwarding {
                    self.end_forwarding(reference, context.upf_seid).await;
                }
                tracing::info!(%supi, psi, "handover cancelled");
                Ok(Multipart::new(json!({ "hoState": "CANCELLED" }), vec![]).into_response())
            }
            HoStateKnown::None => Ok(Multipart::new(json!({ "hoState": "NONE" }), vec![]).into_response()),
        }
    }
}

/// `POST /sm-contexts/{ref}/release` (TS 29.502 §5.2.2.4): the AMF releases
/// the session, as when the UE deregisters.
async fn release(State(smf): State<Arc<Smf>>, Path(reference): Path<String>) -> Result<StatusCode, SbiError> {
    let context = smf.context(&reference)?;
    tracing::info!(supi = %context.supi, psi = context.pdu_session_id, "PDU session released by the AMF");
    smf.remove(&reference).await;
    Ok(StatusCode::NO_CONTENT)
}

impl Smf {
    fn context(&self, reference: &str) -> Result<SmContext, SbiError> {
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

    /// Delete the PFCP session, free the address and forget the context.
    /// (The N4 side forgets the UPF's SEID with it.)
    async fn remove(&self, reference: &str) {
        let Some(context) = self
            .contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(reference)
        else {
            return;
        };
        self.n4.set_remote_seid(context.local_seid, None);
        let last = session::delete(&self.n4, context.upf_seid).await;
        if let Some(charging) = &context.charging {
            let unreported = last.as_ref().ok().cloned().flatten().unwrap_or_default();
            self.close_charging(&context, charging, &unreported).await;
        }
        match last {
            Ok(last) => {
                let total = session::add(&context.usage, &last.unwrap_or_default());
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
        if let Some(dnn) = self.dnn(Some(&context.dnn)) {
            if let (Some(a), Some(p)) = (context.ue_ipv4, dnn.pool.as_ref()) {
                p.release(a);
            }
            if let (Some(a), Some(p)) = (context.ue_ipv6, dnn.pool6.as_ref()) {
                p.release(a);
            }
        }
        if let Some(uri) = &context.sm_policy {
            self.delete_sm_policy(uri).await;
        }
    }

    /// Usage the UPF reported, to the CHF. A used-up volume quota is
    /// renewed with what the CHF grants, or, if it grants nothing more, the
    /// session is released (TS 32.255 §5.2.2.4).
    pub async fn usage_charged(
        self: Arc<Self>,
        local_seid: u64,
        usage: corus_pfcp::ies::VolumeMeasurement,
        exhausted: bool,
    ) {
        let found = {
            let mut contexts = self.contexts.lock().unwrap_or_else(|e| e.into_inner());
            contexts
                .iter_mut()
                .find(|(_, c)| c.local_seid == local_seid)
                .and_then(|(r, c)| {
                    let snapshot = c.clone();
                    let charging = c.charging.as_mut()?;
                    let current = charging.clone();
                    charging.sequence += 1;
                    Some((r.clone(), snapshot, current))
                })
        };
        let Some((reference, context, charging)) = found else {
            return;
        };
        let (supi, psi) = (&context.supi, context.pdu_session_id);
        match self.charge(&context, &charging, &usage, exhausted).await {
            None => {}
            Some(crate::charging::Grant::Volume(quota)) => {
                tracing::info!(%supi, psi, quota, "new quota from the CHF");
                if let Err(e) = session::update_quota(&self.n4, context.upf_seid, quota).await {
                    tracing::warn!(%supi, error = %e, "PFCP session modification failed");
                }
            }
            Some(crate::charging::Grant::Unlimited) => {
                // No more quota management: no limit.
                if let Err(e) = session::update_quota(&self.n4, context.upf_seid, u64::MAX).await {
                    tracing::warn!(%supi, error = %e, "PFCP session modification failed");
                }
            }
            Some(crate::charging::Grant::Terminate) => {
                tracing::info!(%supi, psi, "no more quota from the CHF; releasing the session");
                self.release_by_network(&reference).await;
            }
        }
    }

    /// Network-requested PDU session release (TS 23.502 §4.3.4.2): with the
    /// user plane up, PDU SESSION RELEASE COMMAND to the UE inside the
    /// gNB's PDU SESSION RESOURCE RELEASE COMMAND (the UE's RELEASE
    /// COMPLETE ends it); with it down, at once.
    async fn release_by_network(&self, reference: &str) {
        let Ok(context) = self.context(reference) else { return };
        if context.gnb_n3.is_none() {
            self.remove(reference).await;
            return;
        }
        let command = gsm::release_command(context.pdu_session_id, 0, cause::REGULAR_DEACTIVATION);
        let transfer = n2::release_command_transfer();
        if let Err(e) = self
            .n1n2_transfer(&context, Some(command), Some((info_type::PDU_RES_REL_CMD, transfer)))
            .await
        {
            tracing::warn!(supi = %context.supi, error = %e, "PDU session release: N1N2 transfer failed; releasing here");
            self.remove(reference).await;
        }
    }

    /// Namf_Communication N1N2MessageTransfer (TS 29.518 §5.2.2.3.1).
    async fn n1n2_transfer(
        &self,
        context: &SmContext,
        n1: Option<Vec<u8>>,
        n2: Option<(&str, Vec<u8>)>,
    ) -> anyhow::Result<Value> {
        let amf = self.amf_api_root(&context.amf_instance_id).await?;
        let mut body = json!({ "pduSessionId": context.pdu_session_id });
        let mut parts = Vec::new();
        if let Some(n1) = n1 {
            body["n1MessageContainer"] = json!({ "n1MessageClass": "SM", "n1MessageContent": { "contentId": "n1" } });
            parts.push(Part::new("n1", NAS, n1));
        }
        if let Some((kind, n2)) = n2 {
            body["n2InfoContainer"] = json!({
                "n2InformationClass": "SM",
                "smInfo": {
                    "pduSessionId": context.pdu_session_id,
                    "n2InfoContent": { "ngapIeType": kind, "ngapData": { "contentId": "n2" } },
                    "sNssai": snssai_json(&context.s_nssai),
                },
            });
            parts.push(Part::new("n2", NGAP, n2));
        }
        let url = format!("{amf}/namf-comm/v1/ue-contexts/{}/n1-n2-messages", context.supi);
        let response = self
            .client
            .send_multipart::<_, Value>(Method::POST, &url, &body, &parts)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(response
            .body
            .and_then(|m| m.json.get("cause").cloned())
            .unwrap_or(Value::Null))
    }

    /// Add a usage report to the session's totals.
    pub fn add_usage(&self, local_seid: u64, usage: &corus_pfcp::ies::VolumeMeasurement) {
        let mut contexts = self.contexts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = contexts.values_mut().find(|c| c.local_seid == local_seid) {
            c.usage = session::add(&c.usage, usage);
            tracing::debug!(
                supi = %c.supi,
                psi = c.pdu_session_id,
                uplink_octets = c.usage.uplink_octets,
                downlink_octets = c.usage.downlink_octets,
                "usage report"
            );
        }
    }

    /// The gNB has no tunnel for the session's downlink (an Error
    /// Indication the UPF reported; TS 23.527): its user plane is
    /// gone. The UPF buffers and notifies, so downlink data brings it back
    /// through the AMF ([`Smf::downlink_data`]).
    pub async fn error_indication(self: &Arc<Self>, local_seid: u64, teid: u32, gnb: std::net::IpAddr) {
        let context = {
            let mut contexts = self.contexts.lock().unwrap_or_else(|e| e.into_inner());
            let Some(c) = contexts.values_mut().find(|c| {
                c.local_seid == local_seid
                    && c.gnb_n3.is_some_and(|t| {
                        t.teid == teid && (t.ipv4.map(Into::into) == Some(gnb) || t.ipv6.map(Into::into) == Some(gnb))
                    })
            }) else {
                // Not the tunnel the downlink uses now: nothing to undo.
                return;
            };
            c.gnb_n3 = None;
            c.clone()
        };
        match session::buffer_downlink(&self.n4, context.upf_seid).await {
            Ok(()) => tracing::warn!(
                supi = %context.supi,
                psi = context.pdu_session_id,
                %gnb,
                teid,
                "the gNB lost the session's tunnel; user plane deactivated"
            ),
            Err(e) => tracing::warn!(supi = %context.supi, error = %e, "deactivating the user plane failed"),
        }
    }

    /// Downlink data for a session whose user plane is down (the UE is in
    /// CM-IDLE): have the AMF reach the UE with the session's N2
    /// information (TS 23.502 §4.2.3.3). If the user plane is not back
    /// within [`PAGING_WAIT`], the UPF is asked to notify again.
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
                let Some(decision) = self.update_sm_policy(uri, &update).await else {
                    continue;
                };
                if let Some(asked) = crate::policy::requests(&decision, "UE_MAC_CH") {
                    self.with_context(&reference, |c| c.ue_mac_ch = asked);
                }
                self.tsn_asked(&reference, &decision);
                let current = self.context(&reference).map(|c| c.policy).unwrap_or(context.policy);
                let policy = crate::policy::decided(&decision, current);
                self.clone().apply_policy(reference.clone(), policy, decision).await;
            }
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
        let Some(decision) = self.update_sm_policy(uri, &update).await else {
            return;
        };
        if let Some(asked) = crate::policy::requests(&decision, "UE_MAC_CH") {
            self.with_context(reference, |c| c.ue_mac_ch = asked);
        }
        self.tsn_asked(reference, &decision);
        let policy = crate::policy::decided(&decision, context.policy);
        let containers = crate::policy::tsc_containers(&decision);
        self.clone().apply_policy(reference.to_string(), policy, decision).await;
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
        match session::tsc_management(&self.n4, context.upf_seid, containers).await {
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

    pub async fn downlink_data(self: &Arc<Self>, local_seid: u64) {
        let Some(context) = self
            .contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .find(|c| c.local_seid == local_seid)
            .cloned()
        else {
            return;
        };
        if context.gnb_n3.is_some() {
            return;
        }
        let transfer = context.setup_transfer();
        match self
            .n1n2_transfer(&context, None, Some((info_type::PDU_RES_SETUP_REQ, transfer)))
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
                .any(|c| c.local_seid == local_seid && c.gnb_n3.is_none());
            if still_down {
                let _ = session::buffer_downlink(&smf.n4, context.upf_seid).await;
            }
        });
    }

    async fn amf_api_root(&self, amf_instance_id: &str) -> anyhow::Result<String> {
        if let Some(root) = &self.config.amf_api_root {
            return Ok(root.trim_end_matches('/').to_string());
        }
        let nrf = self
            .nrf
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no AMF configured and no NRF"))?;
        nrf.instance_api_root(amf_instance_id, "namf-comm")
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .ok_or_else(|| anyhow::anyhow!("AMF {amf_instance_id} not found through the NRF"))
    }
}

fn snssai_json(s: &SNssai) -> Value {
    match s.sd {
        Some(sd) => json!({ "sst": s.sst, "sd": hex::encode(sd) }),
        None => json!({ "sst": s.sst }),
    }
}

fn api_root(headers: &HeaderMap, uri: &Uri) -> String {
    let authority = uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default();
    format!("{}://{authority}", corus_sbi::tls::scheme())
}
