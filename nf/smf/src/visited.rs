//! The V-SMF of home-routed sessions (ADR 0019). An SM context the AMF
//! creates with `hSmfUri` is a visited session: the H-SMF owns it, and
//! this SMF holds its V-UPF (an edge in front of the H-UPF), relays the
//! UE's 5GSM messages, and builds the N2 SM information from the QoS flows
//! the H-SMF gives.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use corus_nas::gsm::{GsmBody, GsmMessage};
use corus_sbi::client::ClientError;
use corus_sbi::multipart::{Multipart, NAS, Part};
use corus_sbi::{Cause, SbiError};
use corus_sbi_models::SmContextCreateData;
use http::{Method, StatusCode, header};
use serde_json::{Value, json};

use crate::Smf;
use crate::gsm::{self, cause};
use crate::home::{tunnel_from, tunnel_json};
use crate::n2::{self, info_type};
use crate::pdu_session::{BASE_PATH, UeAnswer, create_error, create_error_with, snssai_from, snssai_json, ue_message};
use crate::qos::{Arp, Flow, QosData};
use crate::session::{self, SmContext, Visited};
use crate::subscription::SessionPolicy;

/// Where the V-SMF's callbacks for a visited session are: its
/// `vsmfPduSessionUri`.
const CALLBACK: &str = "/nsmf-callback/v1/vsmf";

/// How many times a command for the UE is sent again before the V-SMF
/// gives up waiting (TS 24.501 §6.3.2.5, §6.3.3.5).
const MAX_RETRANSMISSIONS: u32 = 4;

pub fn router(smf: Arc<Smf>) -> Router {
    Router::new()
        .route(&format!("{CALLBACK}/{{smContextRef}}"), post(status))
        .route(&format!("{CALLBACK}/{{smContextRef}}/modify"), post(modify))
        .with_state(smf)
}

/// The H-SMF's `pdu-sessions` collection, from `hSmfUri`: the API URI of
/// its Nsmf_PDUSession service, or its API root.
fn pdu_sessions(h_smf_uri: &str) -> String {
    let uri = h_smf_uri.trim_end_matches('/');
    if uri.ends_with(BASE_PATH) {
        format!("{uri}/pdu-sessions")
    } else {
        format!("{uri}{BASE_PATH}/pdu-sessions")
    }
}

/// `POST /sm-contexts` with `hSmfUri`: a visited session. Its V-UPF is set
/// up as an edge, the session created at the H-SMF, the V-UPF's uplink
/// pointed at the H-UPF, and the H-SMF's accept sent to the UE with the
/// setup request for the gNB built from its QoS flows.
pub(crate) async fn create(
    smf: &Arc<Smf>,
    root: String,
    data: SmContextCreateData,
    parts: &[Part],
    amf_set: Option<String>,
) -> Result<Response, SbiError> {
    let h_smf = data.h_smf_uri.as_ref().map(ToString::to_string).unwrap_or_default();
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
    // A stale SM context for the same PDU session goes first.
    let stale: Vec<String> = smf
        .contexts
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|(_, c)| c.supi == supi && c.pdu_session_id == psi)
        .map(|(r, _)| r.clone())
        .collect();
    for reference in stale {
        if let Ok(c) = smf.context(&reference) {
            smf.release_at_h_smf(&c).await;
        }
        smf.remove(&reference, false).await;
    }
    let Some(slice) = serde_json::to_value(&data.s_nssai).ok().and_then(|v| snssai_from(&v)) else {
        tracing::warn!(%supi, "a visited session without a slice");
        return Ok(create_error(psi, pti, cause::MISSING_OR_UNKNOWN_DNN, "DNN_DENIED"));
    };
    let tac = serde_json::to_value(&data.ue_location)
        .ok()
        .and_then(|l| l["nrLocation"]["tai"]["tac"].as_str().map(str::to_string));
    // The V-UPF: one serving the slice where the UE is.
    let Some(upf) = crate::upf::select_access(&smf.upfs, &slice, tac.as_deref(), |i| smf.sessions_on(i)) else {
        tracing::warn!(%supi, ?tac, "no V-UPF for the session");
        return Ok(create_error(psi, pti, cause::NETWORK_FAILURE, "NETWORK_FAILURE"));
    };
    let edge = match session::establish_edge_to(smf.n4(upf), upf, smf.next_seid(), None).await {
        Ok(edge) => edge,
        Err(e) => {
            tracing::warn!(%supi, error = %e, "PFCP session establishment at the V-UPF failed");
            return Ok(create_error(psi, pti, cause::NETWORK_FAILURE, "NETWORK_FAILURE"));
        }
    };
    let drop_edge = || async {
        let _ = session::delete(smf.n4(edge.upf), edge.upf_seid).await;
        smf.forget_edge(&edge);
    };
    let reference = uuid::Uuid::new_v4().to_string();

    // The session at the H-SMF: PduSessionCreateData, mostly the AMF's
    // SmContextCreateData.
    let mut body = serde_json::to_value(&data).map_err(|e| SbiError::new(Cause::SystemFailure, e.to_string()))?;
    if let Some(o) = body.as_object_mut() {
        for k in [
            "n1SmMsg",
            "hSmfUri",
            "hSmfId",
            "smContextStatusUri",
            "servingNfId",
            "smfUri",
        ] {
            o.remove(k);
        }
    }
    body["amfNfId"] = json!(data.serving_nf_id.to_string());
    body["vsmfId"] = json!(smf.nf_instance_id.to_string());
    body["vsmfPduSessionUri"] = json!(format!("{root}{CALLBACK}/{reference}"));
    body["vcnTunnelInfo"] = tunnel_json(edge.n9);
    body["n1SmInfoFromUe"] = json!({ "contentId": "n1SmInfoFromUe" });
    if body.get("hplmnSnssai").is_none_or(Value::is_null) {
        body["hplmnSnssai"] = snssai_json(&slice);
    }
    let answer = smf
        .client
        .send_multipart::<_, Value>(
            Method::POST,
            &pdu_sessions(&h_smf),
            &body,
            &[Part::new("n1SmInfoFromUe", NAS, n1.body.clone())],
        )
        .await;
    let answer = match answer {
        Ok(a) => a,
        // The H-SMF's reject goes to the UE.
        Err(ClientError::ProblemWithParts { problem, parts }) => {
            drop_edge().await;
            let sbi_cause = problem
                .problem
                .cause
                .clone()
                .unwrap_or_else(|| "NETWORK_FAILURE".into());
            tracing::warn!(%supi, psi, %sbi_cause, "the H-SMF rejected the session");
            return Ok(match parts.into_iter().next() {
                Some(reject) => create_error_with(&sbi_cause, reject.body),
                None => create_error(psi, pti, cause::NETWORK_FAILURE, "NETWORK_FAILURE"),
            });
        }
        Err(e) => {
            drop_edge().await;
            tracing::warn!(%supi, psi, error = %e, "the H-SMF did not create the session");
            return Ok(create_error(psi, pti, cause::NETWORK_FAILURE, "NETWORK_FAILURE"));
        }
    };
    let location = answer
        .headers
        .get(header::LOCATION)
        .and_then(|l| l.to_str().ok())
        .map(str::to_string);
    let created = answer.body;
    let found = (|| {
        let created = created.as_ref()?;
        let h_upf = tunnel_from(&created.json["hcnTunnelInfo"])?;
        let id = created.json["n1SmInfoToUe"]["contentId"].as_str()?;
        let accept = created.parts.iter().find(|p| p.content_id == id)?.body.clone();
        Some((location.clone()?, h_upf, accept))
    })();
    let Some((h_smf_uri, h_upf, accept)) = found else {
        tracing::warn!(%supi, psi, "the H-SMF's answer lacks its tunnel, the accept or its location");
        if let Some(l) = &location {
            let _ = smf.client.post::<_, Value>(&format!("{l}/release"), &json!({})).await;
        }
        drop_edge().await;
        return Ok(create_error(psi, pti, cause::NETWORK_FAILURE, "NETWORK_FAILURE"));
    };
    if let Err(e) = session::forward_uplink(smf.n4(upf), edge.upf_seid, h_upf).await {
        tracing::warn!(%supi, error = %e, "the V-UPF's uplink to the H-UPF failed");
        let _ = smf
            .client
            .post::<_, Value>(&format!("{h_smf_uri}/release"), &json!({}))
            .await;
        drop_edge().await;
        return Ok(create_error(psi, pti, cause::NETWORK_FAILURE, "NETWORK_FAILURE"));
    }
    let created = created.map(|c| c.json).unwrap_or_default();
    let (policy, flows) = qos_from(&created);
    let context = SmContext {
        supi: supi.clone(),
        pdu_session_id: psi,
        dnn: data.dnn.as_ref().map(ToString::to_string).unwrap_or_default(),
        s_nssai: slice,
        pdu_session_type: session_type(created["pduSessionType"].as_str()),
        ue_ipv4: created["ueIpv4Address"].as_str().and_then(|a| a.parse().ok()),
        ue_ipv6: created["ueIpv6Prefix"]
            .as_str()
            .and_then(|p| p.split('/').next()?.parse().ok()),
        // The H-SMF's addresses: not this SMF's to give back.
        address_released: true,
        amf_instance_id: data.serving_nf_id.to_string(),
        amf_set,
        status_uri: data.sm_context_status_uri.to_string(),
        local_seid: edge.local_seid,
        upf: edge.upf,
        upf_seid: edge.upf_seid,
        upf_n3: edge.n3,
        tac,
        policy,
        policy_at_ue: policy,
        up_security: up_security(&created["upSecurity"]).unwrap_or(crate::security::UpSecurity {
            integrity: crate::security::Protection::NotNeeded,
            confidentiality: crate::security::Protection::NotNeeded,
            full_rate_ul: false,
        }),
        ssc_mode: created["sscMode"]
            .as_str()
            .and_then(|m| m.strip_prefix("SSC_MODE_")?.parse().ok())
            .unwrap_or(gsm::SSC_MODE_1),
        gpsi: data.gpsi.as_ref().map(|g| g.to_string()),
        access: crate::events::Access {
            an_type: serde_json::to_value(data.an_type).ok(),
            rat_type: data.rat_type.as_ref().and_then(|r| serde_json::to_value(r).ok()),
            plmn: serde_json::to_value(&data.serving_network).ok(),
        },
        charging_urrs: true,
        callback_root: root.clone(),
        route_outcomes: Default::default(),
        visited: Some(Visited {
            h_smf_uri,
            h_upf,
            n9: edge.n9,
            flows,
            ue_location: serde_json::to_value(&data.ue_location).ok().filter(|l| !l.is_null()),
        }),
        ..Default::default()
    };
    smf.contexts
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(reference.clone(), context.clone());
    smf.keep(&reference);
    smf.events.established(&(&context).into());
    smf.events.happened(
        &crate::events::Session::from(&context)
            .with_sm_nas_from_ue(crate::gsm::ue_message_name(&request), requested_at),
        &[crate::events::Happened::Signalling],
    );
    tracing::info!(%supi, psi, v_upf = %edge.n3, h_upf = %h_upf, "visited PDU session created");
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
    let body = json!({ "pduSessionId": psi, "sNssai": snssai_json(&slice), "upCnxState": "ACTIVATING" });
    Ok((
        StatusCode::CREATED,
        [(header::LOCATION, format!("{root}{BASE_PATH}/sm-contexts/{reference}"))],
        Multipart::new(body, vec![]),
    )
        .into_response())
}

fn session_type(name: Option<&str>) -> u8 {
    match name {
        Some("IPV6") => gsm::PDU_SESSION_TYPE_IPV6,
        Some("IPV4V6") => gsm::PDU_SESSION_TYPE_IPV4V6,
        Some("UNSTRUCTURED") => gsm::PDU_SESSION_TYPE_UNSTRUCTURED,
        Some("ETHERNET") => gsm::PDU_SESSION_TYPE_ETHERNET,
        _ => gsm::PDU_SESSION_TYPE_IPV4,
    }
}

fn up_security(v: &Value) -> Option<crate::security::UpSecurity> {
    Some(crate::security::UpSecurity {
        integrity: crate::security::Protection::from_sbi(&v["upIntegr"])?,
        confidentiality: crate::security::Protection::from_sbi(&v["upConfid"])?,
        full_rate_ul: true,
    })
}

/// The Session-AMBR, in kbit/s.
fn ambr_kbps(v: &Value) -> Option<(u32, u32)> {
    let kbps = |r: &Value| {
        let bps = corus_sbi::bitrate::parse(r.as_str()?)?;
        Some(u32::try_from(bps / 1000).unwrap_or(u32::MAX))
    };
    Some((kbps(&v["uplink"])?, kbps(&v["downlink"])?))
}

/// A `QosFlowProfile` as the QoS of a flow.
fn qos_data(profile: &Value) -> Option<QosData> {
    let five_qi = u8::try_from(profile["5qi"].as_u64()?).ok()?;
    let g = &profile["gbrQosFlowInfo"];
    let rate = |k: &str| corus_sbi::bitrate::parse(g[k].as_str()?);
    let (mbr, gbr) = match (rate("maxFbrUl"), rate("maxFbrDl"), rate("guaFbrUl"), rate("guaFbrDl")) {
        (Some(mu), Some(md), Some(gu), Some(gd)) => (Some((mu, md)), Some((gu, gd))),
        _ => (None, None),
    };
    Some(QosData {
        five_qi,
        arp: Arp::from_json(&profile["arp"], Arp::default()),
        mbr,
        gbr,
        qnc: g["notifControl"] == "REQUESTED",
    })
}

/// The session's QoS as the H-SMF gave it in `PduSessionCreatedData`: the
/// Session-AMBR and the default flow's QoS, and the other flows.
fn qos_from(created: &Value) -> (SessionPolicy, Vec<Flow>) {
    let mut policy = SessionPolicy {
        five_qi: gsm::DEFAULT_5QI,
        ..Default::default()
    };
    if let Some((ul, dl)) = ambr_kbps(&created["sessionAmbr"]) {
        (policy.ambr_uplink_kbps, policy.ambr_downlink_kbps) = (ul, dl);
    }
    let mut flows = Vec::new();
    for item in created["qosFlowsSetupList"].as_array().into_iter().flatten() {
        let (Some(qfi), Some(qos)) = (
            item["qfi"].as_u64().and_then(|q| u8::try_from(q).ok()),
            qos_data(&item["qosFlowProfile"]),
        ) else {
            continue;
        };
        if qfi == gsm::DEFAULT_QFI {
            (policy.five_qi, policy.arp) = (qos.five_qi, qos.arp);
        } else {
            flows.push(Flow { qfi, qos });
        }
    }
    (policy, flows)
}

fn visited_context(smf: &Smf, reference: &str) -> Result<SmContext, SbiError> {
    smf.context(reference)
        .ok()
        .filter(|c| c.visited.is_some())
        .ok_or_else(|| {
            SbiError::new(
                Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
                format!("no visited PDU session {reference}"),
            )
        })
}

/// A 5GSM message from the UE for a visited session. An answer to a
/// command the H-SMF waits on goes to it; one to the V-SMF's own release
/// is handled here; anything else is relayed to the H-SMF (`/modify`,
/// UE_REQ_PDU_SES_MOD or UE_REQ_PDU_SES_REL), and its answer goes back to
/// the UE. An H-SMF that cannot be reached leaves it to the V-SMF.
pub(crate) async fn from_ue(
    smf: &Arc<Smf>,
    reference: String,
    context: &SmContext,
    n1: Vec<u8>,
    message: GsmMessage,
) -> UeAnswer {
    let answers = matches!(
        message.body,
        GsmBody::ModificationComplete
            | GsmBody::ModificationCommandReject { .. }
            | GsmBody::ReleaseComplete
            | GsmBody::Status { .. }
    );
    if answers {
        let waiting = smf
            .vsmf_waiting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&reference);
        if let Some(waiting) = waiting {
            let _ = waiting.send(n1);
            return UeAnswer::None;
        }
    }
    if context.pending.is_some() {
        return ue_message(smf, reference, context, message).await;
    }
    let Some(v) = &context.visited else {
        return UeAnswer::None;
    };
    let release = matches!(message.body, GsmBody::ReleaseRequest | GsmBody::ReleaseComplete);
    let body = json!({
        "requestIndication": if release { "UE_REQ_PDU_SES_REL" } else { "UE_REQ_PDU_SES_MOD" },
        "n1SmInfoFromUe": { "contentId": "n1SmInfoFromUe" },
    });
    let answer = smf.to_h_smf(v, body, &[Part::new("n1SmInfoFromUe", NAS, n1)]).await;
    let complete = matches!(message.body, GsmBody::ReleaseComplete);
    let answer = match answer {
        Ok(answer) => answer,
        Err(e) => {
            tracing::warn!(supi = %context.supi, error = %e, "the H-SMF did not take the UE's 5GSM message; answered here");
            return ue_message(smf, reference, context, message).await;
        }
    };
    // The UE completed the release it asked for: both SMFs are done.
    if complete {
        smf.remove(&reference, true).await;
        return UeAnswer::None;
    }
    let to_ue = answer.body.and_then(|b| {
        let id = b.json["n1SmInfoToUe"]["contentId"].as_str()?.to_string();
        b.parts.into_iter().find(|p| p.content_id == id).map(|p| p.body)
    });
    match to_ue {
        None => UeAnswer::None,
        Some(n1) => match GsmMessage::decode(&n1).map(|m| m.body) {
            Ok(GsmBody::ReleaseCommand { .. }) => UeAnswer::Release(n1),
            _ => UeAnswer::N1(n1),
        },
    }
}

/// The H-SMF's status notification (`StatusNotification`, posted to
/// `vsmfPduSessionUri`): RELEASED releases the visited session here, and
/// the AMF is told.
async fn status(
    State(smf): State<Arc<Smf>>,
    Path(reference): Path<String>,
    corus_sbi::Json(notification): corus_sbi::Json<Value>,
) -> Result<StatusCode, SbiError> {
    let context = visited_context(&smf, &reference)?;
    if notification["statusInfo"]["resourceStatus"] == "RELEASED" {
        tracing::info!(supi = %context.supi, psi = context.pdu_session_id, "the H-SMF released the session");
        smf.remove(&reference, true).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `POST {vsmfPduSessionUri}/modify` (`VsmfUpdateData`): the H-SMF
/// modifies or releases the session. The command goes to the UE through
/// the AMF, with N2 SM information built from the flows; the answer
/// (`VsmfUpdatedData`) carries the UE's, or is 204 when the UE did not
/// answer.
async fn modify(
    State(smf): State<Arc<Smf>>,
    Path(reference): Path<String>,
    Multipart { json: data, parts }: Multipart<Value>,
) -> Result<Response, SbiError> {
    let context = visited_context(&smf, &reference)?;
    let command = data["n1SmInfoToUe"]["contentId"]
        .as_str()
        .and_then(|id| parts.iter().find(|p| p.content_id == id))
        .map(|p| p.body.clone());
    let release = data["requestIndication"] == "NW_REQ_PDU_SES_REL";
    if release {
        let Some(command) = command else {
            return Err(SbiError::new(Cause::MandatoryIeMissing, "no n1SmInfoToUe")
                .with_invalid_param("/n1SmInfoToUe", "missing"));
        };
        let n2 = context
            .gnb_n3
            .map(|_| (info_type::PDU_RES_REL_CMD, n2::release_command_transfer()));
        let skip_ind = n2.is_none();
        let answer = smf
            .relay_to_ue(&reference, &context, command, n2, skip_ind, smf.config.t3592)
            .await;
        smf.remove(&reference, true).await;
        return Ok(answer_to_h_smf(answer));
    }
    // What the access network is to change: the H-SMF's QoS for it.
    let ambr = ambr_kbps(&data["sessionAmbr"]);
    let mut changed = Vec::new();
    let mut default = None;
    for item in data["qosFlowsAddModRequestList"].as_array().into_iter().flatten() {
        let Some(qfi) = item["qfi"].as_u64().and_then(|q| u8::try_from(q).ok()) else {
            continue;
        };
        let Some(qos) = qos_data(&item["qosFlowProfile"]) else {
            continue;
        };
        if qfi == gsm::DEFAULT_QFI {
            default = Some((qos.five_qi, qos.arp));
        } else {
            changed.push(Flow { qfi, qos });
        }
    }
    let removed: Vec<u8> = data["qosFlowsRelRequestList"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| u8::try_from(f["qfi"].as_u64()?).ok())
        .collect();
    smf.with_context(&reference, |c| {
        if let Some((ul, dl)) = ambr {
            (c.policy.ambr_uplink_kbps, c.policy.ambr_downlink_kbps) = (ul, dl);
        }
        if let Some((five_qi, arp)) = default {
            (c.policy.five_qi, c.policy.arp) = (five_qi, arp);
        }
        c.policy_at_ue = c.policy;
        if let Some(v) = &mut c.visited {
            v.flows
                .retain(|f| !removed.contains(&f.qfi) && !changed.iter().any(|n| n.qfi == f.qfi));
            v.flows.extend(changed.iter().cloned());
            v.flows.sort_by_key(|f| f.qfi);
        }
    });
    smf.keep(&reference);
    let context = visited_context(&smf, &reference)?;
    let p = context.policy;
    let any = ambr.is_some() || default.is_some() || !changed.is_empty() || !removed.is_empty();
    let n2 = (any && context.gnb_n3.is_some()).then(|| {
        (
            info_type::PDU_RES_MOD_REQ,
            n2::modify_request_transfer(
                u64::from(p.ambr_uplink_kbps) * 1000,
                u64::from(p.ambr_downlink_kbps) * 1000,
                p.five_qi,
                p.arp,
                &changed,
                &removed,
            ),
        )
    });
    let Some(command) = command else {
        if n2.is_some()
            && let Err(e) = smf.n1n2_transfer(&context, None, n2).await
        {
            tracing::warn!(supi = %context.supi, error = %e, "N1N2 message transfer failed");
        }
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    // Only a MODIFICATION COMMAND is answered by the UE; a reject is not.
    if !matches!(
        GsmMessage::decode(&command).map(|m| m.body),
        Ok(GsmBody::ModificationCommand)
    ) {
        if let Err(e) = smf.n1n2_transfer(&context, Some(command), n2).await {
            tracing::warn!(supi = %context.supi, error = %e, "N1N2 message transfer failed");
        }
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let answer = smf
        .relay_to_ue(&reference, &context, command, n2, false, smf.config.t3591)
        .await;
    Ok(answer_to_h_smf(answer))
}

/// `VsmfUpdatedData` with the UE's answer, or 204 without one.
fn answer_to_h_smf(answer: Option<Vec<u8>>) -> Response {
    match answer {
        Some(n1) => (
            StatusCode::OK,
            Multipart::new(
                json!({ "n1SmInfoFromUe": { "contentId": "n1SmInfoFromUe" } }),
                vec![Part::new("n1SmInfoFromUe", NAS, n1)],
            ),
        )
            .into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

impl Smf {
    /// `HsmfUpdateData` to the H-SMF's `/modify`, with where the UE was
    /// last reported (`ueLocation`).
    async fn to_h_smf(
        &self,
        v: &Visited,
        mut body: Value,
        parts: &[Part],
    ) -> Result<corus_sbi::client::SbiResponse<Multipart<Value>>, ClientError> {
        if let Some(location) = &v.ue_location {
            body["ueLocation"] = location.clone();
        }
        self.client
            .send_multipart::<_, Value>(Method::POST, &format!("{}/modify", v.h_smf_uri), &body, parts)
            .await
    }

    /// Move a visited session to a new V-UPF (ADR 0019), whose downlink to
    /// the gNB at `gnb` is already set and whose uplink goes to the H-UPF:
    /// the H-SMF moves the H-UPF's downlink to its N9 tunnel (`PDU_SES_MOB`
    /// with `vcnTunnelInfo`), and it is the session's V-UPF. The old one
    /// stays for the caller to delete a little later, as the source may
    /// still be sending through it. If the H-SMF does not take it, the new
    /// V-UPF goes and the old one stays.
    pub(crate) async fn change_v_upf(
        &self,
        reference: &str,
        context: &SmContext,
        gnb: session::Tunnel,
        edge: session::Edge,
    ) -> Result<(), SbiError> {
        let (supi, psi) = (&context.supi, context.pdu_session_id);
        let Some(v) = &context.visited else {
            return Err(SbiError::new(Cause::SystemFailure, "not a visited session"));
        };
        let body = json!({
            "requestIndication": "PDU_SES_MOB",
            "vcnTunnelInfo": tunnel_json(edge.n9),
        });
        if let Err(e) = self.to_h_smf(v, body, &[]).await {
            tracing::warn!(%supi, psi, error = %e, "the H-SMF did not take the new V-UPF; the V-UPF stays");
            self.delete_edge(&edge).await;
            self.with_context(reference, |c| c.handover_access = None);
            return Err(SbiError::new(
                Cause::SystemFailure,
                "the H-SMF did not take the new V-UPF",
            ));
        }
        self.with_context(reference, |c| {
            c.upf = edge.upf;
            c.upf_seid = edge.upf_seid;
            c.local_seid = edge.local_seid;
            c.upf_n3 = edge.n3;
            c.gnb_n3 = Some(gnb);
            c.handover_target = None;
            c.handover_access = None;
            if let Some(v) = &mut c.visited {
                v.n9 = edge.n9;
            }
        });
        tracing::info!(%supi, psi, v_upf = edge.upf, n3 = %edge.n3, n9 = %edge.n9, "the session moved to another V-UPF");
        if let Ok(after) = self.context(reference) {
            self.events
                .happened(&(&after).into(), &[crate::events::Happened::UpfInfo]);
        }
        Ok(())
    }

    /// QoS flows of a visited session the access network did not set up,
    /// or released: no longer set up here, and the H-SMF is told
    /// (`qosFlowsRelNotifyList`), which removes them and tells the UE.
    pub(crate) async fn flows_failed_at_h_smf(&self, reference: &str, context: &SmContext, qfis: &[u8]) {
        let Some(v) = &context.visited else { return };
        tracing::warn!(supi = %context.supi, psi = context.pdu_session_id, ?qfis, "QoS flows failed at the access network; the H-SMF is told");
        self.with_context(reference, |c| {
            if let Some(v) = &mut c.visited {
                v.flows.retain(|f| !qfis.contains(&f.qfi));
            }
        });
        let body = json!({
            "requestIndication": "NW_REQ_PDU_SES_MOD",
            "qosFlowsRelNotifyList": qfis.iter().map(|q| json!({ "qfi": q })).collect::<Vec<_>>(),
        });
        if let Err(e) = self.to_h_smf(v, body, &[]).await {
            tracing::warn!(supi = %context.supi, error = %e, "the H-SMF was not told of the failed QoS flows");
        }
    }

    /// Release a visited session at its H-SMF (`/release`), if it is one.
    pub(crate) async fn release_at_h_smf(&self, context: &SmContext) {
        let Some(v) = &context.visited else { return };
        if let Err(e) = self
            .client
            .post::<_, Value>(&format!("{}/release", v.h_smf_uri), &json!({}))
            .await
        {
            tracing::warn!(supi = %context.supi, error = %e, "release at the H-SMF failed");
        }
    }

    /// Send the H-SMF's command to the UE through the AMF, and wait for its
    /// answer, sending the command again each time `timer` (seconds)
    /// expires (TS 24.501 §6.3.2.5, §6.3.3.5): the UE's answer, or none.
    async fn relay_to_ue(
        self: &Arc<Self>,
        reference: &str,
        context: &SmContext,
        command: Vec<u8>,
        n2: Option<(&str, Vec<u8>)>,
        skip_ind: bool,
        timer: u32,
    ) -> Option<Vec<u8>> {
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        self.vsmf_waiting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(reference.to_string(), tx);
        let forget = || {
            self.vsmf_waiting
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(reference);
        };
        let to = context.into();
        match self.n1n2_transfer_with(&to, Some(command.clone()), n2, skip_ind).await {
            Ok(cause) if cause != "N1_MSG_NOT_TRANSFERRED" => {}
            Ok(_) => {
                tracing::info!(supi = %context.supi, "UE in CM-IDLE; the command not sent");
                forget();
                return None;
            }
            Err(e) => {
                tracing::warn!(supi = %context.supi, error = %e, "N1N2 message transfer failed");
                forget();
                return None;
            }
        }
        let timer = Duration::from_secs(u64::from(timer.max(1)));
        for sent in 1..=MAX_RETRANSMISSIONS + 1 {
            match tokio::time::timeout(timer, &mut rx).await {
                Ok(Ok(answer)) => return Some(answer),
                Ok(Err(_)) => return None,
                Err(_) if sent > MAX_RETRANSMISSIONS => break,
                Err(_) => {
                    tracing::info!(supi = %context.supi, sent, "no answer from the UE; the command is sent again");
                    if let Err(e) = self.n1n2_transfer_with(&to, Some(command.clone()), None, true).await {
                        tracing::warn!(supi = %context.supi, error = %e, "N1N2 transfer failed");
                    }
                }
            }
        }
        forget();
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h_smf_qos_read() {
        let created = json!({
            "sessionAmbr": { "uplink": "100 Mbps", "downlink": "200 Mbps" },
            "qosFlowsSetupList": [
                { "qfi": 1, "qosFlowProfile": { "5qi": 8, "arp": { "priorityLevel": 3 } } },
                { "qfi": 2, "qosFlowProfile": { "5qi": 1, "arp": { "priorityLevel": 2 },
                  "gbrQosFlowInfo": { "maxFbrUl": "128 Kbps", "maxFbrDl": "128 Kbps",
                    "guaFbrUl": "64 Kbps", "guaFbrDl": "64 Kbps", "notifControl": "REQUESTED" } } },
            ],
        });
        let (policy, flows) = qos_from(&created);
        assert_eq!((policy.ambr_uplink_kbps, policy.ambr_downlink_kbps), (100_000, 200_000));
        assert_eq!((policy.five_qi, policy.arp.priority), (8, 3));
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].qfi, 2);
        assert_eq!(flows[0].qos.gbr, Some((64_000, 64_000)));
        assert!(flows[0].qos.qnc);
    }

    #[test]
    fn pdu_sessions_from_h_smf_uri() {
        assert_eq!(
            pdu_sessions("http://h/nsmf-pdusession/v1"),
            "http://h/nsmf-pdusession/v1/pdu-sessions"
        );
        assert_eq!(pdu_sessions("http://h/"), "http://h/nsmf-pdusession/v1/pdu-sessions");
    }
}
