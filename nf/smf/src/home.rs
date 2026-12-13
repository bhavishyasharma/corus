//! The H-SMF of home-routed sessions (ADR 0019): `Nsmf_PDUSession`'s
//! `pdu-sessions` resource (TS 29.502 §5.2.2.7 to §5.2.2.9, §6.1.3.5),
//! for V-SMFs.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine;
use corus_sbi::multipart::{Multipart, NAS, Part};
use corus_sbi::{Cause, SbiError};
use corus_sbi_models::{PduSessionCreateData, SmContextCreateData};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::Smf;
use crate::gsm;
use crate::pdu_session::{BASE_PATH, Rejected, admit, api_root, establish};
use crate::session::{HomeRouted, SmContext, Tunnel};

pub fn router(smf: Arc<Smf>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/pdu-sessions"), post(create))
        .route(
            &format!("{BASE_PATH}/pdu-sessions/{{pduSessionRef}}/release"),
            post(release),
        )
        .route(
            &format!("{BASE_PATH}/pdu-sessions/{{pduSessionRef}}/modify"),
            post(not_yet),
        )
        .route(
            &format!("{BASE_PATH}/pdu-sessions/{{pduSessionRef}}/retrieve"),
            post(not_yet),
        )
        .route(
            &format!("{BASE_PATH}/pdu-sessions/{{pduSessionRef}}/transfer-mo-data"),
            post(not_yet),
        )
        .with_state(smf)
}

/// `POST /pdu-sessions` (TS 29.502 §5.2.2.7): a V-SMF creates a
/// home-routed session, with the UE's PDU SESSION ESTABLISHMENT REQUEST.
/// It is checked and set up as one from the AMF is; the answer carries the
/// accept and what the V-SMF needs for the access network.
async fn create(
    State(smf): State<Arc<Smf>>,
    headers: HeaderMap,
    uri: Uri,
    Multipart { json: data, parts }: Multipart<PduSessionCreateData>,
) -> Result<Response, SbiError> {
    let home = HomeRouted {
        vsmf_uri: data
            .vsmf_pdu_session_uri
            .as_ref()
            .map(ToString::to_string)
            .ok_or_else(|| missing("vsmfPduSessionUri"))?,
        vsmf_id: data.vsmf_id.as_ref().map(ToString::to_string),
        v_upf: data
            .vcn_tunnel_info
            .as_ref()
            .and_then(|t| serde_json::to_value(t).ok())
            .and_then(|t| tunnel_from(&t))
            .ok_or_else(|| missing("vcnTunnelInfo"))?,
    };
    let data = sm_context_data(&data)?;
    let root = api_root(&headers, &uri);
    let e = match admit(&smf, root.clone(), data, &parts, Some(home)).await? {
        Ok(e) => e,
        Err(Rejected(psi, pti, gsm_cause, sbi_cause)) => return Ok(create_error(psi, pti, gsm_cause, sbi_cause)),
    };
    let (psi, pti, reference) = (e.psi, e.pti, e.reference.clone());
    // Secondary authentication goes through the V-SMF's `/modify`, which
    // step 2 brings.
    if smf.dnn(&e.dnn, &e.s_nssai).is_some_and(|d| d.config.dn_aaa.is_some()) {
        tracing::warn!(supi = %e.supi, "secondary authentication in a home-routed session is not supported yet");
        return Ok(create_error(
            psi,
            pti,
            gsm::cause::REQUEST_REJECTED_UNSPECIFIED,
            "REQUEST_REJECTED",
        ));
    }
    let accept = match establish(&smf, e).await {
        Ok(Some(accept)) => accept,
        Ok(None) => unreachable!("a home-routed session's accept is returned"),
        Err((gsm_cause, sbi_cause)) => return Ok(create_error(psi, pti, gsm_cause, sbi_cause)),
    };
    let context = smf.context(&reference)?;
    tracing::info!(supi = %context.supi, psi, vsmf = ?context.home.as_ref().map(|h| &h.vsmf_uri), "home-routed PDU session created");
    let location = format!("{root}{BASE_PATH}/pdu-sessions/{reference}");
    let body = created_data(&smf, &context);
    let (content_type, body) = corus_sbi::multipart::encode(
        &serde_json::to_vec(&body).expect("json"),
        &[Part::new("n1SmInfoToUe", NAS, accept)],
    );
    Ok((
        StatusCode::CREATED,
        [(header::LOCATION, location), (header::CONTENT_TYPE, content_type)],
        body,
    )
        .into_response())
}

/// `POST /pdu-sessions/{ref}/release` (TS 29.502 §5.2.2.9): the V-SMF
/// releases the session. Its last usage goes to the CHF and the PCF, as at
/// any release.
async fn release(State(smf): State<Arc<Smf>>, Path(reference): Path<String>) -> Result<StatusCode, SbiError> {
    let context = home_context(&smf, &reference)?;
    tracing::info!(supi = %context.supi, psi = context.pdu_session_id, "home-routed PDU session released by the V-SMF");
    smf.remove(&reference, false).await;
    Ok(StatusCode::NO_CONTENT)
}

/// What ADR 0019's later steps bring: modification (step 2), retrieval
/// (F11) and mobile-originated data.
async fn not_yet(State(smf): State<Arc<Smf>>, Path(reference): Path<String>) -> Result<StatusCode, SbiError> {
    home_context(&smf, &reference)?;
    Err(SbiError::new(
        Cause::Other(StatusCode::NOT_IMPLEMENTED, "NOT_IMPLEMENTED".into()),
        "not supported for home-routed sessions yet",
    ))
}

/// A home-routed session's SM context; any other is not a `pdu-sessions`
/// resource.
fn home_context(smf: &Smf, reference: &str) -> Result<SmContext, SbiError> {
    smf.context(reference).ok().filter(|c| c.home.is_some()).ok_or_else(|| {
        SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
            format!("no PDU session {reference}"),
        )
    })
}

fn missing(ie: &str) -> SbiError {
    SbiError::new(Cause::MandatoryIeMissing, format!("no {ie}")).with_invalid_param(format!("/{ie}"), "missing")
}

/// The V-SMF's `PduSessionCreateData` as the `SmContextCreateData` the
/// establishment works from: most IEs are the same. The UE's N1 SM message
/// is `n1SmInfoFromUe`; the slice is the home network's (`hplmnSnssai`);
/// the V-SMF stands where the AMF would, its URI the status URI.
fn sm_context_data(data: &PduSessionCreateData) -> Result<SmContextCreateData, SbiError> {
    let mut v = serde_json::to_value(data).map_err(|e| SbiError::new(Cause::InvalidMsgFormat, e.to_string()))?;
    let n1 = v
        .get("n1SmInfoFromUe")
        .cloned()
        .ok_or_else(|| missing("n1SmInfoFromUe"))?;
    v["n1SmMsg"] = n1;
    if let Some(slice) = v.get("hplmnSnssai").cloned() {
        v["sNssai"] = slice;
    }
    v["servingNfId"] = v
        .get("vsmfId")
        .cloned()
        .unwrap_or_else(|| json!(uuid::Uuid::nil().to_string()));
    v["smContextStatusUri"] = v["vsmfPduSessionUri"].clone();
    serde_json::from_value(v).map_err(|e| SbiError::new(Cause::InvalidMsgFormat, e.to_string()))
}

/// `PduSessionCreatedData` (TS 29.502 §6.1.6.2.10) for a session just set
/// up.
fn created_data(smf: &Smf, c: &SmContext) -> Value {
    let p = c.policy;
    let mut body = json!({
        "pduSessionType": crate::policy::pdu_session_type_name(c.pdu_session_type),
        "sscMode": gsm::ssc_mode_name(c.ssc_mode),
        "hcnTunnelInfo": tunnel_json(c.upf_n3),
        "sessionAmbr": {
            "uplink": corus_sbi::bitrate::format(u64::from(p.ambr_uplink_kbps) * 1000),
            "downlink": corus_sbi::bitrate::format(u64::from(p.ambr_downlink_kbps) * 1000),
        },
        "qosFlowsSetupList": qos_flows(c),
        "hSmfInstanceId": smf.nf_instance_id.to_string(),
        "n1SmInfoToUe": { "contentId": "n1SmInfoToUe" },
        "upSecurity": {
            "upIntegr": c.up_security.integrity.sbi(),
            "upConfid": c.up_security.confidentiality.sbi(),
        },
    });
    if let Some(a) = c.ue_ipv4 {
        body["ueIpv4Address"] = json!(a.to_string());
    }
    if let Some(p) = c
        .ue_ipv6
        .filter(|_| c.pdu_session_type != gsm::PDU_SESSION_TYPE_UNSTRUCTURED)
    {
        body["ueIpv6Prefix"] = json!(format!("{p}/64"));
    }
    body
}

/// The session's QoS flows (`QosFlowSetupItem`, TS 29.502 §6.1.6.2.12):
/// the default flow, then the PCC rules' flows, each with its QoS rules
/// and flow description as the UE has them, and its `QosFlowProfile` for
/// the access network.
pub(crate) fn qos_flows(c: &SmContext) -> Vec<Value> {
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let rules = c.qos.rules();
    let rules_of = |qfi: u8| {
        let of: Vec<_> = rules.iter().filter(|r| r.qfi == qfi).cloned().collect();
        crate::qos::qos_rules(&of, &[], &[])
    };
    let p = c.policy;
    let mut default_rules = gsm::default_qos_rules();
    default_rules.extend(rules_of(gsm::DEFAULT_QFI));
    let mut flows = vec![json!({
        "qfi": gsm::DEFAULT_QFI,
        "qosRules": b64(&default_rules),
        "qosFlowDescription": b64(&gsm::default_qos_flow_descriptions(p.five_qi)),
        "qosFlowProfile": { "5qi": p.five_qi, "arp": p.arp.to_json() },
        "defaultQosRuleInd": true,
    })];
    for f in c.qos.flows().into_iter().filter(|f| f.qfi != gsm::DEFAULT_QFI) {
        let mut profile = json!({ "5qi": f.qos.five_qi, "arp": f.qos.arp.to_json() });
        if let (Some(g), Some(m)) = (f.qos.gbr, f.qos.mbr) {
            let rate = corus_sbi::bitrate::format;
            profile["gbrQosFlowInfo"] = json!({
                "maxFbrUl": rate(m.0), "maxFbrDl": rate(m.1),
                "guaFbrUl": rate(g.0), "guaFbrDl": rate(g.1),
            });
            if f.qos.qnc {
                profile["gbrQosFlowInfo"]["notifControl"] = json!("REQUESTED");
            }
        }
        flows.push(json!({
            "qfi": f.qfi,
            "qosRules": b64(&rules_of(f.qfi)),
            "qosFlowDescription": b64(&crate::qos::flow_descriptions(std::slice::from_ref(&f), &[], &[])),
            "qosFlowProfile": profile,
        }));
    }
    flows
}

/// A `TunnelInfo` (TS 29.502 §6.1.6.2.3): a GTP-U F-TEID.
pub(crate) fn tunnel_json(t: Tunnel) -> Value {
    let mut v = json!({ "gtpTeid": format!("{:08X}", t.teid) });
    if let Some(a) = t.ipv4 {
        v["ipv4Addr"] = json!(a.to_string());
    }
    if let Some(a) = t.ipv6 {
        v["ipv6Addr"] = json!(a.to_string());
    }
    v
}

pub(crate) fn tunnel_from(v: &Value) -> Option<Tunnel> {
    let teid = u32::from_str_radix(v["gtpTeid"].as_str()?, 16).ok()?;
    let ipv4 = v["ipv4Addr"].as_str().and_then(|a| a.parse::<Ipv4Addr>().ok());
    let ipv6 = v["ipv6Addr"].as_str().and_then(|a| a.parse::<Ipv6Addr>().ok());
    (ipv4.is_some() || ipv6.is_some()).then_some(Tunnel { teid, ipv4, ipv6 })
}

/// `PduSessionCreateError` (TS 29.502 §6.1.6.2.11) with the PDU SESSION
/// ESTABLISHMENT REJECT for the V-SMF to pass on.
fn create_error(psi: u8, pti: u8, gsm_cause: u8, sbi_cause: &str) -> Response {
    let reject = gsm::establishment_reject(psi, pti, gsm_cause);
    let body = json!({
        "error": { "status": 403, "cause": sbi_cause },
        "n1smCause": format!("{gsm_cause:02X}"),
        "n1SmInfoToUe": { "contentId": "n1SmInfoToUe" },
    });
    let (content_type, body) = corus_sbi::multipart::encode(
        &serde_json::to_vec(&body).expect("json"),
        &[Part::new("n1SmInfoToUe", NAS, reject)],
    );
    (StatusCode::FORBIDDEN, [(header::CONTENT_TYPE, content_type)], body).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnels_both_ways() {
        let t = Tunnel::v4(Ipv4Addr::new(10, 0, 0, 7), 0x1234_abcd);
        let v = tunnel_json(t);
        assert_eq!(v, json!({ "gtpTeid": "1234ABCD", "ipv4Addr": "10.0.0.7" }));
        assert_eq!(tunnel_from(&v), Some(t));
        assert_eq!(tunnel_from(&json!({ "gtpTeid": "00000001" })), None);
    }
}
