//! The H-SMF of home-routed sessions (ADR 0019): `Nsmf_PDUSession`'s
//! `pdu-sessions` resource (TS 29.502),
//! for V-SMFs.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine;
use corus_sbi::interconnect::PlmnDomain;
use corus_sbi::multipart::{Multipart, NAS, Part};
use corus_sbi::{Cause, SbiError};
use corus_sbi_models::{PduSessionCreateData, SmContextCreateData};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::Smf;
use crate::gsm;
use corus_nas::gsm::GsmMessage;

use crate::pdu_session::{BASE_PATH, Rejected, UeAnswer, admit, api_root, establish, ue_message};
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
            post(modify),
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

/// `POST /pdu-sessions` (TS 29.502): a V-SMF creates a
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
    // A V-SMF of another PLMN speaks for its own.
    let serving = &data.serving_network;
    let serving = serde_json::to_value(serving).ok().and_then(|n| PlmnDomain::of_json(&n));
    if !corus_sbi::interconnect::speaks_for(&headers, serving.as_ref()) {
        return Err(SbiError::without_cause(
            StatusCode::FORBIDDEN,
            "the request does not come from the serving network it names",
        ));
    }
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

/// `POST /pdu-sessions/{ref}/release` (TS 29.502): the V-SMF
/// releases the session. Its last usage goes to the CHF and the PCF, as at
/// any release.
async fn release(State(smf): State<Arc<Smf>>, Path(reference): Path<String>) -> Result<StatusCode, SbiError> {
    let context = home_context(&smf, &reference)?;
    tracing::info!(supi = %context.supi, psi = context.pdu_session_id, "home-routed PDU session released by the V-SMF");
    smf.remove(&reference, false).await;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /pdu-sessions/{ref}/modify` (TS 29.502): the V-SMF
/// updates the session (`HsmfUpdateData`). A new V-UPF tunnel moves the
/// anchor's downlink; a new access is noted; flows the access network
/// released go; the UE's 5GSM message is handled as one through the AMF
/// is, and the SMF's answer to it goes back (`HsmfUpdatedData`).
async fn modify(
    State(smf): State<Arc<Smf>>,
    Path(reference): Path<String>,
    Multipart { json: data, parts }: Multipart<Value>,
) -> Result<Response, SbiError> {
    let context = home_context(&smf, &reference)?;
    let (supi, psi) = (context.supi.clone(), context.pdu_session_id);
    // The V-UPF changed: an end marker down the old tunnel, then the new one.
    if let Some(v_upf) = data.get("vcnTunnelInfo").filter(|v| !v.is_null()) {
        let v_upf = tunnel_from(v_upf).ok_or_else(|| {
            SbiError::new(Cause::MandatoryIeIncorrect, "vcnTunnelInfo")
                .with_invalid_param("/vcnTunnelInfo", "not a GTP-U tunnel")
        })?;
        if context.home.as_ref().is_some_and(|h| h.v_upf != v_upf) {
            crate::session::switch_downlink(smf.n4(context.upf), context.upf_seid, v_upf, false)
                .await
                .map_err(|e| {
                    tracing::warn!(%supi, error = %e, "PFCP session modification failed");
                    SbiError::new(Cause::SystemFailure, "the UPF did not update the session")
                })?;
            smf.with_context(&reference, |c| {
                c.gnb_n3 = Some(v_upf);
                if let Some(h) = &mut c.home {
                    h.v_upf = v_upf;
                }
            });
            smf.keep(&reference);
            tracing::info!(%supi, psi, v_upf = %v_upf, "the downlink moved to another V-UPF");
        }
    }
    let value = |k: &str| data.get(k).filter(|v| !v.is_null()).cloned();
    smf.access_changed(
        &reference,
        crate::events::Access {
            an_type: value("anType"),
            rat_type: value("ratType"),
            plmn: value("servingNetwork"),
        },
    );
    // Where the UE is, as the V-SMF last heard.
    if let Some(tac) = data["ueLocation"]["nrLocation"]["tai"]["tac"].as_str() {
        smf.with_context(&reference, |c| c.tac = Some(tac.to_string()));
    }
    // QoS flows the access network released.
    let released: Vec<u8> = data["qosFlowsRelNotifyList"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| u8::try_from(f["qfi"].as_u64()?).ok())
        .collect();
    if !released.is_empty() {
        tokio::spawn(smf.clone().flows_failed(reference.clone(), released));
    }
    let n1 = data["n1SmInfoFromUe"]["contentId"]
        .as_str()
        .and_then(|id| parts.iter().find(|p| p.content_id == id));
    let Some(n1) = n1 else {
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    let message = GsmMessage::decode(&n1.body).map_err(|e| {
        SbiError::new(Cause::InvalidMsgFormat, format!("n1SmInfoFromUe: {e}"))
            .with_invalid_param("/n1SmInfoFromUe", "not 5GSM")
    })?;
    let answer = match ue_message(&smf, reference, &context, message).await {
        UeAnswer::None => return Ok(StatusCode::NO_CONTENT.into_response()),
        UeAnswer::N1(n1) | UeAnswer::Release(n1) => n1,
    };
    let body = json!({ "n1SmInfoToUe": { "contentId": "n1SmInfoToUe" } });
    Ok((
        StatusCode::OK,
        Multipart::new(body, vec![Part::new("n1SmInfoToUe", NAS, answer)]),
    )
        .into_response())
}

impl Smf {
    /// Network-requested modification or release of a home-routed session
    /// (TS 29.502): `VsmfUpdateData` with the command for the
    /// UE to the V-SMF's `/modify`. The V-SMF answers once the UE has; the
    /// UE's answer in it is handled as one through the AMF is. Whether
    /// the UE answered.
    /// Boxed: the UE's answer may lead to another command.
    pub(crate) fn to_vsmf<'a>(
        self: &'a Arc<Self>,
        reference: &'a str,
        mut body: Value,
        n1: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<bool>> + Send + 'a>> {
        Box::pin(async move {
            let c = self.context(reference).map_err(|e| anyhow::anyhow!("{e}"))?;
            let home = c
                .home
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("not a home-routed session"))?;
            body["n1SmInfoToUe"] = json!({ "contentId": "n1SmInfoToUe" });
            let answer = self
                .client
                .callback("Nsmf_PDUSession_Update", 1)
                .send_multipart::<_, Value>(
                    http::Method::POST,
                    &format!("{}/modify", home.vsmf_uri),
                    &body,
                    &[Part::new("n1SmInfoToUe", NAS, n1)],
                )
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let Some(Multipart { json: answer, parts }) = answer.body else {
                return Ok(false);
            };
            // Flows the access network could not set up go.
            let failed: Vec<u8> = answer["qosFlowsFailedtoAddModList"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|f| u8::try_from(f["qfi"].as_u64()?).ok())
                .collect();
            if !failed.is_empty() {
                tokio::spawn(self.clone().flows_failed(reference.to_string(), failed));
            }
            let Some(n1) = answer["n1SmInfoFromUe"]["contentId"]
                .as_str()
                .and_then(|id| parts.iter().find(|p| p.content_id == id))
            else {
                return Ok(false);
            };
            let message = GsmMessage::decode(&n1.body).map_err(|e| anyhow::anyhow!("n1SmInfoFromUe: {e}"))?;
            let c = self.context(reference).map_err(|e| anyhow::anyhow!("{e}"))?;
            ue_message(self, reference.to_string(), &c, message).await;
            Ok(true)
        })
    }

    /// An N1 message alone for the UE: through the V-SMF for a home-routed
    /// session, else the AMF.
    pub(crate) async fn n1_to_ue(self: &Arc<Self>, c: &SmContext, reference: &str, n1: Vec<u8>) -> anyhow::Result<()> {
        if c.home.is_some() {
            self.to_vsmf(reference, json!({ "requestIndication": "NW_REQ_PDU_SES_MOD" }), n1)
                .await
                .map(|_| ())
        } else {
            self.n1n2_transfer(c, Some(n1), None).await.map(|_| ())
        }
    }
}

/// `VsmfUpdateData` for a modification (TS 29.502): the
/// Session-AMBR if it changed, and the flows the access network is to add,
/// change or release, with what the UE is told of each.
pub(crate) fn modification_request(
    c: &SmContext,
    old: crate::subscription::SessionPolicy,
    diff: &crate::qos::Diff,
    replaced: &[u8],
    modified: &[u8],
) -> Value {
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let new = c.policy;
    let mut body = json!({ "requestIndication": "NW_REQ_PDU_SES_MOD" });
    if (old.ambr_uplink_kbps, old.ambr_downlink_kbps) != (new.ambr_uplink_kbps, new.ambr_downlink_kbps) {
        body["sessionAmbr"] = ambr(new);
    }
    let mut add = Vec::new();
    if (old.five_qi, old.arp) != (new.five_qi, new.arp) {
        add.push(json!({
            "qfi": gsm::DEFAULT_QFI,
            "qosFlowDescription": b64(&gsm::modified_qos_flow_descriptions(new.five_qi)),
            "qosFlowProfile": { "5qi": new.five_qi, "arp": new.arp.to_json() },
        }));
    }
    for f in &diff.flows {
        let rules: Vec<_> = diff.rules.iter().filter(|r| r.qfi == f.qfi).cloned().collect();
        let mut item = json!({
            "qfi": f.qfi,
            "qosFlowDescription": b64(&crate::qos::flow_descriptions(std::slice::from_ref(f), modified, &[])),
            "qosFlowProfile": profile(&f.qos),
        });
        if !rules.is_empty() {
            item["qosRules"] = json!(b64(&crate::qos::qos_rules(&rules, replaced, &[])));
        }
        add.push(item);
    }
    if !add.is_empty() {
        body["qosFlowsAddModRequestList"] = json!(add);
    }
    if !diff.removed_flows.is_empty() {
        body["qosFlowsRelRequestList"] = diff.removed_flows.iter().map(|q| json!({ "qfi": q })).collect();
    }
    body
}

fn ambr(p: crate::subscription::SessionPolicy) -> Value {
    json!({
        "uplink": corus_sbi::bitrate::format(u64::from(p.ambr_uplink_kbps) * 1000),
        "downlink": corus_sbi::bitrate::format(u64::from(p.ambr_downlink_kbps) * 1000),
    })
}

/// A `QosFlowProfile` (TS 29.502) for a PCC rule's flow.
fn profile(q: &crate::qos::QosData) -> Value {
    let mut profile = json!({ "5qi": q.five_qi, "arp": q.arp.to_json() });
    if let (Some(g), Some(m)) = (q.gbr, q.mbr) {
        let rate = corus_sbi::bitrate::format;
        profile["gbrQosFlowInfo"] = json!({
            "maxFbrUl": rate(m.0), "maxFbrDl": rate(m.1),
            "guaFbrUl": rate(g.0), "guaFbrDl": rate(g.1),
        });
        if q.qnc {
            profile["gbrQosFlowInfo"]["notifControl"] = json!("REQUESTED");
        }
    }
    profile
}

/// What ADR 0019's later steps bring: retrieval (F11) and mobile-originated
/// data.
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

/// `PduSessionCreatedData` (TS 29.502) for a session just set
/// up.
fn created_data(smf: &Smf, c: &SmContext) -> Value {
    let p = c.policy;
    let mut body = json!({
        "pduSessionType": crate::policy::pdu_session_type_name(c.pdu_session_type),
        "sscMode": gsm::ssc_mode_name(c.ssc_mode),
        "hcnTunnelInfo": tunnel_json(c.upf_n3),
        "sessionAmbr": ambr(p),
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

/// The session's QoS flows (`QosFlowSetupItem`, TS 29.502):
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
        flows.push(json!({
            "qfi": f.qfi,
            "qosRules": b64(&rules_of(f.qfi)),
            "qosFlowDescription": b64(&crate::qos::flow_descriptions(std::slice::from_ref(&f), &[], &[])),
            "qosFlowProfile": profile(&f.qos),
        }));
    }
    flows
}

/// A `TunnelInfo` (TS 29.502): a GTP-U F-TEID.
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

/// `PduSessionCreateError` (TS 29.502) with the PDU SESSION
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
