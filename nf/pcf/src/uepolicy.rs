//! `Npcf_UEPolicyControl` (TS 29.525): a UE policy association per
//! registered UE, created by the AMF. The PCF sends the UE its URSP rules
//! (TS 23.503 §6.6.2) in one UE policy section, in a MANAGE UE POLICY
//! COMMAND (TS 24.501 Annex D) that the AMF carries to the UE
//! (Namf_Communication N1N2 message transfer, class UPDP); the UE's answer
//! comes back as an N1 message notification the PCF subscribed to (TS
//! 23.502 §4.2.4.3). The rules follow the subscriber categories in the UE's
//! UE policy set in the UDR; when those change, so does the section, or it
//! is deleted when no rule applies any longer.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use corus_nas::types::PlmnId;
use corus_nas::ue_policy::{self, Instruction, Message, PART_URSP, UrspRule};
use corus_sbi::multipart::{Multipart, NAS, Part};
use corus_sbi::{Cause, Json, SbiError};
use http::{HeaderMap, Method, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::{CALLBACK, Pcf, policy};

pub const BASE_PATH: &str = "/npcf-ue-policy-control/v1";

/// The UE policy section the URSP rules go in.
const UPSC: u16 = 1;

#[derive(Debug, Clone)]
struct Association {
    request: Value,
    supi: String,
    /// The serving PLMN: the UE policy section is for it.
    plmn: Option<PlmnId>,
    /// The URSP rules the UE should have, and those it confirmed.
    ursp: Vec<UrspRule>,
    delivered: Vec<UrspRule>,
    /// The PTI of the command awaiting the UE's answer, and the rules it
    /// carries.
    pending: Option<(u8, Vec<UrspRule>)>,
    next_pti: u8,
    /// The subscriptions to the UE's UE policy set at the UDR, and to its
    /// UE policy messages at the AMF.
    udr_subscription: Option<String>,
    amf_subscription: Option<String>,
    /// The AMF the association is bound to and its AMF Set, from the AMF's
    /// binding indication (TS 29.500 §6.12; ADR 0024).
    amf: Option<(String, Option<String>)>,
}

#[derive(Debug, Default)]
pub struct Associations(Mutex<HashMap<String, Association>>);

impl Associations {
    pub fn count(&self) -> usize {
        self.lock().len()
    }

    /// The URSP rules the UE with `supi` confirmed it has, if it has a UE
    /// policy association.
    pub fn delivered(&self, supi: &str) -> Option<Vec<UrspRule>> {
        self.lock()
            .values()
            .find(|a| a.supi == supi)
            .map(|a| a.delivered.clone())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Association>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub fn router(pcf: Arc<Pcf>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/policies"), post(create))
        .route(
            &format!("{BASE_PATH}/policies/{{polAssoId}}"),
            get(read).merge(delete(remove)),
        )
        .route(&format!("{BASE_PATH}/policies/{{polAssoId}}/update"), post(update))
        .route(&format!("{CALLBACK}/ue/{{polAssoId}}"), post(policy_data_changed))
        .route(&format!("{CALLBACK}/ue/{{polAssoId}}/n1-message"), post(n1_message))
        .with_state(pcf)
}

fn not_found(id: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "POLICY_ASSOCIATION_NOT_FOUND".into()),
        format!("no UE policy association {id}"),
    )
}

/// `POST /policies` (TS 29.525 §4.2.2): create the association, then
/// send the UE its URSP rules.
async fn create(
    State(pcf): State<Arc<Pcf>>,
    headers: HeaderMap,
    uri: Uri,
    Json(request): Json<Value>,
) -> Result<Response, SbiError> {
    let missing = |field: &str| {
        SbiError::new(
            Cause::MandatoryIeMissing,
            format!("PolicyAssociationRequest: no {field}"),
        )
        .with_invalid_param(format!("/{field}"), "missing")
    };
    for field in ["notificationUri", "suppFeat"] {
        request.get(field).ok_or_else(|| missing(field))?;
    }
    let supi = request["supi"].as_str().ok_or_else(|| missing("supi"))?.to_string();
    let plmn = request["servingPlmn"]["mcc"]
        .as_str()
        .zip(request["servingPlmn"]["mnc"].as_str())
        .map(|(mcc, mnc)| PlmnId::new(mcc, mnc));
    let amf = {
        use corus_sbi::binding::{Binding, OTHER_SERVICE};
        Binding::for_scope(&Binding::from_headers(&headers), OTHER_SERVICE)
            .and_then(|b| Some((b.nf_instance()?.to_string(), b.nf_set().map(str::to_string))))
    };
    let id = uuid::Uuid::new_v4().to_string();
    let (categories, udr_subscription) = match &pcf.udr {
        Some(udr) => {
            let notify = format!("{}{CALLBACK}/ue/{id}", pcf.api_root);
            let subscription = udr.subscribe(&supi, "ue-policy-set", &notify).await;
            (udr.ue_categories(&supi).await, subscription)
        }
        None => (Vec::new(), None),
    };
    let ursp = policy::ursp(&pcf.config, &categories);
    tracing::info!(%supi, ?categories, ursp_rules = ursp.len(), "UE policy association created");
    pcf.ue_policies.lock().insert(
        id.clone(),
        Association {
            request,
            supi,
            plmn,
            ursp,
            delivered: Vec::new(),
            pending: None,
            next_pti: 1,
            udr_subscription,
            amf_subscription: None,
            amf,
        },
    );
    tokio::spawn(deliver(pcf.clone(), id.clone()));
    let location = format!("{}{BASE_PATH}/policies/{id}", crate::api_root(&headers, &uri));
    // No optional features are supported.
    Ok((
        StatusCode::CREATED,
        [(header::LOCATION, location)],
        Json(json!({ "suppFeat": "0" })),
    )
        .into_response())
}

/// `GET /policies/{id}`: the `PolicyAssociation`.
async fn read(State(pcf): State<Arc<Pcf>>, Path(id): Path<String>) -> Result<Json<Value>, SbiError> {
    let associations = pcf.ue_policies.lock();
    let a = associations.get(&id).ok_or_else(|| not_found(&id))?;
    Ok(Json(json!({ "request": a.request, "suppFeat": "0" })))
}

/// `POST /policies/{id}/update` (TS 29.525 §4.2.3): no trigger is
/// subscribed to, so there is nothing to update; an empty `PolicyUpdate`.
async fn update(State(pcf): State<Arc<Pcf>>, Path(id): Path<String>) -> Result<Json<Value>, SbiError> {
    if !pcf.ue_policies.lock().contains_key(&id) {
        return Err(not_found(&id));
    }
    Ok(Json(json!({})))
}

/// `DELETE /policies/{id}` (TS 29.525 §4.2.4).
async fn remove(State(pcf): State<Arc<Pcf>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    let a = pcf.ue_policies.lock().remove(&id).ok_or_else(|| not_found(&id))?;
    tracing::info!(supi = %a.supi, "UE policy association deleted");
    if let (Some(udr), Some(s)) = (&pcf.udr, &a.udr_subscription) {
        udr.unsubscribe(s).await;
    }
    if let Some(s) = &a.amf_subscription
        && let Err(e) = pcf.client.delete::<Value>(s).await
    {
        tracing::warn!(subscription = %s, error = %e, "ending the N1 message subscription failed");
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The UE's UE policy set changed (TS 29.519
/// `PolicyDataChangeNotification`): decide again and send what changed.
async fn policy_data_changed(State(pcf): State<Arc<Pcf>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    let supi = pcf
        .ue_policies
        .lock()
        .get(&id)
        .map(|a| a.supi.clone())
        .ok_or_else(|| not_found(&id))?;
    let pcf2 = pcf.clone();
    tokio::spawn(async move {
        let Some(udr) = &pcf2.udr else { return };
        let categories = udr.ue_categories(&supi).await;
        let ursp = policy::ursp(&pcf2.config, &categories);
        if let Some(a) = pcf2.ue_policies.lock().get_mut(&id) {
            tracing::info!(%supi, ?categories, ursp_rules = ursp.len(), "UE policy set changed");
            a.ursp = ursp;
        }
        deliver(pcf2.clone(), id).await;
    });
    Ok(StatusCode::NO_CONTENT)
}

/// Send to the UE's AMF: the configured one; else the one the association
/// is bound to, or another of its AMF Set should that one be gone (TS
/// 29.500 §6.12; ADR 0024); else any AMF the NRF finds. `send` sends to
/// the AMF's `namf-comm` apiRoot. With the AMF that answered, if known.
async fn to_amf<T, F, Fut>(pcf: &Pcf, a: &Association, mut send: F) -> Result<(Option<String>, T), String>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<T, corus_sbi::client::ClientError>>,
{
    if let Some(root) = &pcf.config.amf.api_root {
        let answer = send(root.trim_end_matches('/').to_string()).await;
        return answer.map(|t| (None, t)).map_err(|e| e.to_string());
    }
    let nrf = pcf.config.nrf.as_ref().ok_or("no AMF configured and no NRF")?;
    let nrf = corus_sbi::nrf::NrfClient::new(pcf.client.clone(), &nrf.api_root);
    match &a.amf {
        Some((id, set)) => {
            let to = corus_sbi::nrf::Bound {
                nf_instance_id: id,
                nf_set: set.as_deref(),
                target_nf_type: "AMF",
                requester_nf_type: "PCF",
                service: "namf-comm",
            };
            let answer = nrf.send_bound(&to, send).await;
            answer.map(|(id, t)| (Some(id), t)).map_err(|e| e.to_string())
        }
        None => {
            let root = nrf
                .discover_api_root("AMF", "PCF", "namf-comm")
                .await
                .map_err(|e| format!("AMF discovery failed: {e}"))?
                .ok_or("no AMF found")?;
            send(root).await.map(|t| (None, t)).map_err(|e| e.to_string())
        }
    }
}

/// The AMF that answered, if another than the association's: another AMF
/// of its set took the UE (ADR 0024), and its UE policy messages are to be
/// subscribed to there. Whether it was another.
fn reselected(pcf: &Pcf, id: &str, answered: Option<String>) -> bool {
    let Some(answered) = answered else { return false };
    let mut associations = pcf.ue_policies.lock();
    let Some(a) = associations.get_mut(id) else {
        return false;
    };
    match a.amf.as_mut() {
        Some((amf, _)) if *amf != answered => {
            tracing::info!(supi = %a.supi, from = %amf, to = %answered, "another AMF of the set serves the UE");
            *amf = answered;
            a.amf_subscription = None;
            true
        }
        _ => false,
    }
}

/// Send the UE the URSP rules it should have, if they are not what it has
/// (or is being sent): subscribe to its UE policy messages at the AMF
/// first, then a MANAGE UE POLICY COMMAND in an N1N2 message transfer.
async fn deliver(pcf: Arc<Pcf>, id: String) {
    let Some(a) = pcf.ue_policies.lock().get(&id).cloned() else {
        return;
    };
    let in_flight = a.pending.as_ref().map(|(_, r)| r);
    if in_flight.unwrap_or(&a.delivered) == &a.ursp {
        return;
    }
    let Some(plmn) = a.plmn.clone() else {
        tracing::warn!(supi = %a.supi, "no serving PLMN: the UE policy cannot be sent");
        return;
    };
    let base = format!("/namf-comm/v1/ue-contexts/{}/n1-n2-messages", a.supi);
    let binding = a
        .amf
        .as_ref()
        .and_then(|(id, set)| corus_sbi::binding::bound(id, set.as_deref()));
    let client = pcf.client.routed(binding.as_ref());
    if a.amf_subscription.is_none() {
        let body = json!({
            "n1MessageClass": "UPDP",
            "n1NotifyCallbackUri": format!("{}{CALLBACK}/ue/{id}/n1-message", pcf.api_root),
            "nfId": pcf.nf_instance_id,
        });
        let subscribe = |amf: String| {
            let url = format!("{amf}{base}/subscriptions");
            let (client, body) = (&client, &body);
            async move { client.post::<_, Value>(&url, body).await }
        };
        match to_amf(&pcf, &a, subscribe).await {
            Ok((answered, r)) => {
                reselected(&pcf, &id, answered);
                let location = r
                    .headers
                    .get(header::LOCATION)
                    .and_then(|l| l.to_str().ok())
                    .map(str::to_string);
                if let Some(a) = pcf.ue_policies.lock().get_mut(&id) {
                    a.amf_subscription = location;
                }
            }
            Err(e) => {
                tracing::warn!(supi = %a.supi, error = %e, "subscribing to the UE's UE policy messages failed");
                return;
            }
        }
    }
    // The section with the rules, or deleted if there are none.
    let parts = match a.ursp.is_empty() {
        true => Vec::new(),
        false => match ue_policy::encode_ursp(&a.ursp) {
            Ok(p) => vec![(PART_URSP, p)],
            Err(e) => {
                tracing::warn!(supi = %a.supi, error = %e, "the URSP rules do not encode");
                return;
            }
        },
    };
    let pti = {
        let mut associations = pcf.ue_policies.lock();
        let Some(a) = associations.get_mut(&id) else { return };
        let pti = a.next_pti;
        a.next_pti = if pti >= 254 { 1 } else { pti + 1 };
        a.pending = Some((pti, a.ursp.clone()));
        pti
    };
    let command = Message::Command {
        pti,
        sublists: vec![(plmn, vec![Instruction { upsc: UPSC, parts }])],
    };
    let Ok(octets) = command.encode() else {
        tracing::warn!(supi = %a.supi, "the UE policy command does not encode");
        return;
    };
    let data = json!({
        "n1MessageContainer": { "n1MessageClass": "UPDP", "n1MessageContent": { "contentId": "n1" } },
    });
    let parts = [Part::new("n1", NAS, octets)];
    let transfer = |amf: String| {
        let url = format!("{amf}{base}");
        let (client, data, parts) = (&client, &data, &parts);
        async move { client.send_multipart::<_, Value>(Method::POST, &url, data, parts).await }
    };
    match to_amf(&pcf, &a, transfer).await {
        Ok((answered, _)) => {
            tracing::info!(supi = %a.supi, pti, ursp_rules = a.ursp.len(), "UE policy sent");
            // The UE answers through the new AMF, where nothing subscribes
            // to its answer yet: subscribe there and send again.
            if reselected(&pcf, &id, answered) {
                if let Some(a) = pcf.ue_policies.lock().get_mut(&id) {
                    a.pending = None;
                }
                Box::pin(deliver(pcf.clone(), id.clone())).await;
            }
        }
        Err(e) => {
            tracing::warn!(supi = %a.supi, error = %e, "sending the UE policy failed");
            if let Some(a) = pcf.ue_policies.lock().get_mut(&id) {
                a.pending = None;
            }
        }
    }
}

/// An N1 message notification from the AMF (TS 29.518 §5.2.2.3.5): the
/// UE's answer to a MANAGE UE POLICY COMMAND.
async fn n1_message(
    State(pcf): State<Arc<Pcf>>,
    Path(id): Path<String>,
    Multipart { json: data, parts }: Multipart<Value>,
) -> Result<StatusCode, SbiError> {
    let content = data["n1MessageContainer"]["n1MessageContent"]["contentId"]
        .as_str()
        .and_then(|c| parts.iter().find(|p| p.content_id == c))
        .ok_or_else(|| SbiError::new(Cause::MandatoryIeMissing, "no N1 message content"))?;
    let message = Message::decode(&content.body)
        .map_err(|e| SbiError::new(Cause::MandatoryIeIncorrect, format!("UE policy message: {e}")))?;
    let follow_up = {
        let mut associations = pcf.ue_policies.lock();
        let a = associations.get_mut(&id).ok_or_else(|| not_found(&id))?;
        match message {
            Message::Complete { pti } if a.pending.as_ref().is_some_and(|(p, _)| *p == pti) => {
                let (_, rules) = a.pending.take().expect("checked");
                tracing::info!(supi = %a.supi, pti, ursp_rules = rules.len(), "UE policy delivered");
                a.delivered = rules;
                a.delivered != a.ursp
            }
            Message::Reject { pti, result } if a.pending.as_ref().is_some_and(|(p, _)| *p == pti) => {
                a.pending = None;
                tracing::warn!(supi = %a.supi, pti, ?result, "the UE rejected its UE policy");
                false
            }
            other => {
                tracing::info!(supi = %a.supi, ?other, "UE policy message ignored");
                false
            }
        }
    };
    // The rules changed while the command was on its way.
    if follow_up {
        tokio::spawn(deliver(pcf, id));
    }
    Ok(StatusCode::NO_CONTENT)
}
