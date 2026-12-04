//! `Nchf_ConvergedCharging` (TS 32.291 §5.2): a charging data resource per
//! charging session (for the SMF, a PDU session), created, updated with the
//! usage the NF reports and released.
//!
//! Online charging (TS 32.255 §5.2.1.2): each requested unit is granted a
//! volume from the subscriber's balance, reserved until the NF reports
//! what it used; a balance that is spent grants nothing (`QUOTA_LIMIT_
//! REACHED`, final unit action TERMINATE). Offline charging: usage is only
//! recorded. Either way, a charging record goes to the CDR file when the
//! session is released.

use std::collections::HashMap;
use std::io::Write;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use corus_sbi::{Cause, Json, SbiError};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::Chf;
use crate::config::volume;

pub const BASE_PATH: &str = "/nchf-convergedcharging/v3";

/// A charging session.
#[derive(Debug, Clone)]
pub struct Session {
    pub supi: String,
    /// The initial request, for the record.
    initial: Value,
    opened: chrono::DateTime<chrono::Utc>,
    /// Usage so far, per rating group: uplink, downlink, total octets.
    pub usage: HashMap<u64, (u64, u64, u64)>,
    /// Volume granted and not yet reported used.
    pub reserved: u64,
}

pub fn router(chf: Arc<Chf>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/chargingdata"), post(create))
        .route(
            &format!("{BASE_PATH}/chargingdata/{{ChargingDataRef}}/update"),
            post(update),
        )
        .route(
            &format!("{BASE_PATH}/chargingdata/{{ChargingDataRef}}/release"),
            post(release),
        )
        .with_state(chf)
}

fn not_found(reference: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "CHARGING_NOT_APPLICABLE".into()),
        format!("no charging session {reference}"),
    )
}

/// Check a `ChargingDataRequest`'s mandatory IEs; its sequence number.
fn check(request: &Value) -> Result<u64, SbiError> {
    let missing = |field: &str| {
        SbiError::new(Cause::MandatoryIeMissing, format!("ChargingDataRequest: no {field}"))
            .with_invalid_param(format!("/{field}"), "missing")
    };
    if request["nfConsumerIdentification"]["nodeFunctionality"]
        .as_str()
        .is_none()
    {
        return Err(missing("nfConsumerIdentification"));
    }
    if request["invocationTimeStamp"].as_str().is_none() {
        return Err(missing("invocationTimeStamp"));
    }
    request["invocationSequenceNumber"]
        .as_u64()
        .ok_or_else(|| missing("invocationSequenceNumber"))
}

/// The usage a request reports, per rating group: uplink, downlink and
/// total octets.
fn used(request: &Value) -> Vec<(u64, (u64, u64, u64))> {
    let mut out = Vec::new();
    for unit in request["multipleUnitUsage"].as_array().into_iter().flatten() {
        let Some(rating_group) = unit["ratingGroup"].as_u64() else {
            continue;
        };
        let mut sum = (0, 0, 0);
        for c in unit["usedUnitContainer"].as_array().into_iter().flatten() {
            let (ul, dl) = (
                c["uplinkVolume"].as_u64().unwrap_or(0),
                c["downlinkVolume"].as_u64().unwrap_or(0),
            );
            sum.0 += ul;
            sum.1 += dl;
            sum.2 += c["totalVolume"].as_u64().unwrap_or(ul + dl);
        }
        out.push((rating_group, sum));
    }
    out
}

impl Chf {
    /// The subscriber's balance, from the configuration the first time.
    fn balance(&self, balances: &mut HashMap<String, u64>, supi: &str) -> u64 {
        let online = self.config.online.as_ref().expect("online");
        *balances.entry(supi.to_string()).or_insert_with(|| {
            let configured = online
                .accounts
                .iter()
                .find(|a| a.supi == supi)
                .map_or(online.default_balance.as_str(), |a| a.balance.as_str());
            volume(configured).unwrap_or(0)
        })
    }

    /// Account for usage reported in `request`: it uses up what was
    /// reserved, then the balance.
    fn settle(&self, session: &mut Session, request: &Value) {
        let mut total = 0;
        for (rating_group, (ul, dl, t)) in used(request) {
            let entry = session.usage.entry(rating_group).or_default();
            entry.0 += ul;
            entry.1 += dl;
            entry.2 += t;
            total += t;
        }
        if total > 0 {
            *self
                .spent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(session.supi.clone())
                .or_default() += total;
        }
        if self.config.online.is_none() {
            return;
        }
        let mut balances = self.balances.lock().unwrap_or_else(|e| e.into_inner());
        let balance = self.balance(&mut balances, &session.supi);
        let covered = total.min(session.reserved);
        session.reserved -= covered;
        balances.insert(session.supi.clone(), balance.saturating_sub(total - covered));
    }

    /// Return what is still reserved to the balance: before a new grant,
    /// and when the session ends.
    fn unreserve(&self, session: &mut Session) {
        if session.reserved == 0 || self.config.online.is_none() {
            return;
        }
        let mut balances = self.balances.lock().unwrap_or_else(|e| e.into_inner());
        let balance = self.balance(&mut balances, &session.supi);
        balances.insert(session.supi.clone(), balance + session.reserved);
        session.reserved = 0;
    }

    /// `MultipleUnitInformation` for the units `request` asks for: a grant
    /// from the balance (online), or none (offline).
    fn grant(&self, session: &mut Session, request: &Value) -> Vec<Value> {
        let mut out = Vec::new();
        for unit in request["multipleUnitUsage"].as_array().into_iter().flatten() {
            let Some(rating_group) = unit["ratingGroup"].as_u64() else {
                continue;
            };
            if unit.get("requestedUnit").is_none() {
                continue;
            }
            let Some(online) = &self.config.online else {
                out.push(json!({ "ratingGroup": rating_group, "resultCode": "QUOTA_MANAGEMENT_NOT_APPLICABLE" }));
                continue;
            };
            self.unreserve(session);
            let mut balances = self.balances.lock().unwrap_or_else(|e| e.into_inner());
            let balance = self.balance(&mut balances, &session.supi);
            let granted = volume(&online.grant).unwrap_or(0).min(balance);
            if granted == 0 {
                out.push(json!({
                    "ratingGroup": rating_group,
                    "resultCode": "QUOTA_LIMIT_REACHED",
                    "finalUnitIndication": { "finalUnitAction": "TERMINATE" },
                }));
                continue;
            }
            balances.insert(session.supi.clone(), balance - granted);
            session.reserved += granted;
            out.push(json!({
                "ratingGroup": rating_group,
                "resultCode": "SUCCESS",
                "grantedUnit": { "totalVolume": granted },
                "triggers": [{ "triggerType": "QUOTA_EXHAUSTED", "triggerCategory": "IMMEDIATE_REPORT" }],
            }));
        }
        out
    }

    /// Append the charging record of a session that closed to the CDR
    /// file, and keep it (for tests).
    fn record(&self, reference: &str, session: &Session, cause: &str) {
        let closed = chrono::Utc::now();
        let usage: Vec<Value> = session
            .usage
            .iter()
            .map(|(rg, (ul, dl, t))| {
                json!({ "ratingGroup": rg, "uplinkVolume": ul, "downlinkVolume": dl, "totalVolume": t })
            })
            .collect();
        let record = json!({
            "recordType": "chargingFunctionRecord",
            "recordingNetworkFunctionID": self.nf_instance_id,
            "chargingSessionIdentifier": reference,
            "subscriberIdentifier": session.supi,
            "nFunctionConsumerInformation": session.initial["nfConsumerIdentification"],
            "chargingID": session.initial["chargingId"],
            "pDUSessionChargingInformation": session.initial["pDUSessionChargingInformation"],
            "listOfMultipleUnitUsage": usage,
            "recordOpeningTime": session.opened.to_rfc3339(),
            "duration": (closed - session.opened).num_seconds(),
            "causeForRecClosing": cause,
        });
        tracing::info!(supi = %session.supi, %reference, usage = ?session.usage, "charging record closed");
        if let Some(path) = &self.config.cdr_file {
            let written = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .and_then(|mut f| writeln!(f, "{record}"));
            if let Err(e) = written {
                tracing::error!(path = %path.display(), error = %e, "writing the charging record failed");
            }
        }
        self.records.lock().unwrap_or_else(|e| e.into_inner()).push(record);
    }
}

fn response(sequence: u64, units: Vec<Value>) -> Value {
    let mut out = json!({
        "invocationTimeStamp": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "invocationSequenceNumber": sequence,
    });
    if !units.is_empty() {
        out["multipleUnitInformation"] = Value::Array(units);
    }
    out
}

/// `POST /chargingdata` (TS 32.291 §5.2.2.2.2): the initial request.
async fn create(
    State(chf): State<Arc<Chf>>,
    headers: HeaderMap,
    uri: Uri,
    Json(request): Json<Value>,
) -> Result<Response, SbiError> {
    let sequence = check(&request)?;
    let supi = request["subscriberIdentifier"].as_str().unwrap_or_default().to_string();
    let reference = uuid::Uuid::new_v4().to_string();
    let mut session = Session {
        supi: supi.clone(),
        initial: request.clone(),
        opened: chrono::Utc::now(),
        usage: HashMap::new(),
        reserved: 0,
    };
    chf.settle(&mut session, &request);
    chf.counters_changed(&supi);
    let units = chf.grant(&mut session, &request);
    tracing::info!(%supi, %reference, reserved = session.reserved, "charging session opened");
    chf.sessions().insert(reference.clone(), session);
    let authority = uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default();
    let location = format!(
        "{}://{authority}{BASE_PATH}/chargingdata/{reference}",
        corus_sbi::tls::scheme()
    );
    Ok((
        StatusCode::CREATED,
        [(header::LOCATION, location)],
        Json(response(sequence, units)),
    )
        .into_response())
}

/// `POST /chargingdata/{ref}/update` (§5.2.2.3): usage, and more units.
async fn update(
    State(chf): State<Arc<Chf>>,
    Path(reference): Path<String>,
    Json(request): Json<Value>,
) -> Result<Json<Value>, SbiError> {
    let sequence = check(&request)?;
    let mut session = chf
        .sessions()
        .get(&reference)
        .cloned()
        .ok_or_else(|| not_found(&reference))?;
    chf.settle(&mut session, &request);
    chf.counters_changed(&session.supi);
    let units = chf.grant(&mut session, &request);
    tracing::info!(supi = %session.supi, %reference, reserved = session.reserved, "charging session updated");
    chf.sessions().insert(reference, session);
    Ok(Json(response(sequence, units)))
}

/// `POST /chargingdata/{ref}/release` (§5.2.2.4): the final usage.
async fn release(
    State(chf): State<Arc<Chf>>,
    Path(reference): Path<String>,
    Json(request): Json<Value>,
) -> Result<StatusCode, SbiError> {
    check(&request)?;
    let mut session = chf.sessions().remove(&reference).ok_or_else(|| not_found(&reference))?;
    chf.settle(&mut session, &request);
    chf.counters_changed(&session.supi);
    chf.unreserve(&mut session);
    chf.record(&reference, &session, "normalRelease");
    Ok(StatusCode::NO_CONTENT)
}
