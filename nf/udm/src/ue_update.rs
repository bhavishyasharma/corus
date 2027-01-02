//! Steering of roaming (TS 23.122 Annex C) and UE parameters update (TS
//! 23.502 §4.20) in the access and mobility subscription data, protected
//! by the AUSF that holds the UE's K_AUSF (TS 33.501 §6.14, §6.15).
//!
//! What to send is provisioned in the UDR's access and mobility data (TS
//! 29.505): `sorInfo` (a steering list or secured packet),
//! `sorInfoExpectInd`, `sorafRetrieval` and `upuInfo`. The UDM has the
//! AUSF protect each, and serves them with the AUSF's MAC and counter
//! (TS 29.503 `SorInfo`, `UpuInfo`); it keeps the MAC it expects in the
//! UE's acknowledgement in the UDR (`ue-update-confirmation-data`) and
//! checks the acknowledgement the AMF passes on (`sor-ack`, `upu-ack`).
//!
//! - Steering of roaming only for a UE in a VPLMN: whenever its AMF reads
//!   the data (registration, C.2), when the AMF asks for it (`update-sor`),
//!   and in a change notification when the provisioned information is new
//!   (C.3). If none is provisioned but the UE expects it
//!   (`sorInfoExpectInd`), the UDM sends 'no change'. There is no SOR-AF:
//!   with `sorafRetrieval` the UDM has nothing to send.
//! - A UE parameters update until the UE has it: until it acknowledges it,
//!   or once sent when no acknowledgement is asked.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::routing::{post, put};
use chrono::{DateTime, Utc};
use corus_sbi::client::ClientError;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{AcknowledgeInfo, NudmSdmSorInfo, NudmSdmUpuInfo};
use http::StatusCode;
use serde_json::{Map, Value, json};

use crate::Udm;
use crate::sdm::BASE_PATH;

/// What the access and mobility data is read for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// The AMF reads it (`Nudm_SDM_Get`).
    Get,
    /// A change notification.
    Notify,
}

pub fn router(udm: Arc<Udm>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/{{supi}}/am-data/sor-ack"), put(sor_ack))
        .route(&format!("{BASE_PATH}/{{supi}}/am-data/upu-ack"), put(upu_ack))
        .route(&format!("{BASE_PATH}/{{supi}}/am-data/update-sor"), post(update_sor))
        .with_state(udm)
}

/// Access and mobility data as the UDR keeps it, made what the UDM serves
/// for a serving PLMN (`PlmnId`, if known): the attributes for the UDM
/// alone removed, steering of roaming information and a UE parameters
/// update protected and added where they are due. A failure to protect
/// leaves the information out, which the UE copes with (TS 23.122 C.2
/// step 8).
pub async fn am_data(udm: &Udm, supi: &str, plmn: Option<&Value>, mut doc: Value, purpose: Purpose) -> Value {
    let Some(obj) = doc.as_object_mut() else {
        return doc;
    };
    let soraf = obj.remove("sorafRetrieval") == Some(Value::Bool(true));
    let expected = obj.remove("sorInfoExpectInd") == Some(Value::Bool(true));
    let provisioned_sor = obj.remove("sorInfo");
    let provisioned_upu = obj.remove("upuInfo");
    if !roaming(plmn, supi) {
        // Ignored for a UE in its HPLMN (TS 29.503 table 6.1.6.2.4-1).
        obj.remove("sorUpdateIndicatorList");
    } else {
        let provisioned = if soraf {
            tracing::warn!(%supi, "steering of roaming information is to come from a SOR-AF, which this UDM does not use");
            None
        } else {
            provisioned_sor
        };
        let sor = match (purpose, provisioned) {
            (Purpose::Get, Some(info)) => Some(info),
            (Purpose::Get, None) => expected.then(no_change),
            (Purpose::Notify, Some(info)) => {
                let sent = udm.udr.get(&sor_data_path(supi)).await.ok().flatten();
                (!same_time(sent.as_ref(), &info)).then_some(info)
            }
            (Purpose::Notify, None) => None,
        };
        if let Some(info) = sor {
            match protect_sor(udm, supi, &info).await {
                Ok(protected) => {
                    obj.insert("sorInfo".into(), protected);
                }
                Err(e) => tracing::warn!(%supi, error = %e, "steering of roaming information left out"),
            }
        }
    }
    if let Some(info) = provisioned_upu {
        let sent = udm.udr.get(&upu_data_path(supi)).await.ok().flatten();
        let delivered = same_time(sent.as_ref(), &info)
            && sent.as_ref().is_some_and(|s| {
                matches!(
                    s["ueUpdateStatus"].as_str(),
                    Some("SENT_NO_ACK_REQUIRED" | "ACK_RECEIVED")
                )
            });
        if !delivered {
            match protect_upu(udm, supi, &info).await {
                Ok(protected) => {
                    obj.insert("upuInfo".into(), protected);
                }
                Err(e) => tracing::warn!(%supi, error = %e, "UE parameters update left out"),
            }
        }
    }
    doc
}

/// Whether the UE roams: it is served by a PLMN other than its home PLMN.
/// In an SNPN none does, also not with a credentials holder's subscription
/// (TS 23.501 §5.30.2.9.3).
pub(crate) fn roaming(plmn: Option<&Value>, supi: &str) -> bool {
    plmn.filter(|p| p["mcc"].is_string() && p["mnc"].is_string() && p["nid"].is_null())
        .is_some_and(|p| !at_home(None, p, supi))
}

/// Whether `network` (`PlmnIdNid`) is the home network of `supi`, for a UDM
/// with the NID `own`, if it is an SNPN's: an SNPN and the PLMN with its
/// PLMN ID are others. An IMSI starts with its PLMN ID; the realm of an
/// NAI may name it (TS 23.003 §28.2), and with another realm, no network is
/// known as its home.
pub(crate) fn at_home(own: Option<&str>, network: &Value, supi: &str) -> bool {
    let (Some(mcc), Some(mnc)) = (network["mcc"].as_str(), network["mnc"].as_str()) else {
        return false;
    };
    same_nid(own, network["nid"].as_str())
        && match supi.split_once('-') {
            Some(("nai", nai)) => nai.rsplit_once('@').is_some_and(|(_, realm)| {
                format!(".{realm}").ends_with(&format!(".mnc{mnc:0>3}.mcc{mcc}.3gppnetwork.org"))
            }),
            Some(("imsi", imsi)) => imsi.starts_with(&format!("{mcc}{mnc}")),
            _ => false,
        }
}

pub(crate) fn same_nid(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        (a, b) => a.is_none() && b.is_none(),
    }
}

/// 'No change of the "Operator Controlled PLMN Selector with Access
/// Technology" list stored in the UE is needed'.
fn no_change() -> Value {
    json!({ "ackInd": false, "provisioningTime": now() })
}

fn now() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn time(v: &Value) -> Option<DateTime<Utc>> {
    v.as_str()
        .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        .map(|t| t.with_timezone(&Utc))
}

/// Whether what was sent (`SorData`, `UpuData`) is this information, by
/// its provisioning time.
fn same_time(sent: Option<&Value>, info: &Value) -> bool {
    sent.and_then(|s| time(&s["provisioningTime"]))
        .is_some_and(|t| Some(t) == time(&info["provisioningTime"]))
}

fn sor_data_path(supi: &str) -> String {
    format!("{supi}/ue-update-confirmation-data/sor-data")
}

fn upu_data_path(supi: &str) -> String {
    format!("{supi}/ue-update-confirmation-data/upu-data")
}

/// `SorInfo` as the UDM serves it: the provisioned information (`SorInfo`
/// on Nudr) with the AUSF's SoR-MAC-IAUSF and CounterSoR. The MAC expected
/// from the UE, if it is to acknowledge, goes to the UDR.
async fn protect_sor(udm: &Udm, supi: &str, info: &Value) -> Result<Value, SbiError> {
    let ack = info["ackInd"].as_bool().unwrap_or(false);
    let provisioning_time = info.get("provisioningTime").cloned().unwrap_or_else(|| json!(now()));
    let mut request = json!({ "ackInd": ack });
    if let Some(container) = info.get("steeringContainer") {
        request["steeringContainer"] = container.clone();
    }
    let root = udm.ausf_api_root(supi, "nausf-sorprotection").await?;
    let url = format!("{root}/nausf-sorprotection/v1/{supi}/ue-sor");
    let security = ausf_post(udm, &url, &request).await?;
    let mut sent = previous(udm, &sor_data_path(supi)).await;
    sent.insert("provisioningTime".into(), provisioning_time.clone());
    sent.insert("ueUpdateStatus".into(), json!(status(ack)));
    sent.remove("sorMacIue");
    match security.get("sorXmacIue") {
        Some(xmac) if ack => sent.insert("sorXmacIue".into(), xmac.clone()),
        _ => sent.remove("sorXmacIue"),
    };
    udm.udr.put(&sor_data_path(supi), &Value::Object(sent)).await?;
    let mut out = json!({
        "ackInd": ack,
        "provisioningTime": provisioning_time,
        "sorMacIausf": security["sorMacIausf"],
        "countersor": security["counterSor"],
    });
    if let Some(container) = info.get("steeringContainer") {
        out["steeringContainer"] = container.clone();
    }
    check::<NudmSdmSorInfo>("SorInfo", &out)?;
    tracing::info!(%supi, ack, "steering of roaming information protected");
    Ok(out)
}

/// `UpuInfo` as the UDM serves it: the provisioned update with the AUSF's
/// UPU-MAC-IAUSF and CounterUPU; the MAC expected from the UE, if it is to
/// acknowledge, goes to the UDR.
async fn protect_upu(udm: &Udm, supi: &str, info: &Value) -> Result<Value, SbiError> {
    let ack = info["upuAckInd"].as_bool().unwrap_or(false);
    let provisioning_time = info.get("provisioningTime").cloned().unwrap_or_else(|| json!(now()));
    let list = info
        .get("upuDataList")
        .cloned()
        .ok_or_else(|| SbiError::new(Cause::SystemFailure, "provisioned upuInfo has no upuDataList"))?;
    let request = json!({ "upuAckInd": ack, "upuDataList": list });
    let root = udm.ausf_api_root(supi, "nausf-upuprotection").await?;
    let url = format!("{root}/nausf-upuprotection/v1/{supi}/ue-upu");
    let security = ausf_post(udm, &url, &request).await?;
    let mut sent = previous(udm, &upu_data_path(supi)).await;
    sent.insert("provisioningTime".into(), provisioning_time.clone());
    sent.insert("ueUpdateStatus".into(), json!(status(ack)));
    sent.remove("upuMacIue");
    match security.get("upuXmacIue") {
        Some(xmac) if ack => sent.insert("upuXmacIue".into(), xmac.clone()),
        _ => sent.remove("upuXmacIue"),
    };
    udm.udr.put(&upu_data_path(supi), &Value::Object(sent)).await?;
    let out = json!({
        "upuDataList": list,
        "upuAckInd": ack,
        "upuRegInd": info["upuRegInd"].as_bool().unwrap_or(false),
        "provisioningTime": provisioning_time,
        "upuMacIausf": security["upuMacIausf"],
        "counterUpu": security["counterUpu"],
    });
    check::<NudmSdmUpuInfo>("UpuInfo", &out)?;
    tracing::info!(%supi, ack, "UE parameters update protected");
    Ok(out)
}

fn status(ack: bool) -> &'static str {
    if ack { "WAITING_FOR_ACK" } else { "SENT_NO_ACK_REQUIRED" }
}

/// What the UDR has (`SorData`, `UpuData`), to keep its other attributes.
async fn previous(udm: &Udm, path: &str) -> Map<String, Value> {
    match udm.udr.get(path).await {
        Ok(Some(Value::Object(map))) => map,
        _ => Map::new(),
    }
}

async fn ausf_post(udm: &Udm, url: &str, body: &Value) -> Result<Value, SbiError> {
    match udm.client.post::<_, Value>(url, body).await {
        Ok(response) => response
            .body
            .ok_or_else(|| SbiError::new(Cause::SystemFailure, "empty answer from the AUSF")),
        Err(ClientError::Problem(p)) => {
            tracing::warn!(%url, status = %p.status, cause = ?p.cause(), "the AUSF refused to protect");
            Err(SbiError::new(
                Cause::SystemFailure,
                "the AUSF did not protect the information",
            ))
        }
        Err(e) => {
            tracing::warn!(%url, error = %e, "AUSF request failed");
            Err(SbiError::new(Cause::SystemFailure, "the AUSF request failed"))
        }
    }
}

fn check<T: serde::de::DeserializeOwned>(name: &str, v: &Value) -> Result<(), SbiError> {
    serde_json::from_value::<T>(v.clone()).map(drop).map_err(|e| {
        tracing::error!(error = %e, "{name} does not match its model");
        SbiError::new(Cause::SystemFailure, format!("{name} is invalid"))
    })
}

/// Which acknowledgement.
#[derive(Clone, Copy)]
enum Ack {
    Sor,
    Upu,
}

/// `PUT /{supi}/am-data/sor-ack` (TS 29.503 §5.2.2.6.2).
async fn sor_ack(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Json(body): Json<Value>,
) -> Result<StatusCode, SbiError> {
    acknowledge(&udm, &supi, body, Ack::Sor).await
}

/// `PUT /{supi}/am-data/upu-ack` (TS 29.503 §5.2.2.6.3).
async fn upu_ack(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Json(body): Json<Value>,
) -> Result<StatusCode, SbiError> {
    acknowledge(&udm, &supi, body, Ack::Upu).await
}

/// Record the UE's acknowledgement (`AcknowledgeInfo`): its MAC-IUE
/// checked against the one expected (TS 33.501 §6.14.2.1 step 11, §6.15.2.1
/// step 10), or that the UE could not be reached. An acknowledgement of
/// other information than was sent last (by provisioning time) is ignored.
async fn acknowledge(udm: &Udm, supi: &str, body: Value, which: Ack) -> Result<StatusCode, SbiError> {
    serde_json::from_value::<AcknowledgeInfo>(body.clone()).map_err(|e| {
        let cause = if e.to_string().starts_with("missing field") {
            Cause::MandatoryIeMissing
        } else {
            Cause::MandatoryIeIncorrect
        };
        SbiError::new(cause, format!("AcknowledgeInfo: {e}"))
    })?;
    if udm.udr.get(&format!("{supi}/identity-data")).await?.is_none() {
        return Err(SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "USER_NOT_FOUND".into()),
            format!("no subscription for {supi}"),
        ));
    }
    let (path, mac, xmac, what) = match which {
        Ack::Sor => (sor_data_path(supi), "sorMacIue", "sorXmacIue", "steering of roaming"),
        Ack::Upu => (upu_data_path(supi), "upuMacIue", "upuXmacIue", "UE parameters update"),
    };
    let Some(Value::Object(mut sent)) = udm.udr.get(&path).await? else {
        tracing::warn!(%supi, "acknowledgement of {what} information that was not sent");
        return Ok(StatusCode::NO_CONTENT);
    };
    if !same_time(Some(&Value::Object(sent.clone())), &body) {
        tracing::warn!(%supi, "acknowledgement of earlier {what} information ignored");
        return Ok(StatusCode::NO_CONTENT);
    }
    let status = if body["ueNotReachable"].as_bool() == Some(true) {
        tracing::info!(%supi, "{what} information did not reach the UE");
        "NOT_SENT"
    } else {
        let received = body[mac].as_str().unwrap_or_default();
        let matches = sent
            .get(xmac)
            .and_then(Value::as_str)
            .is_some_and(|x| !received.is_empty() && x.eq_ignore_ascii_case(received));
        sent.insert(mac.into(), json!(received));
        if matches {
            tracing::info!(%supi, "{what} acknowledged by the UE");
            "ACK_RECEIVED"
        } else {
            tracing::warn!(%supi, "{what} acknowledgement failed its check: the UE may not have the information");
            "NEGATIVE_ACK_RECEIVED"
        }
    };
    sent.insert("ueUpdateStatus".into(), json!(status));
    udm.udr.put(&path, &Value::Object(sent)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /{supi}/am-data/update-sor` (TS 29.503 §5.2.2.6.6): the AMF asks
/// for steering of roaming information for a UE registering in a VPLMN
/// (`SorUpdateInfo`), when it already has the UE's subscription data.
async fn update_sor(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, SbiError> {
    let plmn = body
        .get("vplmnId")
        .filter(|p| p["mcc"].is_string() && p["mnc"].is_string())
        .ok_or_else(|| {
            SbiError::new(Cause::MandatoryIeMissing, "vplmnId is missing").with_invalid_param("vplmnId", "missing")
        })?;
    let doc = crate::sdm::whole(&udm, &supi, Some(plmn), "am-data")
        .await?
        .ok_or_else(|| {
            SbiError::new(
                Cause::Other(StatusCode::NOT_FOUND, "USER_NOT_FOUND".into()),
                format!("no subscription for {supi}"),
            )
        })?;
    let info = if doc["sorafRetrieval"].as_bool() == Some(true) {
        None
    } else {
        doc.get("sorInfo").cloned()
    };
    let info = info.unwrap_or_else(no_change);
    protect_sor(&udm, &supi, &info).await.map(Json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roaming_by_plmn() {
        let supi = "imsi-001010000000001";
        assert!(!roaming(None, supi));
        assert!(!roaming(Some(&json!({ "mcc": "001", "mnc": "01" })), supi));
        assert!(roaming(Some(&json!({ "mcc": "001", "mnc": "02" })), supi));
        let snpn = |mnc: &str| json!({ "mcc": "001", "mnc": mnc, "nid": "000007ed9d5" });
        assert!(!roaming(Some(&snpn("02")), supi), "in an SNPN");
        // At home in the one of both that the UDM is of.
        let plmn = json!({ "mcc": "001", "mnc": "01" });
        for (own, in_plmn, in_snpn) in [
            (None, true, false),
            (Some("000007ED9D5"), false, true),
            (Some("000007ed9d6"), false, false),
        ] {
            assert_eq!(at_home(own, &plmn, supi), in_plmn);
            assert_eq!(at_home(own, &snpn("01"), supi), in_snpn);
            assert!(!at_home(own, &snpn("02"), supi));
        }
    }

    #[test]
    fn provisioning_times() {
        let sent = json!({ "provisioningTime": "2026-12-23T10:00:00Z" });
        assert!(same_time(
            Some(&sent),
            &json!({ "provisioningTime": "2026-12-23T10:00:00.000+00:00" })
        ));
        assert!(!same_time(
            Some(&sent),
            &json!({ "provisioningTime": "2026-12-23T10:00:01Z" })
        ));
        assert!(!same_time(None, &sent));
    }
}
