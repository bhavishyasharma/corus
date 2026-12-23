//! Nausf_SoRProtection and Nausf_UPUProtection (TS 29.509 §5.3, §5.4; TS
//! 33.501 §6.14, §6.15, §14.1.3, §14.1.4): for the UDM, the AUSF protects
//! steering of roaming information and UE parameters updates with the UE's
//! K_AUSF, so that the UE can tell they come from its home network.
//!
//! Each MAC uses the next value of the SUPI's counter (CounterSoR or
//! CounterUPU), which starts at 1 with each K_AUSF. When the counter is
//! about to wrap around the service is suspended for the UE until it
//! authenticates again.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::routing::post;
use base64::Engine;
use corus_crypto::kdf;
use corus_nas::types::{Nssai, PlmnId, SNssai};
use corus_sbi::{Cause, Json, SbiError};
use http::StatusCode;
use serde_json::{Value, json};

use crate::Ausf;

pub const SOR_BASE_PATH: &str = "/nausf-sorprotection/v1";
pub const UPU_BASE_PATH: &str = "/nausf-upuprotection/v1";

/// The last counter value used: the next would wrap around.
const LAST_COUNTER: u16 = 0xffff;

/// The most PLMN IDs a SoR list may have (TS 24.501 §9.11.3.51).
const MAX_PLMNS: usize = 16;

pub fn router(ausf: Arc<Ausf>) -> Router {
    Router::new()
        .route(&format!("{SOR_BASE_PATH}/{{supi}}/ue-sor"), post(protect_sor))
        .route(&format!("{UPU_BASE_PATH}/{{supi}}/ue-upu"), post(protect_upu))
        .with_state(ausf)
}

/// Which counter.
#[derive(Clone, Copy)]
enum Counter {
    Sor,
    Upu,
}

/// `POST /{supi}/ue-sor` (Nausf_SoRProtection_Protect): SoR-MAC-I_AUSF and
/// CounterSoR, and SoR-XMAC-I_UE when an acknowledgement is asked
/// (TS 33.501 §14.1.3, Annex A.17, A.18).
async fn protect_sor(
    State(ausf): State<Arc<Ausf>>,
    Path(supi): Path<String>,
    Json(info): Json<Value>,
) -> Result<Json<Value>, SbiError> {
    let ack = info["ackInd"].as_bool().ok_or_else(|| missing("ackInd"))?;
    let (header, list) = sor_input(&info, ack)?;
    let (counter, kausf) = next_counter(&ausf, &supi, Counter::Sor).await?;
    let mut answer = json!({
        "sorMacIausf": hex::encode(kdf::sor_mac_iausf(&kausf, header, counter, list.as_deref())),
        "counterSor": format!("{counter:04x}"),
    });
    if ack {
        answer["sorXmacIue"] = json!(hex::encode(kdf::sor_mac_iue(&kausf, counter)));
    }
    tracing::info!(%supi, counter, ack, "steering of roaming information protected");
    Ok(Json(answer))
}

/// `POST /{supi}/ue-upu` (Nausf_UPUProtection_Protect): UPU-MAC-I_AUSF and
/// CounterUPU, and UPU-XMAC-I_UE when an acknowledgement is asked
/// (TS 33.501 §14.1.4, Annex A.19, A.20).
async fn protect_upu(
    State(ausf): State<Arc<Ausf>>,
    Path(supi): Path<String>,
    Json(info): Json<Value>,
) -> Result<Json<Value>, SbiError> {
    let ack = info["upuAckInd"].as_bool().ok_or_else(|| missing("upuAckInd"))?;
    let data = upu_input(&info)?;
    let (counter, kausf) = next_counter(&ausf, &supi, Counter::Upu).await?;
    let mut answer = json!({
        "upuMacIausf": hex::encode(kdf::upu_mac_iausf(&kausf, &data, counter)),
        "counterUpu": format!("{counter:04x}"),
    });
    if ack {
        answer["upuXmacIue"] = json!(hex::encode(kdf::upu_mac_iue(&kausf, counter)));
    }
    tracing::info!(%supi, counter, ack, "UE parameters update protected");
    Ok(Json(answer))
}

/// The SUPI's K_AUSF and the counter value to use, the counter stepped.
async fn next_counter(ausf: &Ausf, supi: &str, which: Counter) -> Result<(u16, [u8; 32]), SbiError> {
    let taken = ausf
        .keys
        .update(supi, |kept| {
            let counter = match which {
                Counter::Sor => &mut kept.counter_sor,
                Counter::Upu => &mut kept.counter_upu,
            };
            step(counter).map(|value| (value, kept.kausf))
        })
        .await
        .map_err(|e| {
            tracing::error!(%supi, error = %e, "reading K_AUSF failed");
            SbiError::new(Cause::SystemFailure, "K_AUSF could not be read")
        })?;
    match taken {
        None => Err(SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
            format!("no K_AUSF for {supi}: the UE has not authenticated"),
        )),
        Some(None) => {
            tracing::warn!(%supi, "counter about to wrap around: protection suspended until the UE authenticates");
            Err(SbiError::without_cause(
                StatusCode::FORBIDDEN,
                "the counter is about to wrap around: protection is suspended until the UE authenticates again",
            ))
        }
        Some(Some(taken)) => Ok(taken),
    }
}

/// The counter value to use, the counter stepped; none when it is about
/// to wrap around (TS 33.501 §6.14.2.1, §6.15.2.1). 0 is never used: a
/// K_AUSF kept before counters started at 1 starts at 1 too.
fn step(counter: &mut u16) -> Option<u16> {
    let value = (*counter).max(1);
    if value == LAST_COUNTER {
        return None;
    }
    *counter = value + 1;
    Some(value)
}

/// The SoR header and the octets beyond octet 22 of the SoR transparent
/// container (TS 24.501 §9.11.3.51; TS 33.501 Annex A.17): as the UDM gave
/// them (`sorTransparentInfo`, with its `sorHeader`), or from the steering
/// container (a PLMN ID and access technology list, or a secured packet),
/// or none.
fn sor_input(info: &Value, ack: bool) -> Result<(u8, Option<Vec<u8>>), SbiError> {
    let given_header = info
        .get("sorHeader")
        .map(|h| bytes(h, "sorHeader"))
        .transpose()?
        .map(|h| match h.as_slice() {
            // SOR data type 0: steering of roaming information.
            [octet] if octet & 0x01 == 0 => Ok(*octet),
            _ => Err(incorrect("sorHeader", "one octet, of SOR data type 0")),
        })
        .transpose()?;
    if let Some(transparent) = info.get("sorTransparentInfo") {
        let header = given_header.ok_or_else(|| missing("sorHeader"))?;
        return Ok((header, Some(bytes(transparent, "sorTransparentInfo")?)));
    }
    // SOR header bits: 2 list indication, 3 list type, 4 ACK.
    let ack_bit = if ack { 0x08 } else { 0 };
    let (header, list) = match info.get("steeringContainer") {
        None => (ack_bit, None),
        Some(Value::String(_)) => {
            let packet = bytes(&info["steeringContainer"], "steeringContainer")?;
            (ack_bit | 0x02, Some(packet))
        }
        Some(Value::Array(entries)) => (ack_bit | 0x04 | 0x02, Some(plmn_list(entries)?)),
        Some(_) => return Err(incorrect("steeringContainer", "a list or a secured packet")),
    };
    Ok((given_header.unwrap_or(header), list))
}

/// A PLMN ID and access technology list (TS 24.501 figure 9.11.3.51.3):
/// each PLMN ID (TS 24.008) and its access technology identifier (TS
/// 31.102 §4.2.5).
fn plmn_list(entries: &[Value]) -> Result<Vec<u8>, SbiError> {
    if entries.is_empty() || entries.len() > MAX_PLMNS {
        return Err(incorrect("steeringContainer", "1 to 16 PLMNs"));
    }
    let mut out = Vec::with_capacity(5 * entries.len());
    for entry in entries {
        let plmn = &entry["plmnId"];
        let (Some(mcc), Some(mnc)) = (plmn["mcc"].as_str(), plmn["mnc"].as_str()) else {
            return Err(incorrect("steeringContainer", "a PLMN ID without MCC and MNC"));
        };
        let id = PlmnId::new(mcc, mnc)
            .encode()
            .map_err(|_| incorrect("steeringContainer", "an invalid PLMN ID"))?;
        let mut access = [0u8; 2];
        for tech in entry["accessTechList"].as_array().into_iter().flatten() {
            let (byte, bits) = tech
                .as_str()
                .and_then(access_technology)
                .ok_or_else(|| incorrect("steeringContainer", "an unknown access technology"))?;
            access[byte] |= bits;
        }
        out.extend_from_slice(&id);
        out.extend_from_slice(&access);
    }
    Ok(out)
}

/// An access technology's bits in the access technology identifier (TS
/// 31.102 §4.2.5): the byte and its bits. Modes of E-UTRAN (bits 7–5) and
/// GSM (bits 8, 4, 3) combine as tables 4.2.5.1 and 4.2.5.2 code them.
fn access_technology(tech: &str) -> Option<(usize, u8)> {
    Some(match tech {
        "UTRAN" => (0, 0x80),
        "EUTRAN_IN_WBS1_MODE_AND_NBS1_MODE" => (0, 0x40),
        "EUTRAN_IN_NBS1_MODE_ONLY" => (0, 0x50),
        "EUTRAN_IN_WBS1_MODE_ONLY" => (0, 0x60),
        "NR" => (0, 0x08),
        "SATELLITE_NG_RAN" => (0, 0x04),
        "GSM_AND_ECGSM_IoT" => (1, 0x80),
        "GSM_WITHOUT_ECGSM_IoT" => (1, 0x84),
        "ECGSM_IoT_ONLY" => (1, 0x88),
        "GSM_COMPACT" => (1, 0x40),
        "CDMA_HRPD" => (1, 0x20),
        "CDMA_1xRTT" => (1, 0x10),
        _ => return None,
    })
}

/// The UE parameters update list (TS 24.501 §9.11.3.53A from octet 23):
/// as the UDM gave it (`upuTransparentInfo`), or from `upuDataList`, each
/// data set as its type, length and contents.
fn upu_input(info: &Value) -> Result<Vec<u8>, SbiError> {
    if let Some(transparent) = info.get("upuTransparentInfo") {
        return bytes(transparent, "upuTransparentInfo");
    }
    let list = info["upuDataList"]
        .as_array()
        .filter(|l| !l.is_empty())
        .ok_or_else(|| missing("upuDataList"))?;
    let mut out = Vec::new();
    for data in list {
        let Some(fields) = data.as_object() else {
            return Err(incorrect("upuDataList", "not an object"));
        };
        for name in fields.keys() {
            if !["secPacket", "defaultConfNssai", "routingId", "drei", "aol"].contains(&name.as_str()) {
                return Err(SbiError::without_cause(
                    StatusCode::NOT_IMPLEMENTED,
                    format!("UE parameters update data {name} is not supported; send upuTransparentInfo"),
                ));
            }
        }
        if let Some(packet) = data.get("secPacket") {
            push_set(&mut out, 0x01, &bytes(packet, "secPacket")?);
        }
        if let Some(nssai) = data.get("defaultConfNssai") {
            push_set(&mut out, 0x02, &default_nssai(nssai)?);
        }
        if data.get("drei").is_some() || data.get("aol").is_some() {
            let flag = |name: &str| data[name].as_bool().unwrap_or(false);
            let octet = u8::from(flag("drei")) | u8::from(flag("aol")) << 1;
            push_set(&mut out, 0x03, &[octet]);
        }
        if let Some(ri) = data.get("routingId") {
            push_set(&mut out, 0x04, &routing_indicator(ri)?);
        }
    }
    Ok(out)
}

/// One UE parameters update data set: type, two-octet length, contents.
fn push_set(out: &mut Vec<u8>, kind: u8, contents: &[u8]) {
    out.push(kind);
    out.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    out.extend_from_slice(contents);
}

/// The value part of the NSSAI IE (TS 24.501 §9.11.3.37).
fn default_nssai(nssai: &Value) -> Result<Vec<u8>, SbiError> {
    let mut slices = Vec::new();
    for s in nssai.as_array().into_iter().flatten() {
        let sst = s["sst"]
            .as_u64()
            .and_then(|v| u8::try_from(v).ok())
            .ok_or_else(|| incorrect("defaultConfNssai", "an S-NSSAI without an SST"))?;
        let sd = match s.get("sd").and_then(Value::as_str) {
            None => None,
            Some(sd) => Some(
                hex::decode(sd)
                    .ok()
                    .and_then(|v| <[u8; 3]>::try_from(v).ok())
                    .ok_or_else(|| incorrect("defaultConfNssai", "an invalid SD"))?,
            ),
        };
        slices.push(SNssai::new(sst, sd));
    }
    if slices.is_empty() {
        return Err(incorrect("defaultConfNssai", "no S-NSSAI"));
    }
    Ok(Nssai(slices).encode())
}

/// A routing indicator as in the 5GS mobile identity (TS 24.501
/// §9.11.3.4): four BCD digits, unused ones 0xF.
fn routing_indicator(ri: &Value) -> Result<[u8; 2], SbiError> {
    let digits: Vec<u8> = ri
        .as_str()
        .filter(|s| (1..=4).contains(&s.len()))
        .and_then(|s| s.chars().map(|c| c.to_digit(10).map(|d| d as u8)).collect())
        .ok_or_else(|| incorrect("routingId", "1 to 4 digits"))?;
    let d = |i: usize| digits.get(i).copied().unwrap_or(0x0f);
    Ok([d(1) << 4 | d(0), d(3) << 4 | d(2)])
}

fn bytes(value: &Value, name: &str) -> Result<Vec<u8>, SbiError> {
    value
        .as_str()
        .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
        .ok_or_else(|| incorrect(name, "not base64"))
}

fn missing(name: &str) -> SbiError {
    SbiError::new(Cause::MandatoryIeMissing, format!("{name} is missing")).with_invalid_param(name, "missing")
}

fn incorrect(name: &str, reason: &str) -> SbiError {
    SbiError::new(Cause::MandatoryIeIncorrect, format!("{name}: {reason}")).with_invalid_param(name, reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters() {
        let mut counter = 0;
        assert_eq!(step(&mut counter), Some(1));
        assert_eq!(step(&mut counter), Some(2));
        assert_eq!(counter, 3);
        let mut counter = LAST_COUNTER - 1;
        assert_eq!(step(&mut counter), Some(LAST_COUNTER - 1));
        assert_eq!(step(&mut counter), None, "suspended before wrapping around");
        assert_eq!(counter, LAST_COUNTER);
    }

    #[test]
    fn sor_headers_and_lists() {
        let list = json!({ "ackInd": true, "steeringContainer": [
            { "plmnId": { "mcc": "001", "mnc": "01" }, "accessTechList": ["NR", "EUTRAN_IN_WBS1_MODE_ONLY"] },
            { "plmnId": { "mcc": "310", "mnc": "260" }, "accessTechList": ["GSM_WITHOUT_ECGSM_IoT", "ECGSM_IoT_ONLY"] },
        ]});
        let (header, octets) = sor_input(&list, true).unwrap();
        assert_eq!(header, 0x0e, "list indication, list type 1, ACK");
        assert_eq!(
            octets.unwrap(),
            [0x00, 0xf1, 0x10, 0x68, 0x00, 0x13, 0x00, 0x62, 0x00, 0x8c]
        );

        let packet = json!({ "ackInd": false, "steeringContainer": "AQID" });
        assert_eq!(sor_input(&packet, false).unwrap(), (0x02, Some(vec![1, 2, 3])));
        let none = json!({ "ackInd": false });
        assert_eq!(sor_input(&none, false).unwrap(), (0x00, None));

        let given = json!({ "ackInd": true, "sorHeader": "Hg==", "sorTransparentInfo": "AQI=" });
        assert_eq!(sor_input(&given, true).unwrap(), (0x1e, Some(vec![1, 2])));
        assert!(sor_input(&json!({ "ackInd": true, "sorTransparentInfo": "AQI=" }), true).is_err());
        assert!(
            sor_input(&json!({ "ackInd": true, "sorHeader": "AQ==" }), true).is_err(),
            "SOR data type 1"
        );
        let unknown = json!({ "ackInd": true, "steeringContainer": [{ "plmnId": { "mcc": "001", "mnc": "01" }, "accessTechList": ["WLAN"] }] });
        assert!(sor_input(&unknown, true).is_err());
    }

    #[test]
    fn upu_lists() {
        let info = json!({ "upuAckInd": true, "upuDataList": [
            { "routingId": "12" },
            { "defaultConfNssai": [{ "sst": 1 }, { "sst": 2, "sd": "000001" }] },
            { "drei": true, "aol": false },
            { "secPacket": "AQI=" },
        ]});
        assert_eq!(
            upu_input(&info).unwrap(),
            [
                &[0x04, 0x00, 0x02, 0x21, 0xff][..],
                &[0x02, 0x00, 0x07, 0x01, 0x01, 0x04, 0x02, 0x00, 0x00, 0x01],
                &[0x03, 0x00, 0x01, 0x01],
                &[0x01, 0x00, 0x02, 0x01, 0x02],
            ]
            .concat()
        );
        let transparent = json!({ "upuAckInd": false, "upuDataList": [{}], "upuTransparentInfo": "AQI=" });
        assert_eq!(upu_input(&transparent).unwrap(), [1, 2]);
        let unsupported = json!({ "upuAckInd": false, "upuDataList": [{ "dreiEps": true }] });
        assert_eq!(upu_input(&unsupported).unwrap_err().status, StatusCode::NOT_IMPLEMENTED);
    }
}
