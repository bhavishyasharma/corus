//! Smoke tests: real TS 29.510 JSON through the generated models.

use corus_sbi_models::{NnrfNfManagementNfProfile, NnrfNfManagementNfType, NnrfNfManagementNfTypeKnown};
use serde_json::{Value, json};

/// An AMF registering with the NRF (TS 29.510 §5.2.2.2.2).
fn amf_profile() -> Value {
    json!({
        "nfInstanceId": "4947a69a-f61b-4bc1-b9da-47c9c5d14b64",
        "nfType": "AMF",
        "nfStatus": "REGISTERED",
        "heartBeatTimer": 10,
        "plmnList": [{ "mcc": "001", "mnc": "01" }],
        "sNssais": [{ "sst": 1, "sd": "010203" }],
        "ipv4Addresses": ["10.0.0.2"],
        "allowedNfTypes": ["SMF", "AUSF"],
        "amfInfo": {
            "amfSetId": "3f8",
            "amfRegionId": "ca",
            "guamiList": [{
                "plmnId": { "mcc": "001", "mnc": "01" },
                "amfId": "cafe00"
            }]
        },
        "nfServices": [{
            "serviceInstanceId": "0",
            "serviceName": "namf-comm",
            "versions": [{ "apiVersionInUri": "v1", "apiFullVersion": "1.3.0" }],
            "scheme": "http",
            "nfServiceStatus": "REGISTERED",
            "ipEndPoints": [{ "ipv4Address": "10.0.0.2", "port": 80 }]
        }]
    })
}

#[test]
fn nf_profile_round_trips() {
    let json = amf_profile();
    let profile: NnrfNfManagementNfProfile = serde_json::from_value(json.clone()).expect("deserialize NFProfile");
    assert!(matches!(
        profile.nf_type,
        NnrfNfManagementNfType::Known(NnrfNfManagementNfTypeKnown::Amf)
    ));
    assert_eq!(profile.nf_services.len(), 1);

    let back = serde_json::to_value(&profile).expect("serialize NFProfile");
    assert_eq!(back, json);
}

#[test]
fn unknown_nf_type_from_a_later_release_still_parses() {
    let mut json = amf_profile();
    json["nfType"] = json!("SOME_FUTURE_NF");
    let profile: NnrfNfManagementNfProfile = serde_json::from_value(json).expect("deserialize NFProfile");
    assert!(matches!(profile.nf_type, NnrfNfManagementNfType::Other(ref s) if s == "SOME_FUTURE_NF"));
}

#[test]
fn missing_mandatory_field_is_rejected() {
    let mut json = amf_profile();
    json.as_object_mut().unwrap().remove("nfInstanceId");
    assert!(serde_json::from_value::<NnrfNfManagementNfProfile>(json).is_err());
}
