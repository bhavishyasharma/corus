//! IMS NRM classes (TS 28.705), modelled by hand: 3GPP publishes their
//! solution set only as XML (TS 28.706), so there is no OpenAPI to
//! generate them from. They have the shape of the generated classes (TS
//! 28.532 JSON: `id`, `attributes`, one array per contained class).
//!
//! The functions corus implements all have the same shape: a
//! `ManagedFunction` (TS 28.622) with an optional `linkList`:
//!
//! - `HSSFunction` (§4.3.5);
//! - `PCSCFFunction` (§4.3.12), `ICSCFFunction` (§4.3.6) and
//!   `SCSFFunction` (§4.3.13, the S-CSCF, so spelled), which take
//!   `linkList` from the abstract `CSCFFunction` (§4.3.4);
//! - `ASFunction` (§4.3.1): an application server, such as the MMTel AS;
//! - `BGCFFunction` (§4.3.2);
//! - `MRFCFunction`: the MRF, whose media function (TS 28.705's
//!   `MRFPFunction`) is in the same NF, so has no MOI of its own;
//! - `IBCFFunction`: not TS 28.705's, which has no IBCF class, but
//!   corus's, in the same shape (ADR 0021).
//!
//! Those that are NFs of a 5GS (they register with the NRF; the HSS and
//! S-CSCF serve an SBI) also take what the 5GC NRM gives its functions
//! for that, by the TS 28.541 types (the BGCF, which has no NF type in
//! TS 29.510, takes neither):
//!
//! - `managedNFProfile` (`ManagedNFProfile`): the NF instance ID reported
//!   back, its PLMN (`plmnList`, which also finds the NRF), and the
//!   operator's authorization policy;
//! - contained `ManagedNFService`s: the SBI's service access point.
//!
//! TS 28.705 has no endpoint classes: where a CSCF listens for SIP is
//! its vendor data.

use corus_sbi_models as m;
use serde::Deserialize;

/// A TS 28.705 function: `HSSFunction`, `PCSCFFunction`,
/// `ICSCFFunction`, `SCSFFunction`, `ASFunction`, `BGCFFunction`,
/// `MRFCFunction`, or corus's `IBCFFunction`.
#[derive(Debug, Clone, Deserialize)]
pub struct ImsFunctionSingle {
    pub id: Option<String>,
    pub attributes: Option<ImsFunctionAttributes>,
    #[serde(rename = "objectClass")]
    pub object_class: Option<String>,
    #[serde(rename = "objectInstance")]
    pub object_instance: Option<String>,
    #[serde(rename = "ManagedNFService")]
    pub managed_nf_service: Option<m::ManagedNfServiceMultiple>,
    #[serde(rename = "VsDataContainer")]
    pub vs_data_container: Option<m::VsDataContainerMultiple>,
    #[serde(flatten)]
    pub contained: m::ManagedFunctionNcO,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ImsFunctionAttributes {
    #[serde(flatten)]
    pub managed_function: m::ManagedFunctionAttr,
    /// DNs of the `Link` MOIs that end at this function.
    #[serde(rename = "linkList")]
    pub link_list: Option<Vec<String>>,
    #[serde(rename = "managedNFProfile")]
    pub managed_nf_profile: Option<m::ManagedNfProfile>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::validate::check_class;

    #[test]
    fn hss_function() {
        let hss = json!({
            "id": "1",
            "attributes": {
                "userLabel": "hss",
                "linkList": ["ManagedElement=a,Link_HSS_SCSCF=1"],
                "managedNFProfile": { "nfInstanceID": "4947a69a-f61b-4bc1-b9da-47c9c5d14b64", "plmnList": [{ "mcc": "001", "mnc": "01" }] },
            },
            "ManagedNFService": [{ "id": "sbi", "attributes": { "sAP": { "host": "127.0.0.1", "port": 7792 } } }],
        });
        check_class("HSSFunction", &hss).unwrap();
        let bad = json!({ "id": "1", "attributes": { "priorityLabel": "high" } });
        assert!(check_class("HSSFunction", &bad).is_err());
    }

    #[test]
    fn cscf_functions() {
        let cscf = json!({
            "id": "1",
            "attributes": {
                "userLabel": "cscf",
                "managedNFProfile": { "plmnList": [{ "mcc": "001", "mnc": "01" }] },
            },
            "VsDataContainer": [{ "id": "corus", "attributes": { "vsDataType": "corus-pcscf", "vsData": {} } }],
        });
        for class in [
            "PCSCFFunction",
            "ICSCFFunction",
            "SCSFFunction",
            "ASFunction",
            "MRFCFunction",
        ] {
            check_class(class, &cscf).unwrap();
        }
        assert!(check_class("SCSCFFunction", &cscf).is_err(), "not a TS 28.705 class");
    }
}
