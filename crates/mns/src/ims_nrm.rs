//! IMS NRM classes (TS 28.705), modelled by hand: 3GPP publishes their
//! solution set only as XML (TS 28.706), so there is no OpenAPI to
//! generate them from. They have the shape of the generated classes (TS
//! 28.532 JSON: `id`, `attributes`, one array per contained class).
//!
//! `HSSFunction` (TS 28.705 §4.3.5) is a `ManagedFunction` (TS 28.622)
//! with an optional `linkList`. As an SBI NF in a 5GS (TS 29.562) it also
//! takes what the 5GC NRM gives its functions for that, by the TS 28.541
//! types:
//!
//! - `managedNFProfile` (`ManagedNFProfile`): the NF instance ID reported
//!   back, its PLMN (`plmnList`, which also finds the NRF), and the
//!   operator's authorization policy;
//! - contained `ManagedNFService`s: the SBI's service access point.

use corus_sbi_models as m;
use serde::Deserialize;

/// TS 28.705 `HSSFunction`.
#[derive(Debug, Clone, Deserialize)]
pub struct HssFunctionSingle {
    pub id: Option<String>,
    pub attributes: Option<HssFunctionAttributes>,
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
pub struct HssFunctionAttributes {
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
}
