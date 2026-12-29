//! Checking a MOI against the NRM (TS 28.623 generic NRM, TS 28.541 5GC
//! NRM, TS 28.705 IMS NRM), by reading it into the models.

use corus_sbi_models as m;
use serde::de::DeserializeOwned;
use serde_json::Value;

fn check<T: DeserializeOwned>(node: &Value) -> Result<(), String> {
    serde_json::from_value::<T>(crate::tree::to_schema(node))
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Check `node`, a MOI of `class` with everything it contains. Classes
/// this producer does not know are refused.
pub fn check_class(class: &str, node: &Value) -> Result<(), String> {
    match class {
        "ManagedElement" => check::<m::ManagedElementSingle>(node),
        "VsDataContainer" => check::<m::VsDataContainerSingle>(node),
        "NtfSubscriptionControl" => check::<m::NtfSubscriptionControlSingle>(node),
        "HeartbeatControl" => check::<m::HeartbeatControlSingle>(node),
        "AmfFunction" => check::<m::AmfFunctionSingle>(node),
        "SmfFunction" => check::<m::SmfFunctionSingle>(node),
        "UpfFunction" => check::<m::UpfFunctionSingle>(node),
        "PcfFunction" => check::<m::PcfFunctionSingle>(node),
        "AusfFunction" => check::<m::AusfFunctionSingle>(node),
        "UdmFunction" => check::<m::UdmFunctionSingle>(node),
        "UdrFunction" => check::<m::UdrFunctionSingle>(node),
        "UdsfFunction" => check::<m::UdsfFunctionSingle>(node),
        "NrfFunction" => check::<m::NrfFunctionSingle>(node),
        "NssfFunction" => check::<m::NssfFunctionSingle>(node),
        "SmsfFunction" => check::<m::SmsfFunctionSingle>(node),
        "NgeirFunction" => check::<m::NgeirFunctionSingle>(node),
        "ScpFunction" => check::<m::ScpFunctionSingle>(node),
        "SeppFunction" => check::<m::SeppFunctionSingle>(node),
        "NefFunction" => check::<m::NefFunctionSingle>(node),
        "ChfFunction" => check::<m::ChfFunctionSingle>(node),
        "BSFFunction" => check::<m::BsfFunctionSingle>(node),
        "AanfFunction" => check::<m::AanfFunctionSingle>(node),
        // TS 28.705, modelled by hand (crate::ims_nrm); IBCFFunction is
        // corus's, in the same shape: TS 28.705 has no IBCF class.
        "HSSFunction" | "PCSCFFunction" | "ICSCFFunction" | "SCSFFunction" | "ASFunction" | "BGCFFunction"
        | "MRFCFunction" | "IBCFFunction" => check::<crate::ims_nrm::ImsFunctionSingle>(node),
        "ManagedNFService" => check::<m::ManagedNfServiceSingle>(node),
        "PredefinedPccRuleSet" => check::<m::PredefinedPccRuleSetSingle>(node),
        "Configurable5QISet" => check::<m::Configurable5QiSetSingle>(node),
        "EP_N2" => check::<m::EpN2Single>(node),
        "EP_N3" => check::<m::EpN3Single>(node),
        "EP_N4" => check::<m::EpN4Single>(node),
        "EP_N6" => check::<m::EpN6Single>(node),
        "EP_N32" => check::<m::EpN32Single>(node),
        other => Err(format!("{other} is not a class this producer manages")),
    }
}
