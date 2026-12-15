//! Mobility restrictions (TS 23.501 §5.3.4.1): the subscription's service
//! area restriction, forbidden areas, RAT and core network type
//! restrictions (TS 29.503 `AccessAndMobilitySubscriptionData`), as the AMF
//! enforces them and tells the UE (Service Area List, TS 24.501 §9.11.3.49)
//! and the gNB (Mobility Restriction List, TS 38.413 §9.3.1.85).

use corus_nas::types::PlmnId;
use serde_json::{Value, json};

/// Where the UE may use services beyond registration and answering paging
/// (TS 23.501 §5.3.4.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceArea {
    /// Only these TACs are allowed (none, if empty).
    Allowed(Vec<u32>),
    /// These TACs are not allowed; all others are.
    NotAllowed(Vec<u32>),
}

/// The subscription's mobility restrictions. The default restricts nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MobilityRestrictions {
    pub service_area: Option<ServiceArea>,
    /// TACs where the UE may not communicate with the network at all.
    pub forbidden_tacs: Vec<u32>,
    /// Restricted RATs (TS 29.571 `RatType`: `NR`, `EUTRA`, …).
    pub restricted_rats: Vec<String>,
    /// Restricted core network types (`5GC`, `EPC`).
    pub restricted_core_networks: Vec<String>,
}

/// The TACs of a list of `Area`s (TS 29.571 §5.4.4.17); area codes, which
/// need the operator's mapping, are left out.
fn tacs(areas: &Value) -> Vec<u32> {
    areas
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|a| a["tacs"].as_array().into_iter().flatten())
        .filter_map(|t| u32::from_str_radix(t.as_str()?, 16).ok())
        .filter(|t| *t <= 0xff_ffff)
        .collect()
}

fn areas(tacs: &[u32]) -> Value {
    json!([{ "tacs": tacs.iter().map(|t| format!("{t:06x}")).collect::<Vec<_>>() }])
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str().map(str::to_string))
        .collect()
}

impl MobilityRestrictions {
    /// From access and mobility data: `serviceAreaRestriction`,
    /// `forbiddenAreas`, `ratRestrictions`, `coreNetworkTypeRestrictions`.
    pub fn from_am(am: &Value) -> Self {
        let restriction = &am["serviceAreaRestriction"];
        let listed = tacs(&restriction["areas"]);
        let service_area = match restriction["restrictionType"].as_str() {
            Some("ALLOWED_AREAS") => Some(ServiceArea::Allowed(listed)),
            Some("NOT_ALLOWED_AREAS") if !listed.is_empty() => Some(ServiceArea::NotAllowed(listed)),
            _ => None,
        };
        MobilityRestrictions {
            service_area,
            forbidden_tacs: tacs(&am["forbiddenAreas"]),
            restricted_rats: strings(&am["ratRestrictions"]),
            restricted_core_networks: strings(&am["coreNetworkTypeRestrictions"]),
        }
    }

    /// As `UeContext` attributes (TS 29.518 §6.1.6.2.25):
    /// `serviceAreaRestriction`, `forbiddenAreaList`, `restrictedRatList`,
    /// `restrictedCoreNwTypeList`.
    pub fn to_ue_context(&self, ue_context: &mut Value) {
        match &self.service_area {
            Some(ServiceArea::Allowed(t)) => {
                ue_context["serviceAreaRestriction"] = json!({ "restrictionType": "ALLOWED_AREAS", "areas": areas(t) });
            }
            Some(ServiceArea::NotAllowed(t)) => {
                ue_context["serviceAreaRestriction"] =
                    json!({ "restrictionType": "NOT_ALLOWED_AREAS", "areas": areas(t) });
            }
            None => {}
        }
        if !self.forbidden_tacs.is_empty() {
            ue_context["forbiddenAreaList"] = areas(&self.forbidden_tacs);
        }
        if !self.restricted_rats.is_empty() {
            ue_context["restrictedRatList"] = json!(self.restricted_rats);
        }
        if !self.restricted_core_networks.is_empty() {
            ue_context["restrictedCoreNwTypeList"] = json!(self.restricted_core_networks);
        }
    }

    /// From `UeContext` attributes, as [`Self::to_ue_context`] writes them.
    pub fn from_ue_context(c: &Value) -> Self {
        Self::from_am(&json!({
            "serviceAreaRestriction": c["serviceAreaRestriction"],
            "forbiddenAreas": c["forbiddenAreaList"],
            "ratRestrictions": c["restrictedRatList"],
            "coreNetworkTypeRestrictions": c["restrictedCoreNwTypeList"],
        }))
    }

    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether the UE may use services in `tac` (it is in an allowed area,
    /// or not in a non-allowed one).
    pub fn allowed_in(&self, tac: u32) -> bool {
        match &self.service_area {
            None => true,
            Some(ServiceArea::Allowed(t)) => t.contains(&tac),
            Some(ServiceArea::NotAllowed(t)) => !t.contains(&tac),
        }
    }

    pub fn forbidden_in(&self, tac: u32) -> bool {
        self.forbidden_tacs.contains(&tac)
    }

    pub fn rat_restricted(&self, rat: &str) -> bool {
        self.restricted_rats.iter().any(|r| r == rat)
    }

    pub fn core_network_restricted(&self, core: &str) -> bool {
        self.restricted_core_networks.iter().any(|c| c == core)
    }

    /// The Service Area List IE's value (TS 24.501 §9.11.3.49) for the
    /// serving PLMN: partial lists of up to 16 TACs ("type of list" 00);
    /// "all TAIs of the PLMN" (11) not allowed, for an empty allowed area,
    /// or allowed, without a service area restriction. The IE holds at most
    /// 112 octets: TACs beyond 32 are left out.
    pub fn service_area_list(&self, plmn: &PlmnId) -> Vec<u8> {
        let plmn = plmn.encode().expect("configured PLMNs are valid");
        let (not_allowed, tacs) = match &self.service_area {
            Some(ServiceArea::Allowed(t)) => (false, t.as_slice()),
            Some(ServiceArea::NotAllowed(t)) => (true, t.as_slice()),
            None => (false, &[][..]),
        };
        let mut value = Vec::new();
        if tacs.is_empty() {
            let allowed_type = if self.service_area.is_some() { 0x80 } else { 0 };
            value.push(allowed_type | 0b11 << 5);
            value.extend_from_slice(&plmn);
            return value;
        }
        for chunk in tacs.chunks(16).take(2) {
            value.push(if not_allowed { 0x80 } else { 0 } | (chunk.len() as u8 - 1));
            value.extend_from_slice(&plmn);
            for tac in chunk {
                value.extend_from_slice(&tac.to_be_bytes()[1..]);
            }
        }
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_access_and_mobility_data() {
        let am = json!({
            "serviceAreaRestriction": {
                "restrictionType": "ALLOWED_AREAS",
                "areas": [{ "tacs": ["000001", "000002"] }, { "areaCode": "north" }],
            },
            "forbiddenAreas": [{ "tacs": ["0000ff"] }],
            "ratRestrictions": ["EUTRA"],
            "coreNetworkTypeRestrictions": ["EPC"],
        });
        let r = MobilityRestrictions::from_am(&am);
        assert_eq!(r.service_area, Some(ServiceArea::Allowed(vec![1, 2])));
        assert!(r.allowed_in(2) && !r.allowed_in(3));
        assert!(r.forbidden_in(0xff));
        assert!(r.rat_restricted("EUTRA") && !r.rat_restricted("NR"));
        assert!(r.core_network_restricted("EPC"));

        let mut c = json!({});
        r.to_ue_context(&mut c);
        assert_eq!(MobilityRestrictions::from_ue_context(&c), r);
        assert!(MobilityRestrictions::from_am(&json!({})).is_empty());
    }

    #[test]
    fn service_area_list() {
        let plmn = PlmnId::new("001", "01");
        let allowed = MobilityRestrictions {
            service_area: Some(ServiceArea::Allowed(vec![1, 0x0a0b0c])),
            ..Default::default()
        };
        assert_eq!(
            allowed.service_area_list(&plmn),
            vec![0x01, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x01, 0x0a, 0x0b, 0x0c]
        );
        let not_allowed = MobilityRestrictions {
            service_area: Some(ServiceArea::NotAllowed(vec![7])),
            ..Default::default()
        };
        assert_eq!(
            not_allowed.service_area_list(&plmn),
            vec![0x80, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x07]
        );
        let nowhere = MobilityRestrictions {
            service_area: Some(ServiceArea::Allowed(vec![])),
            ..Default::default()
        };
        assert_eq!(nowhere.service_area_list(&plmn), vec![0xe0, 0x00, 0xf1, 0x10]);
        let many = MobilityRestrictions {
            service_area: Some(ServiceArea::Allowed((1..=40).collect())),
            ..Default::default()
        };
        assert_eq!(many.service_area_list(&plmn).len(), 2 * (4 + 16 * 3));
        assert_eq!(
            MobilityRestrictions::default().service_area_list(&plmn),
            vec![0x60, 0x00, 0xf1, 0x10],
            "all allowed"
        );
    }
}
