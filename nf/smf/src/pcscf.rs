//! P-CSCF discovery (TS 23.501 §5.16.3.1, §6.3.5): the P-CSCF addresses
//! a UE asks for in its protocol configuration options (TS 24.501
//! §6.4.1.2). Per DNN, from the NRF (P-CSCFs whose TS 29.510 `PcscfInfo`
//! lists the DNN, by their Gm addresses), else from configuration.
//!
//! NRF results are cached for their validity period and dropped when a
//! P-CSCF's status changes (`corus_sbi::nfstatus`), so a P-CSCF that
//! leaves is no longer given out.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde_json::Value;

use crate::Smf;
use crate::config::DnnConfig;

/// P-CSCF addresses for UEs, in order of preference.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PCscfs {
    pub v4: Vec<Ipv4Addr>,
    pub v6: Vec<Ipv6Addr>,
}

impl PCscfs {
    fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
}

impl Smf {
    /// The P-CSCFs of `dnn`: from the NRF if the DNN discovers them and
    /// it finds any, else those configured.
    pub(crate) async fn p_cscfs(&self, dnn: &DnnConfig) -> PCscfs {
        let configured = || PCscfs {
            v4: dnn.p_cscf.clone(),
            v6: dnn.p_cscf6.clone(),
        };
        let Some(nrf) = self.nrf.as_ref().filter(|_| dnn.p_cscf_discovery) else {
            return configured();
        };
        match nrf
            .discover_with("PCSCF", "SMF", &[], &[("dnn", dnn.dnn.clone())])
            .await
        {
            Ok(result) => {
                let profiles: Vec<Value> = result
                    .nf_instances
                    .iter()
                    .filter_map(|p| serde_json::to_value(p).ok())
                    .collect();
                let found = gm_addresses(&profiles);
                if found.is_empty() {
                    tracing::warn!(dnn = %dnn.dnn, "no P-CSCF found for the DNN");
                    return configured();
                }
                found
            }
            Err(e) => {
                tracing::warn!(error = %e, dnn = %dnn.dnn, "P-CSCF discovery failed");
                configured()
            }
        }
    }
}

/// The Gm addresses of discovered P-CSCF profiles, those of higher
/// priority (a lower `priority`) first, each once.
pub fn gm_addresses(profiles: &[Value]) -> PCscfs {
    let mut ordered: Vec<&Value> = profiles.iter().collect();
    ordered.sort_by_key(|p| p["priority"].as_u64().unwrap_or(0));
    let mut found = PCscfs::default();
    for profile in ordered {
        let infos = profile["pcscfInfoList"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.values());
        for info in infos {
            let texts = |key: &str| -> Vec<String> {
                info[key]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|a| a.as_str().map(str::to_string))
                    .collect()
            };
            for a in texts("gmIpv4Addresses").iter().filter_map(|a| a.parse().ok()) {
                if !found.v4.contains(&a) {
                    found.v4.push(a);
                }
            }
            for a in texts("gmIpv6Addresses").iter().filter_map(|a| a.parse().ok()) {
                if !found.v6.contains(&a) {
                    found.v6.push(a);
                }
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn gm_addresses_by_priority() {
        let profiles = [
            json!({ "priority": 2, "pcscfInfoList": { "1": { "gmIpv4Addresses": ["10.0.0.6"] } } }),
            json!({ "priority": 1, "pcscfInfoList": {
                "1": { "gmIpv4Addresses": ["10.0.0.5", "10.0.0.6"], "gmIpv6Addresses": ["fd00::5"] },
            } }),
            json!({ "ipv4Addresses": ["10.0.0.7"] }),
        ];
        assert_eq!(
            gm_addresses(&profiles),
            PCscfs {
                v4: vec![Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(10, 0, 0, 6)],
                v6: vec!["fd00::5".parse().unwrap()],
            }
        );
        assert!(gm_addresses(&[]).is_empty());
    }
}
