//! P-CSCF discovery (TS 23.501 §5.16.3.1, §6.3.5): the P-CSCF addresses
//! a UE asks for in its protocol configuration options (TS 24.501
//! §6.4.1.2). Per DNN, from the NRF (P-CSCFs whose TS 29.510 `PcscfInfo`
//! lists the DNN, by their Gm addresses), else from configuration.
//!
//! NRF results are cached for their validity period and dropped when a
//! P-CSCF's status changes (`corus_sbi::nfstatus`), so a P-CSCF that
//! leaves is no longer given out.
//!
//! P-CSCF restoration (TS 23.380 §5.8): told that the P-CSCF of an IMS
//! session (one whose UE asked for P-CSCFs) failed, by the UDM
//! (`PcscfRestorationNotification`, §5.8.4.2) or the PCF
//! (`pcscfRestIndication`, §5.8.5.2), the SMF has the UE pick another:
//!
//! - a UE that supports P-CSCF re-selection gets a new P-CSCF list in a
//!   PDU SESSION MODIFICATION COMMAND (§5.8.2.2), without the failed
//!   P-CSCF. The notification names it by its address towards the IMS
//!   core (Mw); a discovered P-CSCF whose profile has that address is left
//!   out by its Gm addresses (NOTE 1), as is a P-CSCF whose Gm address it
//!   is.
//! - other UEs, or when no other P-CSCF is left, have the session released
//!   with cause #39 "reactivation requested" (§5.8.2.4); the UE
//!   establishes it again, and is given P-CSCFs then.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use serde_json::Value;

use crate::Smf;
use crate::config::DnnConfig;
use crate::gsm::{self, cause};
use crate::session::PendingKind;

/// How long to wait before trying again while the UE has a command to
/// answer.
const PENDING_RETRY: std::time::Duration = std::time::Duration::from_secs(1);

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
        self.p_cscfs_without(dnn, &Value::Null).await
    }

    /// [`Smf::p_cscfs`] less the `failed` P-CSCF (a TS 29.503
    /// `PcscfAddress`, or null).
    async fn p_cscfs_without(&self, dnn: &DnnConfig, failed: &Value) -> PCscfs {
        let configured = || PCscfs {
            v4: dnn.p_cscf.clone(),
            v6: dnn.p_cscf6.clone(),
        };
        let Some(nrf) = self.nrf.as_ref().filter(|_| dnn.p_cscf_discovery) else {
            return without(configured(), failed);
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
                    .filter(|p| !is_failed(p, failed))
                    .collect();
                let found = without(gm_addresses(&profiles), failed);
                if found.is_empty() && failed.is_null() {
                    tracing::warn!(dnn = %dnn.dnn, "no P-CSCF found for the DNN");
                    return configured();
                }
                found
            }
            Err(e) => {
                tracing::warn!(error = %e, dnn = %dnn.dnn, "P-CSCF discovery failed");
                without(configured(), failed)
            }
        }
    }

    /// P-CSCF restoration for the session (see the module): `failed` is
    /// the failed P-CSCF's `PcscfAddress`, or null. Nothing for a session
    /// that is not an IMS session.
    pub(crate) fn restore_p_cscf<'a>(
        self: &'a Arc<Self>,
        reference: &'a str,
        failed: Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(self.restore_p_cscf_now(reference, failed))
    }

    async fn restore_p_cscf_now(self: &Arc<Self>, reference: &str, failed: Value) {
        let Ok(c) = self.context(reference) else { return };
        let (supi, psi) = (c.supi.clone(), c.pdu_session_id);
        if c.p_cscf_asked == (false, false) {
            tracing::info!(%supi, psi, "P-CSCF restoration: not an IMS session");
            return;
        }
        let releasing = c
            .pending
            .as_ref()
            .is_some_and(|p| matches!(p.kind, PendingKind::Release));
        if releasing {
            return;
        }
        let list = match (c.p_cscf_reselection, self.dnn(&c.dnn, &c.s_nssai)) {
            (true, Some(dnn)) => {
                let all = self.p_cscfs_without(&dnn.config, &failed).await;
                PCscfs {
                    v4: if c.p_cscf_asked.0 { all.v4 } else { Vec::new() },
                    v6: if c.p_cscf_asked.1 { all.v6 } else { Vec::new() },
                }
            }
            _ => PCscfs::default(),
        };
        if list.is_empty() {
            tracing::info!(%supi, psi, reselection = c.p_cscf_reselection, "P-CSCF restoration: the session is released for reactivation");
            self.release_by_network(reference, cause::REACTIVATION_REQUESTED).await;
            return;
        }
        // One command at a time.
        if c.pending.is_some() {
            let (smf, reference) = (self.clone(), reference.to_string());
            tokio::spawn(async move {
                tokio::time::sleep(PENDING_RETRY).await;
                smf.restore_p_cscf(&reference, failed).await;
            });
            return;
        }
        tracing::info!(%supi, psi, p_cscf = ?list.v4, p_cscf6 = ?list.v6, "P-CSCF restoration: a new P-CSCF list for the UE");
        let command = gsm::p_cscf_command(psi, &list.v4, &list.v6);
        // The UE's QoS stays: nothing to undo if it refuses.
        let unchanged = PendingKind::Modification {
            policy: c.policy_at_ue,
            qos: Box::new(c.qos_at_ue.clone()),
        };
        let id = self.expect_answer(reference, unchanged, command.clone());
        match self.n1n2_transfer(&c, Some(command), None).await {
            Ok(_) => self.watch(reference, id),
            Err(e) => {
                tracing::warn!(%supi, psi, error = %e, "P-CSCF restoration: N1N2 transfer failed");
                self.answered(reference, false);
            }
        }
    }
}

/// The addresses of a `PcscfAddress` (null for none): IPv4, IPv6, FQDN.
fn failed_addresses(failed: &Value) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>, Option<String>) {
    let parsed = |key: &str| -> Vec<String> {
        failed[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| a.as_str().map(str::to_string))
            .collect()
    };
    (
        parsed("ipv4Addrs").iter().filter_map(|a| a.parse().ok()).collect(),
        parsed("ipv6Addrs").iter().filter_map(|a| a.parse().ok()).collect(),
        failed["fqdn"]
            .as_str()
            .map(|f| f.trim_end_matches('.').to_ascii_lowercase()),
    )
}

/// Whether a discovered P-CSCF's profile is the failed P-CSCF: its
/// addresses (`ipv4Addresses`, `ipv6Addresses`, `fqdn`) name it.
fn is_failed(profile: &Value, failed: &Value) -> bool {
    let (v4, v6, fqdn) = failed_addresses(failed);
    let has = |key: &str, wanted: &dyn Fn(&str) -> bool| {
        profile[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(wanted)
    };
    has("ipv4Addresses", &|a| a.parse().is_ok_and(|a: Ipv4Addr| v4.contains(&a)))
        || has("ipv6Addresses", &|a| a.parse().is_ok_and(|a: Ipv6Addr| v6.contains(&a)))
        || fqdn.as_deref().is_some_and(|f| {
            profile["fqdn"]
                .as_str()
                .is_some_and(|p| p.trim_end_matches('.').eq_ignore_ascii_case(f))
        })
}

/// `list` less the failed P-CSCF's addresses, where they are Gm
/// addresses.
fn without(mut list: PCscfs, failed: &Value) -> PCscfs {
    let (v4, v6, _) = failed_addresses(failed);
    list.v4.retain(|a| !v4.contains(a));
    list.v6.retain(|a| !v6.contains(a));
    list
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

    #[test]
    fn the_failed_p_cscf_is_left_out() {
        // Reached at 10.1.0.5 from the IMS core (Mw), by UEs at 10.0.0.5.
        let failed_one = json!({ "ipv4Addresses": ["10.1.0.5"], "fqdn": "pcscf1.ims.example.org",
            "pcscfInfoList": { "1": { "gmIpv4Addresses": ["10.0.0.5"] } } });
        let other = json!({ "ipv4Addresses": ["10.1.0.6"],
            "pcscfInfoList": { "1": { "gmIpv4Addresses": ["10.0.0.6"] } } });
        for failed in [
            json!({ "ipv4Addrs": ["10.1.0.5"] }),
            json!({ "fqdn": "PCSCF1.ims.example.org." }),
        ] {
            assert!(is_failed(&failed_one, &failed), "{failed}");
            assert!(!is_failed(&other, &failed), "{failed}");
        }
        assert!(!is_failed(&failed_one, &Value::Null));

        // A configured list: by its Gm addresses only.
        let list = PCscfs {
            v4: vec![Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(10, 0, 0, 6)],
            v6: vec!["fd00::5".parse().unwrap()],
        };
        assert_eq!(
            without(
                list.clone(),
                &json!({ "ipv4Addrs": ["10.0.0.5"], "ipv6Addrs": ["fd00::5"] })
            ),
            PCscfs {
                v4: vec![Ipv4Addr::new(10, 0, 0, 6)],
                v6: vec![],
            }
        );
        assert_eq!(without(list.clone(), &Value::Null), list);
    }
}
