//! AKMA at the AUSF (TS 33.535 §6.1): after a successful primary
//! authentication of a subscriber the UDM marks for AKMA, derive K_AKMA
//! and the A-KID from K_AUSF and register them with the AAnF
//! (`Naanf_AKMA_AnchorKey_Register`, TS 29.535 §4.2.2.2). The AUSF keeps
//! no AKMA keys (§6.1 NOTE 1). A failure to register does not fail the
//! authentication: the UE is then refused by its AFs until it
//! authenticates again.

use corus_crypto::akma;
use corus_sbi::{Cause, SbiError};
use serde_json::{Value, json};

use crate::Ausf;
use crate::config::Plmn;

impl Ausf {
    pub(crate) async fn register_akma(&self, supi: &str, kausf: &[u8; 32], rid: &str, serving_network_name: &str) {
        // P1 is the IMSI digits, or the NAI (TS 33.501 Annex A.7.0).
        let identity = supi.split_once('-').map_or(supi, |(_, value)| value);
        let Some(home) = home_network(&self.config, serving_network_name) else {
            tracing::warn!(%supi, "no home network to name in the A-KID; AKMA keys not registered");
            return;
        };
        let a_tid = akma::a_tid(kausf, identity);
        let a_kid = akma::a_kid(rid, &a_tid, &home.mcc, &home.mnc, home.nid.as_deref());
        let info = json!({
            "supi": supi,
            "aKId": a_kid,
            "kAkma": hex::encode(akma::kakma(kausf, identity)),
        });
        let root = match self.aanf_api_root().await {
            Ok(root) => root,
            Err(e) => {
                tracing::warn!(%supi, error = %e, "no AAnF; AKMA keys not registered");
                return;
            }
        };
        match self
            .client
            .post::<_, Value>(&format!("{root}/naanf-akma/v1/register-anchorkey"), &info)
            .await
        {
            Ok(_) => tracing::info!(%supi, %a_kid, "AKMA keys registered with the AAnF"),
            Err(e) => tracing::warn!(%supi, error = %e, "registering AKMA keys with the AAnF failed"),
        }
    }

    /// The AAnF: configured, or else discovered through the NRF
    /// (TS 33.535 §6.7).
    async fn aanf_api_root(&self) -> Result<String, SbiError> {
        if let Some(root) = &self.config.aanf.api_root {
            return Ok(root.trim_end_matches('/').to_string());
        }
        let Some(nrf) = &self.nrf else {
            return Err(SbiError::new(Cause::SystemFailure, "no AAnF configured and no NRF"));
        };
        match nrf.discover_api_root("AANF", "AUSF", "naanf-akma").await {
            Ok(Some(root)) => Ok(root),
            Ok(None) => Err(SbiError::new(Cause::SystemFailure, "no AAnF found through the NRF")),
            Err(e) => Err(SbiError::new(
                Cause::SystemFailure,
                format!("AAnF discovery failed: {e}"),
            )),
        }
    }
}

/// The home network: configured, or else the serving network's (the
/// UE is at home).
fn home_network(config: &crate::Config, serving_network_name: &str) -> Option<Plmn> {
    config
        .home_network
        .clone()
        .or_else(|| Some(crate::serving_network::plmn_of(serving_network_name)?.id()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_network_from_the_serving_network() {
        let config = crate::Config::default();
        assert_eq!(
            home_network(&config, "5G:mnc001.mcc001.3gppnetwork.org").map(|p| p.to_string()),
            Some("001-001".into())
        );
        assert_eq!(
            home_network(&config, "5G:mnc001.mcc001.3gppnetwork.org:000007ED9D5").map(|p| p.to_string()),
            Some("001-001-000007ed9d5".into())
        );
        assert_eq!(home_network(&config, "nonsense"), None);
    }
}
