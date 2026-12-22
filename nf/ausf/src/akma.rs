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

impl Ausf {
    pub(crate) async fn register_akma(&self, supi: &str, kausf: &[u8; 32], rid: &str, serving_network_name: &str) {
        // P1 is the IMSI digits, or the NAI (TS 33.501 Annex A.7.0).
        let identity = supi.strip_prefix("imsi-").unwrap_or(supi);
        let Some((mcc, mnc)) = self.home_network(serving_network_name) else {
            tracing::warn!(%supi, "no home network to name in the A-KID; AKMA keys not registered");
            return;
        };
        let a_kid = akma::a_kid(rid, &akma::a_tid(kausf, identity), &mcc, &mnc);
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

    /// The home network: configured, or else the serving network's (the
    /// UE is at home).
    fn home_network(&self, serving_network_name: &str) -> Option<(String, String)> {
        if let Some(home) = &self.config.home_network {
            return Some((home.mcc.clone(), home.mnc.clone()));
        }
        let rest = serving_network_name.strip_prefix("5G:mnc")?;
        let (mnc, rest) = rest.split_once(".mcc")?;
        let (mcc, _) = rest.split_once('.')?;
        Some((mcc.to_string(), mnc.to_string()))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_network_from_the_serving_network() {
        let ausf = Ausf {
            config: Default::default(),
            nf_instance_id: uuid::Uuid::nil(),
            client: corus_sbi::client::SbiClient::new().unwrap(),
            nrf: None,
            contexts: Default::default(),
        };
        assert_eq!(
            ausf.home_network("5G:mnc001.mcc001.3gppnetwork.org"),
            Some(("001".into(), "001".into()))
        );
        assert_eq!(ausf.home_network("nonsense"), None);
    }
}
