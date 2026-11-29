//! Spending limits from the CHF (Nchf_SpendingLimitControl, TS 29.594;
//! TS 23.503 §6.1.3.17): the PCF subscribes to the policy counters its
//! rules use, for each SM policy association, and the CHF tells it when
//! their status changes.

use std::collections::HashMap;

use serde_json::{Value, json};

use crate::Pcf;

const BASE_PATH: &str = "/nchf-spendinglimitcontrol/v1";

/// The policy counters the configured rules use.
pub fn counters_used(pcf: &Pcf) -> Vec<String> {
    let mut ids: Vec<String> = pcf
        .config
        .sm_policies
        .iter()
        .filter_map(|r| r.policy_counter.clone())
        .chain(pcf.config.pcc_rules.iter().filter_map(|r| r.policy_counter.clone()))
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

/// The statuses in a `SpendingLimitStatus`, by counter.
pub fn statuses(status: &Value) -> HashMap<String, String> {
    status["statusInfos"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(id, info)| Some((id.clone(), info["currentStatus"].as_str()?.to_string())))
        .collect()
}

async fn api_root(pcf: &Pcf) -> Option<String> {
    if let Some(root) = &pcf.config.chf.api_root {
        return Some(root.trim_end_matches('/').to_string());
    }
    let nrf = pcf.config.nrf.as_ref()?;
    let nrf = corus_sbi::nrf::NrfClient::new(pcf.client.clone(), &nrf.api_root);
    match nrf.discover_api_root("CHF", "PCF", "nchf-spendinglimitcontrol").await {
        Ok(root) => root,
        Err(e) => {
            tracing::warn!(error = %e, "CHF discovery failed");
            None
        }
    }
}

/// Subscribe to `supi`'s counters `ids`: the subscription's URI and their
/// statuses, or `None` if there is no CHF or it failed (the rules that use
/// counters then do not match).
pub async fn subscribe(
    pcf: &Pcf,
    supi: &str,
    ids: &[String],
    notif_uri: &str,
) -> Option<(String, HashMap<String, String>)> {
    let root = api_root(pcf).await?;
    let body = json!({ "supi": supi, "policyCounterIds": ids, "notifUri": notif_uri });
    match pcf
        .client
        .post::<_, Value>(&format!("{root}{BASE_PATH}/subscriptions"), &body)
        .await
    {
        Ok(response) => {
            let location = response
                .headers
                .get(http::header::LOCATION)
                .and_then(|l| l.to_str().ok())
                .map(str::to_string)?;
            Some((location, statuses(&response.body.unwrap_or_default())))
        }
        Err(e) => {
            tracing::warn!(%supi, error = %e, "subscribing to policy counters failed");
            None
        }
    }
}

pub async fn unsubscribe(pcf: &Pcf, subscription: &str) {
    if let Err(e) = pcf.client.delete::<Value>(subscription).await {
        tracing::warn!(%subscription, error = %e, "ending the spending limit subscription failed");
    }
}
