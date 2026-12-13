//! Session bindings at the BSF (Nbsf_Management, TS 29.521; TS 23.501
//! §6.3.7.1): when an SM policy association for a session with an IP
//! address is created, the PCF registers itself at the BSF as the session's
//! PCF, so that AFs and the NEF find it by the UE's address; it
//! deregisters when the association ends. Without a BSF, sessions are not
//! bound.

use serde_json::{Value, json};

use crate::Pcf;

const BASE_PATH: &str = "/nbsf-management/v1";

async fn api_root(pcf: &Pcf) -> Option<String> {
    if let Some(root) = &pcf.config.bsf.api_root {
        return Some(root.trim_end_matches('/').to_string());
    }
    let nrf = pcf.config.nrf.as_ref()?;
    let nrf = corus_sbi::nrf::NrfClient::new(pcf.client.clone(), &nrf.api_root);
    match nrf.discover_api_root("BSF", "PCF", "nbsf-management").await {
        Ok(root) => root,
        Err(e) => {
            tracing::warn!(error = %e, "BSF discovery failed");
            None
        }
    }
}

/// The `PcfBinding` for a session (from its `SmPolicyContextData`), or
/// `None` if it has no address to bind.
pub fn binding(pcf: &Pcf, context: &Value) -> Option<Value> {
    let ipv4 = context["ipv4Address"].as_str();
    let ipv6 = context["ipv6AddressPrefix"].as_str();
    if ipv4.is_none() && ipv6.is_none() {
        return None;
    }
    let mut binding = json!({
        "supi": context["supi"],
        "dnn": context["dnn"],
        "snssai": context["sliceInfo"],
        "pcfId": pcf.nf_instance_id,
    });
    if let Some(gpsi) = context["gpsi"].as_str() {
        binding["gpsi"] = json!(gpsi);
    }
    if let Some(a) = ipv4 {
        binding["ipv4Addr"] = json!(a);
    }
    if let Some(p) = ipv6 {
        binding["ipv6Prefix"] = json!(p);
    }
    if let Some(d) = context["ipDomain"].as_str() {
        binding["ipDomain"] = json!(d);
    }
    // The networks behind the UE (framed routes): a query for an address
    // in them finds this binding too.
    for list in ["ipv4FrameRouteList", "ipv6FrameRouteList"] {
        if context[list].as_array().is_some_and(|l| !l.is_empty()) {
            binding[list] = context[list].clone();
        }
    }
    // Where this PCF serves: its address and, if it has one, its FQDN.
    if let std::net::IpAddr::V4(ip) = pcf.sbi.addr.ip() {
        binding["pcfIpEndPoints"] =
            json!([{ "ipv4Address": ip.to_string(), "transport": "TCP", "port": pcf.sbi.addr.port() }]);
    }
    if let Some(fqdn) = &pcf.sbi.fqdn {
        binding["pcfFqdn"] = json!(fqdn);
    }
    Some(binding)
}

/// Register a session's binding (Nbsf_Management_Register): its URI, or
/// `None` if there is no BSF or it failed.
pub async fn register(pcf: &Pcf, binding: &Value) -> Option<String> {
    let root = api_root(pcf).await?;
    match pcf
        .client
        .post::<_, Value>(&format!("{root}{BASE_PATH}/pcfBindings"), binding)
        .await
    {
        Ok(r) => {
            let location = r
                .headers
                .get(http::header::LOCATION)
                .and_then(|l| l.to_str().ok())
                .map(str::to_string);
            tracing::info!(
                supi = binding["supi"].as_str().unwrap_or(""),
                ipv4 = binding["ipv4Addr"].as_str().unwrap_or(""),
                ?location,
                "session bound at the BSF"
            );
            location
        }
        Err(e) => {
            tracing::warn!(supi = binding["supi"].as_str().unwrap_or(""), error = %e, "BSF registration failed");
            None
        }
    }
}

/// Deregister a binding (Nbsf_Management_Deregister).
pub async fn deregister(pcf: &Pcf, location: &str) {
    if let Err(e) = pcf.client.delete::<Value>(location).await {
        tracing::warn!(%location, error = %e, "BSF deregistration failed");
    }
}
