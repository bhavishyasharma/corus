//! The SEPP run from its managed objects (ADR 0006, ADR 0025): a
//! `SeppFunction` (TS 28.541) under its `ManagedElement`.
//!
//! - `plmnId`, `fqdn`: the SEPP's PLMN, and its name on N32 and the SBI.
//! - SBI: the `sAP` of its `ManagedNFService`s.
//! - The partners' SEPPs: an `EP_N32` each, with `remotePlmnId` and
//!   `remoteSeppAddress`, an FQDN. `withIPX`: roaming intermediaries are
//!   between, so N32-f is protected with PRINS (ADR 0026).
//! - Vendor data `corus-sepp`: where N32 listens (`n32`), the partners'
//!   trust anchors by PLMN (`trust-anchors`), the services they may use
//!   (`services`), whether NFs may use telescopic FQDNs (`telescopic`), the
//!   PLMN's roaming intermediaries (`intermediaries`), and more of each
//!   partner's SEPP by its `EP_N32`'s id (`peers`).
//! - An SNPN's NID, which goes with `plmnId` or `remotePlmnId`: `nid`, here
//!   or of the partner (ADR 0027).
//! - Topology hiding is on with vendor data `topology-hiding`, which has
//!   the names that are not hidden; its key is a secret, so not managed
//!   data but the bootstrap's `[deployment.topology-hiding]`.
//! - The certificate on N32 is the bootstrap's `[tls.n32]`.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;
use serde_json::Value;

use crate::config::{
    Config, Intermediary, Mismatch, N32Config, Peer, Plmn, SbiConfig, Telescopic, TopologyHiding, TrustAnchor,
};
use crate::modify::Modifiable;

/// `vsData` of the `corus-sepp` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    pub n32: VsN32,
    /// The NID, with `plmnId`, if the SEPP is an SNPN's.
    pub nid: Option<String>,
    /// More PLMN IDs of the SEPP's PLMN than its `plmnId`.
    pub plmns: Vec<Plmn>,
    pub trust_anchors: Vec<TrustAnchor>,
    pub intermediaries: Vec<Intermediary>,
    pub services: Option<Vec<String>>,
    pub telescopic: Option<Telescopic>,
    pub topology_hiding: Option<VsHiding>,
    pub peers: BTreeMap<String, VsPeer>,
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsN32 {
    pub bind: Option<SocketAddr>,
    pub port: Option<u16>,
}

/// What `EP_N32` has no attribute for.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsPeer {
    pub port: Option<u16>,
    pub address: Option<IpAddr>,
    /// The NID, with `remotePlmnId`, if the partner is an SNPN.
    pub nid: Option<String>,
    /// More PLMN IDs of the partner than `remotePlmnId`.
    pub plmns: Vec<Plmn>,
    pub purposes: Vec<String>,
    pub initiate: Option<bool>,
    /// With `withIPX`, the one of `intermediaries` on this SEPP's side, by
    /// its FQDN; without, there are the partner's only.
    pub intermediary: Option<String>,
    pub modifiable: Vec<Modifiable>,
    pub partner_modifiable: Option<Vec<Modifiable>>,
    pub encrypt_identities: Option<bool>,
    pub policy_mismatch: Mismatch,
    pub max_requests_per_second: Option<u32>,
}

/// Topology hiding: all but its key.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsHiding {
    pub visible: Vec<String>,
}

/// The NF's own deployment.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct Deployment {
    topology_hiding: HidingKey,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct HidingKey {
    /// Empty if the VNF was given none.
    key: String,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Sepp;

/// The PLMN of `attribute`, or with `nid` the SNPN.
fn plmn(value: Option<&Value>, nid: Option<String>, attribute: &str) -> Result<Plmn, MnsError> {
    let plmn: Option<Plmn> = value.and_then(|v| serde_json::from_value(v.clone()).ok());
    plmn.map(|plmn| Plmn { nid, ..plmn })
        .ok_or_else(|| MnsError::validation(format!("{attribute}: a PLMN ID is needed")))
}

impl Function for Sepp {
    type Config = Config;
    const CLASS: &'static str = "SeppFunction";
    const NF: &'static str = "sepp";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let mut vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let attrs = corus_mns::attributes(ctx.function);
        let sap = host::sbi_sap(ctx.function)?;
        let own = plmn(attrs.get("plmnId"), vs.nid.take(), "plmnId")?;
        let fqdn = attrs.get("fqdn").and_then(Value::as_str).unwrap_or_default();

        let mut peers = Vec::new();
        for ep in corus_mns::children(ctx.function, "EP_N32") {
            let id = ep.get("id").and_then(Value::as_str).unwrap_or_default();
            let attrs = corus_mns::attributes(ep);
            let more = vs.peers.remove(id).unwrap_or_default();
            let mut plmns = vec![plmn(
                attrs.get("remotePlmnId"),
                more.nid,
                &format!("EP_N32 {id}: remotePlmnId"),
            )?];
            plmns.extend(more.plmns);
            peers.push(Peer {
                fqdn: attrs
                    .get("remoteSeppAddress")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                port: more.port.unwrap_or(443),
                address: more.address,
                plmns,
                purposes: more.purposes,
                initiate: more.initiate.unwrap_or(true),
                prins: attrs.get("withIPX").and_then(Value::as_bool) == Some(true),
                intermediary: more.intermediary,
                modifiable: more.modifiable,
                partner_modifiable: more.partner_modifiable,
                encrypt_identities: more.encrypt_identities.unwrap_or(true),
                policy_mismatch: more.policy_mismatch,
                max_requests_per_second: more.max_requests_per_second,
            });
        }
        if let Some(id) = vs.peers.keys().next() {
            return Err(MnsError::validation(format!(
                "vsData corus-sepp: peers: there is no EP_N32 {id:?}"
            )));
        }

        let mut plmns = vec![own];
        plmns.extend(vs.plmns);
        let mut ctx = ctx.clone();
        if ctx.nrf_api_root.is_none() {
            // SeppFunction has a plmnId, where other NFs have a list.
            ctx.nrf_api_root = plmns[0]
                .domain()
                .map(|d| corus_sbi::nrf::nrf_api_root_in(&d.to_string()));
        }
        let nrf = host::nrf_config(&ctx, sap.ip(), vs.scp)?.map(|mut nrf| {
            nrf.fqdn = Some(fqdn.to_string());
            nrf
        });
        let n32 = vs
            .n32
            .bind
            .ok_or_else(|| MnsError::validation("vsData corus-sepp: n32.bind is needed"))?;
        let tls = ctx.tls.get("n32").cloned().ok_or_else(|| {
            MnsError::limitation("N32 needs a certificate (the bootstrap's [tls.n32]): it is always TLS")
        })?;
        let topology_hiding = match vs.topology_hiding {
            Some(VsHiding { visible }) => {
                let key = ctx.deployment::<Deployment>()?.topology_hiding.key;
                if key.is_empty() {
                    return Err(MnsError::limitation(
                        "topology hiding needs its key in the bootstrap's [deployment.topology-hiding]",
                    ));
                }
                Some(TopologyHiding { key, visible })
            }
            None => None,
        };
        let config = Config {
            fqdn: fqdn.to_string(),
            plmns,
            sbi: SbiConfig {
                bind: ctx.listen("sbi", "ManagedNFService", sap)?,
            },
            n32: N32Config {
                bind: ctx.listen("n32", "vsData corus-sepp n32.bind", n32)?,
                port: vs.n32.port,
                tls: Some(tls),
            },
            trust_anchors: vs.trust_anchors,
            peers,
            intermediaries: vs.intermediaries,
            services: vs.services,
            telescopic: vs.telescopic,
            topology_hiding,
            nrf,
        }
        .with_defaults();
        config
            .check()
            .and_then(|()| config.anchors())
            .map_err(|e| MnsError::validation(format!("{e:#}")))?;
        Ok(config)
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn settings() -> host::Settings {
        host::Bootstrap::from_toml(
            r#"
            [mns]
            bind = "127.0.0.1:0"
            [mns.store]
            kind = "kubernetes"
            config-map = "corus-sepp-nrm"
            [tls.n32]
            certificate = "/etc/corus-tls/n32/tls.crt"
            private-key = "/etc/corus-tls/n32/tls.key"
            trust-anchors = "/etc/corus-tls/n32/ca.crt"
            "#,
        )
        .unwrap()
        .settings()
    }

    /// The test seed (deploy/test/nrm/sepp.json) is valid NRM and runs this
    /// NF, given a certificate for N32.
    #[test]
    fn test_seed() {
        let me: Value = serde_json::from_str(include_str!("../../../deploy/test/nrm/sepp.json")).unwrap();
        let config = host::derive_seed_with(Sepp, &me, settings()).unwrap();
        assert_eq!(config.peers.len(), 1);
        assert_eq!(config.peers[0].port, 7800);
        assert_eq!(config.peers[0].max_requests_per_second, Some(1000));
        assert_eq!(config.trust_anchors.len(), 1);
        let nrf = config.nrf.unwrap();
        assert_eq!(nrf.api_root, "http://nrf.5gc.mnc001.mcc001.3gppnetwork.org");
        assert_eq!(nrf.fqdn.as_deref(), Some(config.fqdn.as_str()));

        assert!(config.telescopic.is_none());

        // Topology hiding needs its key.
        let mut hiding = me.clone();
        hiding["SeppFunction"][0]["VsDataContainer"][0]["attributes"]["vsData"]["topology-hiding"] = json!({});
        assert!(host::derive_seed_with(Sepp, &hiding, settings()).is_err());
        let with_key = |key: &str| {
            let mut settings = settings();
            settings.deployment = toml::from_str(&format!("[topology-hiding]\nkey = \"{key}\"")).unwrap();
            host::derive_seed_with(Sepp, &hiding, settings)
        };
        assert!(with_key(&"ab".repeat(32)).unwrap().hiding().unwrap().is_some());
        assert!(with_key("abcd").is_err() && with_key("").is_err());

        // N32 is never cleartext.
        assert!(host::derive_seed(Sepp, &me, &toml::Table::new()).is_err());
        let changed = |change: &dyn Fn(&mut Value)| {
            let mut me = me.clone();
            change(&mut me["SeppFunction"][0]);
            host::derive_seed_with(Sepp, &me, settings())
        };
        assert!(changed(&|_| {}).is_ok());
        let telescopic = |nf: &str| {
            changed(&|f| f["VsDataContainer"][0]["attributes"]["vsData"]["telescopic"] = json!({ "nfs": [nf] }))
        };
        let config = telescopic("5gc.mnc001.mcc001.3gppnetwork.org").unwrap();
        assert_eq!(config.telescopic.unwrap().nfs.len(), 1);
        assert!(telescopic("smf.5gc.mnc070.mcc999.3gppnetwork.org").is_err());

        // Through a roaming intermediary, or with the partner's only.
        assert!(!config.peers[0].prins);
        let with = |ipx: bool, peer: Value| {
            changed(&|f| {
                f["EP_N32"][0]["attributes"]["withIPX"] = json!(ipx);
                let vs = &mut f["VsDataContainer"][0]["attributes"]["vsData"];
                let ca = corus_sbi::tls::test_pki::TestCa::new("ri").certificate();
                vs["intermediaries"] = json!([{
                    "fqdn": "ri1.ipx.example", "trust-anchors": ca,
                    "nodes": [{ "fqdn": "ri1.ipx.example", "certificates": [ca] }],
                }]);
                vs["peers"]["999-70"] = peer.clone();
            })
        };
        let through = json!({
            "intermediary": "ri1.ipx.example", "policy-mismatch": "warn",
            "modifiable": [{ "operation": "GET /nudm-sdm/v2/{supi}/am-data", "request": { "headers": ["X-Ri"] } }],
        });
        let config = with(true, through.clone()).unwrap();
        let peer = &config.peers[0];
        assert!(peer.prins && peer.encrypt_identities && peer.policy_mismatch == Mismatch::Warn);
        assert_eq!((peer.modifiable.len(), config.intermediaries.len()), (1, 1));
        assert!(with(true, json!({})).unwrap().peers[0].prins);
        assert!(with(false, through).is_err(), "an intermediary without withIPX");
        assert!(with(true, json!({ "intermediary": "ri2.ipx.example" })).is_err());
        assert!(changed(&|f| f["EP_N32"][0]["attributes"]["remoteSeppAddress"] = json!("10.0.0.1")).is_err());

        // An SNPN's SEPP, with a PLMN as partner.
        let snpn = |fqdn: &str| {
            changed(&|f| {
                f["attributes"]["fqdn"] = json!(fqdn);
                f["VsDataContainer"][0]["attributes"]["vsData"]["nid"] = json!("000007ed9d5");
            })
        };
        let config = snpn("sepp.5gc.nid000007ed9d5.mnc001.mcc001.3gppnetwork.org").unwrap();
        assert_eq!(config.plmns[0].to_string(), "001-01-000007ed9d5");
        assert_eq!(config.peers[0].purposes, ["SNPN_INTERCONNECT"]);
        assert_eq!(
            config.nrf.unwrap().api_root,
            "http://nrf.5gc.nid000007ed9d5.mnc001.mcc001.3gppnetwork.org"
        );
        assert!(
            snpn("sepp.5gc.mnc001.mcc001.3gppnetwork.org").is_err(),
            "the PLMN's name"
        );
        assert!(
            changed(&|f| f["EP_N32"][0]["id"] = json!("other")).is_err(),
            "peers names no EP_N32"
        );
        assert!(
            changed(&|f| {
                f["VsDataContainer"][0]["attributes"]["vsData"]["trust-anchors"][0]["certificates"] = json!("x")
            })
            .is_err()
        );
        assert!(changed(&|f| f["attributes"]["fqdn"] = json!("sepp.example.org")).is_err());
    }
}
