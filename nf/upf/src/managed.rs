//! The UPF run from its managed objects (ADR 0006): a `UpfFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - N4: `EP_N4`'s `localAddress` (PFCP's port, TS 29.244, if none).
//! - N3: `EP_N3`'s `localAddress`, the GTP-U address; the N3 interface is
//!   the one with that address.
//! - N6: the interface with `EP_N6`'s `localAddress`; uplink packets go to
//!   its `remoteAddress`, the data network's gateway ([`crate::routing`]).
//!   The first `EP_N6` is the default data network; each other one serves
//!   the Network Instances (DNNs) vendor data lists for it
//!   (`n6-network-instances`: TS 28.541 does not say which data network an
//!   `EP_N6` serves). An `EP_N6` that vendor data lists Forwarding Policy
//!   Identifiers for (`n6-forwarding-policies`) is an N6-LAN instead
//!   (traffic steering, ADR 0009): its `remoteAddress` is the next hop
//!   steered packets go to. One that vendor data lists Network Instances
//!   for as `n6-ethernet-networks` is an Ethernet data network (ADR 0010):
//!   the interface with its `localAddress` carries Ethernet PDU sessions'
//!   frames as they are. Vendor data `tsn-bridges` makes such a network a
//!   5GS TSN bridge (ADR 0015): its Bridge ID, the NW-TT port number of
//!   its interface, the DS-TT port numbers given to sessions and, if not
//!   the interface's, the bridge's MAC address.
//! - Vendor data `corus-upf`: the N3 or N6 interface by name, only where
//!   no interface has the managed address (an address on another host, as
//!   in the datapath test's network namespaces).
//! - The bootstrap's `[deployment]`: the datapath, i.e. where this host's
//!   eBPF programs are and how they attach. It belongs to the host, not to
//!   the managed objects.
//!
//! The UPF does not register with the NRF: the SMF is configured with it.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, vsdata};
use serde::Deserialize;

use crate::config::{
    Config, DatapathConfig, EthernetNetwork, ForwardingPolicy, N3Config, N4Config, N6Config, N6Network,
};

/// `vsData` of the `corus-upf` container.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The network interface N3 is on, if none has `EP_N3`'s address.
    pub n3_interface: Option<String>,
    /// The network interface N6 is on, if none has `EP_N6`'s address.
    pub n6_interface: Option<String>,
    /// The Network Instances each `EP_N6` other than the first serves, by
    /// its id.
    pub n6_network_instances: std::collections::BTreeMap<String, Vec<String>>,
    /// The Forwarding Policy Identifiers of each `EP_N6` that is an N6-LAN
    /// for traffic steering, by its id.
    pub n6_forwarding_policies: std::collections::BTreeMap<String, Vec<String>>,
    /// The Network Instances of each `EP_N6` that is an Ethernet data
    /// network (ADR 0010), by its id.
    pub n6_ethernet_networks: std::collections::BTreeMap<String, Vec<String>>,
    /// The network interface of each `EP_N6` other than the first, by its
    /// id, where none has its address.
    pub n6_interfaces: std::collections::BTreeMap<String, String>,
    /// GTP-U path supervision (ADR 0012): Echo Request interval, T3 and N3
    /// (`[n4]`'s `gtpu-echo-interval-ms`, `gtpu-t3-ms`, `gtpu-n3`).
    pub gtpu_echo_interval_ms: Option<u64>,
    pub gtpu_t3_ms: Option<u64>,
    pub gtpu_n3: Option<u32>,
    /// Load and overload control (ADR 0012).
    pub max_sessions: Option<u32>,
    pub overload_threshold: Option<u8>,
    /// The PMF of MA PDU sessions (ATSSS, ADR 0014): its addresses and the
    /// UDP ports given to sessions (`[pmf]`'s `address`, `address6`,
    /// `ports`).
    pub pmf_address: Option<Ipv4Addr>,
    pub pmf_address6: Option<std::net::Ipv6Addr>,
    pub pmf_ports: Option<(u16, u16)>,
    /// The 5GS TSN bridge of each `EP_N6` that is an Ethernet data network
    /// part of one (ADR 0015), by its id.
    pub tsn_bridges: std::collections::BTreeMap<String, crate::config::TsnBridge>,
}

/// The bootstrap's `[deployment]`.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Deployment {
    pub datapath: DatapathConfig,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Upf;

/// The interface of this host with `address`.
pub fn interface_with(address: IpAddr) -> Option<String> {
    if_addrs::get_if_addrs()
        .ok()?
        .into_iter()
        .find(|i| i.ip() == address)
        .map(|i| i.name)
}

fn bad(attribute: &str, why: impl std::fmt::Display) -> MnsError {
    MnsError::validation(format!("{attribute}: {why}")).with_bad("badAttributes", vec![attribute.to_string()])
}

impl Function for Upf {
    type Config = Config;
    const CLASS: &'static str = "UpfFunction";
    const NF: &'static str = "upf";
    const USES_NRF: bool = false;

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let deployment: Deployment = ctx.deployment()?;
        let defaults = Config::default();
        // Interfaces matter only to a datapath that forwards packets.
        let forwarding = !matches!(deployment.datapath, DatapathConfig::None);
        let n4 = host::endpoint(ctx.function, "EP_N4")?.ok_or_else(|| MnsError::validation("an EP_N4 is needed"))?;
        // N3: an EP_N3 with an IPv4 address, and for a dual-stack N3 one
        // with an IPv6 address too (ADR 0007).
        let n3s = host::endpoints(ctx.function, "EP_N3")?;
        if n3s.is_empty() {
            return Err(MnsError::validation("an EP_N3 is needed"));
        }
        let n3 = n3s
            .iter()
            .map(|(_, a, _)| *a)
            .find(SocketAddr::is_ipv4)
            .ok_or_else(|| bad("EP_N3", "an IPv4 address is needed (IPv6 beside it, in a second EP_N3)"))?;
        let IpAddr::V4(n3_address) = n3.ip() else {
            unreachable!("IPv4")
        };
        let n3_address6 = n3s.iter().find_map(|(_, a, _)| match a.ip() {
            IpAddr::V6(a) => Some(a),
            IpAddr::V4(_) => None,
        });
        let n3_interface = match vs.n3_interface.or_else(|| interface_with(n3.ip())) {
            Some(i) => i,
            None if forwarding => {
                return Err(bad(
                    "EP_N3",
                    format!("no interface of this UPF has the address {n3_address}"),
                ));
            }
            None => defaults.n3.interface,
        };
        let n6 = host::endpoint(ctx.function, "EP_N6")?;
        let n6_interface = match vs.n6_interface.or_else(|| n6.and_then(|a| interface_with(a.ip()))) {
            Some(i) => i,
            None if forwarding => {
                return Err(match n6 {
                    Some(a) => bad("EP_N6", format!("no interface of this UPF has the address {}", a.ip())),
                    None => MnsError::validation("an EP_N6 is needed"),
                });
            }
            None => defaults.n6.interface,
        };
        let gateway = match host::remote(ctx.function, "EP_N6")? {
            None => None,
            Some(IpAddr::V4(a)) => Some(a),
            Some(IpAddr::V6(_)) => return Err(bad("EP_N6", "this UPF routes to an IPv4 data network only")),
        };
        // The other data networks.
        let mut n6_networks = Vec::new();
        let mut forwarding_policies = Vec::new();
        let mut ethernet_networks = Vec::new();
        if let Some(id) = vs
            .tsn_bridges
            .keys()
            .find(|id| !vs.n6_ethernet_networks.contains_key(*id))
        {
            return Err(bad(
                "vsData",
                format!("tsn-bridges {id}: not an Ethernet data network (n6-ethernet-networks)"),
            ));
        }
        for (id, local, remote) in host::endpoints(ctx.function, "EP_N6")?.into_iter().skip(1) {
            let policies = vs.n6_forwarding_policies.get(&id).cloned();
            let network_instances = vs.n6_network_instances.get(&id).cloned();
            let ethernet = vs.n6_ethernet_networks.get(&id).cloned();
            if [policies.is_some(), network_instances.is_some(), ethernet.is_some()]
                .iter()
                .filter(|s| **s)
                .count()
                != 1
            {
                return Err(bad(
                    "EP_N6",
                    format!(
                        "EP_N6 {id}: vendor data must say what it serves, once: n6-network-instances, \
                         n6-forwarding-policies or n6-ethernet-networks"
                    ),
                ));
            }
            let interface = match vs
                .n6_interfaces
                .get(&id)
                .cloned()
                .or_else(|| interface_with(local.ip()))
            {
                Some(i) => i,
                None if forwarding => {
                    return Err(bad(
                        "EP_N6",
                        format!("EP_N6 {id}: no interface of this UPF has the address {}", local.ip()),
                    ));
                }
                None => format!("n6-{id}"),
            };
            // Layer 2: no gateway, frames go out as they are.
            if let Some(network_instances) = ethernet {
                let tsn = vs.tsn_bridges.get(&id).cloned();
                if let Some(b) = &tsn {
                    b.check().map_err(|e| bad("vsData", format!("tsn-bridges {id}: {e}")))?;
                }
                ethernet_networks.push(EthernetNetwork {
                    network_instances,
                    interface,
                    tsn,
                });
                continue;
            }
            let gateway = match remote {
                None => None,
                Some(IpAddr::V4(a)) => Some(a).filter(|g| !g.is_unspecified()),
                Some(IpAddr::V6(_)) => return Err(bad("EP_N6", "this UPF routes to IPv4 data networks only")),
            };
            match (policies, network_instances) {
                (Some(identifiers), None) => {
                    let next_hop = gateway.ok_or_else(|| {
                        bad(
                            "EP_N6",
                            format!("EP_N6 {id}: an N6-LAN needs its remoteAddress, the next hop"),
                        )
                    })?;
                    forwarding_policies.push(ForwardingPolicy {
                        identifiers,
                        interface,
                        next_hop,
                    });
                }
                (None, Some(network_instances)) => n6_networks.push(N6Network {
                    network_instances,
                    interface,
                    gateway,
                }),
                _ => {
                    return Err(bad(
                        "EP_N6",
                        format!("EP_N6 {id}: either a data network or an N6-LAN, not both"),
                    ));
                }
            }
        }
        let n4 = if n4.port() == 0 {
            SocketAddr::new(n4.ip(), corus_pfcp::PORT)
        } else {
            n4
        };
        Ok(Config {
            n4: N4Config {
                bind: ctx.listen("n4", "EP_N4", n4)?,
                // Bound to any address in a VNF: the managed one is how
                // SMFs reach it.
                address: match n4.ip() {
                    IpAddr::V4(a) if !a.is_unspecified() => Some(a),
                    _ => None,
                },
                gtpu_echo_interval_ms: vs.gtpu_echo_interval_ms.unwrap_or(defaults.n4.gtpu_echo_interval_ms),
                gtpu_t3_ms: vs.gtpu_t3_ms.unwrap_or(defaults.n4.gtpu_t3_ms),
                gtpu_n3: vs.gtpu_n3.unwrap_or(defaults.n4.gtpu_n3),
                max_sessions: match vs.max_sessions {
                    Some(0) => return Err(bad("vsData", "max-sessions must be at least 1")),
                    Some(m) => m,
                    None => defaults.n4.max_sessions,
                },
                overload_threshold: match vs.overload_threshold {
                    Some(t) if t > 100 => return Err(bad("vsData", "overload-threshold is a percentage")),
                    Some(t) => t,
                    None => defaults.n4.overload_threshold,
                },
                ..defaults.n4
            },
            n3: N3Config {
                address: n3_address,
                address6: n3_address6,
                interface: n3_interface,
            },
            n6: N6Config {
                interface: n6_interface,
                gateway: gateway.filter(|g| *g != Ipv4Addr::UNSPECIFIED),
            },
            n6_networks,
            forwarding_policies,
            ethernet_networks,
            ue_pools: ue_pools(ctx.function)?,
            pmf: crate::config::PmfConfig {
                address: vs.pmf_address,
                address6: vs.pmf_address6,
                ports: match vs.pmf_ports {
                    Some((first, last)) if first > last => {
                        return Err(bad("vsData", "pmf-ports: the first port is after the last"));
                    }
                    Some(p) => p,
                    None => defaults.pmf.ports,
                },
            },
            datapath: deployment.datapath,
        })
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

/// UE address pools: the `ipv4AddressRanges` and `ipv6PrefixRanges` of
/// each DNN in `upfInfo` (TS 28.541 UpfInfo, DnnUpfInfoItem; TS 29.510
/// Ipv6PrefixRange).
fn ue_pools(function: &serde_json::Map<String, serde_json::Value>) -> Result<Vec<crate::config::UePool>, MnsError> {
    let attrs = corus_mns::attributes(function);
    let mut pools = Vec::new();
    let infos = attrs.get("upfInfo").and_then(|v| v.as_array()).into_iter().flatten();
    for snssai in infos.filter_map(|i| i.get("sNssaiUpfInfoList")?.as_array()).flatten() {
        for dnn in snssai
            .get("dnnUpfInfoList")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let ranges = dnn
                .get("ipv4AddressRanges")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
                .map(|r| {
                    let address = |k: &str| {
                        r.get(k)
                            .and_then(|v| v.as_str())
                            .and_then(|s| s.parse::<Ipv4Addr>().ok())
                            .ok_or_else(|| bad("upfInfo", format!("ipv4AddressRanges.{k} must be an IPv4 address")))
                    };
                    Ok((address("start")?, address("end")?))
                })
                .collect::<Result<Vec<_>, MnsError>>()?;
            let ipv6_ranges = dnn
                .get("ipv6PrefixRanges")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
                .map(|r| {
                    let prefix = |k: &str, last: bool| {
                        r.get(k)
                            .and_then(|v| v.as_str())
                            .and_then(|s| first_or_last_64(s, last))
                            .ok_or_else(|| {
                                bad(
                                    "upfInfo",
                                    format!("ipv6PrefixRanges.{k} must be an IPv6 prefix of /64 or shorter"),
                                )
                            })
                    };
                    Ok((prefix("start", false)?, prefix("end", true)?))
                })
                .collect::<Result<Vec<_>, MnsError>>()?;
            if ranges.is_empty() && ipv6_ranges.is_empty() {
                continue;
            }
            pools.push(crate::config::UePool {
                dnn: dnn
                    .get("dnn")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| bad("upfInfo", "dnnUpfInfoList.dnn is needed"))?
                    .to_string(),
                network_instance: dnn.get("networkInstance").and_then(|v| v.as_str()).map(str::to_string),
                ranges,
                ipv6_ranges,
            });
        }
    }
    Ok(pools)
}

/// The first or last /64 of an IPv6 prefix (`address/length`, /64 or
/// shorter; a bare address is its /64).
fn first_or_last_64(prefix: &str, last: bool) -> Option<std::net::Ipv6Addr> {
    let (address, length) = match prefix.split_once('/') {
        Some((a, l)) => (a, l.parse::<u32>().ok().filter(|l| *l <= 64)?),
        None => (prefix, 64),
    };
    let top = (u128::from(address.parse::<std::net::Ipv6Addr>().ok()?) >> 64) as u64;
    let host = if length == 0 {
        u64::MAX
    } else {
        (1u64 << (64 - length)).wrapping_sub(1)
    };
    let top = if last { top | host } else { top & !host };
    Some(std::net::Ipv6Addr::from(u128::from(top) << 64))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test seed (deploy/test/nrm/upf.json) is valid NRM and runs this NF.
    #[test]
    fn test_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../deploy/test/nrm/upf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        let config = corus_mns::host::derive_seed(Upf, &me, &deployment).unwrap();
        println!("{config:?}");
    }

    /// A second EP_N6 serves the Network Instances vendor data lists for
    /// it; without them it is refused.
    #[test]
    fn data_networks() {
        let mut me: serde_json::Value =
            serde_json::from_str(include_str!("../../../deploy/test/nrm/upf.json")).unwrap();
        me["UpfFunction"][0]["EP_N6"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": "ims",
                "attributes": {
                    "localAddress": { "addressWithVlan": { "iPAddress": "10.202.0.1" } },
                    "remoteAddress": "10.202.0.2"
                }
            }));
        let deployment: toml::Table = toml::from_str("").unwrap();
        assert!(
            corus_mns::host::derive_seed(Upf, &me, &deployment).is_err(),
            "not listed"
        );
        me["UpfFunction"][0]["VsDataContainer"] = serde_json::json!([{
            "id": "corus",
            "attributes": {
                "vsDataType": "corus-upf",
                "vsDataFormatVersion": "corus-upf/1",
                "vsData": { "n6-network-instances": { "ims": ["ims"] } }
            }
        }]);
        let config = corus_mns::host::derive_seed(Upf, &me, &deployment).unwrap();
        assert_eq!(config.n6_networks.len(), 1);
        assert_eq!(config.n6_networks[0].network_instances, ["ims"]);
        assert_eq!(config.n6_networks[0].gateway, Some(Ipv4Addr::new(10, 202, 0, 2)));
    }

    /// An EP_N6 that vendor data lists Forwarding Policy Identifiers for is
    /// an N6-LAN, its remoteAddress the next hop.
    #[test]
    fn forwarding_policies() {
        let mut me: serde_json::Value =
            serde_json::from_str(include_str!("../../../deploy/test/nrm/upf.json")).unwrap();
        me["UpfFunction"][0]["EP_N6"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": "sfc",
                "attributes": {
                    "localAddress": { "addressWithVlan": { "iPAddress": "10.203.0.1" } },
                    "remoteAddress": "10.203.0.2"
                }
            }));
        me["UpfFunction"][0]["VsDataContainer"] = serde_json::json!([{
            "id": "corus",
            "attributes": {
                "vsDataType": "corus-upf",
                "vsDataFormatVersion": "corus-upf/1",
                "vsData": {
                    "n6-forwarding-policies": { "sfc": ["parental", "antimalware"] },
                    "n6-interfaces": { "sfc": "veth-sf" }
                }
            }
        }]);
        let deployment: toml::Table = toml::from_str("").unwrap();
        let config = corus_mns::host::derive_seed(Upf, &me, &deployment).unwrap();
        assert!(config.n6_networks.is_empty());
        let p = &config.forwarding_policies[0];
        assert_eq!(p.identifiers, ["parental", "antimalware"]);
        assert_eq!(
            (p.interface.as_str(), p.next_hop),
            ("veth-sf", Ipv4Addr::new(10, 203, 0, 2))
        );
    }

    /// An EP_N6 that vendor data lists as an Ethernet data network serves
    /// those Network Instances on its interface (ADR 0010); vendor data
    /// that names it twice is refused.
    #[test]
    fn ethernet_networks() {
        let mut me: serde_json::Value =
            serde_json::from_str(include_str!("../../../deploy/test/nrm/upf.json")).unwrap();
        me["UpfFunction"][0]["EP_N6"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": "lan",
                "attributes": { "localAddress": { "addressWithVlan": { "iPAddress": "10.204.0.1" } } }
            }));
        let vs = |data: serde_json::Value| {
            serde_json::json!([{
                "id": "corus",
                "attributes": { "vsDataType": "corus-upf", "vsDataFormatVersion": "corus-upf/1", "vsData": data }
            }])
        };
        me["UpfFunction"][0]["VsDataContainer"] = vs(serde_json::json!({
            "n6-ethernet-networks": { "lan": ["factory"] },
            "n6-interfaces": { "lan": "veth-lan" }
        }));
        let deployment: toml::Table = toml::from_str("").unwrap();
        let config = corus_mns::host::derive_seed(Upf, &me, &deployment).unwrap();
        assert!(config.n6_networks.is_empty());
        assert_eq!(config.ethernet_networks.len(), 1);
        assert_eq!(config.ethernet_networks[0].network_instances, ["factory"]);
        assert_eq!(config.ethernet_networks[0].interface, "veth-lan");
        assert_eq!(config.ethernet_networks[0].tsn, None);
        // A TSN bridge (ADR 0015).
        me["UpfFunction"][0]["VsDataContainer"] = vs(serde_json::json!({
            "n6-ethernet-networks": { "lan": ["factory"] },
            "n6-interfaces": { "lan": "veth-lan" },
            "tsn-bridges": { "lan": { "bridge-id": 7, "nw-tt-port": 1 } }
        }));
        let config = corus_mns::host::derive_seed(Upf, &me, &deployment).unwrap();
        let bridge = config.ethernet_networks[0].tsn.clone().unwrap();
        assert_eq!(
            (bridge.bridge_id, bridge.nw_tt_port, bridge.ds_tt_ports),
            (7, 1, (1000, 65535))
        );
        for bad in [
            serde_json::json!({ "lan": { "bridge-id": 7, "nw-tt-port": 1000 } }),
            serde_json::json!({ "lan": { "bridge-id": 7, "nw-tt-port": 1, "bridge-address": "nope" } }),
            serde_json::json!({ "other": { "bridge-id": 7, "nw-tt-port": 1 } }),
        ] {
            me["UpfFunction"][0]["VsDataContainer"] = vs(serde_json::json!({
                "n6-ethernet-networks": { "lan": ["factory"] },
                "n6-interfaces": { "lan": "veth-lan" },
                "tsn-bridges": bad.clone()
            }));
            assert!(corus_mns::host::derive_seed(Upf, &me, &deployment).is_err(), "{bad}");
        }
        me["UpfFunction"][0]["VsDataContainer"] = vs(serde_json::json!({
            "n6-ethernet-networks": { "lan": ["factory"] },
            "n6-network-instances": { "lan": ["factory"] }
        }));
        assert!(corus_mns::host::derive_seed(Upf, &me, &deployment).is_err(), "both");
    }

    /// UE address pools from upfInfo's DNNs (TS 28.541 DnnUpfInfoItem).
    #[test]
    fn ue_pools_from_upf_info() {
        let mut me: serde_json::Value =
            serde_json::from_str(include_str!("../../../deploy/test/nrm/upf.json")).unwrap();
        me["UpfFunction"][0]["attributes"]["upfInfo"] = serde_json::json!([{
            "sNssaiUpfInfoList": [{
                "sNssai": { "sst": 1 },
                "dnnUpfInfoList": [{
                    "dnn": "internet",
                    "ipv4AddressRanges": [{ "start": "10.60.0.1", "end": "10.60.0.254" }],
                    "ipv6PrefixRanges": [{ "start": "fd00:46::/64", "end": "fd00:46:0:10::/60" }]
                }]
            }]
        }]);
        let deployment: toml::Table = toml::from_str("").unwrap();
        let config = corus_mns::host::derive_seed(Upf, &me, &deployment).unwrap();
        assert_eq!(config.ue_pools.len(), 1);
        assert_eq!(config.ue_pools[0].dnn, "internet");
        assert_eq!(
            config.ue_pools[0].ranges,
            [(Ipv4Addr::new(10, 60, 0, 1), Ipv4Addr::new(10, 60, 0, 254))]
        );
        assert_eq!(
            config.ue_pools[0].ipv6_ranges,
            [("fd00:46::".parse().unwrap(), "fd00:46:0:1f::".parse().unwrap())],
            "the last /64 of the /60"
        );
    }

    /// The benchmark's seed (bench/corus/nrm/upf.json) runs this NF.
    #[test]
    fn bench_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../bench/corus/nrm/upf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        corus_mns::host::derive_seed(Upf, &me, &deployment).unwrap();
    }
}
