//! The uplink's way to the data network. The N3 programs hand decapsulated
//! uplink packets to the kernel, which routes them; where the host's own
//! routes don't lead to the data network (in a VNF's pod, the default route
//! is the cluster network), the UPF routes everything that arrives on N3
//! through N6's gateway, `EP_N6`'s `remoteAddress` (TS 28.541 §5.3.23):
//! a rule sends packets from the N3 interface to table [`TABLE`], whose
//! default route is that gateway on the N6 interface. Another sends there
//! the uplink packets userspace sends on a socket bound to the N6
//! interface (those the kernel reassembled).

use std::net::Ipv4Addr;

use anyhow::Context;
use futures_util::TryStreamExt;
use rtnetlink::packet_route::route::RouteMessage;
use rtnetlink::packet_route::rule::{RuleAction, RuleMessage};
use rtnetlink::{Handle, RouteMessageBuilder};

/// The routing table of the uplink to N6.
pub const TABLE: u32 = 2152;
/// The priority of the rule that selects it, ahead of the main table.
pub const PRIORITY: u32 = 2152;

/// The uplink's rule and route, removed on [`N6Route::remove`].
#[derive(Debug)]
pub struct N6Route {
    handle: Handle,
    rule: RuleMessage,
    oif_rule: RuleMessage,
    route: RouteMessage,
}

impl N6Route {
    /// Route packets arriving on `n3` through `gateway` on `n6`.
    pub async fn install(n3: &str, n6: &str, gateway: Ipv4Addr) -> anyhow::Result<N6Route> {
        let (connection, handle, _) = rtnetlink::new_connection().context("netlink")?;
        tokio::spawn(connection);
        let n6_index = handle
            .link()
            .get()
            .match_name(n6.to_string())
            .execute()
            .try_next()
            .await
            .with_context(|| format!("the N6 interface {n6}"))?
            .with_context(|| format!("no N6 interface {n6}"))?
            .header
            .index;
        let route = RouteMessageBuilder::<Ipv4Addr>::new()
            .table_id(TABLE)
            .output_interface(n6_index)
            .gateway(gateway)
            .build();
        // Left by an earlier run: replace.
        let _ = handle.route().del(route.clone()).execute().await;
        handle
            .route()
            .add(route.clone())
            .execute()
            .await
            .with_context(|| format!("adding the route to the data network via {gateway} on {n6}"))?;
        let mut add = handle
            .rule()
            .add()
            .v4()
            .input_interface(n3.to_string())
            .table_id(TABLE)
            .priority(PRIORITY)
            .action(RuleAction::ToTable);
        let rule = add.message_mut().clone();
        let _ = handle.rule().del(rule.clone()).execute().await;
        add.execute()
            .await
            .with_context(|| format!("adding the rule for packets from {n3}"))?;
        let mut add = handle
            .rule()
            .add()
            .v4()
            .output_interface(n6.to_string())
            .table_id(TABLE)
            .priority(PRIORITY)
            .action(RuleAction::ToTable);
        let oif_rule = add.message_mut().clone();
        let _ = handle.rule().del(oif_rule.clone()).execute().await;
        add.execute()
            .await
            .with_context(|| format!("adding the rule for packets sent on {n6}"))?;
        if !std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward").is_ok_and(|s| s.trim() == "1") {
            tracing::warn!("net.ipv4.ip_forward is off: uplink packets will not be forwarded to N6");
        }
        tracing::info!(n3, n6, %gateway, table = TABLE, "uplink routed to the data network");
        Ok(N6Route {
            handle,
            rule,
            oif_rule,
            route,
        })
    }

    pub async fn remove(self) {
        for rule in [self.rule, self.oif_rule] {
            if let Err(e) = self.handle.rule().del(rule).execute().await {
                tracing::warn!(error = %e, "removing an uplink rule");
            }
        }
        if let Err(e) = self.handle.route().del(self.route).execute().await {
            tracing::warn!(error = %e, "removing the uplink route");
        }
    }
}

/// Data networks other than the default ([`crate::networks`]): network
/// `k` has routing table `TABLE + 1 + k`, whose default route is its
/// gateway on its interface (or the interface itself, without one), and a
/// UE whose uplink goes there has a rule for its address from the N3
/// interface to that table, ahead of the default network's.
#[derive(Debug, Clone)]
pub struct Networks {
    handle: Handle,
    n3: String,
    tables: Vec<u32>,
    routes: Vec<RouteMessage>,
    rules: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<Ipv4Addr, RuleMessage>>>,
}

impl Networks {
    pub async fn install(n3: &str, networks: &[crate::config::N6Network]) -> anyhow::Result<Networks> {
        let (connection, handle, _) = rtnetlink::new_connection().context("netlink")?;
        tokio::spawn(connection);
        let mut tables = Vec::new();
        let mut routes = Vec::new();
        for (k, network) in networks.iter().enumerate() {
            let table = TABLE + 1 + k as u32;
            let index = handle
                .link()
                .get()
                .match_name(network.interface.clone())
                .execute()
                .try_next()
                .await
                .with_context(|| format!("the N6 interface {}", network.interface))?
                .with_context(|| format!("no N6 interface {}", network.interface))?
                .header
                .index;
            let mut builder = RouteMessageBuilder::<Ipv4Addr>::new()
                .table_id(table)
                .output_interface(index);
            if let Some(gateway) = network.gateway {
                builder = builder.gateway(gateway);
            }
            let route = builder.build();
            let _ = handle.route().del(route.clone()).execute().await;
            handle
                .route()
                .add(route.clone())
                .execute()
                .await
                .with_context(|| format!("adding the route to the data network on {}", network.interface))?;
            tracing::info!(interface = network.interface, gateway = ?network.gateway, table, instances = ?network.network_instances, "data network routed");
            tables.push(table);
            routes.push(route);
        }
        Ok(Networks {
            handle,
            n3: n3.to_string(),
            tables,
            routes,
            rules: Default::default(),
        })
    }

    pub async fn remove(self) {
        let rules: Vec<RuleMessage> = self
            .rules
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, r)| r)
            .collect();
        for rule in rules {
            let _ = self.handle.rule().del(rule).execute().await;
        }
        for route in self.routes {
            let _ = self.handle.route().del(route).execute().await;
        }
    }
}

impl crate::networks::UeRouting for Networks {
    fn route(&self, ue: Ipv4Addr, network: Option<usize>) {
        let old = self.rules.lock().unwrap_or_else(|e| e.into_inner()).remove(&ue);
        let new = network.and_then(|k| self.tables.get(k)).map(|table| {
            let mut add = self
                .handle
                .rule()
                .add()
                .v4()
                .source_prefix(ue, 32)
                .input_interface(self.n3.clone())
                .table_id(*table)
                .priority(PRIORITY - 1)
                .action(RuleAction::ToTable);
            let message = add.message_mut().clone();
            (add, message)
        });
        if let Some((_, message)) = &new {
            self.rules
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(ue, message.clone());
        }
        let handle = self.handle.clone();
        tokio::spawn(async move {
            if let Some(old) = old {
                let _ = handle.rule().del(old).execute().await;
            }
            if let Some((add, _)) = new
                && let Err(e) = add.execute().await
            {
                tracing::warn!(error = %e, %ue, "routing the UE's uplink to its data network failed");
            }
        });
    }
}
