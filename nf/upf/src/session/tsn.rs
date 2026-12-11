//! 5GS TSN bridges (TS 23.501 §5.28, TS 29.244 §5.26, ADR 0015): the
//! NW-TT of each Ethernet data network that is part of a bridge. It gives
//! PDU sessions their DS-TT ports, and answers the TSN AF's port and user
//! plane node management (TS 24.539), which reaches it through the SMF.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use corus_upf_common::MacKey;

use crate::nwtt::{Message as Mgmt, Operation, Results, StaticEntry, cause, node, op, port};

/// T300 and T350 (TS 24.539 Table 10.4, Table 10.5): a NOTIFY not
/// acknowledged within it is sent again, four times at most. The value is
/// the NW-TT's to choose.
pub const T300: Duration = Duration::from_secs(10);
const RETRANSMISSIONS: u8 = 4;

/// LLDP defaults (IEEE 802.1AB Table 10-3, Table 11-2): txAndRx, every 30
/// seconds, TTL four times that.
const LLDP_TX_AND_RX: u8 = 3;
const LLDP_TX_INTERVAL: u16 = 30;
const LLDP_TX_HOLD: u16 = 4;
/// Chassis ID subtype 4, a MAC address; Port ID subtype 5, an interface
/// name (IEEE 802.1AB Table 8-2, Table 8-3).
const CHASSIS_MAC_ADDRESS: u8 = 4;
const PORT_INTERFACE_NAME: u8 = 5;

/// The MAC address of `interface` (Linux sysfs), for a bridge configured
/// without one.
pub fn interface_address(interface: &str) -> Option<[u8; 6]> {
    let text = std::fs::read_to_string(format!("/sys/class/net/{interface}/address")).ok()?;
    crate::config::parse_mac(text.trim())
}

/// What a management container is about: an NW-TT port, or the user plane
/// node (the bridge).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    Port(u16),
    Node,
}

/// The LLDP agent's settings (IEEE 802.1AB clause 9.2.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lldp {
    pub admin_status: u8,
    pub chassis_subtype: u8,
    pub chassis_id: Vec<u8>,
    pub tx_interval: u16,
    pub tx_hold: u16,
    pub port_subtype: u8,
    pub port_id: Vec<u8>,
}

impl Lldp {
    /// Whether it sends LLDPDUs (txOnly, txAndRx).
    pub fn transmits(&self) -> bool {
        matches!(self.admin_status, 1 | 3)
    }

    /// Whether it takes in LLDPDUs (rxOnly, txAndRx).
    pub fn receives(&self) -> bool {
        matches!(self.admin_status, 2 | 3)
    }
}

/// The neighbour the NW-TT port last heard (IEEE 802.1AB clause 9.2.7.7),
/// until its TTL runs out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    pub chassis_subtype: u8,
    pub chassis_id: Vec<u8>,
    pub port_subtype: u8,
    pub port_id: Vec<u8>,
    pub ttl: u16,
    pub until: Instant,
}

/// A NOTIFY sent and not yet acknowledged.
#[derive(Debug, Clone)]
struct Pending {
    message: Vec<u8>,
    seid: u64,
    sent: Instant,
    tries: u8,
}

/// A static filtering entry's effect on the datapath: its MAC address is
/// the session's (with the local SEID), or no longer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaticChange {
    Add(MacKey, u64),
    Remove(MacKey),
}

/// A subscription: the session (by local SEID) to notify on, and the value
/// last heard (or the cause it could not be read).
type Subscription = (u64, Result<Vec<u8>, u8>);

/// One bridge: its configuration and its NW-TT's state.
#[derive(Debug, Clone)]
pub struct Bridge {
    /// The Ethernet data network's index (ADR 0010).
    pub network: u32,
    pub id: u64,
    pub address: [u8; 6],
    pub nw_tt_port: u16,
    ds_tt_ports: (u16, u16),
    /// The DS-TT ports given out, with their sessions' local SEIDs.
    pub ports: BTreeMap<u16, u64>,
    pub traffic_classes: Option<Vec<u8>>,
    pub lldp: Lldp,
    pub neighbor: Option<Neighbor>,
    pub statics: Vec<StaticEntry>,
    /// Parameters the TSN AF asked to hear of: the session to send the
    /// NOTIFY on, and the value it last heard (or the cause it could not
    /// be read).
    subscriptions: BTreeMap<(Scope, u16), Subscription>,
    pending: BTreeMap<Scope, Pending>,
}

impl Bridge {
    pub fn new(network: u32, config: &crate::config::TsnBridge, interface: &str, address: [u8; 6]) -> Self {
        Bridge {
            network,
            id: config.bridge_id,
            address,
            nw_tt_port: config.nw_tt_port,
            ds_tt_ports: config.ds_tt_ports,
            ports: BTreeMap::new(),
            traffic_classes: None,
            lldp: Lldp {
                admin_status: LLDP_TX_AND_RX,
                chassis_subtype: CHASSIS_MAC_ADDRESS,
                chassis_id: address.to_vec(),
                tx_interval: LLDP_TX_INTERVAL,
                tx_hold: LLDP_TX_HOLD,
                port_subtype: PORT_INTERFACE_NAME,
                port_id: interface.as_bytes().to_vec(),
            },
            neighbor: None,
            statics: Vec::new(),
            subscriptions: BTreeMap::new(),
            pending: BTreeMap::new(),
        }
    }

    /// A DS-TT port for the session with local SEID `seid`, if one is
    /// free.
    pub fn allocate(&mut self, seid: u64) -> Option<u16> {
        let (first, last) = self.ds_tt_ports;
        let port = (first..=last).find(|p| !self.ports.contains_key(p))?;
        self.ports.insert(port, seid);
        Some(port)
    }

    /// The session of DS-TT `port` is gone: the port is free again, its
    /// static filtering entries go, and what the TSN AF hears of moves to
    /// another session of the bridge (or ends with none left).
    pub fn release(&mut self, port: u16) -> Vec<StaticChange> {
        let Some(seid) = self.ports.get(&port).copied() else {
            return Vec::new();
        };
        let before = self.statics.clone();
        self.statics.retain(|e| e.port != port);
        let changes = self.changes(&before);
        self.ports.remove(&port);
        match self.ports.values().next().copied() {
            Some(other) => {
                for (s, _) in self.subscriptions.values_mut() {
                    if *s == seid {
                        *s = other;
                    }
                }
                for p in self.pending.values_mut() {
                    if p.seid == seid {
                        p.seid = other;
                    }
                }
            }
            None => {
                self.subscriptions.clear();
                self.pending.clear();
            }
        }
        changes
    }

    /// The datapath changes from static filtering entries `before` to the
    /// current ones. An entry is applied for a DS-TT port given out.
    fn changes(&self, before: &[StaticEntry]) -> Vec<StaticChange> {
        let key = |e: &StaticEntry| MacKey {
            network: self.network,
            vlan: e.vid,
            mac: e.mac,
        };
        let applied = |entries: &[StaticEntry]| -> BTreeMap<(u16, [u8; 6]), u64> {
            entries
                .iter()
                .filter_map(|e| Some(((e.vid, e.mac), *self.ports.get(&e.port)?)))
                .collect()
        };
        let (old, new) = (applied(before), applied(&self.statics));
        let mut out = Vec::new();
        for (k, _) in old.iter().filter(|(k, s)| new.get(k) != Some(s)) {
            out.push(StaticChange::Remove(key(&StaticEntry {
                mac: k.1,
                vid: k.0,
                port: 0,
            })));
        }
        for (k, seid) in new.iter().filter(|(k, s)| old.get(k) != Some(s)) {
            out.push(StaticChange::Add(
                key(&StaticEntry {
                    mac: k.1,
                    vid: k.0,
                    port: 0,
                }),
                *seid,
            ));
        }
        out
    }

    /// The parameters the NW-TT supports for `scope` (TS 24.539 §9.3,
    /// §9.5C): none for a port that is not the bridge's NW-TT port.
    fn capabilities(&self, scope: Scope) -> Vec<u16> {
        match scope {
            Scope::Port(p) if p == self.nw_tt_port => vec![
                port::TX_PROPAGATION_DELAY,
                port::TRAFFIC_CLASS_TABLE,
                port::LLDP_ADMIN_STATUS,
                port::LLDP_LOC_CHASSIS_ID_SUBTYPE,
                port::LLDP_LOC_CHASSIS_ID,
                port::LLDP_TX_INTERVAL,
                port::LLDP_TX_HOLD,
                port::LLDP_LOC_PORT_ID_SUBTYPE,
                port::LLDP_LOC_PORT_ID,
                port::LLDP_REM_CHASSIS_ID_SUBTYPE,
                port::LLDP_REM_CHASSIS_ID,
                port::LLDP_REM_PORT_ID_SUBTYPE,
                port::LLDP_REM_PORT_ID,
                port::LLDP_TTL,
            ],
            Scope::Port(_) => Vec::new(),
            Scope::Node => vec![
                node::ADDRESS,
                node::ID,
                node::NW_TT_PORT_NUMBERS,
                node::STATIC_FILTERING_ENTRIES,
                node::LLDP_ADMIN_STATUS,
                node::LLDP_LOC_CHASSIS_ID_SUBTYPE,
                node::LLDP_LOC_CHASSIS_ID,
                node::LLDP_TX_INTERVAL,
                node::LLDP_TX_HOLD,
            ],
        }
    }

    /// The node's LLDP parameter names are the port's, 0x0020 lower.
    fn lldp_name(scope: Scope, name: u16) -> Option<u16> {
        match scope {
            Scope::Node if (node::LLDP_ADMIN_STATUS..=node::LLDP_TX_HOLD).contains(&name) => Some(name + 0x0020),
            Scope::Port(_) if (port::LLDP_ADMIN_STATUS..=port::LLDP_TTL).contains(&name) => Some(name),
            _ => None,
        }
    }

    /// A parameter's value, or the cause it cannot be read.
    pub fn read(&self, scope: Scope, name: u16, now: Instant) -> Result<Vec<u8>, u8> {
        if !self.capabilities(scope).contains(&name) {
            return Err(cause::NOT_SUPPORTED);
        }
        if let Some(lldp) = Self::lldp_name(scope, name) {
            let l = &self.lldp;
            let n = self.neighbor.as_ref().filter(|n| n.until > now);
            let remote = |f: fn(&Neighbor) -> Vec<u8>| n.map(f).ok_or(cause::VALUE_UNAVAILABLE);
            return match lldp {
                port::LLDP_ADMIN_STATUS => Ok(vec![l.admin_status]),
                port::LLDP_LOC_CHASSIS_ID_SUBTYPE => Ok(vec![l.chassis_subtype]),
                port::LLDP_LOC_CHASSIS_ID => Ok(l.chassis_id.clone()),
                port::LLDP_TX_INTERVAL => Ok(l.tx_interval.to_be_bytes().to_vec()),
                port::LLDP_TX_HOLD => Ok(l.tx_hold.to_be_bytes().to_vec()),
                port::LLDP_LOC_PORT_ID_SUBTYPE => Ok(vec![l.port_subtype]),
                port::LLDP_LOC_PORT_ID => Ok(l.port_id.clone()),
                port::LLDP_REM_CHASSIS_ID_SUBTYPE => remote(|n| vec![n.chassis_subtype]),
                port::LLDP_REM_CHASSIS_ID => remote(|n| n.chassis_id.clone()),
                port::LLDP_REM_PORT_ID_SUBTYPE => remote(|n| vec![n.port_subtype]),
                port::LLDP_REM_PORT_ID => remote(|n| n.port_id.clone()),
                port::LLDP_TTL => remote(|n| n.ttl.to_be_bytes().to_vec()),
                _ => Err(cause::NOT_SUPPORTED),
            };
        }
        match (scope, name) {
            // Without gPTP Pdelay the NW-TT cannot measure it (ADR 0015).
            (Scope::Port(_), port::TX_PROPAGATION_DELAY) => Err(cause::VALUE_UNAVAILABLE),
            (Scope::Port(_), port::TRAFFIC_CLASS_TABLE) => self.traffic_classes.clone().ok_or(cause::VALUE_UNAVAILABLE),
            (Scope::Node, node::ADDRESS) => Ok(self.address.to_vec()),
            (Scope::Node, node::ID) => Ok(self.id.to_be_bytes().to_vec()),
            (Scope::Node, node::NW_TT_PORT_NUMBERS) => Ok(self.nw_tt_port.to_be_bytes().to_vec()),
            (Scope::Node, node::STATIC_FILTERING_ENTRIES) => Ok(StaticEntry::encode_all(&self.statics)),
            _ => Err(cause::NOT_SUPPORTED),
        }
    }

    /// Set a parameter; its value after, or the cause it was not set.
    fn set(&mut self, scope: Scope, name: u16, value: &[u8], now: Instant) -> Result<Vec<u8>, u8> {
        if !self.capabilities(scope).contains(&name) {
            return Err(cause::NOT_SUPPORTED);
        }
        let u16_in = |range: std::ops::RangeInclusive<u16>| -> Result<u16, u8> {
            let v = u16::from_be_bytes(value.try_into().map_err(|_| cause::INVALID_VALUE)?);
            range.contains(&v).then_some(v).ok_or(cause::INVALID_VALUE)
        };
        let u8_in = |range: std::ops::RangeInclusive<u8>| -> Result<u8, u8> {
            match value {
                [v] if range.contains(v) => Ok(*v),
                _ => Err(cause::INVALID_VALUE),
            }
        };
        if let Some(lldp) = Self::lldp_name(scope, name) {
            match lldp {
                port::LLDP_ADMIN_STATUS => self.lldp.admin_status = u8_in(1..=4)?,
                port::LLDP_LOC_CHASSIS_ID_SUBTYPE => self.lldp.chassis_subtype = u8_in(1..=7)?,
                port::LLDP_LOC_CHASSIS_ID => {
                    if value.is_empty() || value.len() > 255 {
                        return Err(cause::INVALID_VALUE);
                    }
                    self.lldp.chassis_id = value.to_vec();
                }
                port::LLDP_TX_INTERVAL => self.lldp.tx_interval = u16_in(1..=3600)?,
                port::LLDP_TX_HOLD => self.lldp.tx_hold = u16_in(1..=100)?,
                // The port's own identity and what it heard are not set
                // (TS 24.539 Table 9.2.1 NOTE 1).
                _ => return Err(cause::NOT_SUPPORTED),
            }
            return self.read(scope, name, now);
        }
        match (scope, name) {
            (Scope::Port(_), port::TRAFFIC_CLASS_TABLE) => {
                // One octet for the number of classes, two per class (§9.7).
                let classes = usize::from(*value.first().ok_or(cause::INVALID_VALUE)? & 0x07) + 1;
                if value.len() != 1 + 2 * classes {
                    return Err(cause::INVALID_VALUE);
                }
                self.traffic_classes = Some(value.to_vec());
            }
            (Scope::Node, node::STATIC_FILTERING_ENTRIES) => {
                let entries = StaticEntry::decode_all(value).ok_or(cause::INVALID_VALUE)?;
                // To this NW-TT port or a DS-TT port of the bridge.
                if entries
                    .iter()
                    .any(|e| e.port != self.nw_tt_port && !self.ports.contains_key(&e.port))
                {
                    return Err(cause::INVALID_VALUE);
                }
                for e in entries {
                    self.statics.retain(|s| (s.mac, s.vid) != (e.mac, e.vid));
                    self.statics.push(e);
                }
            }
            _ => return Err(cause::NOT_SUPPORTED),
        }
        self.read(scope, name, now)
    }

    /// Delete parameter-entry: the static filtering entries with the
    /// addresses (and VIDs) given.
    fn delete(&mut self, scope: Scope, name: u16, value: &[u8], now: Instant) -> Result<Vec<u8>, u8> {
        if (scope, name) != (Scope::Node, node::STATIC_FILTERING_ENTRIES) {
            return Err(cause::NOT_SUPPORTED);
        }
        let entries = StaticEntry::decode_all(value).ok_or(cause::INVALID_VALUE)?;
        self.statics
            .retain(|s| !entries.iter().any(|e| (e.mac, e.vid) == (s.mac, s.vid)));
        self.read(scope, name, now)
    }

    /// Take a management container for `scope` from the TSN AF, on the
    /// session with local SEID `seid`: the container that answers it, if
    /// any, and the static filtering entries' datapath changes. `None` for
    /// a container that is not a message the NW-TT takes.
    pub fn handle(
        &mut self,
        scope: Scope,
        container: &[u8],
        seid: u64,
        now: Instant,
    ) -> Option<(Option<Vec<u8>>, Vec<StaticChange>)> {
        let ops = match Mgmt::decode(container)? {
            Mgmt::Command(ops) => ops,
            Mgmt::NotifyAck => {
                self.pending.remove(&scope);
                return Some((None, Vec::new()));
            }
            // Not for the NW-TT.
            _ => return None,
        };
        let before = self.statics.clone();
        let (mut capability, mut status, mut update) = (None, Results::default(), Results::default());
        let (mut read_asked, mut set_asked) = (false, false);
        for Operation { code, name, value } in ops {
            let result = |r: &mut Results, v: Result<Vec<u8>, u8>| match v {
                Ok(v) => r.values.push((name, v)),
                Err(c) => r.errors.push((name, c)),
            };
            match code {
                op::GET_CAPABILITIES => capability = Some(self.capabilities(scope)),
                op::READ => {
                    read_asked = true;
                    result(&mut status, self.read(scope, name, now));
                }
                op::SELECTIVE_READ => {
                    read_asked = true;
                    status.errors.push((name, cause::NOT_SUPPORTED));
                }
                op::SET => {
                    set_asked = true;
                    let r = self.set(scope, name, &value, now);
                    result(&mut update, r);
                }
                op::DELETE_ENTRY => {
                    set_asked = true;
                    let r = self.delete(scope, name, &value, now);
                    result(&mut update, r);
                }
                op::SUBSCRIBE if self.capabilities(scope).contains(&name) => {
                    let current = self.read(scope, name, now);
                    self.subscriptions.insert((scope, name), (seid, current));
                }
                op::UNSUBSCRIBE => {
                    self.subscriptions.remove(&(scope, name));
                }
                // Unsupported subscriptions and the selective ones: nothing
                // to remember (§6.2.1.3).
                _ => {}
            }
        }
        // What the TSN AF set itself, it need not hear of again.
        let keys: Vec<(Scope, u16)> = self.subscriptions.keys().copied().collect();
        for k in keys {
            if update.values.iter().any(|(n, _)| (scope, *n) == k) {
                let current = self.read(k.0, k.1, now);
                if let Some(s) = self.subscriptions.get_mut(&k) {
                    s.1 = current;
                }
            }
        }
        let complete = Mgmt::Complete {
            capability,
            status: read_asked.then_some(status),
            update: set_asked.then_some(update),
        };
        Some((Some(complete.encode()), self.changes(&before)))
    }

    /// NOTIFYs due by `now`: those of subscribed parameters whose value
    /// changed, and those not acknowledged within T300. Each is for the
    /// session with the local SEID given.
    pub fn due(&mut self, now: Instant) -> Vec<(u64, Scope, Vec<u8>)> {
        let mut out = Vec::new();
        self.pending.retain(|scope, p| {
            if now.duration_since(p.sent) < T300 {
                return true;
            }
            if p.tries >= RETRANSMISSIONS {
                tracing::info!(?scope, "NOTIFY not acknowledged; given up");
                return false;
            }
            p.tries += 1;
            p.sent = now;
            out.push((p.seid, *scope, p.message.clone()));
            true
        });
        let mut changed: BTreeMap<Scope, (u64, Results)> = BTreeMap::new();
        let keys: Vec<(Scope, u16)> = self.subscriptions.keys().copied().collect();
        for (scope, name) in keys {
            if self.pending.contains_key(&scope) {
                continue;
            }
            let current = self.read(scope, name, now);
            let Some((seid, last)) = self.subscriptions.get_mut(&(scope, name)) else {
                continue;
            };
            if *last == current {
                continue;
            }
            *last = current.clone();
            let (_, results) = changed.entry(scope).or_insert_with(|| (*seid, Results::default()));
            match current {
                Ok(v) => results.values.push((name, v)),
                Err(c) => results.errors.push((name, c)),
            }
        }
        for (scope, (seid, results)) in changed {
            let message = Mgmt::Notify(results).encode();
            self.pending.insert(
                scope,
                Pending {
                    message: message.clone(),
                    seid,
                    sent: now,
                    tries: 0,
                },
            );
            out.push((seid, scope, message));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TsnBridge;

    fn bridge() -> Bridge {
        let config = TsnBridge {
            bridge_id: 7,
            nw_tt_port: 1,
            ds_tt_ports: (1000, 1001),
            bridge_address: None,
        };
        Bridge::new(3, &config, "veth-lan", [2, 0, 0, 0, 0, 1])
    }

    fn complete(answer: Option<(Option<Vec<u8>>, Vec<StaticChange>)>) -> (Mgmt, Vec<StaticChange>) {
        let (container, changes) = answer.unwrap();
        (Mgmt::decode(&container.unwrap()).unwrap(), changes)
    }

    #[test]
    fn ds_tt_ports_are_given_and_freed() {
        let mut b = bridge();
        assert_eq!(b.allocate(10), Some(1000));
        assert_eq!(b.allocate(11), Some(1001));
        assert_eq!(b.allocate(12), None);
        b.release(1000);
        assert_eq!(b.allocate(12), Some(1000));
    }

    #[test]
    fn reads_the_bridge() {
        let mut b = bridge();
        let now = Instant::now();
        let command = Mgmt::Command(vec![
            Operation::new(op::GET_CAPABILITIES, 0),
            Operation::new(op::READ, node::ID),
            Operation::new(op::READ, node::NW_TT_PORT_NUMBERS),
            Operation::new(op::READ, 0x0050),
        ]);
        let (answer, _) = complete(b.handle(Scope::Node, &command.encode(), 10, now));
        let Mgmt::Complete {
            capability: Some(capability),
            status: Some(status),
            update: None,
        } = answer
        else {
            panic!("{answer:?}");
        };
        assert!(capability.contains(&node::STATIC_FILTERING_ENTRIES));
        assert_eq!(
            status.values,
            vec![
                (node::ID, vec![0, 0, 0, 0, 0, 0, 0, 7]),
                (node::NW_TT_PORT_NUMBERS, vec![0, 1])
            ]
        );
        assert_eq!(status.errors, vec![(0x0050, cause::NOT_SUPPORTED)]);
        // Another port than the NW-TT's has nothing.
        let read = Mgmt::Command(vec![Operation::new(op::READ, port::LLDP_TX_INTERVAL)]).encode();
        let (answer, _) = complete(b.handle(Scope::Port(9), &read, 10, now));
        assert!(
            matches!(answer, Mgmt::Complete { status: Some(s), .. } if s.errors == [(port::LLDP_TX_INTERVAL, cause::NOT_SUPPORTED)])
        );
        // The propagation delay is not measured.
        let read = Mgmt::Command(vec![Operation::new(op::READ, port::TX_PROPAGATION_DELAY)]).encode();
        let (answer, _) = complete(b.handle(Scope::Port(1), &read, 10, now));
        assert!(
            matches!(answer, Mgmt::Complete { status: Some(s), .. } if s.errors == [(port::TX_PROPAGATION_DELAY, cause::VALUE_UNAVAILABLE)])
        );
    }

    #[test]
    fn static_filtering_entries_follow_sessions() {
        let mut b = bridge();
        let now = Instant::now();
        let port = b.allocate(10).unwrap();
        let entry = StaticEntry {
            mac: [2, 0, 0, 0, 0, 9],
            vid: 0,
            port,
        };
        let key = MacKey {
            network: 3,
            vlan: 0,
            mac: entry.mac,
        };
        let set = |entries: &[StaticEntry]| {
            Mgmt::Command(vec![Operation::with_value(
                op::SET,
                node::STATIC_FILTERING_ENTRIES,
                StaticEntry::encode_all(entries),
            )])
            .encode()
        };
        let (answer, changes) = complete(b.handle(Scope::Node, &set(&[entry]), 10, now));
        assert_eq!(changes, vec![StaticChange::Add(key, 10)]);
        assert!(matches!(answer, Mgmt::Complete { update: Some(u), .. } if u.values.len() == 1));
        // To a port nobody has: refused.
        let (answer, changes) = complete(b.handle(Scope::Node, &set(&[StaticEntry { port: 1001, ..entry }]), 10, now));
        assert!(changes.is_empty());
        assert!(
            matches!(answer, Mgmt::Complete { update: Some(u), .. } if u.errors == [(node::STATIC_FILTERING_ENTRIES, cause::INVALID_VALUE)])
        );
        // The session goes, and its entries with it.
        assert_eq!(b.release(port), vec![StaticChange::Remove(key)]);
        assert!(b.statics.is_empty());
    }

    #[test]
    fn subscribers_hear_of_changes_until_they_acknowledge() {
        let mut b = bridge();
        let t0 = Instant::now();
        b.allocate(10);
        let subscribe = Mgmt::Command(vec![Operation::new(op::SUBSCRIBE, port::LLDP_REM_CHASSIS_ID)]).encode();
        b.handle(Scope::Port(1), &subscribe, 10, t0).unwrap();
        assert!(b.due(t0).is_empty());
        b.neighbor = Some(Neighbor {
            chassis_subtype: 4,
            chassis_id: vec![2, 0, 0, 0, 0, 0x22],
            port_subtype: 5,
            port_id: b"eth0".to_vec(),
            ttl: 120,
            until: t0 + Duration::from_secs(120),
        });
        let due = b.due(t0);
        assert_eq!(due.len(), 1);
        let (seid, scope, message) = &due[0];
        assert_eq!((*seid, *scope), (10, Scope::Port(1)));
        assert_eq!(
            Mgmt::decode(message),
            Some(Mgmt::Notify(Results {
                values: vec![(port::LLDP_REM_CHASSIS_ID, vec![2, 0, 0, 0, 0, 0x22])],
                errors: vec![],
            }))
        );
        // Not acknowledged: again after T300, at most four times.
        assert!(b.due(t0 + Duration::from_secs(1)).is_empty());
        for i in 1..=4 {
            assert_eq!(b.due(t0 + T300 * i).len(), 1, "retransmission {i}");
        }
        assert!(b.due(t0 + T300 * 5).is_empty());
        // The neighbour's TTL runs out: the value is unavailable now.
        let later = t0 + Duration::from_secs(121);
        let due = b.due(later);
        assert_eq!(due.len(), 1);
        b.handle(Scope::Port(1), &Mgmt::NotifyAck.encode(), 10, later).unwrap();
        assert!(b.due(later + T300).is_empty(), "acknowledged");
    }
}
