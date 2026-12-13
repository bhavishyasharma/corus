//! The NW-TT's port and user plane node management messages (TS 24.539
//! §8, §9; ADR 0015): what the TSN AF sends in a Port Management
//! Information Container or a User Plane Node Management Information
//! Container, and what the NW-TT answers or notifies.
//!
//! Both services share one shape: a COMMAND with a list of operations, a
//! COMPLETE with capability, status and update result, a NOTIFY with a
//! status, and its ACK. Only the message type values and the parameter
//! names differ.

/// Message types (Table 9.1.1 and Table 9.5A.1; the same values).
pub mod message_type {
    pub const COMMAND: u8 = 1;
    pub const COMPLETE: u8 = 2;
    pub const NOTIFY: u8 = 3;
    pub const NOTIFY_ACK: u8 = 4;
    /// PORT MANAGEMENT NOTIFY COMPLETE (DS-TT only).
    pub const NOTIFY_COMPLETE: u8 = 5;
    /// PORT MANAGEMENT CAPABILITY (DS-TT only).
    pub const CAPABILITY: u8 = 6;
}

/// Operation codes (Table 9.2.1, Table 9.5B.1).
pub mod op {
    pub const GET_CAPABILITIES: u8 = 1;
    pub const READ: u8 = 2;
    pub const SET: u8 = 3;
    pub const SUBSCRIBE: u8 = 4;
    pub const UNSUBSCRIBE: u8 = 5;
    pub const SELECTIVE_READ: u8 = 6;
    pub const SELECTIVE_SUBSCRIBE: u8 = 7;
    pub const SELECTIVE_UNSUBSCRIBE: u8 = 8;
    pub const DELETE_ENTRY: u8 = 9;
}

/// Port management service causes (Table 9.4.1, Table 9.5.1).
pub mod cause {
    pub const NOT_SUPPORTED: u8 = 1;
    pub const INVALID_VALUE: u8 = 2;
    pub const VALUE_UNAVAILABLE: u8 = 3;
    pub const PROTOCOL_ERROR: u8 = 0x6f;
}

/// Port parameter names (Table 9.2.1) this NW-TT knows.
pub mod port {
    pub const TX_PROPAGATION_DELAY: u16 = 0x0001;
    pub const TRAFFIC_CLASS_TABLE: u16 = 0x0002;
    pub const LLDP_ADMIN_STATUS: u16 = 0x0040;
    pub const LLDP_LOC_CHASSIS_ID_SUBTYPE: u16 = 0x0041;
    pub const LLDP_LOC_CHASSIS_ID: u16 = 0x0042;
    pub const LLDP_TX_INTERVAL: u16 = 0x0043;
    pub const LLDP_TX_HOLD: u16 = 0x0044;
    pub const LLDP_LOC_PORT_ID_SUBTYPE: u16 = 0x0060;
    pub const LLDP_LOC_PORT_ID: u16 = 0x0061;
    pub const LLDP_REM_CHASSIS_ID_SUBTYPE: u16 = 0x00a0;
    pub const LLDP_REM_CHASSIS_ID: u16 = 0x00a1;
    pub const LLDP_REM_PORT_ID_SUBTYPE: u16 = 0x00a2;
    pub const LLDP_REM_PORT_ID: u16 = 0x00a3;
    pub const LLDP_TTL: u16 = 0x00a4;
}

/// User plane node parameter names (Table 9.5B.1) this NW-TT knows.
pub mod node {
    pub const ADDRESS: u16 = 0x0001;
    pub const ID: u16 = 0x0003;
    pub const NW_TT_PORT_NUMBERS: u16 = 0x0004;
    pub const STATIC_FILTERING_ENTRIES: u16 = 0x0012;
    pub const LLDP_ADMIN_STATUS: u16 = 0x0020;
    pub const LLDP_LOC_CHASSIS_ID_SUBTYPE: u16 = 0x0021;
    pub const LLDP_LOC_CHASSIS_ID: u16 = 0x0022;
    pub const LLDP_TX_INTERVAL: u16 = 0x0023;
    pub const LLDP_TX_HOLD: u16 = 0x0024;
}

/// The IEIs of MANAGE PORT COMPLETE and MANAGE USER PLANE NODE COMPLETE
/// (Table 8.2.1.1, Table 8.8.1.1).
const IEI_CAPABILITY: u8 = 70;
const IEI_STATUS: u8 = 71;
const IEI_UPDATE_RESULT: u8 = 72;

/// One operation of a management list (§9.2, §9.5B).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operation {
    pub code: u8,
    /// The parameter name, but for "get capabilities".
    pub name: u16,
    /// The value, for set, the selective operations and delete
    /// parameter-entry.
    pub value: Vec<u8>,
}

impl Operation {
    pub fn new(code: u8, name: u16) -> Self {
        Operation {
            code,
            name,
            value: Vec::new(),
        }
    }

    pub fn with_value(code: u8, name: u16, value: Vec<u8>) -> Self {
        Operation { code, name, value }
    }

    fn has_value(code: u8) -> bool {
        matches!(
            code,
            op::SET | op::SELECTIVE_READ | op::SELECTIVE_SUBSCRIBE | op::SELECTIVE_UNSUBSCRIBE | op::DELETE_ENTRY
        )
    }
}

/// Parameter values read, or the causes of those that could not be
/// (§9.4, §9.5D); also the values set (§9.5, §9.5E).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Results {
    pub values: Vec<(u16, Vec<u8>)>,
    pub errors: Vec<(u16, u8)>,
}

impl Results {
    pub fn is_empty(&self) -> bool {
        self.values.is_empty() && self.errors.is_empty()
    }

    /// As a status: values with 2-octet lengths.
    fn encode_status(&self, o: &mut Vec<u8>) {
        o.push(self.values.len().min(255) as u8);
        for (name, value) in self.values.iter().take(255) {
            o.extend_from_slice(&name.to_be_bytes());
            o.extend_from_slice(&(value.len() as u16).to_be_bytes());
            o.extend_from_slice(value);
        }
        encode_errors(&self.errors, o);
    }

    fn decode_status(o: &[u8]) -> Option<Self> {
        let mut r = Reader(o);
        let mut values = Vec::new();
        for _ in 0..r.u8()? {
            let name = r.u16()?;
            let n = r.u16()?;
            values.push((name, r.take(usize::from(n))?.to_vec()));
        }
        let errors = decode_errors(&mut r)?;
        Some(Results { values, errors })
    }

    /// As an update result: values of up to 255 octets with 1-octet
    /// lengths, longer ones in the extended contents.
    fn encode_update(&self, o: &mut Vec<u8>) {
        let (short, long): (Vec<_>, Vec<_>) = self.values.iter().partition(|(_, v)| v.len() <= 255);
        o.push(short.len().min(255) as u8);
        for (name, value) in short.iter().take(255) {
            o.extend_from_slice(&name.to_be_bytes());
            o.push(value.len() as u8);
            o.extend_from_slice(value);
        }
        encode_errors(&self.errors, o);
        if !long.is_empty() {
            let mut ext = Vec::new();
            for (name, value) in long {
                ext.extend_from_slice(&name.to_be_bytes());
                ext.extend_from_slice(&(value.len() as u16).to_be_bytes());
                ext.extend_from_slice(value);
            }
            o.extend_from_slice(&(ext.len() as u16).to_be_bytes());
            o.extend_from_slice(&ext);
        }
    }

    fn decode_update(o: &[u8]) -> Option<Self> {
        let mut r = Reader(o);
        let mut values = Vec::new();
        for _ in 0..r.u8()? {
            let name = r.u16()?;
            let n = r.u8()?;
            values.push((name, r.take(usize::from(n))?.to_vec()));
        }
        let errors = decode_errors(&mut r)?;
        if !r.0.is_empty() {
            let n = r.u16()?;
            let mut ext = Reader(r.take(usize::from(n))?);
            while !ext.0.is_empty() {
                let name = ext.u16()?;
                let n = ext.u16()?;
                values.push((name, ext.take(usize::from(n))?.to_vec()));
            }
        }
        Some(Results { values, errors })
    }
}

fn encode_errors(errors: &[(u16, u8)], o: &mut Vec<u8>) {
    o.push(errors.len().min(255) as u8);
    for (name, cause) in errors.iter().take(255) {
        o.extend_from_slice(&name.to_be_bytes());
        o.push(*cause);
    }
}

fn decode_errors(r: &mut Reader) -> Option<Vec<(u16, u8)>> {
    let mut errors = Vec::new();
    for _ in 0..r.u8()? {
        errors.push((r.u16()?, r.u8()?));
    }
    Some(errors)
}

/// A port or user plane node management message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Command(Vec<Operation>),
    Complete {
        capability: Option<Vec<u16>>,
        status: Option<Results>,
        update: Option<Results>,
    },
    Notify(Results),
    NotifyAck,
}

impl Message {
    pub fn encode(&self) -> Vec<u8> {
        let tlv_e = |o: &mut Vec<u8>, iei: Option<u8>, body: Vec<u8>| {
            if let Some(iei) = iei {
                o.push(iei);
            }
            o.extend_from_slice(&(body.len() as u16).to_be_bytes());
            o.extend_from_slice(&body);
        };
        let mut o = Vec::new();
        match self {
            Message::Command(ops) => {
                o.push(message_type::COMMAND);
                let mut list = Vec::new();
                for op in ops {
                    list.push(op.code);
                    if op.code == op::GET_CAPABILITIES {
                        continue;
                    }
                    list.extend_from_slice(&op.name.to_be_bytes());
                    if Operation::has_value(op.code) {
                        list.extend_from_slice(&(op.value.len() as u16).to_be_bytes());
                        list.extend_from_slice(&op.value);
                    }
                }
                tlv_e(&mut o, None, list);
            }
            Message::Complete {
                capability,
                status,
                update,
            } => {
                o.push(message_type::COMPLETE);
                if let Some(names) = capability {
                    tlv_e(
                        &mut o,
                        Some(IEI_CAPABILITY),
                        names.iter().flat_map(|n| n.to_be_bytes()).collect(),
                    );
                }
                if let Some(s) = status {
                    let mut body = Vec::new();
                    s.encode_status(&mut body);
                    tlv_e(&mut o, Some(IEI_STATUS), body);
                }
                if let Some(u) = update {
                    let mut body = Vec::new();
                    u.encode_update(&mut body);
                    tlv_e(&mut o, Some(IEI_UPDATE_RESULT), body);
                }
            }
            Message::Notify(s) => {
                o.push(message_type::NOTIFY);
                let mut body = Vec::new();
                s.encode_status(&mut body);
                tlv_e(&mut o, None, body);
            }
            Message::NotifyAck => o.push(message_type::NOTIFY_ACK),
        }
        o
    }

    /// A message, or `None` if it is malformed or of a type the NW-TT
    /// side does not take part in.
    pub fn decode(o: &[u8]) -> Option<Message> {
        let mut r = Reader(o);
        match r.u8()? {
            message_type::COMMAND => {
                let n = r.u16()?;
                let mut list = Reader(r.take(usize::from(n))?);
                let mut ops = Vec::new();
                while !list.0.is_empty() {
                    let code = list.u8()?;
                    if code == op::GET_CAPABILITIES {
                        ops.push(Operation::new(code, 0));
                        continue;
                    }
                    let name = list.u16()?;
                    let value = if Operation::has_value(code) {
                        let n = list.u16()?;
                        list.take(usize::from(n))?.to_vec()
                    } else {
                        Vec::new()
                    };
                    ops.push(Operation { code, name, value });
                }
                Some(Message::Command(ops))
            }
            message_type::COMPLETE => {
                let (mut capability, mut status, mut update) = (None, None, None);
                while !r.0.is_empty() {
                    let iei = r.u8()?;
                    let n = r.u16()?;
                    let body = r.take(usize::from(n))?;
                    match iei {
                        IEI_CAPABILITY => {
                            capability = Some(body.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect())
                        }
                        IEI_STATUS => status = Some(Results::decode_status(body)?),
                        IEI_UPDATE_RESULT => update = Some(Results::decode_update(body)?),
                        // Unknown IEs in the non-imperative part are
                        // ignored (§7.5.1).
                        _ => {}
                    }
                }
                Some(Message::Complete {
                    capability,
                    status,
                    update,
                })
            }
            message_type::NOTIFY => {
                let n = r.u16()?;
                Some(Message::Notify(Results::decode_status(r.take(usize::from(n))?)?))
            }
            message_type::NOTIFY_ACK => Some(Message::NotifyAck),
            _ => None,
        }
    }
}

/// A static filtering entry (§9.6): a MAC address, its VID and the
/// outbound port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StaticEntry {
    pub mac: [u8; 6],
    pub vid: u16,
    pub port: u16,
}

impl StaticEntry {
    pub fn encode_all(entries: &[StaticEntry]) -> Vec<u8> {
        let mut o = Vec::new();
        for e in entries {
            o.extend_from_slice(&e.mac);
            o.extend_from_slice(&e.vid.to_be_bytes());
            o.extend_from_slice(&e.port.to_be_bytes());
        }
        o
    }

    pub fn decode_all(o: &[u8]) -> Option<Vec<StaticEntry>> {
        let (entries, rest) = o.as_chunks::<10>();
        if !rest.is_empty() {
            return None;
        }
        Some(
            entries
                .iter()
                .map(|c| StaticEntry {
                    mac: [c[0], c[1], c[2], c[3], c[4], c[5]],
                    vid: u16::from_be_bytes([c[6], c[7]]),
                    port: u16::from_be_bytes([c[8], c[9]]),
                })
                .collect(),
        )
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_round_trips() {
        let command = Message::Command(vec![
            Operation::new(op::GET_CAPABILITIES, 0),
            Operation::new(op::READ, node::ID),
            Operation::with_value(op::SET, node::STATIC_FILTERING_ENTRIES, vec![0; 10]),
            Operation::new(op::SUBSCRIBE, port::LLDP_REM_CHASSIS_ID),
        ]);
        let o = command.encode();
        // Type, list length, then: 01; 02 0003; 03 0012 000a <10>; 04 00a1.
        assert_eq!(&o[..4], &[1, 0, 22, 1]);
        assert_eq!(Message::decode(&o), Some(command));
    }

    #[test]
    fn complete_round_trips() {
        let complete = Message::Complete {
            capability: Some(vec![node::ADDRESS, node::ID]),
            status: Some(Results {
                values: vec![(node::ID, vec![0, 0, 0, 0, 0, 0, 0, 7])],
                errors: vec![(0x0050, cause::NOT_SUPPORTED)],
            }),
            update: Some(Results {
                values: vec![(node::STATIC_FILTERING_ENTRIES, vec![0; 300])],
                errors: vec![],
            }),
        };
        let o = complete.encode();
        assert_eq!(&o[..6], &[2, 70, 0, 4, 0, 1]);
        assert_eq!(Message::decode(&o), Some(complete));
    }

    #[test]
    fn notify_and_ack_round_trip() {
        let notify = Message::Notify(Results {
            values: vec![(port::LLDP_TTL, vec![0, 120])],
            errors: vec![],
        });
        let o = notify.encode();
        assert_eq!(o, [3, 0, 8, 1, 0x00, 0xa4, 0, 2, 0, 120, 0]);
        assert_eq!(Message::decode(&o), Some(notify));
        assert_eq!(Message::decode(&[4]), Some(Message::NotifyAck));
        // Truncated, or a DS-TT-only type.
        assert_eq!(Message::decode(&[1, 0, 5, 2]), None);
        assert_eq!(Message::decode(&[6, 0, 0]), None);
    }

    #[test]
    fn static_entries() {
        let entries = vec![StaticEntry {
            mac: [2, 0, 0, 0, 0, 1],
            vid: 0,
            port: 1001,
        }];
        let o = StaticEntry::encode_all(&entries);
        assert_eq!(o.len(), 10);
        assert_eq!(StaticEntry::decode_all(&o), Some(entries));
        assert_eq!(StaticEntry::decode_all(&o[..9]), None);
    }
}
