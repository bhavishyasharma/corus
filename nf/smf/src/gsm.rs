//! The 5GSM content the SMF builds (TS 24.501 §8.3, §9.11.4).

use std::net::Ipv4Addr;

use corus_nas::gsm::{GsmBody, GsmMessage, iei};
use corus_nas::types::SNssai;

/// 5GSM causes (TS 24.501 §9.11.4.2).
pub mod cause {
    pub const INSUFFICIENT_RESOURCES: u8 = 26;
    pub const MISSING_OR_UNKNOWN_DNN: u8 = 27;
    pub const UNKNOWN_PDU_SESSION_TYPE: u8 = 28;
    pub const REQUESTED_SERVICE_OPTION_NOT_SUBSCRIBED: u8 = 33;
    pub const REGULAR_DEACTIVATION: u8 = 36;
    pub const NETWORK_FAILURE: u8 = 38;
    pub const PDU_SESSION_TYPE_IPV4_ONLY_ALLOWED: u8 = 50;
    pub const PROTOCOL_ERROR: u8 = 111;
}

/// PDU session types (TS 24.501 §9.11.4.11).
pub const PDU_SESSION_TYPE_IPV4: u8 = 1;
/// SSC mode 1 (TS 24.501 §9.11.4.16).
pub const SSC_MODE_1: u8 = 1;

/// The default QoS flow of every session.
pub const DEFAULT_QFI: u8 = 1;
/// 5QI of the default QoS flow (TS 23.501 Table 5.7.4-1: non-GBR, internet).
pub const DEFAULT_5QI: u8 = 9;

/// One default QoS rule that matches all traffic, for QFI 1 (TS 24.501
/// §9.11.4.13): rule 1, "create new QoS rule", default rule (DQR), one
/// bidirectional match-all packet filter, precedence 255.
pub fn default_qos_rules() -> Vec<u8> {
    let filter = [
        0x31, // spare, direction 11 (bidirectional), packet filter 1
        0x01, // length of the contents
        0x01, // match-all component
    ];
    let mut rule = vec![
        0x31, // operation code 001 (create new), DQR = 1, one packet filter
    ];
    rule.extend_from_slice(&filter);
    rule.push(0xff); // precedence
    rule.push(DEFAULT_QFI & 0x3f); // segregation 0, QFI
    let mut out = vec![0x01]; // QoS rule identifier
    out.extend_from_slice(&(rule.len() as u16).to_be_bytes());
    out.extend_from_slice(&rule);
    out
}

/// The default QoS flow description (TS 24.501 §9.11.4.12): QFI 1, "create
/// new", one parameter: its 5QI.
pub fn default_qos_flow_descriptions(five_qi: u8) -> Vec<u8> {
    vec![
        DEFAULT_QFI & 0x3f,
        0x20, // operation code 001 (create new)
        0x41, // E = 1 (parameters list included), one parameter
        0x01, // parameter: 5QI
        0x01, // length
        five_qi,
    ]
}

/// Session-AMBR (TS 24.501 §9.11.4.14) in kbit/s: unit 1 kbps (value 1)
/// when it fits 16 bits, otherwise 1 Mbps (6).
pub fn session_ambr(uplink_kbps: u32, downlink_kbps: u32) -> Vec<u8> {
    let encode = |kbps: u32| -> (u8, u16) {
        match u16::try_from(kbps) {
            Ok(v) => (0x01, v),
            Err(_) => (0x06, u16::try_from(kbps / 1000).unwrap_or(u16::MAX)),
        }
    };
    let (dl_unit, dl) = encode(downlink_kbps);
    let (ul_unit, ul) = encode(uplink_kbps);
    let mut out = vec![dl_unit];
    out.extend_from_slice(&dl.to_be_bytes());
    out.push(ul_unit);
    out.extend_from_slice(&ul.to_be_bytes());
    out
}

/// The IPv4 link MTU given to UEs: N3's 1500 octets less GTP-U/UDP/IPv4
/// with a PDU session container (36), rounded down, so their packets need
/// no fragmenting on N3.
pub const UE_IPV4_LINK_MTU: u16 = 1400;

/// Extended protocol configuration options with DNS server IPv4 addresses
/// (TS 24.008 §10.5.6.3, container 0x000D) and the IPv4 link MTU
/// (container 0x0010).
pub fn extended_pco_dns(dns: &[Ipv4Addr]) -> Vec<u8> {
    let mut out = vec![0x80]; // extension, configuration protocol PPP
    for d in dns {
        out.extend_from_slice(&[0x00, 0x0d, 4]);
        out.extend_from_slice(&d.octets());
    }
    out.extend_from_slice(&[0x00, 0x10, 2]);
    out.extend_from_slice(&UE_IPV4_LINK_MTU.to_be_bytes());
    out
}

/// A DNN as APN labels (TS 23.003 §9.1).
pub fn dnn_labels(dnn: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in dnn.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out
}

/// PDU SESSION ESTABLISHMENT ACCEPT (TS 24.501 §8.3.2).
pub struct Accept<'a> {
    pub pdu_session_id: u8,
    pub pti: u8,
    pub ue_ipv4: Ipv4Addr,
    pub s_nssai: SNssai,
    pub dnn: &'a str,
    pub ambr: Vec<u8>,
    pub five_qi: u8,
    pub dns: &'a [Ipv4Addr],
    /// The PCC rules' QoS rules and flows.
    pub qos: &'a crate::qos::SessionQos,
}

impl std::fmt::Debug for Accept<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Accept")
            .field("pdu_session_id", &self.pdu_session_id)
            .finish_non_exhaustive()
    }
}

pub fn establishment_accept(a: Accept<'_>) -> Vec<u8> {
    let mut m = GsmMessage::new(
        a.pdu_session_id,
        a.pti,
        GsmBody::EstablishmentAccept {
            pdu_session_type: PDU_SESSION_TYPE_IPV4,
            ssc_mode: SSC_MODE_1,
            qos_rules: {
                let mut rules = default_qos_rules();
                rules.extend(crate::qos::qos_rules(&a.qos.rules(), &[], &[]));
                rules
            },
            session_ambr: a.ambr,
        },
    );
    let mut address = vec![PDU_SESSION_TYPE_IPV4];
    address.extend_from_slice(&a.ue_ipv4.octets());
    m.ies.set(iei::PDU_ADDRESS, address).expect("defined");
    m.ies.set(iei::S_NSSAI, a.s_nssai.encode()).expect("defined");
    m.ies
        .set(iei::AUTHORIZED_QOS_FLOW_DESCRIPTIONS, {
            let mut flows = default_qos_flow_descriptions(a.five_qi);
            flows.extend(crate::qos::flow_descriptions(&a.qos.flows(), &[], &[]));
            flows
        })
        .expect("defined");
    m.ies.set(iei::EXTENDED_PCO, extended_pco_dns(a.dns)).expect("defined");
    m.ies.set(iei::DNN, dnn_labels(a.dnn)).expect("defined");
    m.encode().expect("encodes")
}

/// The default QoS flow description with a new 5QI (TS 24.501
/// §9.11.4.12): QFI 1, "modify existing", one parameter.
pub fn modified_qos_flow_descriptions(five_qi: u8) -> Vec<u8> {
    vec![
        DEFAULT_QFI & 0x3f,
        0x60, // operation code 011 (modify existing)
        0x41, // E = 1 (parameters list included), one parameter
        0x01, // parameter: 5QI
        0x01, // length
        five_qi,
    ]
}

/// PDU SESSION MODIFICATION COMMAND (TS 24.501 §8.3.9), network-requested
/// (no PTI, §6.3.2.2): a new Session-AMBR, QoS rules (§9.11.4.13) and QoS
/// flow descriptions (§9.11.4.12), each only if something changed.
pub fn modification_command(
    pdu_session_id: u8,
    ambr: Option<Vec<u8>>,
    qos_rules: Vec<u8>,
    flow_descriptions: Vec<u8>,
) -> Vec<u8> {
    let mut m = GsmMessage::new(pdu_session_id, 0, GsmBody::ModificationCommand);
    if let Some(ambr) = ambr {
        m.ies.set(iei::SESSION_AMBR, ambr).expect("defined");
    }
    if !qos_rules.is_empty() {
        m.ies.set(iei::AUTHORIZED_QOS_RULES, qos_rules).expect("defined");
    }
    if !flow_descriptions.is_empty() {
        m.ies
            .set(iei::AUTHORIZED_QOS_FLOW_DESCRIPTIONS, flow_descriptions)
            .expect("defined");
    }
    m.encode().expect("encodes")
}

pub fn establishment_reject(pdu_session_id: u8, pti: u8, cause: u8) -> Vec<u8> {
    GsmMessage::new(pdu_session_id, pti, GsmBody::EstablishmentReject { cause })
        .encode()
        .expect("encodes")
}

pub fn release_command(pdu_session_id: u8, pti: u8, cause: u8) -> Vec<u8> {
    GsmMessage::new(pdu_session_id, pti, GsmBody::ReleaseCommand { cause })
        .encode()
        .expect("encodes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_decodes() {
        let octets = establishment_accept(Accept {
            pdu_session_id: 1,
            pti: 1,
            ue_ipv4: Ipv4Addr::new(10, 45, 0, 2),
            s_nssai: SNssai::new(1, None),
            dnn: "internet",
            ambr: session_ambr(100_000, 2_000_000),
            five_qi: 9,
            dns: &[Ipv4Addr::new(8, 8, 8, 8)],
            qos: &Default::default(),
        });
        let m = GsmMessage::decode(&octets).unwrap();
        let GsmBody::EstablishmentAccept {
            qos_rules,
            session_ambr,
            ..
        } = &m.body
        else {
            panic!()
        };
        assert_eq!(qos_rules, &[0x01, 0x00, 0x06, 0x31, 0x31, 0x01, 0x01, 0xff, 0x01]);
        // 2 Gbit/s down in Mbps, 100 Mbit/s up in kbps (100 000 does not fit 16 bits).
        assert_eq!(session_ambr, &[0x06, 0x07, 0xd0, 0x06, 0x00, 0x64]);
        assert_eq!(m.ies.get(iei::PDU_ADDRESS), Some(&[1, 10, 45, 0, 2][..]));
        assert_eq!(m.ies.get(iei::DNN), Some(&b"\x08internet"[..]));
        assert_eq!(m.ies.unknown().count(), 0);
    }

    #[test]
    fn modification_command_decodes() {
        let octets = modification_command(
            1,
            Some(session_ambr(10_000, 20_000)),
            vec![],
            modified_qos_flow_descriptions(8),
        );
        let m = GsmMessage::decode(&octets).unwrap();
        assert_eq!(m.body, GsmBody::ModificationCommand);
        assert_eq!(m.pti, 0);
        assert_eq!(
            m.ies.get(iei::SESSION_AMBR),
            Some(&[0x01, 0x4e, 0x20, 0x01, 0x27, 0x10][..])
        );
        assert_eq!(
            m.ies.get(iei::AUTHORIZED_QOS_FLOW_DESCRIPTIONS),
            Some(&[0x01, 0x60, 0x41, 0x01, 0x01, 0x08][..])
        );
    }
}
