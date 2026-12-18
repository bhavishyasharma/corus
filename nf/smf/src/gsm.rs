//! The 5GSM content the SMF builds (TS 24.501 §8.3, §9.11.4).

use std::net::Ipv4Addr;

use corus_nas::gsm::{GsmBody, GsmMessage, iei};
use corus_nas::types::SNssai;

/// 5GSM causes (TS 24.501 §9.11.4.2).
pub mod cause {
    pub const INSUFFICIENT_RESOURCES: u8 = 26;
    pub const SERVICE_OPTION_NOT_SUPPORTED: u8 = 32;
    pub const MISSING_OR_UNKNOWN_DNN: u8 = 27;
    pub const UNKNOWN_PDU_SESSION_TYPE: u8 = 28;
    pub const REQUEST_REJECTED_UNSPECIFIED: u8 = 31;
    pub const REQUESTED_SERVICE_OPTION_NOT_SUBSCRIBED: u8 = 33;
    pub const REGULAR_DEACTIVATION: u8 = 36;
    pub const NETWORK_FAILURE: u8 = 38;
    pub const OUT_OF_LADN_SERVICE_AREA: u8 = 46;
    pub const USER_AUTHENTICATION_OR_AUTHORIZATION_FAILED: u8 = 29;
    pub const REACTIVATION_REQUESTED: u8 = 39;
    pub const PDU_SESSION_TYPE_IPV4_ONLY_ALLOWED: u8 = 50;
    pub const PDU_SESSION_TYPE_IPV6_ONLY_ALLOWED: u8 = 51;
    pub const NOT_SUPPORTED_SSC_MODE: u8 = 68;
    pub const MISSING_OR_UNKNOWN_DNN_IN_A_SLICE: u8 = 70;
    pub const INVALID_PDU_SESSION_IDENTITY: u8 = 43;
    pub const MESSAGE_TYPE_NON_EXISTENT: u8 = 97;
    pub const MESSAGE_TYPE_NOT_COMPATIBLE: u8 = 98;
    pub const PROTOCOL_ERROR: u8 = 111;
}

/// PDU session types (TS 24.501 §9.11.4.11).
pub const PDU_SESSION_TYPE_IPV4: u8 = 1;
pub const PDU_SESSION_TYPE_IPV6: u8 = 2;
pub const PDU_SESSION_TYPE_IPV4V6: u8 = 3;

/// PDU session types (TS 24.501 §9.11.4.11), continued: the types that are
/// not IP (TS 23.501 §5.6.10, ADR 0010).
pub const PDU_SESSION_TYPE_UNSTRUCTURED: u8 = 4;
pub const PDU_SESSION_TYPE_ETHERNET: u8 = 5;

/// The PDU session types a session may have: those the DNN serves (its
/// address pools, its Ethernet or Unstructured data network) and the
/// subscription allows (TS 29.503 PduSessionTypes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionTypes {
    pub ipv4: bool,
    pub ipv6: bool,
    /// IPv4v6, when both families are: false if the subscription allows
    /// only one at a time.
    pub ipv4v6: bool,
    pub unstructured: bool,
    pub ethernet: bool,
    /// The subscription's default, for a UE that asks for none.
    pub default: Option<u8>,
}

/// The PDU session type for a session the UE asks to be `requested` (none:
/// it did not say), of those `allowed` (TS 24.501 §6.4.1.2, §6.4.1.4.3):
/// the type, and the cause to give with it if it is narrower than asked;
/// `Err` with the cause to reject with.
pub fn session_type(requested: Option<u8>, allowed: SessionTypes) -> Result<(u8, Option<u8>), u8> {
    use cause::*;
    let SessionTypes {
        ipv4,
        ipv6,
        ipv4v6,
        unstructured,
        ethernet,
        default,
    } = allowed;
    match requested.or(default).unwrap_or(PDU_SESSION_TYPE_IPV4V6) {
        PDU_SESSION_TYPE_IPV4 if ipv4 => Ok((PDU_SESSION_TYPE_IPV4, None)),
        PDU_SESSION_TYPE_IPV4 if ipv6 => Err(PDU_SESSION_TYPE_IPV6_ONLY_ALLOWED),
        PDU_SESSION_TYPE_IPV6 if ipv6 => Ok((PDU_SESSION_TYPE_IPV6, None)),
        PDU_SESSION_TYPE_IPV6 if ipv4 => Err(PDU_SESSION_TYPE_IPV4_ONLY_ALLOWED),
        PDU_SESSION_TYPE_IPV4V6 if ipv4 && ipv6 && ipv4v6 => Ok((PDU_SESSION_TYPE_IPV4V6, None)),
        PDU_SESSION_TYPE_IPV4V6 if ipv4 => Ok((
            PDU_SESSION_TYPE_IPV4,
            requested.map(|_| PDU_SESSION_TYPE_IPV4_ONLY_ALLOWED),
        )),
        PDU_SESSION_TYPE_IPV4V6 if ipv6 => Ok((
            PDU_SESSION_TYPE_IPV6,
            requested.map(|_| PDU_SESSION_TYPE_IPV6_ONLY_ALLOWED),
        )),
        PDU_SESSION_TYPE_UNSTRUCTURED if unstructured => Ok((PDU_SESSION_TYPE_UNSTRUCTURED, None)),
        PDU_SESSION_TYPE_ETHERNET if ethernet => Ok((PDU_SESSION_TYPE_ETHERNET, None)),
        _ => Err(UNKNOWN_PDU_SESSION_TYPE),
    }
}

/// Whether a PDU session of type `t` is IP: IPv4, IPv6 or IPv4v6.
pub fn is_ip(t: u8) -> bool {
    matches!(
        t,
        PDU_SESSION_TYPE_IPV4 | PDU_SESSION_TYPE_IPV6 | PDU_SESSION_TYPE_IPV4V6
    )
}

/// The SSC modes (TS 24.501 §9.11.4.16).
pub const SSC_MODE_1: u8 = 1;
pub const SSC_MODE_2: u8 = 2;
pub const SSC_MODE_3: u8 = 3;

/// An SSC mode as TS 29.571 names it (`SscMode`).
pub fn ssc_mode_name(mode: u8) -> &'static str {
    match mode {
        SSC_MODE_2 => "SSC_MODE_2",
        SSC_MODE_3 => "SSC_MODE_3",
        _ => "SSC_MODE_1",
    }
}

/// The SSC mode the UE asks for, if any: bits 1 to 3 (bit 4 is spare).
/// The network reads the unused values 4 to 6 as modes 1 to 3; 0 and 7
/// are reserved, read as no request.
pub fn requested_ssc_mode(request: &GsmMessage) -> Option<u8> {
    match request.ies.half(iei::SSC_MODE)? & 0x07 {
        m @ 1..=3 => Some(m),
        m @ 4..=6 => Some(m - 3),
        _ => None,
    }
}

/// The SSC mode of a session (TS 23.501 §5.6.9.3, ADR 0018): SSC mode 1
/// for an emergency session; else the one the UE asks for if `subscribed`
/// allows it (its default first), else the subscription's default. With
/// no subscription, the one asked for, or SSC mode 1.
pub fn select_ssc_mode(requested: Option<u8>, subscribed: &[u8], emergency: bool) -> u8 {
    if emergency {
        return SSC_MODE_1;
    }
    match (requested, subscribed.first()) {
        (Some(m), _) if subscribed.is_empty() || subscribed.contains(&m) => m,
        (_, Some(default)) => *default,
        (_, None) => SSC_MODE_1,
    }
}

/// The TS 24.501 name of a 5GSM message a UE sends (`smNasType` in
/// SIGNALLING_INFO); `OTHER` for a message the SMF does not decode.
pub fn ue_message_name(message: &GsmMessage) -> &'static str {
    match message.body {
        GsmBody::EstablishmentRequest { .. } => "PDU SESSION ESTABLISHMENT REQUEST",
        GsmBody::AuthenticationComplete { .. } => "PDU SESSION AUTHENTICATION COMPLETE",
        GsmBody::ModificationRequest => "PDU SESSION MODIFICATION REQUEST",
        GsmBody::ModificationComplete => "PDU SESSION MODIFICATION COMPLETE",
        GsmBody::ModificationCommandReject { .. } => "PDU SESSION MODIFICATION COMMAND REJECT",
        GsmBody::ReleaseRequest => "PDU SESSION RELEASE REQUEST",
        GsmBody::ReleaseComplete => "PDU SESSION RELEASE COMPLETE",
        GsmBody::Status { .. } => "5GSM STATUS",
        _ => "OTHER",
    }
}

/// A PDU SESSION MODIFICATION COMMAND moving an SSC mode 3 session to
/// another anchor (TS 23.502 §4.3.5.2): cause #39 "reactivation requested",
/// and the PDU session address lifetime, in seconds, in the extended PCO
/// (container 001EH).
pub fn relocation_command(pdu_session_id: u8, lifetime: u16) -> Vec<u8> {
    let mut m = GsmMessage::new(pdu_session_id, 0, GsmBody::ModificationCommand);
    m.ies
        .set(iei::CAUSE, vec![cause::REACTIVATION_REQUESTED])
        .expect("defined");
    let mut epco = vec![0x80, 0x00, 0x1e, 2];
    epco.extend_from_slice(&lifetime.to_be_bytes());
    m.ies.set(iei::EXTENDED_PCO, epco).expect("defined");
    m.encode().expect("encodes")
}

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

/// The IPv4 link MTU given to UEs by default (and the MTU in Router
/// Advertisements): N3's 1500 octets less GTP-U/UDP/IPv4 with a PDU
/// session container (36), rounded down, so their packets need no
/// fragmenting on N3.
pub const UE_IPV4_LINK_MTU: u16 = 1400;

/// Protocol configuration options containers (TS 24.008 §10.5.6.3): the
/// UE's requests, and the network's answers with the same IDs.
mod container {
    pub const P_CSCF_IPV6: u16 = 0x0001;
    pub const DNS_IPV6: u16 = 0x0003;
    pub const P_CSCF_IPV4: u16 = 0x000c;
    pub const DNS_IPV4: u16 = 0x000d;
    pub const IPV4_LINK_MTU: u16 = 0x0010;
    /// From the UE: it supports P-CSCF re-selection (a new P-CSCF list in
    /// a PDU SESSION MODIFICATION COMMAND, TS 23.380 §5.8.2.2).
    pub const P_CSCF_RESELECTION: u16 = 0x0012;
}

/// What the network gives a UE in protocol configuration options.
#[derive(Debug, Clone, Copy)]
pub struct PcoAnswers<'a> {
    pub dns: &'a [Ipv4Addr],
    pub dns6: &'a [std::net::Ipv6Addr],
    pub p_cscf: &'a [Ipv4Addr],
    pub p_cscf6: &'a [std::net::Ipv6Addr],
    pub mtu: Option<u16>,
}

/// The container IDs a UE's extended protocol configuration options ask
/// for (TS 24.008 §10.5.6.3): after the configuration protocol octet, each
/// container is an ID (2 octets), a length and its contents.
pub fn requested_containers(epco: &[u8]) -> Vec<u16> {
    let mut ids = Vec::new();
    let mut rest = epco.get(1..).unwrap_or_default();
    while let [h, l, len, tail @ ..] = rest {
        ids.push(u16::from_be_bytes([*h, *l]));
        rest = tail.get(usize::from(*len)..).unwrap_or_default();
    }
    ids
}

/// Whether a UE's containers ask for P-CSCF addresses.
pub fn asks_for_p_cscf(requested: &[u16]) -> bool {
    requested.contains(&container::P_CSCF_IPV4) || requested.contains(&container::P_CSCF_IPV6)
}

/// The P-CSCF address families a UE's containers ask for: IPv4, IPv6.
pub fn p_cscf_families(requested: &[u16]) -> (bool, bool) {
    (
        requested.contains(&container::P_CSCF_IPV4),
        requested.contains(&container::P_CSCF_IPV6),
    )
}

/// Whether a UE's containers say it supports P-CSCF re-selection.
pub fn supports_p_cscf_reselection(requested: &[u16]) -> bool {
    requested.contains(&container::P_CSCF_RESELECTION)
}

/// A PDU SESSION MODIFICATION COMMAND giving the UE a new list of P-CSCF
/// addresses in the extended PCO (TS 23.380 §5.8.2.2, TS 24.501
/// §6.3.2.2): the UE registers to the IMS again through one of them.
pub fn p_cscf_command(pdu_session_id: u8, p_cscf: &[Ipv4Addr], p_cscf6: &[std::net::Ipv6Addr]) -> Vec<u8> {
    let mut m = GsmMessage::new(pdu_session_id, 0, GsmBody::ModificationCommand);
    let mut epco = vec![0x80];
    for a in p_cscf {
        epco.extend_from_slice(&container::P_CSCF_IPV4.to_be_bytes());
        epco.push(4);
        epco.extend_from_slice(&a.octets());
    }
    for a in p_cscf6 {
        epco.extend_from_slice(&container::P_CSCF_IPV6.to_be_bytes());
        epco.push(16);
        epco.extend_from_slice(&a.octets());
    }
    m.ies.set(iei::EXTENDED_PCO, epco).expect("defined");
    m.encode().expect("encodes")
}

/// Extended protocol configuration options answering the containers the
/// UE asked for, or `None` if it asked for none the network can answer.
pub fn extended_pco(requested: &[u16], answers: &PcoAnswers<'_>) -> Option<Vec<u8>> {
    let mut out = vec![0x80]; // extension, configuration protocol PPP
    let mut push = |id: u16, value: &[u8]| {
        out.extend_from_slice(&id.to_be_bytes());
        out.push(value.len() as u8);
        out.extend_from_slice(value);
    };
    if requested.contains(&container::DNS_IPV4) {
        answers.dns.iter().for_each(|d| push(container::DNS_IPV4, &d.octets()));
    }
    if requested.contains(&container::DNS_IPV6) {
        answers.dns6.iter().for_each(|d| push(container::DNS_IPV6, &d.octets()));
    }
    if requested.contains(&container::P_CSCF_IPV4) {
        answers
            .p_cscf
            .iter()
            .for_each(|p| push(container::P_CSCF_IPV4, &p.octets()));
    }
    if requested.contains(&container::P_CSCF_IPV6) {
        answers
            .p_cscf6
            .iter()
            .for_each(|p| push(container::P_CSCF_IPV6, &p.octets()));
    }
    if let (true, Some(mtu)) = (requested.contains(&container::IPV4_LINK_MTU), answers.mtu) {
        push(container::IPV4_LINK_MTU, &mtu.to_be_bytes());
    }
    (out.len() > 1).then_some(out)
}

/// Always-on PDU session requested (TS 24.501 §9.11.4.4, IEI B-) and
/// indication (§9.11.4.3, IEI 8-).
const ALWAYS_ON_REQUESTED: u8 = 0xb0;
const ALWAYS_ON_INDICATION: u8 = 0x80;

/// Whether the UE asked for an always-on PDU session (APSR).
pub fn always_on_requested(request: &GsmMessage) -> bool {
    request.ies.half(ALWAYS_ON_REQUESTED).is_some_and(|v| v & 0x01 != 0)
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
    /// The selected PDU session type, and the cause if narrower than the
    /// UE asked.
    pub pdu_session_type: u8,
    pub cause: Option<u8>,
    /// The selected SSC mode.
    pub ssc_mode: u8,
    pub ue_ipv4: Option<Ipv4Addr>,
    /// The interface identifier of the UE's IPv6 link-local address, for an
    /// IPv6 or IPv4v6 session (TS 24.501 §9.11.4.10).
    pub ue_ipv6_iid: Option<[u8; 8]>,
    pub s_nssai: SNssai,
    pub dnn: &'a str,
    pub ambr: Vec<u8>,
    pub five_qi: u8,
    /// Extended protocol configuration options for the UE, if any.
    pub epco: Option<Vec<u8>>,
    /// The UE asked for an always-on PDU session: it is told it is not
    /// (the network does not re-activate the user plane for it).
    pub always_on_requested: bool,
    /// The PCC rules' QoS rules and flows.
    pub qos: &'a crate::qos::SessionQos,
    /// The DN-AAA's EAP-Success, after secondary authentication.
    pub eap: Option<Vec<u8>>,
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
            pdu_session_type: a.pdu_session_type,
            ssc_mode: a.ssc_mode,
            qos_rules: {
                let mut rules = default_qos_rules();
                rules.extend(crate::qos::qos_rules(&a.qos.rules(), &[], &[]));
                rules
            },
            session_ambr: a.ambr,
        },
    );
    // PDU address (TS 24.501 §9.11.4.10): the IPv4 address; the IPv6
    // interface identifier; or both, identifier first.
    let mut address = vec![a.pdu_session_type];
    if let Some(iid) = a.ue_ipv6_iid {
        address.extend_from_slice(&iid);
    }
    if let Some(v4) = a.ue_ipv4 {
        address.extend_from_slice(&v4.octets());
    }
    if let Some(c) = a.cause {
        m.ies.set(iei::CAUSE, vec![c]).expect("defined");
    }
    // Only an IP session has one (§8.3.2.1.5).
    if is_ip(a.pdu_session_type) {
        m.ies.set(iei::PDU_ADDRESS, address).expect("defined");
    }
    m.ies.set(iei::S_NSSAI, a.s_nssai.encode()).expect("defined");
    m.ies
        .set(iei::AUTHORIZED_QOS_FLOW_DESCRIPTIONS, {
            let mut flows = default_qos_flow_descriptions(a.five_qi);
            flows.extend(crate::qos::flow_descriptions(&a.qos.flows(), &[], &[]));
            flows
        })
        .expect("defined");
    if let Some(epco) = a.epco {
        m.ies.set(iei::EXTENDED_PCO, epco).expect("defined");
    }
    if a.always_on_requested {
        // APSI 0: always-on PDU session not allowed (TS 24.501 §6.4.1.3).
        m.ies.set(ALWAYS_ON_INDICATION, vec![0]).expect("defined");
    }
    m.ies.set(iei::DNN, dnn_labels(a.dnn)).expect("defined");
    if let Some(eap) = a.eap {
        m.ies.set(iei::EAP_MESSAGE, eap).expect("defined");
    }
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

/// PDU SESSION MODIFICATION COMMAND (TS 24.501 §8.3.9): a new
/// Session-AMBR, QoS rules (§9.11.4.13) and QoS flow descriptions
/// (§9.11.4.12), each only if something changed. `pti` is 0 when the
/// network asks (§6.3.2.2), the request's when the UE did (§6.4.2.3).
pub fn modification_command(
    pdu_session_id: u8,
    pti: u8,
    ambr: Option<Vec<u8>>,
    qos_rules: Vec<u8>,
    flow_descriptions: Vec<u8>,
) -> Vec<u8> {
    let mut m = GsmMessage::new(pdu_session_id, pti, GsmBody::ModificationCommand);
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

/// PDU SESSION ESTABLISHMENT REJECT with the DN-AAA's EAP-Failure, after
/// secondary authentication.
pub fn establishment_reject_with_eap(pdu_session_id: u8, pti: u8, cause: u8, eap: Option<Vec<u8>>) -> Vec<u8> {
    let mut m = GsmMessage::new(pdu_session_id, pti, GsmBody::EstablishmentReject { cause });
    if let Some(eap) = eap {
        m.ies.set(iei::EAP_MESSAGE, eap).expect("defined");
    }
    m.encode().expect("encodes")
}

/// PDU SESSION AUTHENTICATION COMMAND: an EAP message from the DN-AAA
/// (TS 24.501 §8.3.4), with no PTI (network initiated).
pub fn authentication_command(pdu_session_id: u8, eap: Vec<u8>) -> Vec<u8> {
    GsmMessage::new(pdu_session_id, 0, GsmBody::AuthenticationCommand { eap })
        .encode()
        .expect("encodes")
}

/// 5GSM STATUS (TS 24.501 §8.3.16).
pub fn status(pdu_session_id: u8, pti: u8, cause: u8) -> Vec<u8> {
    GsmMessage::new(pdu_session_id, pti, GsmBody::Status { cause })
        .encode()
        .expect("encodes")
}

/// PDU SESSION MODIFICATION REJECT (TS 24.501 §8.3.8).
pub fn modification_reject(pdu_session_id: u8, pti: u8, cause: u8) -> Vec<u8> {
    GsmMessage::new(pdu_session_id, pti, GsmBody::ModificationReject { cause })
        .encode()
        .expect("encodes")
}

/// Requested QoS rules and flow descriptions in a PDU SESSION
/// MODIFICATION REQUEST (TS 24.501 §8.3.7).
const REQUESTED_QOS_RULES: u8 = 0x7a;
const REQUESTED_QOS_FLOW_DESCRIPTIONS: u8 = 0x79;

/// Whether a UE's PDU SESSION MODIFICATION REQUEST asks for QoS (which
/// needs the PCF's authorisation), rather than only telling the network
/// its capabilities.
pub fn requests_qos(request: &GsmMessage) -> bool {
    request.ies.get(REQUESTED_QOS_RULES).is_some() || request.ies.get(REQUESTED_QOS_FLOW_DESCRIPTIONS).is_some()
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
            pdu_session_type: PDU_SESSION_TYPE_IPV4,
            ssc_mode: SSC_MODE_1,
            cause: None,
            ue_ipv4: Some(Ipv4Addr::new(10, 45, 0, 2)),
            ue_ipv6_iid: None,
            s_nssai: SNssai::new(1, None),
            dnn: "internet",
            ambr: session_ambr(100_000, 2_000_000),
            five_qi: 9,
            epco: extended_pco(
                &[container::DNS_IPV4],
                &PcoAnswers {
                    dns: &[Ipv4Addr::new(8, 8, 8, 8)],
                    dns6: &[],
                    p_cscf: &[],
                    p_cscf6: &[],
                    mtu: Some(1400),
                },
            ),
            always_on_requested: true,
            qos: &Default::default(),
            eap: None,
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
        assert_eq!(
            m.ies.get(iei::EXTENDED_PCO),
            Some(&[0x80, 0x00, 0x0d, 4, 8, 8, 8, 8][..])
        );
        assert_eq!(m.ies.half(ALWAYS_ON_INDICATION), Some(0));
    }

    #[test]
    fn pco_answers_what_was_asked() {
        // DNS and MTU requests (empty containers), and an unknown one.
        let asked = requested_containers(&[0x80, 0x00, 0x0d, 0, 0x00, 0x10, 0, 0x12, 0x34, 1, 0xff]);
        assert_eq!(asked, [0x000d, 0x0010, 0x1234]);
        let answers = PcoAnswers {
            dns: &[Ipv4Addr::new(1, 1, 1, 1)],
            dns6: &[],
            p_cscf: &[Ipv4Addr::new(10, 0, 0, 5)],
            p_cscf6: &["fd00::5".parse().unwrap()],
            mtu: Some(1400),
        };
        assert_eq!(
            extended_pco(&asked, &answers),
            Some(vec![0x80, 0x00, 0x0d, 4, 1, 1, 1, 1, 0x00, 0x10, 2, 0x05, 0x78])
        );
        assert_eq!(extended_pco(&[0x1234], &answers), None);
        // P-CSCF requests, IPv6 and IPv4.
        let asked = requested_containers(&[0x80, 0x00, 0x01, 0, 0x00, 0x0c, 0]);
        assert!(asks_for_p_cscf(&asked));
        let mut v6 = vec![0x80, 0x00, 0x0c, 4, 10, 0, 0, 5, 0x00, 0x01, 16, 0xfd];
        v6.extend_from_slice(&[0; 14]);
        v6.push(5);
        assert_eq!(extended_pco(&asked, &answers), Some(v6));
        assert!(!asks_for_p_cscf(&[0x000d]));
    }

    #[test]
    fn requested_ssc_modes() {
        let request = |ssc: Option<u8>| {
            let mut m = GsmMessage::new(
                1,
                1,
                GsmBody::EstablishmentRequest {
                    integrity_protection_max_data_rate: [0xff, 0xff],
                },
            );
            if let Some(s) = ssc {
                m.ies.set(iei::SSC_MODE, vec![s]).unwrap();
            }
            requested_ssc_mode(&GsmMessage::decode(&m.encode().unwrap()).unwrap())
        };
        assert_eq!(request(None), None);
        assert_eq!(request(Some(1)), Some(1));
        assert_eq!(request(Some(3)), Some(3));
        assert_eq!(request(Some(5)), Some(2), "unused, read as SSC mode 2");
        assert_eq!(request(Some(7)), None, "reserved");
    }

    #[test]
    fn selected_ssc_mode() {
        assert_eq!(select_ssc_mode(Some(3), &[], false), 3, "no subscription");
        assert_eq!(select_ssc_mode(None, &[], false), 1);
        assert_eq!(select_ssc_mode(Some(3), &[2, 3], false), 3, "allowed");
        assert_eq!(select_ssc_mode(Some(1), &[2, 3], false), 2, "the default instead");
        assert_eq!(select_ssc_mode(None, &[2, 3], false), 2);
        assert_eq!(select_ssc_mode(Some(3), &[2, 3], true), 1, "emergency");
    }

    #[test]
    fn relocation_command_carries_the_lifetime() {
        let m = GsmMessage::decode(&relocation_command(5, 300)).unwrap();
        assert!(matches!(m.body, GsmBody::ModificationCommand));
        assert_eq!(m.ies.get(iei::CAUSE), Some(&[39][..]));
        assert_eq!(
            m.ies.get(iei::EXTENDED_PCO),
            Some(&[0x80, 0x00, 0x1e, 2, 0x01, 0x2c][..])
        );
    }

    #[test]
    fn session_types() {
        let ip = |ipv4, ipv6| SessionTypes {
            ipv4,
            ipv6,
            ipv4v6: true,
            ..Default::default()
        };
        // Asked IPv4v6 where only IPv4 is: IPv4, with #50.
        assert_eq!(session_type(Some(3), ip(true, false)), Ok((1, Some(50))));
        assert_eq!(session_type(Some(3), ip(false, true)), Ok((2, Some(51))));
        assert_eq!(session_type(Some(3), ip(true, true)), Ok((3, None)));
        assert_eq!(
            session_type(None, ip(true, false)),
            Ok((1, None)),
            "no cause if none asked"
        );
        assert_eq!(session_type(Some(2), ip(true, false)), Err(50));
        assert_eq!(session_type(Some(1), ip(false, true)), Err(51));
        assert_eq!(session_type(Some(5), ip(true, true)), Err(28), "Ethernet not served");
        assert_eq!(
            session_type(Some(4), ip(true, true)),
            Err(28),
            "Unstructured not served"
        );
        // The subscription allows IPv4 and IPv6 but not both at once.
        let single = SessionTypes {
            ipv4v6: false,
            ..ip(true, true)
        };
        assert_eq!(session_type(Some(3), single), Ok((1, Some(50))));
        // Ethernet and Unstructured data networks.
        let ethernet = SessionTypes {
            ethernet: true,
            default: Some(5),
            ..Default::default()
        };
        assert_eq!(session_type(Some(5), ethernet), Ok((5, None)));
        assert_eq!(
            session_type(None, ethernet),
            Ok((5, None)),
            "the subscription's default"
        );
        assert_eq!(session_type(Some(1), ethernet), Err(28));
        let unstructured = SessionTypes {
            unstructured: true,
            ..Default::default()
        };
        assert_eq!(session_type(Some(4), unstructured), Ok((4, None)));
        assert!(!is_ip(4) && !is_ip(5) && is_ip(3));
    }

    #[test]
    fn ipv4v6_accept() {
        let octets = establishment_accept(Accept {
            pdu_session_id: 1,
            pti: 1,
            pdu_session_type: PDU_SESSION_TYPE_IPV4V6,
            ssc_mode: SSC_MODE_1,
            cause: None,
            ue_ipv4: Some(Ipv4Addr::new(10, 45, 0, 2)),
            ue_ipv6_iid: Some([0, 0, 0, 0, 0, 0, 0, 2]),
            s_nssai: SNssai::new(1, None),
            dnn: "internet",
            ambr: session_ambr(1000, 1000),
            five_qi: 9,
            epco: extended_pco(
                &[container::DNS_IPV6],
                &PcoAnswers {
                    dns: &[],
                    dns6: &["fd00::53".parse().unwrap()],
                    p_cscf: &[],
                    p_cscf6: &[],
                    mtu: None,
                },
            ),
            always_on_requested: false,
            qos: &Default::default(),
            eap: None,
        });
        let m = GsmMessage::decode(&octets).unwrap();
        assert_eq!(
            m.ies.get(iei::PDU_ADDRESS),
            Some(&[3, 0, 0, 0, 0, 0, 0, 0, 2, 10, 45, 0, 2][..])
        );
        let pco = m.ies.get(iei::EXTENDED_PCO).unwrap();
        assert_eq!(&pco[1..4], &[0x00, 0x03, 16], "an IPv6 DNS server");
    }

    #[test]
    fn modification_command_decodes() {
        let octets = modification_command(
            1,
            0,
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
