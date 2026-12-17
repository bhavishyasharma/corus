//! NGAP (TS 38.413 V19.4.0): the N2 interface between the gNB and the AMF.
//!
//! The types and their ASN.1 aligned PER codecs are generated with hampi
//! from the vendored ASN.1 by `cargo xtask codegen` (ADR 0001), into
//! [`generated`], and re-exported here. [`decode`] and [`encode`] read and
//! write whole PDUs.

#[rustfmt::skip]
pub mod generated;

pub use generated::*;

use asn1_codecs::PerCodecData;
use asn1_codecs::aper::AperCodec;

/// An NGAP PDU that could not be decoded or encoded.
#[derive(Debug, thiserror::Error)]
#[error("NGAP {0}")]
pub struct Error(String);

/// Decode an NGAP PDU from APER octets.
pub fn decode(octets: &[u8]) -> Result<NGAP_PDU, Error> {
    let mut data = PerCodecData::from_slice_aper(octets);
    NGAP_PDU::aper_decode(&mut data).map_err(|e| Error(format!("decoding: {e}")))
}

/// Encode an NGAP PDU as APER octets.
pub fn encode(pdu: &NGAP_PDU) -> Result<Vec<u8>, Error> {
    let mut data = PerCodecData::new_aper();
    pdu.aper_encode(&mut data)
        .map_err(|e| Error(format!("encoding: {e}")))?;
    Ok(data.into_bytes())
}

/// Encode any NGAP type as APER octets, such as a
/// `PDUSessionResourceSetupRequestTransfer`, which travels as an octet
/// string inside another message.
pub fn encode_value<T: AperCodec>(value: &T) -> Result<Vec<u8>, Error> {
    let mut data = PerCodecData::new_aper();
    value
        .aper_encode(&mut data)
        .map_err(|e| Error(format!("encoding: {e}")))?;
    Ok(data.into_bytes())
}

/// Decode any NGAP type from APER octets.
pub fn decode_value<T: AperCodec<Output = T>>(octets: &[u8]) -> Result<T, Error> {
    let mut data = PerCodecData::from_slice_aper(octets);
    T::aper_decode(&mut data).map_err(|e| Error(format!("decoding: {e}")))
}

/// A Cause as TS 29.571 `NgApCause` carries it: the CHOICE index of its
/// group (radio network 0, transport 1, NAS 2, protocol 3, miscellaneous
/// 4) and its value in that group. `None` for a choice extension.
pub fn cause_indices(cause: &Cause) -> Option<(u8, u8)> {
    Some(match cause {
        Cause::RadioNetwork(c) => (0, c.0),
        Cause::Transport(c) => (1, c.0),
        Cause::Nas(c) => (2, c.0),
        Cause::Protocol(c) => (3, c.0),
        Cause::Misc(c) => (4, c.0),
        Cause::Choice_Extensions(_) => return None,
    })
}

/// A Cause from its TS 29.571 `NgApCause` group and value
/// ([`cause_indices`]).
pub fn cause_from_indices(group: u8, value: u8) -> Option<Cause> {
    Some(match group {
        0 => Cause::RadioNetwork(CauseRadioNetwork(value)),
        1 => Cause::Transport(CauseTransport(value)),
        2 => Cause::Nas(CauseNas(value)),
        3 => Cause::Protocol(CauseProtocol(value)),
        4 => Cause::Misc(CauseMisc(value)),
        _ => return None,
    })
}

/// The first IE of a protocol IE container whose value is a given variant.
///
/// ```
/// use corus_ngap::{InitiatingMessageValue, NGAP_PDU, NGSetupRequestProtocolIEs_EntryValue as Ie, find_ie};
///
/// // An NGSetupRequest from PacketRusher.
/// let hex = "0015003a000004001b00080002f839100000080052400e05805061636b65745275736865720066\
///            001000000000010002f839000010080102030015400140";
/// let octets: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
///
/// let NGAP_PDU::InitiatingMessage(message) = corus_ngap::decode(&octets).unwrap() else { unreachable!() };
/// let InitiatingMessageValue::Id_NGSetup(request) = message.value else { unreachable!() };
/// let name = find_ie!(request.protocol_i_es, Ie::Id_RANNodeName).unwrap();
/// assert_eq!(name.0, "PacketRusher");
/// ```
#[macro_export]
macro_rules! find_ie {
    ($ies:expr, $($variant:ident)::+) => {
        $ies.0.iter().find_map(|ie| match &ie.value {
            $($variant)::+(value) => Some(value),
            #[allow(unreachable_patterns)]
            _ => None,
        })
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An NGSetupRequest that PacketRusher sent (captured-164 of the corpus).
    const NG_SETUP_REQUEST: &str = "0015003a000004001b00080002f839100000080052400e05805061636b65745275736865720066001000000000010002f839000010080102030015400140";

    fn decode_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn typed_ies() {
        use NGSetupRequestProtocolIEs_EntryValue as Ie;
        let pdu = decode(&decode_hex(NG_SETUP_REQUEST)).unwrap();
        let NGAP_PDU::InitiatingMessage(message) = pdu else {
            panic!("not an initiating message")
        };
        assert_eq!(message.procedure_code.0, ID_NG_SETUP);
        let InitiatingMessageValue::Id_NGSetup(request) = message.value else {
            panic!("not an NGSetupRequest")
        };
        let name = find_ie!(request.protocol_i_es, Ie::Id_RANNodeName).unwrap();
        assert_eq!(name.0, "PacketRusher");
        assert!(find_ie!(request.protocol_i_es, Ie::Id_GlobalRANNodeID).is_some());
        assert!(find_ie!(request.protocol_i_es, Ie::Id_AIoT_Support).is_none());
    }
}
