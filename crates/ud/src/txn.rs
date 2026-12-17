//! LDAP transactions (RFC 5805), which Ud uses to change one subscriber's
//! data as a unit (TS 29.335 §6.1.2).
//!
//! The client starts a transaction with an extended operation and gets an
//! identifier; each update carries the identifier in a control; another
//! extended operation commits or aborts them together.

use rasn::prelude::*;

use crate::ldap::{Control, ExtendedRequest};
use crate::{Error, Result};

/// The Start Transaction extended operation.
pub const START_TXN: &str = "1.3.6.1.1.21.1";
/// The Transaction Specification control.
pub const TXN_SPEC: &str = "1.3.6.1.1.21.2";
/// The End Transaction extended operation.
pub const END_TXN: &str = "1.3.6.1.1.21.3";
/// The Aborted Transaction notice, an unsolicited notification.
pub const ABORTED_TXN: &str = "1.3.6.1.1.21.4";

/// `txnEndReq ::= SEQUENCE { commit BOOLEAN DEFAULT TRUE, identifier OCTET STRING }`
#[derive(AsnType, Encode, Decode, Debug, Clone, PartialEq, Eq)]
struct TxnEndReq {
    #[rasn(default = "commit_default")]
    commit: bool,
    identifier: OctetString,
}

/// `txnEndRes ::= SEQUENCE { messageID MessageID OPTIONAL, updatesControls … OPTIONAL }`
#[derive(AsnType, Encode, Decode, Debug, Clone, PartialEq, Eq)]
struct TxnEndRes {
    message_id: Option<u32>,
}

/// The End Transaction response value: the message ID of the update that
/// made the commit fail, if one did (RFC 5805 §2.3.2).
pub fn end_response_value(failed: Option<u32>) -> Result<Vec<u8>> {
    rasn::ber::encode(&TxnEndRes { message_id: failed }).map_err(|e| Error::Encode(e.to_string()))
}

/// The client's reading of an End Transaction response value.
pub fn parse_end_response(value: &[u8]) -> Result<Option<u32>> {
    let res: TxnEndRes = rasn::ber::decode(value).map_err(|e| Error::Decode(e.to_string()))?;
    Ok(res.message_id)
}

fn commit_default() -> bool {
    true
}

pub fn start_request() -> ExtendedRequest {
    ExtendedRequest {
        request_name: START_TXN.as_bytes().to_vec().into(),
        request_value: None,
    }
}

/// The control that puts an update into the transaction `id`. It is
/// critical: a server that cannot honour it must not apply the update.
pub fn spec_control(id: &[u8]) -> Control {
    Control::new(TXN_SPEC.as_bytes().to_vec().into(), true, Some(id.to_vec().into()))
}

pub fn end_request(commit: bool, id: &[u8]) -> Result<ExtendedRequest> {
    let value = rasn::ber::encode(&TxnEndReq {
        commit,
        identifier: id.to_vec().into(),
    })
    .map_err(|e| Error::Encode(e.to_string()))?;
    Ok(ExtendedRequest {
        request_name: END_TXN.as_bytes().to_vec().into(),
        request_value: Some(value.into()),
    })
}

/// The server's reading of an End Transaction request: commit or not, and
/// the transaction.
pub fn parse_end_request(value: &[u8]) -> Result<(bool, Vec<u8>)> {
    let req: TxnEndReq = rasn::ber::decode(value).map_err(|e| Error::Decode(e.to_string()))?;
    Ok((req.commit, req.identifier.to_vec()))
}

/// The transaction a request's controls name, if any.
pub fn spec_of(controls: Option<&Vec<Control>>) -> Option<&[u8]> {
    controls?
        .iter()
        .find(|c| c.control_type.as_ref() == TXN_SPEC.as_bytes())?
        .control_value
        .as_deref()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn end_request_round_trips() {
        let req = end_request(false, b"txn-7").unwrap();
        assert_eq!(req.request_name.as_ref(), END_TXN.as_bytes());
        let (commit, id) = parse_end_request(req.request_value.as_ref().unwrap()).unwrap();
        assert!(!commit);
        assert_eq!(id, b"txn-7");
        // commit TRUE is the DEFAULT, so DER leaves it out: SEQUENCE { OCTET STRING }.
        let req = end_request(true, b"t").unwrap();
        assert_eq!(req.request_value.as_deref(), Some(&[0x30, 0x03, 0x04, 0x01, b't'][..]));
        assert_eq!(
            parse_end_request(&[0x30, 0x03, 0x04, 0x01, b't']).unwrap(),
            (true, b"t".to_vec())
        );
    }

    #[test]
    fn end_response_names_the_failed_update() {
        let v = end_response_value(Some(7)).unwrap();
        assert_eq!(v, [0x30, 0x03, 0x02, 0x01, 0x07]);
        assert_eq!(parse_end_response(&v).unwrap(), Some(7));
        assert_eq!(parse_end_response(&[0x30, 0x00]).unwrap(), None);
    }

    #[test]
    fn the_control_names_the_transaction() {
        let controls = vec![spec_control(b"abc")];
        assert_eq!(spec_of(Some(&controls)), Some(&b"abc"[..]));
        assert!(controls[0].criticality);
        assert_eq!(spec_of(None), None);
    }
}
