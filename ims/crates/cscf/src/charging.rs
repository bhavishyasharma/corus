//! Charging: the P-Charging-Vector each CSCF keeps (TS 24.229 §5.2.7.5,
//! §5.4.1.2.2B) and a hook for the charging interface (TS 32.260).

use corus_sip::ims::{ChargingVector, P_CHARGING_VECTOR};
use corus_sip::{Headers, Request, Response};

/// Makes sure a request carries a P-Charging-Vector: a new one, with a
/// fresh icid generated at `host`, if it has none or the one it has is
/// malformed. Returns the icid.
pub fn ensure_charging_vector(headers: &mut Headers, host: &str) -> String {
    if let Some(v) = headers.get(P_CHARGING_VECTOR)
        && let Ok(v) = ChargingVector::parse(v)
    {
        return v.icid();
    }
    let v = ChargingVector::new(host);
    headers.set(P_CHARGING_VECTOR, v.to_string());
    v.icid()
}

/// What a CSCF tells its charging function about the requests it
/// forwards and the responses it relays. The CSCFs call it; the default
/// does nothing until IMS charging over Nchf (TS 32.260, TS 32.290) is
/// built.
pub trait Charging: Send + Sync + std::fmt::Debug {
    /// A request forwarded downstream.
    fn request(&self, _request: &Request) {}
    /// A final response relayed upstream.
    fn response(&self, _request: &Request, _response: &Response) {}
}

/// No charging.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoCharging;

impl Charging for NoCharging {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_or_adds_a_vector() {
        let mut h = Headers::default();
        let icid = ensure_charging_vector(&mut h, "pcscf.example");
        assert_eq!(icid.len(), 32);
        assert_eq!(ensure_charging_vector(&mut h, "scscf.example"), icid);
        assert!(
            h.get(P_CHARGING_VECTOR)
                .unwrap()
                .contains("icid-generated-at=pcscf.example")
        );
        h.set(P_CHARGING_VECTOR, "orig-ioi=x");
        assert_ne!(ensure_charging_vector(&mut h, "scscf.example"), icid);
    }
}
