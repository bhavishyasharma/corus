//! LADN information for the UE (TS 24.501 §5.5.1.2.4, §9.11.3.30; TS
//! 23.501 §5.6.5).
//!
//! The UE learns which of its DNNs are local area data networks, and their
//! service areas, in the REGISTRATION ACCEPT, and again by CONFIGURATION
//! UPDATE COMMAND when its subscription changes them. It gets the LADNs it
//! is subscribed to (any DNN in an allowed slice, or the wildcard), only
//! those it named if its LADN indication names any, with each service area
//! as far as it lies in the UE's registration area; an LADN none of whose
//! area does is left out.

use corus_nas::types::{PartialTaiList, TaiList};

use super::Ue;

/// At most this many LADNs in LADN information (TS 24.501 §9.11.3.30).
const MAX_LADNS: usize = 8;
/// At most this many TAIs in a 5GS tracking area identity list (TS 24.501
/// §9.11.3.9).
const MAX_TAIS: usize = 16;

/// The DNNs of an LADN indication (TS 24.501 §9.11.3.29): each a length
/// and APN labels.
pub(super) fn indicated_dnns(v: &[u8]) -> Vec<String> {
    let mut dnns = Vec::new();
    let mut r = v;
    while let Some((&n, rest)) = r.split_first() {
        let n = usize::from(n).min(rest.len());
        dnns.push(super::sessions::dnn_from_labels(&rest[..n]));
        r = &rest[n..];
    }
    dnns
}

/// A DNN as APN labels (TS 23.003 §9.1).
fn labels(dnn: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in dnn.split('.') {
        let label = &label.as_bytes()[..label.len().min(63)];
        out.push(label.len() as u8);
        out.extend_from_slice(label);
    }
    out
}

impl Ue {
    /// The LADNs the UE is told of, with their service areas (TACs in the
    /// GUAMI's PLMN) in its registration area.
    pub(super) fn ladns(&self) -> Vec<(String, Vec<u32>)> {
        let area = self.registration_area();
        let allowed = self.allowed_nssai();
        let subscribed = |dnn: &str| match &self.subscription {
            Some(s) => allowed.iter().any(|slice| s.dnn_subscribed(slice, dnn)),
            None => true,
        };
        let named = |dnn: &str| match &self.ladn_indication {
            Some(dnns) if !dnns.is_empty() => dnns.iter().any(|d| d.eq_ignore_ascii_case(dnn)),
            _ => true,
        };
        self.amf
            .config
            .ladns
            .iter()
            .filter(|l| subscribed(&l.dnn) && named(&l.dnn))
            .filter_map(|l| {
                let tacs: Vec<u32> = l
                    .tacs
                    .iter()
                    .copied()
                    .filter(|t| area.contains(t))
                    .take(MAX_TAIS)
                    .collect();
                (!tacs.is_empty()).then(|| (l.dnn.clone(), tacs))
            })
            .take(MAX_LADNS)
            .collect()
    }

    /// The LADN information IE's value (TS 24.501 §9.11.3.30): each LADN's
    /// DNN and its service area as a TAI list. Empty with no LADN.
    pub(super) fn ladn_information(&self) -> Vec<u8> {
        let plmn = self.amf.config.guami.plmn();
        let mut out = Vec::new();
        for (dnn, tacs) in self.ladns() {
            let dnn = labels(&dnn);
            out.push(dnn.len() as u8);
            out.extend(dnn);
            let tais = TaiList(vec![PartialTaiList::Tacs {
                plmn: plmn.clone(),
                tacs: tacs
                    .iter()
                    .map(|t| crate::ngap::tac(*t).0.try_into().expect("3 octets"))
                    .collect(),
            }])
            .encode()
            .expect("encodes");
            out.push(tais.len() as u8);
            out.extend(tais);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dnns_and_labels() {
        let mut v = Vec::new();
        for dnn in ["internet", "ims.mnc001.mcc001.gprs"] {
            let l = labels(dnn);
            v.push(l.len() as u8);
            v.extend(l);
        }
        assert_eq!(indicated_dnns(&v), vec!["internet", "ims.mnc001.mcc001.gprs"]);
        assert!(indicated_dnns(&[]).is_empty());
    }
}
