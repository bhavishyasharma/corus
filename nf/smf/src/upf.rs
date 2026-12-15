//! The SMF's UPFs, and UPF selection for a PDU session (TS 23.501
//! §6.3.3): among the UPFs associated with the SMF that serve the
//! session's DNN and slice and the UE's tracking area, the one with the
//! fewest sessions.

use std::collections::HashMap;
use std::sync::Arc;

use corus_nas::types::SNssai;

use crate::config::UpfConfig;
use crate::n4::N4;
use crate::pool::Pool;

/// A UPF: its association, its configuration, and its own address pools
/// by DNN (lowercase).
#[derive(Debug)]
pub struct Upf {
    pub n4: Arc<N4>,
    pub config: UpfConfig,
    pub pools: HashMap<String, Arc<Pool>>,
}

impl Upf {
    pub fn new(n4: Arc<N4>, config: UpfConfig) -> anyhow::Result<Self> {
        let pools = config
            .pools
            .iter()
            .map(|(dnn, cidr)| Ok((dnn.to_ascii_lowercase(), Arc::new(Pool::parse(cidr)?))))
            .collect::<anyhow::Result<_>>()?;
        Ok(Upf { n4, config, pools })
    }

    /// Whether it serves `dnn` in `slice`, for a UE in tracking area `tac`
    /// (if known).
    pub fn serves(&self, dnn: &str, slice: &SNssai, tac: Option<&str>) -> bool {
        let c = &self.config;
        let dnn_ok = c.dnns.is_empty() || c.dnns.iter().any(|d| d.eq_ignore_ascii_case(dnn));
        dnn_ok && self.serves_access(slice, tac)
    }

    /// Whether it can terminate N3 for a session in `slice` of a UE in
    /// tracking area `tac` (if known), whatever its DNN: as an intermediate
    /// UPF.
    pub fn serves_access(&self, slice: &SNssai, tac: Option<&str>) -> bool {
        let c = &self.config;
        let slice_ok = c.slices.is_empty()
            || c.slices.iter().any(|s| {
                let sd = match &s.sd {
                    Some(sd) => hex::decode(sd).ok().and_then(|v| <[u8; 3]>::try_from(v).ok()),
                    None => None,
                };
                s.sst == slice.sst && sd == slice.sd
            });
        let tac_ok = c.tacs.is_empty() || tac.is_none_or(|tac| c.tacs.iter().any(|t| t.eq_ignore_ascii_case(tac)));
        slice_ok && tac_ok
    }
}

/// The index of the UPF to use: of those associated that serve the
/// session, the least loaded by `load` (its sessions). Without a tracking
/// area, location is not a criterion.
pub fn select(
    upfs: &[Upf],
    dnn: &str,
    slice: &SNssai,
    tac: Option<&str>,
    load: impl Fn(usize) -> usize,
) -> Option<usize> {
    upfs.iter()
        .enumerate()
        .filter(|(_, u)| u.n4.is_associated() && u.serves(dnn, slice, tac))
        .min_by_key(|(i, _)| (load(*i), *i))
        .map(|(i, _)| i)
}

/// The index of a UPF to terminate N3 for a session in `slice` of a UE in
/// tracking area `tac` (if known), whatever its DNN: a V-UPF (ADR 0019).
pub fn select_access(upfs: &[Upf], slice: &SNssai, tac: Option<&str>, load: impl Fn(usize) -> usize) -> Option<usize> {
    upfs.iter()
        .enumerate()
        .filter(|(_, u)| u.n4.is_associated() && u.serves_access(slice, tac))
        .min_by_key(|(i, _)| (load(*i), *i))
        .map(|(i, _)| i)
}

/// The index of the intermediate UPF for a session in `slice` of a UE in
/// tracking area `tac`, when no anchor serves that area (ADR 0016): of
/// those associated that serve the area and the slice, the least loaded.
pub fn select_edge(upfs: &[Upf], slice: &SNssai, tac: &str, load: impl Fn(usize) -> usize) -> Option<usize> {
    upfs.iter()
        .enumerate()
        .filter(|(_, u)| u.n4.is_associated() && !u.config.tacs.is_empty() && u.serves_access(slice, Some(tac)))
        .min_by_key(|(i, _)| (load(*i), *i))
        .map(|(i, _)| i)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SliceConfig;

    #[test]
    fn serves_by_dnn_slice_and_area() {
        let upf = |config: UpfConfig| async move {
            let n4 = N4::start("127.0.0.1:0".parse().unwrap(), "127.0.0.1:9".parse().unwrap())
                .await
                .unwrap();
            Upf::new(n4, config).unwrap()
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let any = upf(UpfConfig::default()).await;
            let ims = upf(UpfConfig {
                dnns: vec!["IMS".into()],
                slices: vec![SliceConfig {
                    sst: 1,
                    sd: Some("000001".into()),
                }],
                tacs: vec!["000007".into()],
                pools: [("ims".to_string(), "10.46.0.0/24".to_string())].into(),
                ..Default::default()
            })
            .await;
            let slice = SNssai::new(1, Some([0, 0, 1]));
            assert!(any.serves("internet", &SNssai::new(1, None), Some("000001")));
            assert!(ims.serves("ims", &slice, Some("000007")));
            assert!(ims.serves("ims", &slice, None));
            assert!(!ims.serves("ims", &slice, Some("000008")));
            assert!(!ims.serves("ims", &SNssai::new(1, None), None));
            assert!(!ims.serves("internet", &slice, None));
            assert!(ims.pools.contains_key("ims"));
            // Neither is associated (no UPF answers): none is selected.
            assert_eq!(select(&[any, ims], "ims", &slice, None, |_| 0), None);
        });
    }
}
