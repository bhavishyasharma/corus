//! The UE's subscription as the AMF uses it (TS 29.503 Nudm_SDM): its
//! S-NSSAIs, UE-AMBR and mobility restrictions (access and mobility data),
//! and each slice's default DNN (SMF selection data).

use corus_nas::types::SNssai;
use serde_json::Value;

use super::restrictions::MobilityRestrictions;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Subscription {
    /// Default S-NSSAIs first, then the others.
    pub default_slices: Vec<SNssai>,
    pub other_slices: Vec<SNssai>,
    /// UE-AMBR (uplink, downlink) in bit/s.
    pub ue_ambr: Option<(u64, u64)>,
    /// The default DNN of each slice.
    pub default_dnns: Vec<(SNssai, String)>,
    /// The DNNs of each slice allowed local breakout when roaming
    /// (`lboRoamingAllowed`); the others are home-routed.
    pub lbo_dnns: Vec<(SNssai, String)>,
    /// The DNNs subscribed in each slice (`*` for any), if the UDM gave
    /// SMF selection data.
    pub dnns: Option<Vec<(SNssai, String)>>,
    /// The UE's MSISDN, as a GPSI (`msisdn-…`), if it has one.
    pub msisdn: Option<String>,
    /// The groups the UE is in, by internal group ID.
    pub groups: Vec<String>,
    pub restrictions: MobilityRestrictions,
    /// The subscribed S-NSSAIs subject to network slice-specific
    /// authentication and authorization (`requiredAuthnAuthz`, TS 29.503
    /// `AdditionalSnssaiData`).
    pub nssaa_slices: Vec<SNssai>,
    /// Steering of roaming information and a UE parameters update from the
    /// UDM, for the UE ([`super::ue_update`]); taken once sent.
    pub sor: Option<super::ue_update::Delivery>,
    pub upu: Option<super::ue_update::Delivery>,
}

/// The strings of a list.
pub(super) fn strings(list: &Value) -> Vec<String> {
    let list = list.as_array().into_iter().flatten();
    list.filter_map(|v| v.as_str().map(str::to_string)).collect()
}

fn snssai(v: &Value) -> Option<SNssai> {
    let sst = u8::try_from(v["sst"].as_u64()?).ok()?;
    let sd = match v["sd"].as_str() {
        Some(sd) => Some(hex::decode(sd).ok()?.try_into().ok()?),
        None => None,
    };
    Some(SNssai::new(sst, sd))
}

/// An S-NSSAI from an SMF selection data key (`01` or `01-000001`).
fn snssai_key(key: &str) -> Option<SNssai> {
    let (sst, sd) = match key.split_once('-') {
        Some((sst, sd)) => (sst, Some(hex::decode(sd).ok()?.try_into().ok()?)),
        None => (key, None),
    };
    Some(SNssai::new(u8::from_str_radix(sst, 16).ok()?, sd))
}

impl Subscription {
    pub fn from_json(am: &Value, smf_selection: Option<&Value>) -> Self {
        let list = |name: &str| -> Vec<SNssai> {
            am["nssai"][name]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(snssai)
                .collect()
        };
        let rate = |dir: &str| am["subscribedUeAmbr"][dir].as_str().and_then(corus_sbi::bitrate::parse);
        let ue_ambr = rate("uplink").zip(rate("downlink"));
        let default_dnns = smf_selection
            .and_then(|s| s["subscribedSnssaiInfos"].as_object())
            .into_iter()
            .flatten()
            .filter_map(|(key, info)| {
                let infos = info["dnnInfos"].as_array()?;
                let default = infos
                    .iter()
                    .find(|d| d["defaultDnnIndicator"] == true)
                    .or_else(|| infos.first())?;
                Some((snssai_key(key)?, default["dnn"].as_str()?.to_string()))
            })
            .collect();
        let lbo_dnns = smf_selection
            .and_then(|s| s["subscribedSnssaiInfos"].as_object())
            .into_iter()
            .flatten()
            .filter_map(|(key, info)| Some((snssai_key(key)?, info["dnnInfos"].as_array()?)))
            .flat_map(|(slice, infos)| {
                infos
                    .iter()
                    .filter(|d| d["lboRoamingAllowed"] == true)
                    .filter_map(move |d| Some((slice, d["dnn"].as_str()?.to_string())))
            })
            .collect();
        let dnns = smf_selection.map(|s| {
            s["subscribedSnssaiInfos"]
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(key, info)| Some((snssai_key(key)?, info["dnnInfos"].as_array()?)))
                .flat_map(|(slice, infos)| {
                    infos
                        .iter()
                        .filter_map(move |d| Some((slice, d["dnn"].as_str()?.to_string())))
                })
                .collect()
        });
        let msisdn = am["gpsis"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .find(|g| g.starts_with("msisdn-"))
            .map(str::to_string);
        let nssaa_slices = am["nssai"]["additionalSnssaiData"]
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(_, data)| data["requiredAuthnAuthz"] == true)
            .filter_map(|(key, _)| snssai_key(key))
            .collect();
        Subscription {
            nssaa_slices,
            default_slices: list("defaultSingleNssais"),
            other_slices: list("singleNssais"),
            ue_ambr,
            default_dnns,
            lbo_dnns,
            dnns,
            msisdn,
            groups: strings(&am["internalGroupIds"]),
            restrictions: MobilityRestrictions::from_am(am),
            sor: am.get("sorInfo").and_then(super::ue_update::sor_delivery),
            upu: am.get("upuInfo").and_then(super::ue_update::upu_delivery),
        }
    }

    fn subscribed(&self, s: &SNssai) -> bool {
        self.default_slices.contains(s) || self.other_slices.contains(s)
    }

    /// The Allowed NSSAI (TS 23.501 §5.15.5.2.1): the requested S-NSSAIs that
    /// are subscribed and served; if there are none, the default subscribed
    /// S-NSSAIs that are served.
    pub fn allowed(&self, requested: &[SNssai], served: &[SNssai]) -> Vec<SNssai> {
        let allowed: Vec<SNssai> = requested
            .iter()
            .filter(|s| self.subscribed(s) && served.contains(s))
            .copied()
            .collect();
        if !allowed.is_empty() {
            return allowed;
        }
        self.default_slices
            .iter()
            .filter(|s| served.contains(s))
            .copied()
            .collect()
    }

    pub fn default_dnn(&self, slice: &SNssai) -> Option<&str> {
        self.default_dnns
            .iter()
            .find(|(s, _)| s == slice)
            .map(|(_, d)| d.as_str())
    }

    /// The default S-NSSAI for a session the UE names none for (TS 23.502
    /// §4.3.2.2.1): a default subscribed S-NSSAI in the Allowed NSSAI, or
    /// the first allowed one.
    pub fn default_slice(&self, allowed: &[SNssai]) -> Option<SNssai> {
        allowed
            .iter()
            .find(|s| self.default_slices.contains(s))
            .or_else(|| allowed.first())
            .copied()
    }

    /// Whether `dnn` is subscribed in `slice`, or the slice has the
    /// wildcard DNN (TS 23.502 §4.3.2.2.1). Without SMF selection data
    /// every DNN is.
    pub fn dnn_subscribed(&self, slice: &SNssai, dnn: &str) -> bool {
        self.dnns.as_ref().is_none_or(|dnns| {
            dnns.iter()
                .any(|(s, d)| s == slice && (d == "*" || d.eq_ignore_ascii_case(dnn)))
        })
    }

    /// Whether `dnn` in `slice` may break out locally when roaming.
    pub fn local_breakout(&self, slice: &SNssai, dnn: &str) -> bool {
        self.lbo_dnns.iter().any(|(s, d)| s == slice && d == dnn)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn allowed_nssai_and_defaults() {
        let am = json!({
            "nssai": { "defaultSingleNssais": [{ "sst": 1 }], "singleNssais": [{ "sst": 2, "sd": "000001" }] },
            "subscribedUeAmbr": { "uplink": "100 Mbps", "downlink": "1 Gbps" },
        });
        let selection = json!({ "subscribedSnssaiInfos": {
            "01": { "dnnInfos": [
                { "dnn": "ims", "lboRoamingAllowed": true },
                { "dnn": "internet", "defaultDnnIndicator": true },
            ] },
        } });
        let s = Subscription::from_json(&am, Some(&selection));
        assert_eq!(s.ue_ambr, Some((100_000_000, 1_000_000_000)));
        assert_eq!(s.default_dnn(&SNssai::new(1, None)), Some("internet"));
        assert!(s.local_breakout(&SNssai::new(1, None), "ims"));
        assert!(!s.local_breakout(&SNssai::new(1, None), "internet"));
        assert!(s.dnn_subscribed(&SNssai::new(1, None), "ims"));
        assert!(!s.dnn_subscribed(&SNssai::new(1, None), "iot"));
        assert!(!s.dnn_subscribed(&SNssai::new(2, Some([0, 0, 1])), "ims"));
        assert!(Subscription::from_json(&am, None).dnn_subscribed(&SNssai::new(1, None), "iot"));
        let any = json!({ "subscribedSnssaiInfos": { "01": { "dnnInfos": [{ "dnn": "*" }] } } });
        assert!(Subscription::from_json(&am, Some(&any)).dnn_subscribed(&SNssai::new(1, None), "iot"));

        let one = SNssai::new(1, None);
        let two = SNssai::new(2, Some([0, 0, 1]));
        let three = SNssai::new(3, None);
        let served = [one, two, three];
        assert_eq!(
            s.allowed(&[two], &served),
            vec![two],
            "requested, subscribed and served"
        );
        assert_eq!(
            s.allowed(&[three], &served),
            vec![one],
            "not subscribed: the default instead"
        );
        assert_eq!(s.allowed(&[], &served), vec![one]);
        assert!(s.allowed(&[], &[three]).is_empty(), "nothing subscribed is served");
        assert_eq!(
            s.default_slice(&[two, one]),
            Some(one),
            "the default subscribed one first"
        );
        assert_eq!(s.default_slice(&[two]), Some(two));
        assert_eq!(s.default_slice(&[]), None);
    }
}
