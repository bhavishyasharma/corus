//! QoS from an AF's service information (TS 29.513 §7.3.3): the PCC rule
//! of a media component (TS 29.514 `MediaComponent`), with its flows as
//! PCC rules carry them.
//!
//! - Flows: an AF describes them as TS 29.214 §5.4.2 does (`permit in`
//!   for uplink, `permit out` for downlink, each from its source to its
//!   destination). A PCC rule's flow is always written from the network
//!   end to the UE, with a direction (TS 29.512 `FlowInformation`), so
//!   an uplink flow's ends are swapped. The UE's port is dropped: the UPF
//!   matches only the network end's port. An uplink and a downlink flow
//!   that come out the same are one bidirectional flow.
//! - Without a QoS reference (table 7.3.3-1): the 5QI by media type
//!   (audio 1, video 2, application 2, otherwise 9), 5 for AF
//!   signalling. For a GBR 5QI, the maximum bit rates are the requested
//!   ones (`marBwUl`/`marBwDl`; the operator's when not given), RTCP's
//!   from `rsBw` and `rrBw` or 5% of them, summed over the subcomponents
//!   (table 7.3.3-2), and the guaranteed bit rates are the same, or
//!   `mirBwUl`/`mirBwDl` when given.
//! - Flow status: `ENABLED-UPLINK`, `ENABLED-DOWNLINK` and `DISABLED` gate
//!   the rule (traffic control data, TS 29.512); `REMOVED` takes the
//!   component's rule away.

use corus_types::flow::{FlowDescription, FlowDirection};
use serde_json::Value;

use crate::config::MediaConfig;
use crate::policy::Ambr;

/// A PCC flow from an AF's flow description: the PCC form and its
/// direction.
pub fn pcc_flow(af: &str) -> Result<(String, FlowDirection), String> {
    let tokens: Vec<&str> = af.split_whitespace().collect();
    let bad = || format!("{af:?} is not permit <in|out> <proto> from <address> [port] to <address> [port]");
    let [action, direction, proto, "from", rest @ ..] = &tokens[..] else {
        return Err(bad());
    };
    if *action != "permit" {
        return Err(bad());
    }
    let to = rest.iter().position(|t| *t == "to").ok_or_else(bad)?;
    let (source, destination) = (&rest[..to], &rest[to + 1..]);
    if !(1..=2).contains(&source.len()) || !(1..=2).contains(&destination.len()) {
        return Err(bad());
    }
    // The network end keeps its port; the UE's end loses it.
    let (network, ue, direction) = match *direction {
        "out" => (source, destination, FlowDirection::Downlink),
        "in" => (destination, source, FlowDirection::Uplink),
        _ => return Err(bad()),
    };
    let flow = format!("permit out {proto} from {} to {}", network.join(" "), ue[0]);
    let checked = flow.parse::<FlowDescription>().and_then(|f| f.datapath_supported());
    checked.map(|()| (flow, direction))
}

/// The PCC flows of a media component's subcomponents, with their
/// directions: an uplink and downlink flow alike made one.
pub fn pcc_flows(component: &Value) -> Result<Vec<(String, FlowDirection)>, (String, String)> {
    let mut flows: Vec<(String, FlowDirection)> = Vec::new();
    for (sub, subcomponent) in component["medSubComps"].as_object().into_iter().flatten() {
        for (i, f) in subcomponent["fDescs"].as_array().into_iter().flatten().enumerate() {
            let at = format!("medSubComps/{sub}/fDescs/{i}");
            let (flow, direction) = pcc_flow(f.as_str().unwrap_or_default()).map_err(|e| (at, e))?;
            match flows.iter_mut().find(|(f, _)| *f == flow) {
                Some((_, d)) if *d != direction => *d = FlowDirection::Bidirectional,
                Some(_) => {}
                None => flows.push((flow, direction)),
            }
        }
    }
    Ok(flows)
}

/// QoS derived for a media component without a QoS reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Derived {
    pub five_qi: u8,
    /// For a GBR 5QI.
    pub mbr: Option<Ambr>,
    pub gbr: Option<Ambr>,
}

/// The 5QI of a media component (table 7.3.3-1's example).
pub fn five_qi(component: &Value, config: &MediaConfig) -> u8 {
    let signalling = component["medSubComps"]
        .as_object()
        .into_iter()
        .flatten()
        .any(|(_, s)| s["flowUsage"] == "AF_SIGNALLING");
    if signalling {
        return config.signalling_5qi;
    }
    match component["medType"].as_str() {
        Some("AUDIO") => 1,
        Some("VIDEO" | "APPLICATION") => 2,
        _ => 9,
    }
}

fn rate(v: &Value) -> Option<u64> {
    corus_sbi::bitrate::parse(v.as_str()?)
}

/// The QoS of a media component that is not removed (table 7.3.3-1, and
/// table 7.3.3-2 for its subcomponents together).
pub fn derive(component: &Value, config: &MediaConfig) -> Derived {
    let five_qi = five_qi(component, config);
    if !corus_types::qos::is_gbr(five_qi) {
        return Derived {
            five_qi,
            mbr: None,
            gbr: None,
        };
    }
    let operator = corus_sbi::bitrate::parse(&config.bitrate).unwrap_or(64_000);
    let (rs, rr) = (rate(&component["rsBw"]), rate(&component["rrBw"]));
    let mut max = Ambr { uplink: 0, downlink: 0 };
    for (_, sub) in component["medSubComps"].as_object().into_iter().flatten() {
        let descs: Vec<&str> = sub["fDescs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let (uplink, downlink) = (
            descs.iter().any(|d| d.starts_with("permit in")),
            descs.iter().any(|d| d.starts_with("permit out")),
        );
        let rtcp = sub["flowUsage"] == "RTCP";
        let one = |present: bool, own: &Value, requested: &Value| -> u64 {
            if !present {
                return 0;
            }
            if let Some(r) = rate(own).filter(|_| rtcp) {
                return r;
            }
            let requested = rate(requested);
            if !rtcp {
                return requested.unwrap_or(operator);
            }
            match (rs, rr, requested) {
                (Some(rs), Some(rr), _) => rs + rr,
                (_, _, None) => operator,
                (Some(r), None, Some(m)) | (None, Some(r), Some(m)) => (m / 20).max(r),
                (None, None, Some(m)) => m / 20,
            }
        };
        max.uplink += one(uplink, &sub["marBwUl"], &component["marBwUl"]);
        max.downlink += one(downlink, &sub["marBwDl"], &component["marBwDl"]);
    }
    let gbr = Ambr {
        uplink: rate(&component["mirBwUl"]).unwrap_or(max.uplink),
        downlink: rate(&component["mirBwDl"]).unwrap_or(max.downlink),
    };
    Derived {
        five_qi,
        mbr: Some(max),
        gbr: Some(gbr),
    }
}

/// The gate of a media component's flow status, for traffic control
/// data: None when its flows all pass.
pub fn gate(component: &Value) -> Option<&'static str> {
    match component["fStatus"].as_str() {
        Some("ENABLED-UPLINK") => Some("ENABLED-UPLINK"),
        Some("ENABLED-DOWNLINK") => Some("ENABLED-DOWNLINK"),
        Some("DISABLED") => Some("DISABLED"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn af_flows_as_pcc_flows() {
        assert_eq!(
            pcc_flow("permit in 17 from 10.45.0.2 to 10.45.0.3 5000").unwrap(),
            (
                "permit out 17 from 10.45.0.3 5000 to 10.45.0.2".into(),
                FlowDirection::Uplink
            )
        );
        assert_eq!(
            pcc_flow("permit out 17 from 10.45.0.3 to 10.45.0.2 4000").unwrap(),
            (
                "permit out 17 from 10.45.0.3 to 10.45.0.2".into(),
                FlowDirection::Downlink
            )
        );
        assert_eq!(
            pcc_flow("permit in 6 from any 7394 to fd00::3").unwrap(),
            ("permit out 6 from fd00::3 to any".into(), FlowDirection::Uplink)
        );
        assert_eq!(
            pcc_flow("permit out 17 from 10.201.0.2 5000 to assigned").unwrap().1,
            FlowDirection::Downlink
        );
        for bad in [
            "deny out 17 from any to assigned",
            "permit both 17 from any to assigned",
            "permit out 17 any to assigned",
            "permit out 17 from 10.0.0.0/8 to assigned",
            "permit in 17 from any to 10.201.0.2 5000-6000",
        ] {
            assert!(pcc_flow(bad).is_err(), "{bad}");
        }
        let component = json!({ "medSubComps": { "1": { "fNum": 1, "fDescs": [
            "permit in 17 from 10.45.0.2 to 10.45.0.3",
            "permit out 17 from 10.45.0.3 to 10.45.0.2 4000",
        ] } } });
        assert_eq!(
            pcc_flows(&component).unwrap(),
            [(
                "permit out 17 from 10.45.0.3 to 10.45.0.2".into(),
                FlowDirection::Bidirectional
            )]
        );
    }

    fn voice() -> Value {
        json!({
            "medCompN": 1, "medType": "AUDIO", "fStatus": "ENABLED",
            "marBwUl": "38000 bps", "marBwDl": "41000 bps",
            "medSubComps": {
                "1": { "fNum": 1, "fDescs": [
                    "permit in 17 from 10.45.0.2 to 10.45.0.3 5000",
                    "permit out 17 from 10.45.0.3 to 10.45.0.2 4000",
                ] },
                "2": { "fNum": 2, "flowUsage": "RTCP", "fDescs": [
                    "permit in 17 from 10.45.0.2 to 10.45.0.3 5001",
                    "permit out 17 from 10.45.0.3 to 10.45.0.2 4001",
                ] },
            },
        })
    }

    #[test]
    fn qos_from_media() {
        let config = MediaConfig::default();
        let mut c = voice();
        // RTP, and RTCP at 5%.
        let both = |ul, dl| {
            Some(Ambr {
                uplink: ul,
                downlink: dl,
            })
        };
        let expected = Derived {
            five_qi: 1,
            mbr: both(38_000 + 1_900, 41_000 + 2_050),
            gbr: both(38_000 + 1_900, 41_000 + 2_050),
        };
        assert_eq!(derive(&c, &config), expected);

        c["rsBw"] = json!("500 bps");
        c["rrBw"] = json!("1500 bps");
        c["mirBwUl"] = json!("30 Kbps");
        let d = derive(&c, &config);
        assert_eq!(d.mbr, both(38_000 + 2_000, 41_000 + 2_000), "RTCP from RS and RR");
        assert_eq!(d.gbr, both(30_000, 41_000 + 2_000));

        // Downlink only, no bandwidth given: the operator's.
        let mut c = voice();
        c["medType"] = json!("VIDEO");
        c["marBwUl"] = Value::Null;
        c["marBwDl"] = Value::Null;
        c["medSubComps"]["1"]["fDescs"] = json!(["permit out 17 from 10.45.0.3 to 10.45.0.2 4000"]);
        let d = derive(&c, &config);
        assert_eq!(d.five_qi, 2);
        assert_eq!(d.mbr, both(64_000, 128_000), "the operator's, and RTCP's both ways");

        let mut c = voice();
        c["medType"] = json!("MESSAGE");
        assert_eq!(
            derive(&c, &config),
            Derived {
                five_qi: 9,
                mbr: None,
                gbr: None
            }
        );
        c["medSubComps"]["1"]["flowUsage"] = json!("AF_SIGNALLING");
        assert_eq!(derive(&c, &config).five_qi, 5);
    }

    #[test]
    fn gates() {
        let status = |s: &str| gate(&json!({ "fStatus": s }));
        assert_eq!(status("ENABLED"), None);
        assert_eq!(status("ENABLED-UPLINK"), Some("ENABLED-UPLINK"));
        assert_eq!(status("DISABLED"), Some("DISABLED"));
        assert_eq!(gate(&json!({})), None);
    }
}
