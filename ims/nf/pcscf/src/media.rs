//! Service information from SDP (TS 29.513 §7.2.3): the media components
//! a P-CSCF, as AF, gives the PCF over N5 (TS 29.514 `MediaComponent`)
//! for a session's offer and answer.
//!
//! - One media component per `m=` line, numbered from 1 by position
//!   (table 7.2.3-1), except media proposing a circuit-switched bearer
//!   (`PSTN`, TS 24.292).
//! - Flow status from the port and the direction attribute; maximum
//!   requested bandwidths from `b=AS`, with `b=RS` and `b=RR` when RTP and
//!   RTCP are multiplexed; `rrBw` and `rsBw`. `b=TIAS` is not supported
//!   (it needs `a=maxprate` to convert), so `b=AS` is used whenever it is
//!   there.
//! - Codec data (TS 29.214 §5.3.7): each SDP's `m=` line with its `b=`
//!   and `a=` lines.
//! - Media subcomponents (table 7.2.3-2): the media's IP flow, and RTCP's
//!   when it is not multiplexed, with flow descriptions (TS 29.214
//!   §5.4.2: `in` uplink, `out` downlink). Addresses and ports not yet
//!   known (an offer without its answer) are wildcarded, and so are IPv6
//!   source addresses.
//!
//! "Uplink SDP" is the one the served UE sent; "downlink SDP" the one it
//! receives (NOTE 8).

use std::collections::HashMap;
use std::net::IpAddr;

use corus_sbi_models::MediaComponent;
use corus_sip::sdp::{Direction, Media, SessionDescription};
use serde_json::{Map, Value, json};

/// An offer and, once there is one, its answer.
#[derive(Debug, Clone, Copy)]
pub struct Negotiation<'a> {
    pub offer: &'a SessionDescription,
    pub answer: Option<&'a SessionDescription>,
    /// Whether the served UE made the offer.
    pub offer_from_ue: bool,
}

impl<'a> Negotiation<'a> {
    /// The SDP the UE sent, if there is one yet.
    fn uplink(&self) -> Option<&'a SessionDescription> {
        if self.offer_from_ue {
            Some(self.offer)
        } else {
            self.answer
        }
    }

    /// The SDP the UE receives, if there is one yet.
    fn downlink(&self) -> Option<&'a SessionDescription> {
        if self.offer_from_ue {
            self.answer
        } else {
            Some(self.offer)
        }
    }
}

/// The media components of a negotiation, by `medCompN`.
pub fn media_components(n: &Negotiation<'_>) -> HashMap<String, MediaComponent> {
    (0..n.offer.media.len())
        .filter_map(|i| {
            let component = component(n, i)?;
            let component = serde_json::from_value(Value::Object(component))
                .inspect_err(|e| tracing::warn!(error = %e, "media component not built"))
                .ok()?;
            Some(((i + 1).to_string(), component))
        })
        .collect()
}

/// The IP flows of one direction of a media.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Flows {
    uplink: bool,
    downlink: bool,
}

const BOTH: Flows = Flows {
    uplink: true,
    downlink: true,
};

fn circuit_switched(sdp: &SessionDescription, i: usize) -> bool {
    sdp.media.get(i).is_some_and(|m| m.proto == "PSTN") || sdp.connection(i).is_some_and(|c| c.net_type == "PSTN")
}

fn component(n: &Negotiation<'_>, i: usize) -> Option<Map<String, Value>> {
    let offered = &n.offer.media[i];
    let answered = n.answer.and_then(|a| a.media.get(i));
    if circuit_switched(n.offer, i) || n.answer.is_some_and(|a| circuit_switched(a, i)) {
        return None;
    }
    // The answer's direction and port once there is one (NOTE 5), but an
    // inactive offer's inactive.
    let (decisive, decisive_from_ue) = match n.answer.filter(|_| answered.is_some()) {
        Some(answer) => (answer, !n.offer_from_ue),
        None => (n.offer, n.offer_from_ue),
    };
    let direction = match n.offer.direction(i) {
        Direction::Inactive => Direction::Inactive,
        _ => decisive.direction(i),
    };
    let removed = offered.port == 0 || answered.is_some_and(|m| m.port == 0);
    let tcp = offered.is_tcp() || offered.proto == "UDP/DTLS/SCTP";
    let rtcp_mux = offered.has("rtcp-mux") && answered.is_some_and(|m| m.has("rtcp-mux"));

    let f_status = if removed {
        "REMOVED"
    } else if tcp || rtcp_mux {
        "ENABLED"
    } else {
        match (direction, decisive_from_ue) {
            (Direction::RecvOnly, true) | (Direction::SendOnly, false) => "ENABLED-DOWNLINK",
            (Direction::RecvOnly, false) | (Direction::SendOnly, true) => "ENABLED-UPLINK",
            (Direction::Inactive, _) => "DISABLED",
            (Direction::SendRecv, _) => "ENABLED",
        }
    };

    let mut c = Map::new();
    c.insert("medCompN".into(), json!(i + 1));
    c.insert("medType".into(), json!(media_type(&offered.kind)));
    c.insert("fStatus".into(), json!(f_status));
    // Each side's b=AS is what it receives: the downlink SDP's is the
    // uplink's bandwidth.
    let requested = |sdp: Option<&SessionDescription>| {
        let sdp = sdp?;
        let media = sdp.media.get(i)?;
        requested_bandwidth(media, sdp.direction(i), tcp, rtcp_mux)
    };
    if let Some(bps) = requested(n.downlink()) {
        c.insert("marBwUl".into(), bit_rate(bps));
    }
    if let Some(bps) = requested(n.uplink()) {
        c.insert("marBwDl".into(), bit_rate(bps));
    }
    let latest = answered.unwrap_or(offered);
    if let Some(rr) = latest.bandwidth("RR") {
        c.insert("rrBw".into(), bit_rate(rr));
    }
    if let Some(rs) = latest.bandwidth("RS") {
        c.insert("rsBw".into(), bit_rate(rs));
    }
    let mut codecs = vec![codec_data(offered, n.offer_from_ue, "offer")];
    codecs.extend(answered.map(|m| codec_data(m, !n.offer_from_ue, "answer")));
    c.insert("codecs".into(), json!(codecs));
    if !removed {
        let flows = if tcp {
            BOTH
        } else {
            match (direction, decisive_from_ue) {
                (Direction::RecvOnly, true) | (Direction::SendOnly, false) => Flows {
                    uplink: false,
                    downlink: true,
                },
                (Direction::RecvOnly, false) | (Direction::SendOnly, true) => Flows {
                    uplink: true,
                    downlink: false,
                },
                _ => BOTH,
            }
        };
        c.insert(
            "medSubComps".into(),
            Value::Object(sub_components(n, i, flows, tcp, rtcp_mux)),
        );
    }
    Some(c)
}

/// TS 29.514 `MediaType` for an `m=` media.
fn media_type(kind: &str) -> &'static str {
    match kind {
        "audio" => "AUDIO",
        "video" => "VIDEO",
        "data" => "DATA",
        "application" => "APPLICATION",
        "control" => "CONTROL",
        "text" => "TEXT",
        "message" => "MESSAGE",
        _ => "OTHER",
    }
}

/// The maximum requested bandwidth, in bit/s, from one SDP's media
/// (table 7.2.3-1); None for the operator's setting.
fn requested_bandwidth(media: &Media, direction: Direction, tcp: bool, rtcp_mux: bool) -> Option<u64> {
    let kbps = media.bandwidth("AS")?;
    if tcp {
        return matches!(direction, Direction::RecvOnly | Direction::SendRecv).then_some(kbps * 1000);
    }
    if !rtcp_mux {
        return Some(kbps * 1000);
    }
    match (media.bandwidth("RR"), media.bandwidth("RS")) {
        (None, None) => Some(kbps * 1050),
        (rr, rs) => Some(kbps * 1000 + rr.unwrap_or(0) + rs.unwrap_or(0)),
    }
}

fn bit_rate(bps: u64) -> Value {
    json!(format!("{bps} bps"))
}

/// TS 29.214 §5.3.7 Codec-Data: direction, offer or answer, then the
/// `m=` line and its `b=` and `a=` lines.
fn codec_data(media: &Media, from_ue: bool, role: &str) -> String {
    let direction = if from_ue { "uplink" } else { "downlink" };
    let mut only = media.clone();
    only.connections.clear();
    only.lines.clear();
    let lines = only.to_string().replace("\r\n", "\n");
    format!("{direction}\n{role}\n{}", lines.trim_end())
}

/// One end of a flow: an address and a port, either of which may be
/// unknown.
#[derive(Debug, Clone, Copy, Default)]
struct End {
    address: Option<IpAddr>,
    port: Option<u16>,
}

impl End {
    fn of(sdp: Option<&SessionDescription>, i: usize, rtcp: bool) -> End {
        let Some((sdp, media)) = sdp.and_then(|s| Some((s, s.media.get(i)?))) else {
            return End::default();
        };
        let address = sdp.connection(i).and_then(|c| c.ip());
        if rtcp {
            let (port, at) = media.rtcp().unwrap_or((media.port.saturating_add(1), None));
            End {
                address: at.or(address),
                port: Some(port),
            }
        } else {
            End {
                address,
                port: Some(media.port),
            }
        }
    }
}

/// `permit <in|out> <proto> from <src> [port] to <dst> [port]`.
fn flow_description(direction: &str, proto: u8, from: End, to: End) -> String {
    let address = |a: Option<IpAddr>| a.map_or("any".to_string(), |a| a.to_string());
    let port = |p: Option<u16>| p.map(|p| format!(" {p}")).unwrap_or_default();
    // IPv6 source addresses are wildcarded.
    let source = from.address.filter(IpAddr::is_ipv4);
    format!(
        "permit {direction} {proto} from {}{} to {}{}",
        address(source),
        port(from.port),
        address(to.address),
        port(to.port)
    )
}

/// Which end of a TCP connection the UE is (RFC 4145 `a=setup`, else
/// RFC 4975: the offerer connects): true for passive.
fn ue_passive(n: &Negotiation<'_>, i: usize) -> bool {
    let setup = |sdp: Option<&SessionDescription>| {
        sdp.and_then(|s| s.media.get(i))
            .and_then(|m| m.attribute("setup"))
            .and_then(|a| a.value.clone())
    };
    match (setup(n.uplink()).as_deref(), setup(n.downlink()).as_deref()) {
        (Some("passive"), _) | (_, Some("active")) => true,
        (Some("active"), _) | (_, Some("passive")) => false,
        _ => !n.offer_from_ue,
    }
}

fn sub_components(n: &Negotiation<'_>, i: usize, flows: Flows, tcp: bool, rtcp_mux: bool) -> Map<String, Value> {
    let proto = if tcp && n.offer.media[i].proto != "UDP/DTLS/SCTP" {
        6
    } else {
        17
    };
    let is_rtp = n.offer.media[i].is_rtp();
    let mut subs = Map::new();
    let mut add = |f_num: u32, rtcp: bool, flows: Flows| {
        let mut ue = End::of(n.uplink(), i, rtcp);
        let mut net = End::of(n.downlink(), i, rtcp);
        let (mut ue_source, mut net_source) = (None, None);
        if proto == 6 {
            // The passive end listens; the active end's port is ephemeral.
            if ue_passive(n, i) {
                ue_source = ue.port;
                net.port = None;
            } else {
                net_source = net.port;
                ue.port = None;
            }
        }
        let mut descs = Vec::new();
        if flows.uplink {
            let from = End {
                address: ue.address,
                port: ue_source,
            };
            descs.push(flow_description("in", proto, from, net));
        }
        if flows.downlink {
            let from = End {
                address: net.address,
                port: net_source,
            };
            descs.push(flow_description("out", proto, from, ue));
        }
        let mut sub = json!({ "fNum": f_num, "fDescs": descs });
        if rtcp {
            sub["flowUsage"] = json!("RTCP");
        }
        subs.insert(f_num.to_string(), sub);
    };
    // RTCP flows, and RTP multiplexed with RTCP, go both ways whatever
    // the direction.
    add(1, false, if rtcp_mux { BOTH } else { flows });
    if is_rtp && !rtcp_mux {
        add(2, true, BOTH);
    }
    subs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sdp(text: &str) -> SessionDescription {
        SessionDescription::parse(&text.replace('\n', "\r\n")).unwrap()
    }

    fn value(components: &HashMap<String, MediaComponent>) -> Value {
        serde_json::to_value(components).unwrap()
    }

    const UE_OFFER: &str = "v=0
o=- 1 1 IN IP4 10.45.0.2
s=-
c=IN IP4 10.45.0.2
t=0 0
m=audio 4000 RTP/AVP 96
b=AS:41
a=rtpmap:96 AMR-WB/16000
a=sendrecv
m=video 4002 RTP/AVP 97
b=AS:315
b=RS:0
b=RR:2500
a=rtpmap:97 H264/90000
a=rtcp-mux
a=recvonly
";

    const ANSWER: &str = "v=0
o=- 7 1 IN IP4 10.45.0.3
s=-
c=IN IP4 10.45.0.3
t=0 0
m=audio 5000 RTP/AVP 96
b=AS:38
a=rtpmap:96 AMR-WB/16000
m=video 5002 RTP/AVP 97
b=AS:300
b=RS:0
b=RR:2000
a=rtpmap:97 H264/90000
a=rtcp-mux
a=sendonly
";

    #[test]
    fn a_call_the_ue_makes() {
        let (offer, answer) = (sdp(UE_OFFER), sdp(ANSWER));
        let n = Negotiation {
            offer: &offer,
            answer: Some(&answer),
            offer_from_ue: true,
        };
        let c = value(&media_components(&n));
        let audio = &c["1"];
        assert_eq!(audio["medType"], "AUDIO");
        assert_eq!(audio["fStatus"], "ENABLED");
        assert_eq!(audio["marBwUl"], "38000 bps", "the answer's b=AS");
        assert_eq!(audio["marBwDl"], "41000 bps", "the UE's b=AS");
        assert_eq!(
            audio["codecs"],
            json!([
                "uplink\noffer\nm=audio 4000 RTP/AVP 96\nb=AS:41\na=rtpmap:96 AMR-WB/16000\na=sendrecv",
                "downlink\nanswer\nm=audio 5000 RTP/AVP 96\nb=AS:38\na=rtpmap:96 AMR-WB/16000",
            ])
        );
        assert_eq!(
            audio["medSubComps"],
            json!({
                "1": { "fNum": 1, "fDescs": [
                    "permit in 17 from 10.45.0.2 to 10.45.0.3 5000",
                    "permit out 17 from 10.45.0.3 to 10.45.0.2 4000",
                ] },
                "2": { "fNum": 2, "flowUsage": "RTCP", "fDescs": [
                    "permit in 17 from 10.45.0.2 to 10.45.0.3 5001",
                    "permit out 17 from 10.45.0.3 to 10.45.0.2 4001",
                ] },
            })
        );

        // Video the UE only receives, RTCP multiplexed: one flow, both ways.
        let video = &c["2"];
        assert_eq!(video["fStatus"], "ENABLED", "rtcp-mux");
        assert_eq!(video["marBwUl"], "302000 bps", "b=AS plus b=RR and b=RS");
        assert_eq!(video["marBwDl"], "317500 bps");
        assert_eq!(
            (video["rrBw"].as_str(), video["rsBw"].as_str()),
            (Some("2000 bps"), Some("0 bps"))
        );
        assert_eq!(
            video["medSubComps"],
            json!({ "1": { "fNum": 1, "fDescs": [
                "permit in 17 from 10.45.0.2 to 10.45.0.3 5002",
                "permit out 17 from 10.45.0.3 to 10.45.0.2 4002",
            ] } })
        );
    }

    #[test]
    fn an_offer_to_the_ue_without_its_answer() {
        let offer = sdp(&ANSWER.replace("a=sendonly", "a=inactive"));
        let n = Negotiation {
            offer: &offer,
            answer: None,
            offer_from_ue: false,
        };
        let c = value(&media_components(&n));
        let audio = &c["1"];
        assert_eq!(audio["marBwDl"], Value::Null, "the UE has not said");
        assert_eq!(audio["marBwUl"], "38000 bps");
        assert_eq!(audio["codecs"].as_array().unwrap().len(), 1);
        assert_eq!(
            audio["medSubComps"]["1"]["fDescs"],
            json!([
                "permit in 17 from any to 10.45.0.3 5000",
                "permit out 17 from 10.45.0.3 to any"
            ])
        );
        assert_eq!(
            c["2"]["fStatus"], "DISABLED",
            "inactive, and no rtcp-mux negotiated yet"
        );
    }

    #[test]
    fn directions_and_removal() {
        let offer = sdp(&UE_OFFER.replace("a=sendrecv", "a=sendonly"));
        let answer = sdp(&ANSWER.replace("m=video 5002", "m=video 0").replacen(
            "a=rtpmap:96 AMR-WB/16000",
            "a=rtpmap:96 AMR-WB/16000\na=recvonly",
            1,
        ));
        let n = Negotiation {
            offer: &offer,
            answer: Some(&answer),
            offer_from_ue: true,
        };
        let c = value(&media_components(&n));
        // The other side's recvonly answer: the UE sends.
        assert_eq!(c["1"]["fStatus"], "ENABLED-UPLINK");
        assert_eq!(
            c["1"]["medSubComps"]["1"]["fDescs"],
            json!(["permit in 17 from 10.45.0.2 to 10.45.0.3 5000"])
        );
        assert_eq!(
            c["1"]["medSubComps"]["2"]["fDescs"].as_array().unwrap().len(),
            2,
            "RTCP both ways"
        );
        assert_eq!(c["2"]["fStatus"], "REMOVED");
        assert_eq!(c["2"]["medSubComps"], Value::Null);

        // The same SDP towards the UE: downlink only.
        let n = Negotiation {
            offer: &offer,
            answer: Some(&answer),
            offer_from_ue: false,
        };
        assert_eq!(value(&media_components(&n))["1"]["fStatus"], "ENABLED-DOWNLINK");
    }

    #[test]
    fn tcp_ipv6_and_circuit_switched() {
        let offer = sdp("v=0
o=- 1 1 IN IP6 fd00::2
s=-
c=IN IP6 fd00::2
t=0 0
m=message 7394 TCP/MSRP *
b=AS:64
a=setup:actpass
a=sendonly
m=audio 9 PSTN -
c=PSTN E164 +15551234
");
        let answer = sdp("v=0
o=- 1 1 IN IP6 fd00::3
s=-
c=IN IP6 fd00::3
t=0 0
m=message 8000 TCP/MSRP *
b=AS:32
a=setup:active
a=recvonly
m=audio 9 PSTN -
c=PSTN E164 +15551234
");
        let n = Negotiation {
            offer: &offer,
            answer: Some(&answer),
            offer_from_ue: true,
        };
        let c = value(&media_components(&n));
        assert_eq!(c.as_object().unwrap().len(), 1, "no circuit-switched media");
        let message = &c["1"];
        assert_eq!(message["medType"], "MESSAGE");
        assert_eq!(message["fStatus"], "ENABLED");
        assert_eq!(message["marBwUl"], "32000 bps", "the answerer receives");
        assert_eq!(message["marBwDl"], Value::Null, "a sendonly UE: the operator's setting");
        // The other side connects: the UE listens on 7394.
        assert_eq!(
            message["medSubComps"],
            json!({ "1": { "fNum": 1, "fDescs": [
                "permit in 6 from any 7394 to fd00::3",
                "permit out 6 from any to fd00::2 7394",
            ] } })
        );
    }
}
