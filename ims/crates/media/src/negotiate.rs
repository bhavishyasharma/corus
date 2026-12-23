//! Offer and answer (RFC 3264) for the codecs this crate has: an audio
//! stream over RTP/AVP or RTP/AVPF with PCMU or PCMA, and telephone
//! events if offered. SRTP (`RTP/SAVP`) is the IMS-AGW's, so an offer
//! of it is declined here.

use std::net::SocketAddr;

use corus_sip::sdp::{Attribute, Media, SessionDescription};

use crate::SAMPLE_RATE;
use crate::codec::Codec;

/// The telephone-event payload type this side offers.
pub const TELEPHONE_EVENT: u8 = 101;

/// What both sides agreed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Negotiated {
    pub codec: Codec,
    pub payload_type: u8,
    pub telephone_event: Option<u8>,
    /// Milliseconds of audio a packet.
    pub ptime: u32,
    /// RTCP on the RTP port (RFC 5761).
    pub rtcp_mux: bool,
}

impl Negotiated {
    /// Samples a packet.
    pub fn frame_len(&self) -> usize {
        (SAMPLE_RATE / 1000 * self.ptime) as usize
    }
}

fn plain_rtp(media: &Media) -> bool {
    media.kind == "audio" && media.port != 0 && matches!(media.proto.as_str(), "RTP/AVP" | "RTP/AVPF")
}

/// The first codec of `media` this crate has, in its order of
/// preference, with telephone events and the packet time.
fn pick(media: &Media) -> Option<Negotiated> {
    let (codec, payload_type) = media.formats.iter().find_map(|f| {
        let pt: u8 = f.parse().ok()?;
        let codec = match media.rtpmap(f) {
            Some(map) => Codec::by_name(&map.encoding, map.clock_rate)?,
            None => Codec::by_payload_type(pt)?,
        };
        Some((codec, pt))
    })?;
    let telephone_event = media.formats.iter().find_map(|f| {
        let map = media.rtpmap(f)?;
        (map.encoding.eq_ignore_ascii_case("telephone-event") && map.clock_rate == SAMPLE_RATE)
            .then(|| f.parse().ok())
            .flatten()
    });
    let ptime = media
        .attribute("ptime")
        .and_then(|a| a.value.as_deref()?.trim().parse::<u32>().ok())
        .filter(|p| (10..=60).contains(p) && p % 10 == 0)
        .unwrap_or(20);
    Some(Negotiated {
        codec,
        payload_type,
        telephone_event,
        ptime,
        rtcp_mux: media.has("rtcp-mux"),
    })
}

fn rtpmaps(media: &mut Media, n: &Negotiated) {
    media.attributes.push(Attribute::value(
        "rtpmap",
        format!("{} {}/{SAMPLE_RATE}", n.payload_type, n.codec.name()),
    ));
    if let Some(te) = n.telephone_event {
        media.attributes.push(Attribute::value(
            "rtpmap",
            format!("{te} telephone-event/{SAMPLE_RATE}"),
        ));
        media.attributes.push(Attribute::value("fmtp", format!("{te} 0-15")));
    }
    media.attributes.push(Attribute::value("ptime", n.ptime.to_string()));
}

/// The answer to the `index`th media of `offer`, at `port`: the codec
/// chosen, and the media description, with the direction the offer's
/// reversed. `None` if this crate cannot take the stream: the answerer
/// then rejects it (port 0, RFC 3264 §6).
pub fn answer(offer: &SessionDescription, index: usize, port: u16) -> Option<(Negotiated, Media)> {
    let media = offer.media.get(index)?;
    if !plain_rtp(media) {
        return None;
    }
    let n = pick(media)?;
    let mut formats = vec![n.payload_type.to_string()];
    formats.extend(n.telephone_event.map(|t| t.to_string()));
    let formats: Vec<&str> = formats.iter().map(String::as_str).collect();
    let mut answer = Media::new("audio", port, &media.proto, &formats);
    rtpmaps(&mut answer, &n);
    if n.rtcp_mux {
        answer.attributes.push(Attribute::flag("rtcp-mux"));
    }
    answer.set_direction(offer.direction(index).reversed());
    Some((n, answer))
}

/// An offer of every codec this crate has, PCMU first, with telephone
/// events and RTCP multiplexing.
pub fn offer(port: u16) -> Media {
    let mut media = Media::new("audio", port, "RTP/AVP", &["0", "8", "101"]);
    for codec in [Codec::Pcmu, Codec::Pcma] {
        media.attributes.push(Attribute::value(
            "rtpmap",
            format!("{} {}/{SAMPLE_RATE}", codec.payload_type(), codec.name()),
        ));
    }
    media.attributes.push(Attribute::value(
        "rtpmap",
        format!("{TELEPHONE_EVENT} telephone-event/{SAMPLE_RATE}"),
    ));
    media
        .attributes
        .push(Attribute::value("fmtp", format!("{TELEPHONE_EVENT} 0-15")));
    media.attributes.push(Attribute::value("ptime", "20"));
    media.attributes.push(Attribute::flag("rtcp-mux"));
    media
}

/// What an answer to [`offer`] agreed, if it took the stream.
pub fn accept(answer: &Media) -> Option<Negotiated> {
    plain_rtp(answer).then(|| pick(answer)).flatten()
}

/// Where the `index`th media's RTP goes, and its RTCP: the `a=rtcp`
/// port (RFC 3605), the RTP port when multiplexed, else the next one.
pub fn remote(sd: &SessionDescription, index: usize) -> Option<(SocketAddr, SocketAddr)> {
    let media = sd.media.get(index)?;
    let ip = sd.connection(index)?.ip()?;
    let rtp = SocketAddr::new(ip, media.port);
    let rtcp = match media.rtcp() {
        Some((port, address)) => SocketAddr::new(address.unwrap_or(ip), port),
        None if media.has("rtcp-mux") => rtp,
        None => SocketAddr::new(ip, media.port.wrapping_add(1)),
    };
    Some((rtp, rtcp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use corus_sip::sdp::Direction;

    fn sdp(media: &str) -> SessionDescription {
        SessionDescription::parse(&format!(
            "v=0\r\no=- 1 1 IN IP4 10.45.128.2\r\ns=-\r\nc=IN IP4 10.45.128.2\r\nt=0 0\r\n{media}"
        ))
        .unwrap()
    }

    #[test]
    fn the_first_codec_this_side_has() {
        // A UE's offer: AMR-WB first, which this crate does not have.
        let offer = sdp("m=audio 4000 RTP/AVP 96 8 0 101\r\na=rtpmap:96 AMR-WB/16000\r\n\
             a=rtpmap:101 telephone-event/8000\r\na=sendonly\r\n");
        let (n, media) = answer(&offer, 0, 30000).unwrap();
        assert_eq!(n.codec, Codec::Pcma);
        assert_eq!((n.payload_type, n.telephone_event, n.ptime), (8, Some(101), 20));
        assert!(!n.rtcp_mux);
        assert_eq!(media.formats, ["8", "101"]);
        assert_eq!(media.port, 30000);
        assert_eq!(media.own_direction(), Some(Direction::RecvOnly));
        assert_eq!(media.rtpmap("8").unwrap().encoding, "PCMA");
        assert_eq!(remote(&offer, 0).unwrap().1.port(), 4001);
    }

    #[test]
    fn declined_when_nothing_fits() {
        assert!(answer(&sdp("m=audio 4000 RTP/AVP 96\r\na=rtpmap:96 AMR-WB/16000\r\n"), 0, 1).is_none());
        assert!(answer(&sdp("m=audio 4000 RTP/SAVP 0\r\n"), 0, 1).is_none());
        assert!(answer(&sdp("m=audio 0 RTP/AVP 0\r\n"), 0, 1).is_none());
        assert!(answer(&sdp("m=video 4000 RTP/AVP 0\r\n"), 0, 1).is_none());
        // A dynamic type named PCMU is PCMU; payload type 0 renamed is not.
        assert_eq!(
            answer(&sdp("m=audio 4000 RTP/AVP 110\r\na=rtpmap:110 PCMU/8000\r\n"), 0, 1)
                .unwrap()
                .0
                .payload_type,
            110
        );
        assert!(answer(&sdp("m=audio 4000 RTP/AVP 0\r\na=rtpmap:0 G722/8000\r\n"), 0, 1).is_none());
    }

    #[test]
    fn offer_and_accept() {
        let mut offered = SessionDescription::new("-", "1", "192.0.2.1".parse().unwrap());
        offered.media.push(offer(40000));
        let text = offered.to_string();
        assert!(text.contains("m=audio 40000 RTP/AVP 0 8 101"), "{text}");
        let parsed = SessionDescription::parse(&text).unwrap();
        let (n, media) = answer(&parsed, 0, 30000).unwrap();
        assert_eq!(n.codec, Codec::Pcmu);
        assert!(n.rtcp_mux && media.has("rtcp-mux"));
        assert_eq!(n.frame_len(), 160);
        assert_eq!(accept(&media), Some(n));
        let (rtp, rtcp) = remote(&parsed, 0).unwrap();
        assert_eq!(rtp, rtcp);
        assert_eq!(rtp, "192.0.2.1:40000".parse().unwrap());
    }

    #[test]
    fn rtcp_attribute_and_ptime() {
        let offer = sdp("m=audio 4000 RTP/AVP 0\r\na=rtcp:5000 IN IP4 10.0.0.9\r\na=ptime:30\r\n");
        assert_eq!(remote(&offer, 0).unwrap().1, "10.0.0.9:5000".parse().unwrap());
        assert_eq!(answer(&offer, 0, 1).unwrap().0.ptime, 30);
        let odd = sdp("m=audio 4000 RTP/AVP 0\r\na=ptime:25\r\n");
        assert_eq!(answer(&odd, 0, 1).unwrap().0.ptime, 20);
    }
}
