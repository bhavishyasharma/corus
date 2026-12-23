//! The media function's side of a call: an RTP port pair from the
//! configured range, and the SDP answer to the caller's offer (RFC 3264).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;

use corus_media::negotiate::{self, Negotiated};
use corus_media::session::RtpSocket;
use corus_sip::sdp::{Direction, Media, SessionDescription};

use crate::config::MediaConfig;

/// Even RTP ports, each with the next for RTCP, taken in turn.
#[derive(Debug)]
pub struct Ports {
    bind: IpAddr,
    min: u16,
    max: u16,
    next: Mutex<u16>,
}

impl Ports {
    pub fn new(config: &MediaConfig) -> Ports {
        let min = config.port_min + config.port_min % 2;
        Ports {
            bind: config.bind,
            min,
            max: config.port_max.max(min + 1),
            next: Mutex::new(min),
        }
    }

    /// A socket pair on the next free ports.
    pub async fn open(&self) -> io::Result<RtpSocket> {
        let pairs = (self.max - self.min).div_ceil(2).max(1);
        for _ in 0..pairs {
            let port = {
                let mut next = self.next.lock().expect("ports");
                let port = *next;
                *next = if port + 3 > self.max { self.min } else { port + 2 };
                port
            };
            let rtp = SocketAddr::new(self.bind, port);
            let rtcp = SocketAddr::new(self.bind, port + 1);
            if let Ok(socket) = RtpSocket::bind(rtp, Some(rtcp)).await {
                return Ok(socket);
            }
        }
        Err(io::Error::new(io::ErrorKind::AddrInUse, "no free media ports"))
    }
}

/// An accepted stream.
#[derive(Debug)]
pub struct Stream {
    pub socket: RtpSocket,
    pub negotiated: Negotiated,
    /// Where its RTP and RTCP go.
    pub remote: SocketAddr,
    pub remote_rtcp: SocketAddr,
    /// The direction answered.
    pub direction: Direction,
    /// The SDP answer.
    pub answer: String,
}

/// Why an offer was not taken: the response status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// No body, or not SDP (no offer to answer: 488 here, rather than an
    /// offer in the 200).
    NoOffer,
    /// No audio stream in a codec the MRF has (488).
    NotAcceptable,
    /// No ports (503).
    NoPorts,
}

impl Refused {
    pub fn status(self) -> (u16, &'static str) {
        match self {
            Refused::NoOffer | Refused::NotAcceptable => (488, "Not Acceptable Here"),
            Refused::NoPorts => (503, "Service Unavailable"),
        }
    }
}

fn session_id() -> String {
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).expect("random");
    u32::from_be_bytes(b).to_string()
}

/// Answers `offer`: the first audio stream the MRF can take, the others
/// rejected (port 0, RFC 3264 §6). `direction` maps the offer's
/// direction for that stream to the answer's.
pub async fn accept(
    ports: &Ports,
    advertised: IpAddr,
    offer: &[u8],
    direction: impl Fn(Direction) -> Direction,
) -> Result<Stream, Refused> {
    let text = std::str::from_utf8(offer).map_err(|_| Refused::NoOffer)?;
    let offer = SessionDescription::parse(text).map_err(|_| Refused::NoOffer)?;
    let Some(index) = (0..offer.media.len()).find(|&i| negotiate::answer(&offer, i, 1).is_some()) else {
        return Err(Refused::NotAcceptable);
    };
    let (remote, remote_rtcp) = negotiate::remote(&offer, index).ok_or(Refused::NotAcceptable)?;
    let socket = ports.open().await.map_err(|_| Refused::NoPorts)?;
    let port = socket.local_addr().map_err(|_| Refused::NoPorts)?.port();
    let (negotiated, mut media) = negotiate::answer(&offer, index, port).ok_or(Refused::NotAcceptable)?;
    let answered = direction(offer.direction(index));
    media.set_direction(answered);
    if !negotiated.rtcp_mux {
        media
            .attributes
            .push(corus_sip::sdp::Attribute::value("rtcp", (port + 1).to_string()));
    }
    let mut answer = SessionDescription::new("corus-mrf", &session_id(), advertised);
    for (i, m) in offer.media.iter().enumerate() {
        if i == index {
            answer.media.push(media.clone());
        } else {
            let first: Vec<&str> = m.formats.iter().take(1).map(String::as_str).collect();
            answer.media.push(Media::new(&m.kind, 0, &m.proto, &first));
        }
    }
    Ok(Stream {
        socket,
        negotiated,
        remote,
        remote_rtcp,
        direction: answered,
        answer: answer.to_string(),
    })
}

/// An announcement's direction: it only sends, so it sends where the
/// offer lets it, and is inactive where it does not.
pub fn announcing(offered: Direction) -> Direction {
    match offered {
        Direction::SendRecv | Direction::RecvOnly => Direction::SendOnly,
        Direction::SendOnly | Direction::Inactive => Direction::Inactive,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ports(port_min: u16) -> Ports {
        Ports::new(&MediaConfig {
            bind: IpAddr::from([127, 0, 0, 1]),
            address: None,
            port_min,
            port_max: port_min + 19,
        })
    }

    #[tokio::test]
    async fn pairs_from_the_range_in_turn() {
        let p = ports(41001);
        let a = p.open().await.unwrap();
        let b = p.open().await.unwrap();
        assert_eq!(a.local_addr().unwrap().port(), 41002);
        assert_eq!(a.local_rtcp_addr().unwrap().port(), 41003);
        assert_eq!(b.local_addr().unwrap().port(), 41004);
    }

    #[tokio::test]
    async fn the_audio_stream_is_answered_and_others_rejected() {
        let offer = "v=0\r\no=- 1 1 IN IP4 10.45.128.2\r\ns=-\r\nc=IN IP4 10.45.128.2\r\nt=0 0\r\n\
                     m=video 5000 RTP/AVP 97\r\na=rtpmap:97 H264/90000\r\n\
                     m=audio 4000 RTP/AVP 96 0\r\na=rtpmap:96 AMR-WB/16000\r\n";
        let s = accept(
            &ports(41101),
            IpAddr::from([192, 0, 2, 7]),
            offer.as_bytes(),
            announcing,
        )
        .await
        .unwrap();
        assert_eq!(s.remote, "10.45.128.2:4000".parse().unwrap());
        assert_eq!(s.remote_rtcp.port(), 4001);
        assert_eq!(s.direction, Direction::SendOnly);
        let answer = SessionDescription::parse(&s.answer).unwrap();
        assert_eq!(answer.connection(1).unwrap().ip(), Some(IpAddr::from([192, 0, 2, 7])));
        assert_eq!(answer.media[0].port, 0);
        assert_eq!(answer.media[1].formats, ["0"]);
        assert_eq!(answer.media[1].port, s.socket.local_addr().unwrap().port());
        assert!(answer.media[1].has("rtcp"));
    }

    #[tokio::test]
    async fn refusals() {
        let ip = IpAddr::from([127, 0, 0, 1]);
        assert_eq!(
            accept(&ports(41201), ip, b"", |d| d).await.unwrap_err(),
            Refused::NoOffer
        );
        let amr = "v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\n\
                   m=audio 4000 RTP/AVP 96\r\na=rtpmap:96 AMR-WB/16000\r\n";
        assert_eq!(
            accept(&ports(41201), ip, amr.as_bytes(), |d| d).await.unwrap_err(),
            Refused::NotAcceptable
        );
        assert_eq!(Refused::NotAcceptable.status().0, 488);
        assert_eq!(announcing(Direction::SendOnly), Direction::Inactive);
    }
}
