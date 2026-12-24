//! An RTP session over UDP (RFC 3550): a socket for RTP and, unless
//! RTCP is multiplexed onto it (RFC 5761), one for RTCP, split into a
//! sender and a receiver so that one task can play while another
//! listens. Either may be secured with SRTP ([`crate::srtp`]): keys
//! from SDES, set with [`RtpSender::secure`] and [`RtpReceiver::secure`].

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::net::UdpSocket;
use tokio::time::{MissedTickBehavior, interval};

use crate::dtmf::Detector;
use crate::negotiate::Negotiated;
use crate::rtcp::{ReceptionStats, ReportBlock, RtcpPacket};
use crate::rtp::{RtpPacket, is_rtcp};
use crate::srtp::{Context, MasterKey};

/// The largest datagram read.
const MTU: usize = 1500;

/// Seconds from 1900 (NTP's epoch) to 1970.
const NTP_UNIX: u64 = 2_208_988_800;

fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).expect("random");
    u32::from_be_bytes(b)
}

/// The wallclock as an NTP timestamp (RFC 3550 §4).
fn ntp_now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = now.as_secs() + NTP_UNIX;
    let fraction = (u64::from(now.subsec_nanos()) << 32) / 1_000_000_000;
    (seconds << 32) | fraction
}

/// A session's sockets.
#[derive(Debug)]
pub struct RtpSocket {
    rtp: Arc<UdpSocket>,
    rtcp: Option<Arc<UdpSocket>>,
}

impl RtpSocket {
    /// RTP at `rtp`; RTCP at `rtcp`, or on the RTP socket if `None`.
    pub async fn bind(rtp: SocketAddr, rtcp: Option<SocketAddr>) -> io::Result<RtpSocket> {
        let rtp = Arc::new(UdpSocket::bind(rtp).await?);
        let rtcp = match rtcp {
            Some(a) => Some(Arc::new(UdpSocket::bind(a).await?)),
            None => None,
        };
        Ok(RtpSocket { rtp, rtcp })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.rtp.local_addr()
    }

    /// The RTCP socket's address: the RTP one's when multiplexed.
    pub fn local_rtcp_addr(&self) -> io::Result<SocketAddr> {
        self.rtcp.as_ref().unwrap_or(&self.rtp).local_addr()
    }

    /// A sender to `remote` (RTP) and `remote_rtcp`, and a receiver, for
    /// what was negotiated.
    pub fn split(
        &self,
        negotiated: Negotiated,
        remote: SocketAddr,
        remote_rtcp: SocketAddr,
    ) -> (RtpSender, RtpReceiver) {
        let rtcp = if negotiated.rtcp_mux {
            self.rtp.clone()
        } else {
            self.rtcp.clone().unwrap_or_else(|| self.rtp.clone())
        };
        let sender = RtpSender {
            rtp: self.rtp.clone(),
            rtcp,
            remote,
            remote_rtcp,
            negotiated,
            ssrc: random_u32(),
            sequence: random_u32() as u16,
            timestamp: random_u32(),
            packets: 0,
            octets: 0,
            srtp: None,
        };
        let receiver = RtpReceiver {
            rtp: self.rtp.clone(),
            rtcp: if negotiated.rtcp_mux { None } else { self.rtcp.clone() },
            negotiated,
            source: None,
            dtmf: Detector::default(),
            start: Instant::now(),
            srtp: None,
        };
        (sender, receiver)
    }
}

/// Sends audio, and the sender's reports.
#[derive(Debug)]
pub struct RtpSender {
    rtp: Arc<UdpSocket>,
    rtcp: Arc<UdpSocket>,
    remote: SocketAddr,
    remote_rtcp: SocketAddr,
    negotiated: Negotiated,
    ssrc: u32,
    sequence: u16,
    timestamp: u32,
    packets: u32,
    octets: u32,
    /// SRTP: what it sends, protected with its key.
    srtp: Option<Mutex<Context>>,
}

impl RtpSender {
    /// What it sends from now on, as SRTP and SRTCP with `key`.
    pub fn secure(&mut self, key: &MasterKey) {
        self.srtp = Some(Mutex::new(Context::new(key)));
    }

    fn protect(&self, packet: Vec<u8>, rtcp: bool) -> io::Result<Vec<u8>> {
        let Some(srtp) = &self.srtp else { return Ok(packet) };
        let mut srtp = srtp.lock().unwrap_or_else(|e| e.into_inner());
        if rtcp {
            srtp.protect_rtcp(&packet)
        } else {
            srtp.protect_rtp(&packet)
        }
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    pub fn ssrc(&self) -> u32 {
        self.ssrc
    }

    pub fn negotiated(&self) -> Negotiated {
        self.negotiated
    }

    /// One packet of `samples`, encoded; the first has the marker bit.
    pub async fn send(&mut self, samples: &[i16]) -> io::Result<()> {
        let packet = RtpPacket {
            marker: self.packets == 0,
            payload_type: self.negotiated.payload_type,
            sequence: self.sequence,
            timestamp: self.timestamp,
            ssrc: self.ssrc,
            csrcs: Vec::new(),
            extension: None,
            payload: self.negotiated.codec.encode(samples),
        };
        let bytes = self.protect(packet.to_bytes(), false)?;
        self.rtp.send_to(&bytes, self.remote).await?;
        self.sequence = self.sequence.wrapping_add(1);
        self.timestamp = self.timestamp.wrapping_add(samples.len() as u32);
        self.packets = self.packets.wrapping_add(1);
        self.octets = self.octets.wrapping_add(packet.payload.len() as u32);
        Ok(())
    }

    /// `samples` in packets, one every packet time, the last padded with
    /// silence.
    pub async fn play(&mut self, samples: &[i16]) -> io::Result<()> {
        let len = self.negotiated.frame_len();
        let mut tick = interval(Duration::from_millis(u64::from(self.negotiated.ptime)));
        tick.set_missed_tick_behavior(MissedTickBehavior::Burst);
        for chunk in samples.chunks(len) {
            tick.tick().await;
            let mut frame = chunk.to_vec();
            frame.resize(len, 0);
            self.send(&frame).await?;
        }
        Ok(())
    }

    fn sender_report(&self, reports: Vec<ReportBlock>) -> RtcpPacket {
        RtcpPacket::SenderReport {
            ssrc: self.ssrc,
            ntp: ntp_now(),
            rtp_timestamp: self.timestamp,
            packets: self.packets,
            octets: self.octets,
            reports,
        }
    }

    /// A sender report, with the receiver's block if it has one.
    pub async fn report(&self, received: Option<ReportBlock>) -> io::Result<()> {
        let sr = self.sender_report(received.into_iter().collect());
        let bytes = self.protect(sr.to_bytes(), true)?;
        self.rtcp.send_to(&bytes, self.remote_rtcp).await.map(|_| ())
    }

    /// The end of the session: a sender report and BYE (§6.6).
    pub async fn bye(&self) -> io::Result<()> {
        let mut b = self.sender_report(Vec::new()).to_bytes();
        b.extend(RtcpPacket::Bye { ssrcs: vec![self.ssrc] }.to_bytes());
        let b = self.protect(b, true)?;
        self.rtcp.send_to(&b, self.remote_rtcp).await.map(|_| ())
    }
}

/// What came in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// Audio in the negotiated codec: decode it with
    /// [`RtpReceiver::decode`], or hold it in a jitter buffer first.
    Audio(RtpPacket),
    /// A key pressed (once per event).
    Dtmf(char),
    Rtcp(Vec<RtcpPacket>),
    /// Anything else: other payload types, the rest of an event,
    /// malformed packets.
    Ignored,
}

/// Receives audio, telephone events and RTCP.
#[derive(Debug)]
pub struct RtpReceiver {
    rtp: Arc<UdpSocket>,
    rtcp: Option<Arc<UdpSocket>>,
    negotiated: Negotiated,
    /// The source heard, and its statistics.
    source: Option<(u32, ReceptionStats)>,
    dtmf: Detector,
    start: Instant,
    /// SRTP: what comes in, authenticated and decrypted with the
    /// sender's key; what fails is ignored.
    srtp: Option<Context>,
}

impl RtpReceiver {
    /// What comes in from now on, as SRTP and SRTCP with the sender's
    /// `key`.
    pub fn secure(&mut self, key: &MasterKey) {
        self.srtp = Some(Context::new(key));
    }

    pub async fn recv(&mut self) -> io::Result<Received> {
        let mut buf = [0u8; MTU];
        let mut rtcp_buf = [0u8; MTU];
        let (len, from_rtcp) = match &self.rtcp {
            Some(rtcp) => tokio::select! {
                r = self.rtp.recv_from(&mut buf) => (r?.0, false),
                r = rtcp.recv_from(&mut rtcp_buf) => (r?.0, true),
            },
            None => (self.rtp.recv_from(&mut buf).await?.0, false),
        };
        let bytes = if from_rtcp { &rtcp_buf[..len] } else { &buf[..len] };
        let Some(srtp) = &mut self.srtp else {
            return Ok(self.classify(bytes, from_rtcp));
        };
        let clear = if from_rtcp || is_rtcp(bytes) {
            srtp.unprotect_rtcp(bytes)
        } else {
            srtp.unprotect_rtp(bytes)
        };
        Ok(match clear {
            Ok(clear) => self.classify(&clear, from_rtcp),
            Err(_) => Received::Ignored,
        })
    }

    fn classify(&mut self, bytes: &[u8], from_rtcp: bool) -> Received {
        if from_rtcp || is_rtcp(bytes) {
            return RtcpPacket::parse_compound(bytes).map_or(Received::Ignored, Received::Rtcp);
        }
        let Ok(packet) = RtpPacket::parse(bytes) else {
            return Received::Ignored;
        };
        let arrival = (self.start.elapsed().as_micros() as u64 * u64::from(crate::SAMPLE_RATE) / 1_000_000) as u32;
        match &mut self.source {
            Some((ssrc, stats)) if *ssrc == packet.ssrc => stats.received(packet.sequence, packet.timestamp, arrival),
            _ => {
                // A new source starts its statistics afresh.
                let mut stats = ReceptionStats::default();
                stats.received(packet.sequence, packet.timestamp, arrival);
                self.source = Some((packet.ssrc, stats));
            }
        }
        if Some(packet.payload_type) == self.negotiated.telephone_event {
            return self
                .dtmf
                .packet(packet.timestamp, &packet.payload)
                .map_or(Received::Ignored, Received::Dtmf);
        }
        if packet.payload_type == self.negotiated.payload_type {
            Received::Audio(packet)
        } else {
            Received::Ignored
        }
    }

    /// An audio packet's samples.
    pub fn decode(&self, packet: &RtpPacket) -> Vec<i16> {
        self.negotiated.codec.decode(&packet.payload)
    }

    /// The report block on the source heard, if any.
    pub fn report_block(&mut self) -> Option<ReportBlock> {
        self.source.as_mut().map(|(ssrc, stats)| stats.report(*ssrc))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::Codec;
    use crate::dtmf::TelephoneEvent;
    use crate::tone::{Tone, share};

    fn negotiated(rtcp_mux: bool) -> Negotiated {
        Negotiated {
            codec: Codec::Pcmu,
            payload_type: 0,
            telephone_event: Some(101),
            ptime: 20,
            rtcp_mux,
        }
    }

    async fn pair(rtcp_mux: bool) -> ((RtpSender, RtpReceiver), (RtpSender, RtpReceiver)) {
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let rtcp = (!rtcp_mux).then_some(any);
        let a = RtpSocket::bind(any, rtcp).await.unwrap();
        let b = RtpSocket::bind(any, rtcp).await.unwrap();
        let n = negotiated(rtcp_mux);
        let to_b = a.split(n, b.local_addr().unwrap(), b.local_rtcp_addr().unwrap());
        let to_a = b.split(n, a.local_addr().unwrap(), a.local_rtcp_addr().unwrap());
        (to_b, to_a)
    }

    #[tokio::test]
    async fn a_tone_played_is_heard() {
        let ((mut a_send, _), (_, mut b_recv)) = pair(true).await;
        let tone = Tone::new(1000.0, 0.3).frame(160 * 10);
        let playing = tokio::spawn(async move {
            a_send.play(&tone).await.unwrap();
            a_send.bye().await.unwrap();
            a_send
        });
        let mut heard = Vec::new();
        let mut first = true;
        loop {
            match b_recv.recv().await.unwrap() {
                Received::Audio(p) => {
                    assert_eq!(p.marker, first);
                    first = false;
                    heard.extend(b_recv.decode(&p));
                }
                Received::Rtcp(packets) => {
                    assert!(matches!(
                        packets[0],
                        RtcpPacket::SenderReport {
                            packets: 10,
                            octets: 1600,
                            ..
                        }
                    ));
                    assert!(matches!(&packets[1], RtcpPacket::Bye { ssrcs } if ssrcs.len() == 1));
                    break;
                }
                other => panic!("{other:?}"),
            }
        }
        let a_send = playing.await.unwrap();
        assert_eq!(heard.len(), 1600);
        assert!(share(&heard, 1000.0) > 0.9);
        let block = b_recv.report_block().unwrap();
        assert_eq!(block.ssrc, a_send.ssrc());
        assert_eq!(block.cumulative_lost, 0);
    }

    #[tokio::test]
    async fn srtp_heard_only_with_the_key() {
        use crate::srtp::Suite;
        let ((mut a_send, _), (_, mut b_recv)) = pair(true).await;
        let key = MasterKey::random(Suite::AesCm128HmacSha1_80);
        a_send.secure(&key);
        b_recv.secure(&key);
        let tone = Tone::new(1000.0, 0.3).frame(160 * 5);
        a_send.play(&tone).await.unwrap();
        a_send.bye().await.unwrap();
        let mut heard = Vec::new();
        loop {
            match b_recv.recv().await.unwrap() {
                Received::Audio(p) => heard.extend(b_recv.decode(&p)),
                Received::Rtcp(packets) => {
                    assert!(matches!(&packets[1], RtcpPacket::Bye { .. }));
                    break;
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(share(&heard, 1000.0) > 0.9);
        // Another key: nothing is taken.
        b_recv.secure(&MasterKey::random(Suite::AesCm128HmacSha1_80));
        a_send.send(&[0; 160]).await.unwrap();
        assert_eq!(b_recv.recv().await.unwrap(), Received::Ignored);
    }

    #[tokio::test]
    async fn rtcp_on_its_own_port_and_keys_pressed() {
        let ((a_send, _), (_, mut b_recv)) = pair(false).await;
        // A key press: three packets of one event, the last twice.
        let raw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = b_recv.rtp.local_addr().unwrap();
        for (i, (duration, end)) in [(160, false), (320, false), (480, true), (480, true)]
            .into_iter()
            .enumerate()
        {
            let p = RtpPacket {
                marker: i == 0,
                payload_type: 101,
                sequence: i as u16,
                timestamp: 8000,
                ssrc: 5,
                csrcs: vec![],
                extension: None,
                payload: TelephoneEvent {
                    event: 9,
                    end,
                    volume: 10,
                    duration,
                }
                .to_bytes()
                .to_vec(),
            };
            raw.send_to(&p.to_bytes(), to).await.unwrap();
        }
        assert_eq!(b_recv.recv().await.unwrap(), Received::Dtmf('9'));
        for _ in 0..3 {
            assert_eq!(b_recv.recv().await.unwrap(), Received::Ignored);
        }
        a_send.report(None).await.unwrap();
        assert!(
            matches!(b_recv.recv().await.unwrap(), Received::Rtcp(p) if matches!(p[0], RtcpPacket::SenderReport { .. }))
        );
    }
}
