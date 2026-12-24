//! The IMS media plane in user space (ADR 0021 §Media): what the MRF's
//! media function needs to play announcements and mix conferences, and
//! the IMS-AGW's relay.
//!
//! - [`rtp`] and [`rtcp`]: packets (RFC 3550), and the receiver's
//!   statistics that its reports carry (RFC 3550 Appendix A).
//! - [`g711`] and [`codec`]: G.711 µ-law and A-law, the built-in codec.
//!   AMR, AMR-WB and EVS are the operator's libraries, loaded later.
//! - [`dtmf`]: telephone events (RFC 4733).
//! - [`tone`] and [`wav`]: what is played, a generated tone or a WAV
//!   file, and a detector for a tone in what is heard.
//! - [`jitter`]: received packets back in order, one frame a tick.
//! - [`mixer`]: each participant hears everyone else.
//! - [`negotiate`]: the SDP answer (RFC 3264) that picks a codec this
//!   crate has, and the offer that names them.
//! - [`session`]: RTP and RTCP over UDP, sending and receiving.
//! - [`relay`]: a stream passed between two sides, latching where a NAT
//!   put them, for the IMS-AGW.
//!
//! Not here yet: the relay's eBPF fast path, SRTP and ICE.

pub mod codec;
pub mod dtmf;
pub mod g711;
pub mod jitter;
pub mod mixer;
pub mod negotiate;
pub mod relay;
pub mod rtcp;
pub mod rtp;
pub mod sdes;
pub mod session;
pub mod srtp;
pub mod tone;
pub mod wav;

/// Samples a second: G.711's, and every clock rate here.
pub const SAMPLE_RATE: u32 = 8000;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MediaError {
    #[error("RTP: {0}")]
    Rtp(&'static str),
    #[error("RTCP: {0}")]
    Rtcp(&'static str),
    #[error("telephone event: {0}")]
    Dtmf(&'static str),
    #[error("WAV: {0}")]
    Wav(String),
}
