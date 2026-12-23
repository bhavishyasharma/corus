//! NAS (TS 24.501): the messages between the UE and the AMF (5GMM) and SMF
//! (5GSM), and NAS security.
//!
//! - [`decode`] reads any NAS message: plain 5GMM ([`gmm`]), 5GSM
//!   ([`gsm`]) or security protected ([`security::Protected`]).
//! - Each message's mandatory IEs are typed fields; its optional IEs are in
//!   an [`ies::Ies`] whose framing comes from the message content tables of
//!   TS 24.501 V19.8.0, generated into `ie_tables`. Unknown IEs and unknown
//!   messages are kept, so everything re-encodes as it came.
//! - [`types`] decodes and encodes the IE values the core works with.
//! - [`security::protect`] and [`security::unprotect`] apply a NAS security
//!   context (NEA0/NIA0 and 128-NEA2/128-NIA2).

mod buf;
pub mod gmm;
pub mod gsm;
mod ie_tables;
pub mod ies;
pub mod security;
pub mod sms;
pub mod types;
pub mod ue_policy;
pub mod ue_update;

/// Extended protocol discriminator of 5GMM messages.
pub const EPD_5GMM: u8 = 0x7e;
/// Extended protocol discriminator of 5GSM messages.
pub const EPD_5GSM: u8 = 0x2e;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("NAS message truncated: {needed} more octets needed at offset {at}")]
    Truncated { at: usize, needed: usize },
    #[error("NAS value of {0} octets is too long for its length field")]
    TooLong(usize),
    #[error("invalid NAS value: {0}")]
    Invalid(&'static str),
    #[error("IEI {0:#04x} is not defined for this message")]
    UnknownIe(u8),
    #[error("unknown extended protocol discriminator {0:#04x}")]
    UnknownEpd(u8),
    #[error("NAS MAC does not verify")]
    MacMismatch,
    #[error("NAS security algorithm not implemented")]
    UnsupportedAlgorithm,
}

/// Any NAS message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NasMessage {
    Gmm(gmm::GmmMessage),
    Gsm(gsm::GsmMessage),
    Protected(security::Protected),
}

/// Decode a NAS message.
pub fn decode(octets: &[u8]) -> Result<NasMessage, Error> {
    match octets {
        [EPD_5GMM, sht, ..] if sht & 0x0f == 0 => gmm::GmmMessage::decode(octets).map(NasMessage::Gmm),
        [EPD_5GMM, ..] => security::Protected::decode(octets).map(NasMessage::Protected),
        [EPD_5GSM, ..] => gsm::GsmMessage::decode(octets).map(NasMessage::Gsm),
        [epd, ..] => Err(Error::UnknownEpd(*epd)),
        [] => Err(Error::Truncated { at: 0, needed: 1 }),
    }
}

impl NasMessage {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        match self {
            NasMessage::Gmm(m) => m.encode(),
            NasMessage::Gsm(m) => m.encode(),
            NasMessage::Protected(p) => Ok(p.encode()),
        }
    }
}
