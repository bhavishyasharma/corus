//! 5G security functions.
//!
//! - [`milenage`]: the authentication and key generation functions f1–f5*
//!   (TS 35.205, TS 35.206).
//! - [`tuak`]: the same functions built on Keccak (TS 35.231).
//! - [`kdf`]: the generic key derivation function (TS 33.220 Annex B.2) and
//!   the 5G key hierarchy derivations (TS 33.501 Annex A), K_SEAF to K_AMF,
//!   the NAS keys and K_gNB.
//! - [`aka`]: 5G-AKA in the home network: authentication vectors and
//!   resynchronisation (TS 33.501 §6.1.3.2, TS 33.102 §6.3); the
//!   transformed vectors of EAP-AKA'.
//! - [`eap_aka_prime`]: EAP-AKA' (RFC 9048) as 5G uses it (TS 33.501
//!   §6.1.3.1).
//!
//! - [`akma`]: the AKMA key derivations (TS 33.535 Annex A).
//! - [`nas`]: NAS ciphering and integrity (NEA0/NIA0, 128-NEA2/128-NIA2).
//! - [`suci`]: SUCI concealment and de-concealment with the ECIES profiles
//!   (TS 33.501 Annex C).
//! - [`protection`]: subscribers' long-term keys at rest.
//!
//! SNOW 3G and ZUC based algorithms are still to come.

pub mod aka;
pub mod akma;
pub mod eap_aka_prime;
pub mod kdf;
pub mod milenage;
pub mod nas;
pub mod protection;
pub mod suci;
pub mod tuak;
