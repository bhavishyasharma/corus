//! 5G security functions.
//!
//! - [`milenage`]: the authentication and key generation functions f1–f5*
//!   (TS 35.205, TS 35.206).
//! - [`kdf`]: the generic key derivation function (TS 33.220 Annex B.2) and
//!   the 5G key hierarchy derivations (TS 33.501 Annex A).
//! - [`aka`]: 5G-AKA in the home network: authentication vectors and
//!   resynchronisation (TS 33.501 §6.1.3.2, TS 33.102 §6.3).
//!
//! NAS ciphering and integrity and SUCI de-concealment are still to come.

pub mod aka;
pub mod kdf;
pub mod milenage;
