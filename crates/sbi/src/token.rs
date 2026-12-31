//! OAuth 2.0 access tokens as JWS (RFC 7515, RFC 7519), signed with ES256
//! (ECDSA on P-256 with SHA-256, RFC 7518 §3.4): the issuer signs claims
//! with its private key, and a resource server checks them with the
//! issuer's public key.
//!
//! Keys are hex: the private key its 32-octet scalar, the public key the
//! uncompressed point (65 octets, `04…`).

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use x509_cert::der::Decode;

/// Why a token was not accepted.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    #[error("the token is malformed")]
    Malformed,
    #[error("the token is not ES256")]
    Algorithm,
    #[error("the token's signature does not verify")]
    Signature,
    #[error("the token has expired")]
    Expired,
}

/// Signs tokens.
#[derive(Clone)]
pub struct TokenSigner(SigningKey);

impl std::fmt::Debug for TokenSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TokenSigner(..)")
    }
}

impl TokenSigner {
    /// A signer for a private key in hex.
    pub fn from_hex(private: &str) -> Result<Self, String> {
        let bytes = hex_decode(private).ok_or("the private key is not hex")?;
        SigningKey::from_slice(&bytes)
            .map(TokenSigner)
            .map_err(|_| "the private key is not a P-256 scalar".into())
    }

    /// A new key pair: the signer, and its private key in hex.
    pub fn generate() -> (Self, String) {
        loop {
            let mut scalar = [0u8; 32];
            getrandom::fill(&mut scalar).expect("randomness");
            if let Ok(key) = SigningKey::from_slice(&scalar) {
                return (TokenSigner(key), hex_encode(&scalar));
            }
        }
    }

    /// The public key, in hex: the uncompressed point.
    pub fn public_key(&self) -> String {
        hex_encode(VerifyingKey::from(&self.0).to_encoded_point(false).as_bytes())
    }

    /// A compact JWS of `claims`.
    pub fn sign(&self, claims: &Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(json!({ "alg": "ES256", "typ": "JWT" }).to_string());
        let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
        let input = format!("{header}.{payload}");
        let signature: Signature = self.0.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
    }
}

/// Checks tokens.
#[derive(Debug, Clone)]
pub struct TokenVerifier(VerifyingKey);

impl TokenVerifier {
    /// A verifier for a public key in hex (the uncompressed or compressed
    /// point).
    pub fn from_hex(public: &str) -> Result<Self, String> {
        let bytes = hex_decode(public).ok_or("the public key is not hex")?;
        VerifyingKey::from_sec1_bytes(&bytes)
            .map(TokenVerifier)
            .map_err(|_| "the public key is not a P-256 point".into())
    }

    /// The claims of a token signed with the matching private key and not
    /// expired (`exp`, seconds since the epoch, against `now`).
    pub fn verify(&self, token: &str, now: i64) -> Result<Value, TokenError> {
        let mut parts = token.split('.');
        let (Some(header), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(TokenError::Malformed);
        };
        let decode = |s: &str| URL_SAFE_NO_PAD.decode(s).map_err(|_| TokenError::Malformed);
        let header: Value = serde_json::from_slice(&decode(header)?).map_err(|_| TokenError::Malformed)?;
        if header["alg"] != "ES256" {
            return Err(TokenError::Algorithm);
        }
        let signature = Signature::from_slice(&decode(signature)?).map_err(|_| TokenError::Signature)?;
        let input = &token[..token.rfind('.').unwrap_or(0)];
        self.0
            .verify(input.as_bytes(), &signature)
            .map_err(|_| TokenError::Signature)?;
        let claims: Value = serde_json::from_slice(&decode(payload)?).map_err(|_| TokenError::Malformed)?;
        match claims["exp"].as_i64() {
            Some(exp) if exp > now => Ok(claims),
            Some(_) => Err(TokenError::Expired),
            None => Err(TokenError::Malformed),
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// A P-256 public key that ES256 signatures (RFC 7518 §3.4: r and s) are
/// checked with.
#[derive(Debug, Clone)]
pub struct PublicKey {
    key: VerifyingKey,
    /// When its certificate is valid, if it is from one: since the epoch.
    valid: Option<(Duration, Duration)>,
}

impl PublicKey {
    fn of(info: &x509_cert::spki::SubjectPublicKeyInfoOwned) -> Result<VerifyingKey, String> {
        let key = info.subject_public_key.raw_bytes();
        VerifyingKey::from_sec1_bytes(key).map_err(|_| "the key is not P-256".to_string())
    }

    /// A certificate's (DER).
    pub fn from_certificate(certificate: &[u8]) -> Result<Self, String> {
        let cert = x509_cert::Certificate::from_der(certificate).map_err(|e| e.to_string())?;
        let valid = &cert.tbs_certificate.validity;
        Ok(PublicKey {
            key: PublicKey::of(&cert.tbs_certificate.subject_public_key_info)?,
            valid: Some((valid.not_before.to_unix_duration(), valid.not_after.to_unix_duration())),
        })
    }

    /// The first in a text (RFC 7468): a certificate's, or by itself (§13).
    pub fn from_pem(text: &str) -> Result<Self, String> {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer};
        if let Ok(certificate) = CertificateDer::from_pem_slice(text.as_bytes()) {
            return PublicKey::from_certificate(&certificate);
        }
        let info = SubjectPublicKeyInfoDer::from_pem_slice(text.as_bytes())
            .map_err(|_| "neither a certificate nor a public key".to_string())?;
        let info = x509_cert::spki::SubjectPublicKeyInfoOwned::from_der(&info).map_err(|e| e.to_string())?;
        Ok(PublicKey {
            key: PublicKey::of(&info)?,
            valid: None,
        })
    }

    /// Whether its certificate, if it is from one, is valid `at` this time
    /// since the epoch.
    pub fn is_valid(&self, at: Duration) -> bool {
        self.valid.is_none_or(|(from, to)| (from..=to).contains(&at))
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), String> {
        let signature = Signature::from_slice(signature).map_err(|_| "the signature is malformed".to_string())?;
        self.key
            .verify(message, &signature)
            .map_err(|_| "the signature does not verify".to_string())
    }
}

/// Check an ES256 signature of `message` with the public key of
/// `certificate` (DER), a P-256 key.
pub fn verify_with_certificate(certificate: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String> {
    PublicKey::from_certificate(certificate)?.verify(message, signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let (signer, private) = TokenSigner::generate();
        let again = TokenSigner::from_hex(&private).unwrap();
        assert_eq!(again.public_key(), signer.public_key());
        let verifier = TokenVerifier::from_hex(&signer.public_key()).unwrap();
        let token = signer.sign(&json!({ "iss": "ccf", "scope": "3gpp#aef:api", "exp": 2000 }));
        assert_eq!(verifier.verify(&token, 1000).unwrap()["scope"], "3gpp#aef:api");
        assert_eq!(verifier.verify(&token, 2000), Err(TokenError::Expired));

        // Another key, a changed payload, or something else entirely.
        let (other, _) = TokenSigner::generate();
        let forged = other.sign(&json!({ "exp": 2000 }));
        assert_eq!(verifier.verify(&forged, 1000), Err(TokenError::Signature));
        let mut parts: Vec<&str> = token.split('.').collect();
        let tampered = URL_SAFE_NO_PAD.encode(json!({ "scope": "3gpp#aef:all", "exp": 9999 }).to_string());
        parts[1] = &tampered;
        assert_eq!(verifier.verify(&parts.join("."), 1000), Err(TokenError::Signature));
        assert_eq!(verifier.verify("a.b", 1000), Err(TokenError::Malformed));
        let none = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#),
            URL_SAFE_NO_PAD.encode(r#"{"exp":2000}"#)
        );
        assert_eq!(verifier.verify(&none, 1000), Err(TokenError::Algorithm));
        assert!(TokenVerifier::from_hex("04ff").is_err());
    }

    /// A certificate's key and a key by itself, for what the certificate's
    /// owner signs.
    #[test]
    fn public_keys_from_texts() {
        use crate::tls::Tls;
        let dir = std::env::temp_dir().join(format!("corus-keys-{}", uuid::Uuid::new_v4()));
        let files = crate::tls::test_pki::TestCa::new("x").write(&dir, &["ri.x.example"], None);
        let certificate = std::fs::read_to_string(&files.certificate).unwrap();
        let tls = Tls::load(files).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let signature = tls.sign_es256(b"message").unwrap();

        let from_certificate = PublicKey::from_pem(&certificate).unwrap();
        let der = x509_cert::Certificate::from_der(&tls.certificate_chain()[0]).unwrap();
        let info = x509_cert::der::Encode::to_der(&der.tbs_certificate.subject_public_key_info).unwrap();
        let info = base64::engine::general_purpose::STANDARD.encode(info);
        let text = format!("-----BEGIN PUBLIC KEY-----\n{info}\n-----END PUBLIC KEY-----\n");
        let alone = PublicKey::from_pem(&text).unwrap();
        for key in [&from_certificate, &alone] {
            key.verify(b"message", &signature).unwrap();
            assert!(key.verify(b"another", &signature).is_err() && key.verify(b"message", b"x").is_err());
        }
        assert!(PublicKey::from_pem("x").is_err());

        let (from, to) = from_certificate.valid.unwrap();
        let second = Duration::from_secs(1);
        assert!(from_certificate.is_valid(from) && from_certificate.is_valid(to));
        assert!(!from_certificate.is_valid(from - second) && !from_certificate.is_valid(to + second));
        assert!(alone.is_valid(Duration::ZERO));
    }
}
