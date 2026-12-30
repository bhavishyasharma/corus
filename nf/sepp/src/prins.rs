//! PRINS's N32-f contexts (TS 33.501 §13.2.2.4, §13.2.4.4.1; ADR 0026):
//! the keys two SEPPs share, and what keeps a nonce from being used, or a
//! message from being taken, twice.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use corus_sbi::server::Exported;
use ring::aead::{self, Aad, LessSafeKey, Nonce, Tag, UnboundKey};
use ring::hkdf;

/// The TLS exporter's label for N32-f's master key.
pub const EXPORTER: &[u8] = b"EXPORTER_3GPP_N32_MASTER";

/// How the RIs sign: "they shall only use ES256" (TS 33.501 §13.2.4.9).
pub const SIGNATURE: &str = "ES256";

/// A direction's messages, after which new keys are agreed on: half of
/// what its counter can count.
const RENEW_AT: u64 = 1 << 31;

/// How long a replaced context still takes messages, which were on their
/// way.
const GRACE: Duration = Duration::from_secs(30);

/// How far behind the latest message one may come, in messages.
const WINDOW: u64 = 1 << 16;

/// A JWE cipher suite (RFC 7518 §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    A256Gcm,
    A128Gcm,
}

impl Suite {
    /// Those of this SEPP, the preferred first.
    pub const ALL: [Suite; 2] = [Suite::A256Gcm, Suite::A128Gcm];

    pub fn name(self) -> &'static str {
        match self {
            Suite::A256Gcm => "A256GCM",
            Suite::A128Gcm => "A128GCM",
        }
    }

    /// The first of this SEPP's that is among `offered`.
    pub fn select(offered: &[String]) -> Option<Suite> {
        Suite::ALL.into_iter().find(|s| offered.iter().any(|o| o == s.name()))
    }

    fn algorithm(self) -> &'static aead::Algorithm {
        match self {
            Suite::A256Gcm => &aead::AES_256_GCM,
            Suite::A128Gcm => &aead::AES_128_GCM,
        }
    }
}

/// A SEPP's side in the handshake: which started the exchange of the
/// parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Request,
    Response,
}

/// N32-KDF: HKDF-Expand with SHA-256 of "N32" || `context` || `label`.
fn kdf(master: &Exported, context: &str, label: &str, len: usize) -> Vec<u8> {
    struct Len(usize);
    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }
    let info = [b"N32", context.as_bytes(), label.as_bytes()];
    let mut out = vec![0; len];
    hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &master.0)
        .expand(&info, Len(len))
        .and_then(|okm| okm.fill(&mut out))
        .expect("a key's length is one HKDF gives");
    out
}

/// The key and IV salt of one kind of message one way.
#[derive(Debug)]
struct Key {
    key: LessSafeKey,
    salt: [u8; 8],
}

impl Key {
    /// `session`: "parallel", where the initiator is the HTTP client, or
    /// "reverse". `receiver`: the receiving SEPP's context ID.
    fn derive(master: &Exported, suite: Suite, receiver: &str, session: &str, kind: Kind) -> Self {
        let kind = match kind {
            Kind::Request => "request",
            Kind::Response => "response",
        };
        let algorithm = suite.algorithm();
        let key = kdf(master, receiver, &format!("{session}_{kind}_key"), algorithm.key_len());
        let salt = kdf(master, receiver, &format!("{session}_{kind}_iv_salt"), 8);
        Key {
            key: LessSafeKey::new(UnboundKey::new(algorithm, &key).expect("the algorithm's key length")),
            salt: salt.try_into().expect("8 octets"),
        }
    }

    fn iv(&self, counter: u32) -> [u8; 12] {
        let mut iv = [0; 12];
        iv[..8].copy_from_slice(&self.salt);
        iv[8..].copy_from_slice(&counter.to_be_bytes());
        iv
    }
}

/// The messages one way that have come: each once.
struct Window {
    /// The latest one's counter and one.
    next: u64,
    /// For each of the last [`WINDOW`], whether it has come.
    come: Vec<u64>,
}

impl std::fmt::Debug for Window {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Window")
            .field("next", &self.next)
            .finish_non_exhaustive()
    }
}

impl Window {
    fn new() -> Self {
        Window {
            next: 0,
            come: vec![0; (WINDOW / 64) as usize],
        }
    }

    /// Take the message with `counter`, unless it has come or is too old to
    /// tell.
    fn take(&mut self, counter: u32) -> bool {
        let counter = u64::from(counter);
        let bit = |c: u64| ((c % WINDOW / 64) as usize, 1 << (c % 64));
        if counter + WINDOW < self.next {
            return false;
        }
        if counter >= self.next {
            if counter - self.next >= WINDOW {
                self.come.fill(0);
            } else {
                for c in self.next..counter {
                    let (word, mask) = bit(c);
                    self.come[word] &= !mask;
                }
                let (word, mask) = bit(counter);
                self.come[word] &= !mask;
            }
            self.next = counter + 1;
        }
        let (word, mask) = bit(counter);
        let new = self.come[word] & mask == 0;
        self.come[word] |= mask;
        new
    }
}

#[derive(Debug)]
struct Sending {
    key: Key,
    next: AtomicU64,
}

#[derive(Debug)]
struct Receiving {
    key: Key,
    window: Mutex<Window>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// A message's protected part: the parts of a JWE that encryption makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    pub iv: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 16],
}

/// Why a message is not opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotOpened {
    /// It is not what the peer sent.
    Forged,
    /// It has come before, or is too old to tell.
    Replayed,
}

/// The counter's messages are used up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsedUp;

/// An N32-f context: the keys for both ways.
#[derive(Debug)]
pub struct N32fContext {
    /// The ID in the messages to this SEPP, and in those to the peer.
    pub our_id: String,
    pub their_id: String,
    pub suite: Suite,
    requests_out: Sending,
    responses_out: Sending,
    requests_in: Receiving,
    responses_in: Receiving,
}

impl N32fContext {
    /// Both SEPPs derive the same keys. The specification does not say
    /// which of the two IDs a key is bound to: here to the one that its
    /// messages have, the receiving SEPP's, in the characters it was
    /// exchanged in.
    pub fn new(role: Role, suite: Suite, master: &Exported, our_id: String, their_id: String) -> Self {
        let (ours, theirs) = match role {
            Role::Initiator => ("parallel", "reverse"),
            Role::Responder => ("reverse", "parallel"),
        };
        let out = |session, kind| Sending {
            key: Key::derive(master, suite, &their_id, session, kind),
            next: AtomicU64::new(0),
        };
        let into = |session, kind| Receiving {
            key: Key::derive(master, suite, &our_id, session, kind),
            window: Mutex::new(Window::new()),
        };
        N32fContext {
            requests_out: out(ours, Kind::Request),
            responses_out: out(theirs, Kind::Response),
            requests_in: into(theirs, Kind::Request),
            responses_in: into(ours, Kind::Response),
            suite,
            our_id,
            their_id,
        }
    }

    /// Encrypt `plaintext` for the peer, and authenticate it with `aad`.
    pub fn seal(&self, kind: Kind, aad: &[u8], plaintext: &[u8]) -> Result<Sealed, UsedUp> {
        let Sending { key, next } = match kind {
            Kind::Request => &self.requests_out,
            Kind::Response => &self.responses_out,
        };
        // 64 bits do not wrap: past 32 it stays used up.
        let counter = u32::try_from(next.fetch_add(1, Ordering::Relaxed)).map_err(|_| UsedUp)?;
        let iv = key.iv(counter);
        let mut ciphertext = plaintext.to_vec();
        let tag = key
            .key
            .seal_in_place_separate_tag(Nonce::assume_unique_for_key(iv), Aad::from(aad), &mut ciphertext)
            .map_err(|_| UsedUp)?;
        Ok(Sealed {
            iv,
            ciphertext,
            tag: tag.as_ref().try_into().expect("a tag of 128 bits"),
        })
    }

    /// Decrypt what the peer sealed, once.
    pub fn open(&self, kind: Kind, aad: &[u8], sealed: Sealed) -> Result<Vec<u8>, NotOpened> {
        let Receiving { key, window } = match kind {
            Kind::Request => &self.requests_in,
            Kind::Response => &self.responses_in,
        };
        let counter = u32::from_be_bytes(sealed.iv[8..].try_into().expect("4 octets"));
        if sealed.iv != key.iv(counter) {
            return Err(NotOpened::Forged);
        }
        let mut text = sealed.ciphertext;
        key.key
            .open_in_place_separate_tag(
                Nonce::assume_unique_for_key(sealed.iv),
                Aad::from(aad),
                Tag::from(sealed.tag),
                &mut text,
                0..,
            )
            .map_err(|_| NotOpened::Forged)?;
        // Only what the peer did send moves the window.
        if lock(window).take(counter) {
            Ok(text)
        } else {
            Err(NotOpened::Replayed)
        }
    }

    /// Whether it is time for a new one.
    pub fn worn(&self) -> bool {
        [&self.requests_out, &self.responses_out]
            .iter()
            .any(|s| s.next.load(Ordering::Relaxed) >= RENEW_AT)
            || [&self.requests_in, &self.responses_in]
                .iter()
                .any(|r| lock(&r.window).next >= RENEW_AT)
    }
}

/// The N32-f contexts with a peer: the one in use, and for a while the one
/// before it.
#[derive(Debug, Default)]
pub struct Contexts(Mutex<Both>);

#[derive(Debug, Default)]
struct Both {
    current: Option<Arc<N32fContext>>,
    previous: Option<(Arc<N32fContext>, Instant)>,
}

impl Contexts {
    /// The one to send requests with.
    pub fn current(&self) -> Option<Arc<N32fContext>> {
        lock(&self.0).current.clone()
    }

    /// The one that a message to this SEPP names.
    pub fn named(&self, our_id: &str) -> Option<Arc<N32fContext>> {
        let both = lock(&self.0);
        let previous = both
            .previous
            .iter()
            .filter(|(_, at)| at.elapsed() < GRACE)
            .map(|p| &p.0);
        let mut all = both.current.iter().chain(previous);
        all.find(|c| c.our_id.eq_ignore_ascii_case(our_id)).cloned()
    }

    /// Use `new` from now on.
    pub fn renew(&self, new: N32fContext) {
        let mut both = lock(&self.0);
        both.previous = both.current.take().map(|c| (c, Instant::now()));
        both.current = Some(Arc::new(new));
    }

    /// Drop the previous one, if it is `context`.
    pub(crate) fn drop_previous(&self, context: &Arc<N32fContext>) -> bool {
        let mut both = lock(&self.0);
        both.previous.take_if(|(c, _)| Arc::ptr_eq(c, context)).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0600AD1855BD6007";
    const B: &str = "1B2C3D4E5F607182";

    fn master() -> Exported {
        Exported(std::array::from_fn(|i| i as u8))
    }

    fn pair(suite: Suite) -> (N32fContext, N32fContext) {
        let new = |role, ours: &str, theirs: &str| N32fContext::new(role, suite, &master(), ours.into(), theirs.into());
        (new(Role::Initiator, A, B), new(Role::Responder, B, A))
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Values computed with Python's `hmac`, from RFC 5869 §2.3 and TS
    /// 33.501 §13.2.4.4.1.
    #[test]
    fn keys_are_derived_by_hkdf_expand() {
        let of = |context, label, len| hex(&kdf(&master(), context, label, len));
        let key = "663b9e8d60d9be7455d3a1a91d6d570cc518d1c0e65be66b41635f96950bd2f7";
        assert_eq!(of(B, "parallel_request_key", 32), key);
        assert_eq!(of(B, "parallel_request_key", 16), key[..32]);
        assert_eq!(of(A, "parallel_response_iv_salt", 8), "fdb211de8ad68f1b");
        assert_eq!(of(A, "reverse_request_iv_salt", 8), "ec50cace20ac952c");
        assert_eq!(
            of(B, "reverse_response_key", 32),
            "2af67792628e1102d68278d212f6cf5aa5b97aba5c1b2a86842d74664571061e"
        );
    }

    #[test]
    fn both_sides_have_the_same_keys() {
        for suite in Suite::ALL {
            let (a, b) = pair(suite);
            let mut ivs = std::collections::HashSet::new();
            for (from, to) in [(&a, &b), (&b, &a)] {
                for kind in [Kind::Request, Kind::Response] {
                    for _ in 0..2 {
                        let sealed = from.seal(kind, b"clear", b"secret").unwrap();
                        assert!(ivs.insert(sealed.iv));
                        let other = if kind == Kind::Request {
                            Kind::Response
                        } else {
                            Kind::Request
                        };
                        assert_eq!(to.open(other, b"clear", sealed.clone()), Err(NotOpened::Forged));
                        assert_eq!(from.open(kind, b"clear", sealed.clone()), Err(NotOpened::Forged));
                        assert_eq!(to.open(kind, b"changed", sealed.clone()), Err(NotOpened::Forged));
                        assert_eq!(to.open(kind, b"clear", sealed.clone()).unwrap(), b"secret");
                        assert_eq!(to.open(kind, b"clear", sealed), Err(NotOpened::Replayed));
                    }
                }
            }
        }
    }

    #[test]
    fn the_nonce_is_the_salt_and_the_counter() {
        let (a, _) = pair(Suite::A256Gcm);
        let salt = kdf(&master(), B, "parallel_request_iv_salt", 8);
        for n in 0..3u32 {
            let iv = a.seal(Kind::Request, b"", b"").unwrap().iv;
            assert_eq!((&iv[..8], &iv[8..]), (&salt[..], &n.to_be_bytes()[..]));
        }
    }

    #[test]
    fn a_counter_never_starts_again() {
        let (a, b) = pair(Suite::A128Gcm);
        assert!(!a.worn());
        a.requests_out.next.store(RENEW_AT, Ordering::Relaxed);
        assert!(a.worn() && !b.worn());
        // The peer sees it too.
        let sealed = a.seal(Kind::Request, b"", b"").unwrap();
        b.open(Kind::Request, b"", sealed).unwrap();
        assert!(b.worn());
        a.requests_out.next.store(u32::MAX.into(), Ordering::Relaxed);
        assert_eq!(a.seal(Kind::Request, b"", b"").unwrap().iv[8..], [0xff; 4]);
        for _ in 0..2 {
            assert_eq!(a.seal(Kind::Request, b"", b""), Err(UsedUp));
        }
        assert!(a.seal(Kind::Response, b"", b"").is_ok());
    }

    #[test]
    fn each_message_is_taken_once_in_any_order() {
        let mut window = Window::new();
        let far = WINDOW as u32;
        for (counter, new) in [
            (5, true),
            (3, true),
            (5, false),
            (3, false),
            (0, true),
            // The window moves on: 5 is its oldest, then it is gone.
            (far + 5, true),
            (5, false),
            (6, true),
            (far + 6, true),
            (5, false),
            (4, false),
            (6, false),
            (7, true),
            // Far beyond it.
            (10 * far, true),
            (10 * far - 1, true),
            (9 * far + 1, true),
            (9 * far - 1, false),
            (10 * far, false),
            (u32::MAX, true),
            (u32::MAX, false),
            (u32::MAX - 1, true),
        ] {
            assert_eq!(window.take(counter), new, "{counter}");
        }
    }

    #[test]
    fn the_previous_context_stays_a_while() {
        let contexts = Contexts::default();
        assert!(contexts.current().is_none());
        contexts.renew(pair(Suite::A256Gcm).0);
        contexts.renew(pair(Suite::A256Gcm).1);
        assert_eq!(contexts.current().unwrap().our_id, B);
        let previous = contexts.named(&A.to_lowercase()).unwrap();
        assert!(contexts.named("0000000000000000").is_none());
        assert!(contexts.drop_previous(&previous) && !contexts.drop_previous(&previous));
        assert!(contexts.named(A).is_none() && contexts.named(B).is_some());
    }
}
