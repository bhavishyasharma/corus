//! The torture test messages of RFC 4475 (tests/data/rfc4475), each with
//! the outcome the RFC gives for it. All arrive as UDP datagrams.

use corus_sip::{Error, Message};

#[derive(Debug, PartialEq)]
enum Outcome {
    /// Parses and passes `check`.
    Valid,
    /// Rejected by the parser (the message cannot be framed or its start
    /// line is invalid).
    ParseError,
    /// Parses, but `check` rejects it (an element answers 400).
    CheckError,
}
use Outcome::*;

/// RFC 4475 §3. Messages that the RFC treats at the transaction or
/// application layer (§3.2, §3.3) are syntactically valid here, except
/// those whose mandatory headers are missing or repeated.
const CASES: &[(&str, Outcome)] = &[
    // 3.1.1: valid messages.
    ("wsinv", Valid),
    ("intmeth", Valid),
    ("esc01", Valid),
    ("escnull", Valid),
    ("esc02", Valid),
    ("lwsdisp", Valid),
    ("longreq", Valid),
    ("dblreq", Valid),
    ("semiuri", Valid),
    ("transports", Valid),
    ("mpart01", Valid),
    ("unreason", Valid),
    ("noreason", Valid),
    // 3.1.2: invalid messages.
    ("badinv01", CheckError),
    ("clerr", ParseError),
    ("ncl", ParseError),
    ("scalar02", CheckError),
    ("scalarlg", CheckError),
    ("quotbal", CheckError),
    ("ltgtruri", ParseError),
    ("lwsruri", ParseError),
    ("lwsstart", ParseError),
    ("trws", ParseError),
    ("escruri", CheckError),
    // The Date header is not interpreted by this layer.
    ("baddate", Valid),
    ("regbadct", CheckError),
    ("badaspec", CheckError),
    ("baddn", CheckError),
    ("badvers", ParseError),
    ("mismatch01", CheckError),
    ("mismatch02", CheckError),
    ("bigcode", ParseError),
    // 3.2: transaction layer.
    ("badbranch", Valid),
    // 3.3: application layer.
    ("insuf", CheckError),
    ("unkscm", Valid),
    ("novelsc", Valid),
    ("unksm2", Valid),
    ("bext01", Valid),
    ("invut", Valid),
    ("regaut01", Valid),
    ("multi01", CheckError),
    ("mcl01", ParseError),
    ("bcast", Valid),
    ("zeromf", Valid),
    ("cparam01", Valid),
    ("cparam02", Valid),
    ("regescrt", Valid),
    ("sdp01", Valid),
    // 3.4: backward compatibility (RFC 2543 syntax).
    ("inv2543", Valid),
];

fn load(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/rfc4475/{name}.dat", env!("CARGO_MANIFEST_DIR"));
    let mut data = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    // The archive's baddn.dat stops after its last header line, without the
    // empty line that ends the header section (the RFC's text of §3.1.2.15
    // shows one). The case is about the display names, so restore it.
    if name == "baddn" {
        data.extend_from_slice(b"\r\n");
    }
    data
}

fn outcome(data: &[u8]) -> (Outcome, Option<Error>) {
    match Message::parse_datagram(data) {
        Err(e) => (ParseError, Some(e)),
        Ok(m) => match m.check() {
            Err(e) => (CheckError, Some(e)),
            Ok(()) => (Valid, None),
        },
    }
}

#[test]
fn every_message_has_its_outcome() {
    let mut failures = Vec::new();
    for (name, expected) in CASES {
        let (got, err) = outcome(&load(name));
        if got != *expected {
            failures.push(format!("{name}: expected {expected:?}, got {got:?} ({err:?})"));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn every_vendored_message_is_listed() {
    let dir = format!("{}/tests/data/rfc4475", env!("CARGO_MANIFEST_DIR"));
    let mut files: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| {
            let name = e.unwrap().file_name().into_string().unwrap();
            name.strip_suffix(".dat").map(str::to_owned)
        })
        .collect();
    files.sort();
    let mut listed: Vec<String> = CASES.iter().map(|(n, _)| n.to_string()).collect();
    listed.sort();
    assert_eq!(files, listed);
}

#[test]
fn valid_messages_reserialise_and_reparse() {
    for (name, expected) in CASES {
        if *expected != Valid {
            continue;
        }
        let first = Message::parse_datagram(&load(name)).unwrap();
        let again = Message::parse_datagram(&first.to_bytes()).unwrap();
        assert_eq!(first, again, "{name}");
    }
}

#[test]
fn tortuous_invite_reads_right() {
    let Message::Request(r) = Message::parse_datagram(&load("wsinv")).unwrap() else {
        panic!("not a request");
    };
    assert_eq!(r.to().unwrap().tag(), Some("1918181833n"));
    let from = r.from().unwrap();
    assert_eq!(from.display.as_deref(), Some(r#"J Rosenberg \""#));
    assert_eq!(from.tag(), Some("98asjd8"));
    assert_eq!(r.max_forwards().unwrap(), Some(68));
    assert_eq!(r.cseq().unwrap().seq, 9);
    let vias = r.vias().unwrap();
    assert_eq!(vias.len(), 3);
    assert_eq!(vias[1].branch(), Some("z9hG4bK9ikj8"));
    assert_eq!(vias[2].branch(), Some("z9hG4bK30239"));
    assert_eq!(r.headers.get("s"), Some(""));
    assert_eq!(
        r.headers.get("NewFangledHeader"),
        Some("newfangled value continued newfangled value")
    );
    assert_eq!(r.body.len(), 150);
}

#[test]
fn trailing_datagram_octets_are_dropped() {
    let Message::Request(r) = Message::parse_datagram(&load("dblreq")).unwrap() else {
        panic!("not a request");
    };
    assert!(r.body.is_empty());
}
