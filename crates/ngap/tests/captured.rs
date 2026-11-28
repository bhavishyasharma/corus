//! Every NGAP PDU of `data/captured.tsv` (sent by Open5GS, free5GC and
//! PacketRusher, captured on the wire; see `data/README.md`) decodes, has the
//! procedure code and PDU type recorded for it, and encodes back to the
//! octets its sender sent.

use corus_ngap::NGAP_PDU;

const CAPTURED: &str = include_str!("data/captured.tsv");

struct Row<'a> {
    name: &'a str,
    octets: Vec<u8>,
    procedure_code: u8,
    alternative: u8,
    source: &'a str,
}

fn rows() -> Vec<Row<'static>> {
    CAPTURED
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            Row {
                name: f[0],
                octets: hex::decode(f[1]).unwrap(),
                procedure_code: f[2].parse().unwrap(),
                alternative: f[3].parse().unwrap(),
                source: f[4],
            }
        })
        .collect()
}

#[test]
fn captured_pdus_round_trip() {
    let rows = rows();
    assert!(rows.len() > 150, "the corpus has {} PDUs", rows.len());
    let mut failures = Vec::new();
    for row in &rows {
        let pdu = match corus_ngap::decode(&row.octets) {
            Ok(pdu) => pdu,
            Err(e) => {
                failures.push(format!("{} ({}): {e}", row.name, row.source));
                continue;
            }
        };
        let (alternative, procedure_code) = match &pdu {
            NGAP_PDU::InitiatingMessage(m) => (0, m.procedure_code.0),
            NGAP_PDU::SuccessfulOutcome(m) => (1, m.procedure_code.0),
            NGAP_PDU::UnsuccessfulOutcome(m) => (2, m.procedure_code.0),
        };
        if (alternative, procedure_code) != (row.alternative, row.procedure_code) {
            failures.push(format!(
                "{}: decoded as alternative {alternative}, procedure {procedure_code}",
                row.name
            ));
        }
        match corus_ngap::encode(&pdu) {
            Ok(octets) if octets == row.octets => {}
            Ok(octets) => failures.push(format!(
                "{} ({}): re-encodes as {} instead of {}",
                row.name,
                row.source,
                hex::encode(octets),
                hex::encode(&row.octets)
            )),
            Err(e) => failures.push(format!("{} ({}): {e}", row.name, row.source)),
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} PDUs failed:\n{}",
        failures.len(),
        rows.len(),
        failures.join("\n")
    );
    eprintln!("{} captured PDUs round-trip", rows.len());
}
