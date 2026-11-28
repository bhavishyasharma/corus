# ADR 0001: NGAP codec

- Status: accepted
- Date: 2026-11-27

## Context

The AMF needs an NGAP (TS 38.413) codec: ASN.1 with aligned PER, and about
1,400 information elements in Release 19. The IE values are open types, so a
generator that leaves them untyped forces hand-written decoding for every IE.

We tried three options against TS 38.413 V19.4.0. The ASN.1 was extracted from
the spec's Word file (between the `-- ASN1START` and `-- ASN1STOP` markers,
14,727 lines).

| Option | Result |
|--------|--------|
| `hampi` (`asn1-compiler` 0.7.2, runtime `asn1-codecs`) | Generated 27k lines that compile once `log` is a dependency. IE values are typed enums keyed by IE ID, including Release 19 IEs such as `AIoT_Support`. |
| `rasn-compiler` 0.16 (runtime `rasn` 0.30) | Generated code needs a missing import fixed by hand, and leaves all 1,400 IE values as `Any`. |
| `oxirush-ngap` 0.8 (prebuilt crate, V19.4.0) | Ready to use, with macros to build and read IEs by name. One maintainer, first released in 2025. |

We round-tripped 177 NGAP PDUs captured from Open5GS, free5GC and PacketRusher
(the `captured.tsv` fixtures of `oxirush-ngap`, Apache-2.0) through both
`hampi` and `oxirush-ngap`. Each one decoded and re-encoded to identical
octets in both.

## Decision

Generate `corus-ngap` with `hampi` from the vendored TS 38.413 ASN.1, through
`cargo xtask codegen`, and check in the output.

- We control the spec version and can regenerate when 3GPP publishes a new
  one, without waiting on another project.
- IE values are typed.
- `corus-ngap` adds its own helpers (building PDUs, reading IEs) on top of the
  generated types.

We also vendor the captured PDU corpus as a test fixture, with attribution, and
run the same round-trip test in CI.

## Consequences

- `hampi`'s last release was in August 2025. If it stops being maintained, we
  may need to fork it or move to `oxirush-ngap`, which already passes the same
  corpus.
- The generated module is large (about 23k lines after rustfmt). Keep it in
  its own crate so it only recompiles when the spec changes.
- hampi's output is deterministic (identical across runs), so CI checks it is
  up to date like the SBI models.
