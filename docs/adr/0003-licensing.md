# ADR 0003: AGPL-3.0 with commercial licences

- Status: accepted
- Date: 2026-11-28

## Context

corus is licensed AGPL-3.0-only. The organisations most likely to use a 5G
core commercially (operators, equipment vendors, private-5G integrators)
often do not allow AGPL software. corus should stay open source, and it should
also be possible to charge commercial users.

Permissive licences (Apache-2.0, MIT) would let companies use corus for free.
Source-available licences (SSPL, BSL, FSL) are not open source; that puts off
contributors and Linux distributions, as MongoDB's move to SSPL showed.

## Decision

Offer corus under AGPL-3.0-only and under commercial licences sold by the
maintainer (COMMERCIAL.md).

Two rules make the commercial licence possible:

1. **Every contributor accepts the CLA (CLA.md).** It grants the maintainer
   the right to license contributions under any terms, including proprietary
   ones, and commits to keeping released contributions available as open
   source. The CLA workflow (`.github/workflows/cla.yml`) collects acceptances.
2. **Every dependency allows proprietary use.** `cargo deny check licenses`
   runs in CI against the allow list in `deny.toml`: permissive licences plus
   MPL-2.0. GPL, LGPL-only and AGPL dependencies are rejected.

## Consequences

- Companies that cannot accept the AGPL have a way to use corus: buy a licence.
- Fewer corporate contributors than under Apache-2.0, and every contributor
  must accept the CLA.
- The AGPL does not cover running an unmodified corus as a hosted service.
  Because the maintainer holds the rights to every contribution, the licence
  can be changed later if that becomes a problem.
- The protocol codec crates (`corus-ngap`, `corus-nas`, `corus-pfcp`,
  `corus-gtpu`, `corus-sbi-models`) could move to Apache-2.0 later to
  encourage reuse, while the network functions stay AGPL.
