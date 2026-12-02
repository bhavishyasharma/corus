# Vendored 3GPP specs

The inputs to `cargo xtask codegen`. Do not edit these files by hand. Known
errors in them are fixed during code generation, and each fix is listed in
`xtask/src/codegen/errata.rs`.

| Directory | Source | Version |
|-----------|--------|---------|
| `5g-apis/` | OpenAPI YAML from the 3GPP Forge repository [`5G_APIs`](https://forge.3gpp.org/rep/all/5G_APIs), branch `REL-19` | commit `e4979d6e1d0d181b5a97cc4732855128a1772e64` (2026-10-03) |
| `ngap/NGAP-38413-j40.asn` | ASN.1 extracted from TS 38.413 V19.4.0 (`38413-j40.zip`), between the `-- ASN1START` and `-- ASN1STOP` markers | V19.4.0 |
| `pfcp/ts29244-j60-*.tsv` | The message type and IE type tables of TS 29.244 (`29244-j60.zip`), extracted by `pfcp/extract_types.py` | V19.6.0 |
| `nas/ts24501-j80-ies.tsv` | The message content tables of TS 24.501 clause 8 (`24501-j80.zip`), extracted by `nas/extract_ie_tables.py` | V19.8.0 |
| `etsi/sol001/` | The TOSCA type definitions of ETSI GS NFV-SOL 001 from the ETSI Forge repository [`nfv/SOL001`](https://forge.etsi.org/rep/nfv/SOL001), tag `v5.4.1`, under ETSI's BSD 3-Clause licence (`LICENSE`) | V5.4.1 |

`etsi/sol001/` is not an input to `cargo xtask codegen`: `cargo xtask
package` bundles it into VNF packages, and `cargo xtask check-package`
checks VNFDs against it.

`5g-apis/` holds every YAML file in the upstream repository, including the
SA5 management models (TS 28.xxx), not only the SBI APIs.

`nas/` is not an input to `cargo xtask codegen`: extracting the tables needs
the specification as HTML, which `textutil` (macOS) makes from the Word file.
`nas/gen_ie_tables.py` turns the TSV into `crates/nas/src/ie_tables.rs`:

```sh
textutil -convert html -output 24501.html 24501-j80.docx
python3 specs/nas/extract_ie_tables.py 24501.html > specs/nas/ts24501-j80-ies.tsv
python3 specs/nas/gen_ie_tables.py specs/nas/ts24501-j80-ies.tsv > crates/nas/src/ie_tables.rs
```

`pfcp/` works the same way: `pfcp/gen_types.py` turns its TSVs into
`crates/pfcp/src/types.rs`.

Test data taken from other specifications lives next to the tests that use
it: `crates/crypto/tests/data/` holds the MILENAGE test sets of TS 35.208
V19.0.0 and the 128-EEA2/128-EIA2 test sets of TS 33.401 V19.2.0.

## Updating

1. Replace the files with the new upstream versions.
2. Update the table above.
3. Run `cargo xtask codegen` and review the diff of the generated code.
