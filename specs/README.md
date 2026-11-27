# Vendored 3GPP specs

The inputs to `cargo xtask codegen`. Do not edit these files by hand. Known
errors in them are fixed during code generation, and each fix is listed in
`xtask/src/codegen/errata.rs`.

| Directory | Source | Version |
|-----------|--------|---------|
| `5g-apis/` | OpenAPI YAML from the 3GPP Forge repository [`5G_APIs`](https://forge.3gpp.org/rep/all/5G_APIs), branch `REL-19` | commit `e4979d6e1d0d181b5a97cc4732855128a1772e64` (2026-10-03) |
| `ngap/NGAP-38413-j40.asn` | ASN.1 extracted from TS 38.413 V19.4.0 (`38413-j40.zip`), between the `-- ASN1START` and `-- ASN1STOP` markers | V19.4.0 |

`5g-apis/` holds every YAML file in the upstream repository, including the
SA5 management models (TS 28.xxx), not only the SBI APIs.

## Updating

1. Replace the files with the new upstream versions.
2. Update the table above.
3. Run `cargo xtask codegen` and review the diff of the generated code.
