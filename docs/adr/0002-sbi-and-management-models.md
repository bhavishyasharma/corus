# ADR 0002: SBI and management data models

- Status: accepted
- Date: 2026-11-27

## Context

corus needs Rust types for the 3GPP OpenAPI schemas. That covers the SBI APIs
(TS 29.5xx) and, because NFs are managed through the provisioning MnS, the SA5
management models (TS 28.xxx). Release 19 has 472 OpenAPI files. The NRF and
its management models alone reach 116 of them and about 4,400 schemas.

3GPP schemas use OpenAPI 3.0 features that generic generators handle poorly:
`anyOf` for extensible enums, `nullable`, `oneOf`/`anyOf` branches that only
list required properties, and the same schema name in several specs.

## Decision

Generate `corus-sbi-models` with `typify` (0.10), driven by
`cargo xtask codegen`, and check the output in.

The xtask:

1. Loads the root files listed in `specs/codegen.toml` and every file they
   reference.
2. Names every schema before typify runs. A name used by one distinct schema
   keeps it. When specs define the same name differently, the TS 29.571
   version (then TS 28.623 ComDefs) keeps the plain name and every other
   version gets its API name as a prefix, so `NFProfile` becomes
   `NnrfNfManagementNfProfile` and `NnrfNfDiscoveryNfProfile`.
3. Converts OpenAPI 3.0 to JSON Schema and applies the fixes in
   `xtask/src/codegen/errata.rs`. Each fix is counted on every run.
4. Runs typify once over all schemas, and splits the result into one module
   per spec file, all re-exported from the crate root.

### How the generated types behave

- **Extensible enums** (`anyOf: [enum, string]`) become
  `enum NfType { Known(NfTypeKnown), Other(String) }`. Values added in later
  releases parse as `Other` instead of failing.
- **Defaults are not applied.** A field with a spec default is an `Option`,
  so "absent" and "set to the default" stay distinct on the wire. Code applies
  the default.
- **Nullable fields** (`nullable: true`, or an `anyOf` with `NullValue`) are
  `Option`. A top-level `nullable` is ignored, because the fields that use the
  type are already optional.
- **Validation-only branches** (`oneOf`/`anyOf`/`not` that only list
  `required`) are dropped. The SBI layer has to check those rules itself.
- Other `anyOf` unions are generated as untagged enums, which try each branch
  in order. About 90 of these have `Variant0`-style names for now.

## Alternatives considered

- **progenitor:** generates HTTP clients, not servers, and needs the same
  schema bundling. It could still generate SBI clients later on top of these
  models.
- **Hand-written models:** too many types, and they drift from the specs.
- **Pruning to the types the SBI APIs reach:** rejected. The management
  models are in scope.

## Consequences

- Generation takes about 1 second. A cold debug build of the crate takes about
  70 seconds. As more NFs are added to `specs/codegen.toml`, this crate may
  need splitting (for example SBI and management) or Cargo features per spec.
- Long prefixed names where specs clash. `pub use` aliases can shorten the
  common ones in `corus-sbi`.
- Every new release of the specs needs a review of the errata report and the
  generated diff.
