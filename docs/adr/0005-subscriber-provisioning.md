# ADR 0005: Subscriber provisioning

- Status: accepted
- Date: 2026-11-28

## Context

Operators need to create and change subscribers, from scripts and from a
web GUI. 3GPP defines the subscription data (TS 29.505) and how NFs read
it, but no operation that provisions it: the provisioned-data resources are
read-only in Nudr_DR, and `authentication-subscription` allows only GET and
PATCH (for the SQN). User Data Convergence (TS 23.335, TS 32.181, TS 32.182)
places a provisioning system that writes the UDR's data store, without
defining a REST interface or a complete data model.

Standing rule: an NF that 3GPP defines exposes only the APIs its
specifications define, with no extra methods, paths or ports.

## Decision

- Subscriber data stays in the TS 29.505 data models. The UDR serves it
  through Nudr_DR exactly as specified, and nothing else.
- Provisioning is done outside the NFs, by writing the subscriber store as a
  UDC provisioning system does. The store, its migrations and provisioning
  helpers are one crate, `corus-subscriber-store`, used by the UDR, the
  `corus-udr subscriber` CLI and the console, so they cannot drift.
- `corus-console` is the operator console, not an NF. It serves a JSON API
  under `/api/v1` for operators and the web GUI, and the GUI's static files.
- The console loads the TS 29.505 models at start from the 3GPP OpenAPI
  files: by default those embedded in the build (the ones the generated
  models come from), or a configured directory. It turns each resource's
  model into a self-contained JSON Schema (draft 2020-12), serves it for the
  GUI to build forms from, and validates every write against it. Writes
  must also deserialize into this build's generated models, so the console
  never stores what the UDR could not serve, whatever spec it loaded.
- Rules across documents that no schema states are checked on every write:
  session management and SMF selection slices must be subscribed in the
  access and mobility data, and each DNN offered for SMF selection needs
  session management data.
- The long-term keys (`encPermanentKey`, `encOpcKey`, `encTopcKey`) are
  write-only: the console never returns them, and a write that leaves them
  out keeps the stored ones.
- They are encrypted at rest: whoever provisions them encrypts them with
  a protection key it shares with the UDM, which
  `protectionParameterId` names (AES-256-GCM, bound to the SUPI and the
  attribute). The store and the UDR never have that key. To change it:
  give the UDMs the new key beside the old one, run `corus-udr subscriber
  protect-keys` with both, then take the old one away.
- Operators authenticate with bearer tokens; the configuration holds only
  their SHA-256. Without operators the console must bind a loopback
  address. TLS is terminated by a proxy in front of the console.

- The web GUI (`console/gui`) is a gpui-kit application compiled to
  WebAssembly, web only, served by the console from `gui-dir` and calling
  its API on the same origin. gpui-kit's web target needs nightly Rust, so
  the GUI is its own crate outside the workspace, pinned to the nightly
  gpui-kit uses, and built by `console/gui/build.sh`. It keeps the
  operator's token in memory only.
- The GUI edits each document in a form built at run time from the
  schema the console serves; `corus-console-form` (in the workspace, so
  it is tested against the real schemas) reads a schema as field shapes.
  An object shows its required members and the ones the document has,
  and offers the rest to add, which keeps the large 3GPP models usable.
  `console/gui/hints.json` names, per model, the optional members
  operators usually set: they are offered first and the rest under
  "More". Hints change presentation only, never what is valid.
  Errors from the console are shown at the field they name; a document
  that matches none of a schema's alternatives is reported through the
  alternative that got deepest into it.

## Consequences

- Operator systems integrate against the console's API, which is corus's
  own, with payloads in the TS 29.505 models.
- The console depends on the store's table, not on the UDR's API; both
  change together through `corus-subscriber-store`.
- A subscriber created through the console is written as several
  documents, not in one transaction.
- The GUI downloads about 4 MiB (gzip) of WebAssembly, and paints into a
  canvas: browser accessibility, find-in-page and form autofill do not
  apply. gpui-kit calls its web target showcase-only.
