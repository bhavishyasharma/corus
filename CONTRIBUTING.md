# Contributing to corus

## Contributor License Agreement

Before your first pull request can be merged, you need to accept the
[Contributor License Agreement](CLA.md). The CLA bot asks you to on the pull
request; reply with the comment it gives you. You only do this once.

You keep the copyright in your work. The CLA lets the maintainer distribute it
under the AGPL and under commercial licences (see [COMMERCIAL.md](COMMERCIAL.md)),
and commits to keeping every released contribution available as open source.

If you contribute as part of your job, check that your employer allows it.

## Dependencies

corus is also sold under commercial licences, so every dependency must allow
use in proprietary software. GPL, LGPL-only and AGPL crates are not accepted.
CI enforces this with `cargo deny check licenses` (see [deny.toml](deny.toml));
run it locally after adding a dependency:

```sh
cargo install --locked cargo-deny
cargo deny check licenses
```

## Before opening a pull request

```sh
cargo fmt --all
cargo clippy --workspace --all-targets
cargo test --workspace
```

See the [README](README.md) for the PostgreSQL and SCTP test setup, and
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the repository layout.
