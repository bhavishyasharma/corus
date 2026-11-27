# corus

An open source 5G Standalone core network in Rust.

Status: early design. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the architecture and repository layout.

## Building

```sh
cargo build
```

The UPF and the N2 (SCTP) transport are Linux-only. Everything else builds on macOS.

Each network function builds its own binary, for example `target/debug/corus-amf`.

## License

corus is licensed under the [GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0-only).
