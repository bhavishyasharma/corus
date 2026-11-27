# corus

An open source 5G Standalone core network in Rust.

Status: early design. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the architecture and repository layout.

## Building

```sh
cargo build
```

The UPF and the N2 (SCTP) transport are Linux-only. Everything else builds on macOS.

Each network function builds its own binary, for example `target/debug/corus-amf`.

## Testing

```sh
cargo test --workspace
```

The UDR's tests also run against PostgreSQL when `CORUS_TEST_DATABASE_URL` is
set; without it they test the in-memory store only. To run PostgreSQL locally
on macOS with [Apple container](https://github.com/apple/container)
(`brew install container`, then `container system start`):

```sh
container run -d --name corus-pg -p 127.0.0.1:55432:5432 \
  -e POSTGRES_USER=corus -e POSTGRES_PASSWORD=corus -e POSTGRES_DB=corus \
  docker.io/library/postgres:17-alpine
CORUS_TEST_DATABASE_URL=postgres://corus:corus@127.0.0.1:55432/corus cargo test --workspace
```

Any reachable PostgreSQL works the same way. Tests and CI use PostgreSQL 17.

## License

corus is licensed under the [GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0-only).
