# corus

An open source 5G Standalone core network in Rust, with an IMS (HSS,
I-CSCF, S-CSCF and P-CSCF) for voice over NR.

Status: early design. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the architecture and repository layout.

## Building

```sh
cargo build
```

The UPF and the N2 (SCTP) transport are Linux-only. Everything else builds on macOS.

Each network function builds its own binary, for example `target/debug/corus-amf`.

[`deploy/`](deploy/README.md) packages each NF as a VNF and tests the
packages on Kubernetes, with UERANSIM's gNBs and UEs through the core and
the IMS. [`bench/`](bench/README.md) compares corus with Open5GS.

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

The AMF's N2 runs over SCTP, which needs Linux with the `sctp` kernel module
(`sudo modprobe sctp`). Its registration tests run on any OS over an
in-memory N2; the SCTP test is skipped where the kernel has no SCTP (as in
Apple container's default kernel) unless `CORUS_REQUIRE_SCTP` is set, as in
CI.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributors accept the
[Contributor License Agreement](CLA.md) once, on their first pull request.

## License

corus is dual-licensed:

- under the [GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0-only),
  free of charge; or
- under a commercial licence, for organisations that cannot meet the AGPL's
  terms, for example to ship corus in a proprietary product or to run a
  modified version without publishing the changes.

See [COMMERCIAL.md](COMMERCIAL.md) for commercial licensing.
