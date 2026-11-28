# Lab: corus with UERANSIM

Runs the corus NFs with a [UERANSIM](https://github.com/aligungr/UERANSIM)
gNB and UE, which need Linux with SCTP. On macOS (Apple silicon) the lab runs
in a small Lima VM (Ubuntu 24.04, arm64, 2 CPUs, 2 GiB), and the corus
binaries are built with Apple container. macOS has no SCTP, and Apple
container's default kernel is built without it.

```sh
brew install lima container
container system start

lab/vm.sh       # once: create the VM, install PostgreSQL, build UERANSIM
lab/build.sh    # after each change: build the corus binaries
limactl shell corus -- "$PWD/lab/run.sh"
```

`run.sh` provisions the UE (UERANSIM's sample key and OPc), starts the NRF,
UDR (PostgreSQL), UDM, AUSF and AMF, then the gNB and the UE, deregisters the
UE with `nr-cli`, and stops everything. It prints PASS when the UE registered
and deregistered; logs are in `lab/out/logs`.

The UE then asks for a PDU session, which the AMF returns with 5GMM cause
#90 until there is an SMF.

On Linux with SCTP, install PostgreSQL and UERANSIM as `vm.sh` does, then
`cargo build --release` and `CORUS_BIN=target/release lab/run.sh`.

`limactl stop corus` stops the VM; `limactl delete corus` removes it.
