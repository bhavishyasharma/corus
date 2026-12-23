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
lab/build.sh    # after each change: build corus and the UPF's eBPF programs
limactl shell corus -- sudo "$PWD/lab/run.sh"
```

`build.sh` builds in a builder image (`lab/Containerfile`: stable Rust, a
pinned nightly and `bpf-linker`), made the first time it runs.

`run.sh` sets up two network namespaces (`lab/netns.sh`): `ran`, with the
gNB and the UE at 10.200.0.2, and `dn`, a data network host at 10.201.0.2.
The core runs in the VM itself: the NRF, UDR (PostgreSQL), UDM, AUSF, PCF, NSSF, CHF, SMSF, 5G-EIR, BSF, UDSF, SCP, CAPIF core function, NEF, SMF,
AMF (N2 on 10.200.0.1), the AAnF, the IMS's HSS, I-CSCF, S-CSCF, P-CSCF, MMTel AS, BGCF and IBCF, and the UPF (N3 on veth-ran, N6 on veth-dn, with its
XDP programs). Each NF starts with only its bootstrap (`lab/conf/<nf>.toml`:
where its provisioning MnS listens and where it keeps its managed objects)
and is then configured as an operator's EM would do it: `corus-test-em`
creates its managed objects (`lab/nrm/<nf>.json`: the TS 28.541 function
MOI and a `corus-<nf>` vendor data container) through its provisioning MnS
([ADR 0006](../docs/adr/0006-management-architecture.md)). The NFs find the
NRF by its TS 23.003 FQDN, `nrf.5gc.mnc001.mcc001.3gppnetwork.org`, which
`run.sh` points at 127.0.0.1 in `/etc/hosts`; the lab NRF serves on port
80. The NFs send their SBI requests to each other through the SCP (`scp`
in each NF's vendor data); without it they send directly. The UE registers, opens a PDU session, pings 10.201.0.2
through `uesimtun0` and the UPF, goes to CM-IDLE when the gNB releases it
(`nr-cli ... ue-release`), comes back with a Service Request when it pings
again, goes idle again and is paged when the data network host pings it,
goes idle once more until its T3512 (20 s in `lab/nrm/amf.json`) expires
and it makes a periodic registration update, pings again, and deregisters.
Meanwhile an AF (a small Python server) onboards at the CAPIF core
function, gets an access token for the NEF's APIs (without it the NEF
answers 401), and asks the NEF for the UE's location
before and after it moves to TA 2, and subscribes to its reachability,
which is reported each time the UE comes back to CM-CONNECTED, and to its
loss of connectivity, reported when it deregisters (`af.log`).
It also asks for QoS (`lab-video` in `lab/nrm/pcf.json`) for UDP from the
data network host to the UE: the UPF gets a second filtered QoS flow, and
the AF is told when the session ends.
UERANSIM sends that update with ngKSI "no key available", so the AMF
authenticates it again (with a new ngKSI) and keeps its sessions. Last, a
second gNB in TA 2 (10.200.0.3) comes up and the first is stopped: the UE
reselects the second in CM-IDLE and, as the lab AMF gives a registration
area of the current TA only (`registration-area = "current"`), makes a
mobility registration update; the data network host then pings it through
the second gNB (UERANSIM asks for no user plane itself after the update).
The subscriber is provisioned with the subscriber category "gold" in its
policy data, which the PCF's AM policy rule in `lab/nrm/pcf.json`
matches. As "gold" it also gets a PCC rule, a QoS flow (QFI 2) for pings from the
DN host. After the first ping, `corus-udr subscriber policy` moves it to
"silver", which removes that flow. The CHF charges the session online with
1 KB grants, so the pings use up a few: the UPF drops traffic when one is
used up until the SMF passes on the next; the session's charging record is
in `cdrs.jsonl` with the logs. After 2 KB the CHF's data cap is exceeded,
and the PCF, which follows it, lowers the session's downlink to 10 Mbps. The PCF also sends the UE a URSP rule
through the AMF; UERANSIM logs it as an unhandled payload and carries on.
After the move to "silver": the UDR notifies the PCF, which sends the AMF a new RFSP index
(the gNB gets a UE CONTEXT MODIFICATION) and the SMF a lower downlink
Session-AMBR (the UPF gets it; UERANSIM's gNB and UE ignore the PDU
session modification). The IMS runs beside the core: the HSS, whose subscriber data is in the UDR
over Ud (TS 29.335; `[deployment.ud]` in `lab/conf/udr.toml` and
`lab/conf/hss.toml`), and the I-CSCF and S-CSCF, on 127.0.0.1. The
P-CSCF's SIP is on 10.201.0.1, veth-dn's address: UEs' "ims" sessions
reach it through the UPF, and its packets to them (10.45.128.0/17) go
through `dn`, which forwards them back into the UPF's N6 side
(`lab/netns.sh`).
`run.sh` gives the subscriber an IMS subscription (`corus-udr subscriber
ims`) and the DNN `ims`, for which the UE opens a second PDU session
(`uesimtun1`, from the DNN's pool 10.45.128.0/17; `internet` has
10.45.0.0/17) and pings the data network host through it. The SMF finds the
DNN's P-CSCFs at the NRF (`p-cscf-discovery`), and `run.sh` checks that the
NRF lets the I-CSCF and S-CSCF discover the HSS, and the SMF the P-CSCF.
UERANSIM has no SIP stack, so `corus-test-ims-ue` (`ims/crates/ims-test`)
is the UEs' SIP client: a second UE comes up with its own "ims" session,
each registers with IMS AKA through the P-CSCF from its session's
address, the first calls the second, the P-CSCF asks the PCF for the
call's QoS over N5, and the caller hangs up (`ims-ue1.log`,
`ims-ue2.log`). The second UE then switches off. The subscriptions have
the S-CSCF's iFC set 1, so the registrations and both sides of the call
pass through the MMTel AS (`mmtel-as.log`). The subscribers are AKMA
subscribers (`--akma`): the AUSF registers their AKMA anchor keys with
the AAnF, and `run.sh` checks that the AS's Ut (127.0.0.1:7798)
challenges a request without credentials for AKMA digest. Another
network, `corus-test-sip-peer` at 127.0.0.5, borders on the IBCF: the
first UE also calls a number of it (+44), which the HSS doesn't know, so
the I-CSCF sends it to the BGCF and the BGCF to the IBCF; then the other
network calls the second UE through the IBCF (`peer-answer.log`,
`peer-call.log`). It fails if a Via, Record-Route or Route it gets names
any of the IMS's hosts: the IBCF hides them (`[deployment.thig]` in
`lab/conf/ibcf.toml`). UERANSIM does not ask for
P-CSCF addresses, so the client is given 10.201.0.1; `run.sh` checks the
NRF gives the SMF that address. The Kubernetes test (`deploy/test/k8s`,
[deploy/README.md](../deploy/README.md)) runs the same IMS scenario on the
VNF packages, the P-CSCF's Gm on a bridge network beside N6.
UERANSIM does not ask for SMS, so SMS over NAS is tested in process only
(`nf/amf/tests/sms.rs`). UERANSIM has no handover, so Xn and N2 handover are tested in process only
(`nf/amf/tests/handover.rs`). The UPF holds the downlink packets for the idle UE, so
the paged ping loses none; the first uplink ping after idle is lost in
UERANSIM's UE, which does not send it while it sets up the connection. It prints PASS or FAIL; logs are in
`lab/out/logs`.

`LAB_FLOOD=1` adds a flood of 1400-octet pings from the data network host,
and `LAB_SESSION_AMBR` sets the subscriber's Session-AMBR (default
`1 Gbps`): with `LAB_SESSION_AMBR="1 Mbps"` the UPF drops what is over the
rate, and the replies come back at about 1 Mbit/s.

`vm.sh` applies `lab/ueransim/*.patch` to UERANSIM. v3.2.7's gNB selects an
AMF only from a Registration Request's requested slice, so it would drop a
Service Request; the patch falls back to a connected AMF.

`limactl shell corus -- sudo "$PWD/lab/upf-datapath.sh"` tests the UPF alone:
it creates a session over PFCP and sends hand-made GTP-U through it.

`lab/bench/` compares corus with Open5GS on the same VM (control plane,
memory, end to end, the UPF alone): see [bench/README.md](bench/README.md)
and the results in [docs/BENCHMARKS.md](../docs/BENCHMARKS.md).

CI's `lab` job runs `run.sh` on an x86 runner on every push to main: the
arm64 VM's kernel refuses the UPF's `upf_n6` program (its stack is over
the verifier's limit there), so the user plane, and every check after
the first PDU session, is tested there. On failure the job turns
`run.sh`'s complaints and each NF's last errors into annotations.

On Linux with SCTP, install PostgreSQL (with `max_connections` of at least
300: every NF holds connections for its managed objects) and UERANSIM as `vm.sh` does, then
build the eBPF programs as `lab/build.sh` does, `cargo build --release`,
and run `CORUS_BIN=target/release lab/run.sh` as root (the UPF's object path
is in `lab/nrm/upf.json`).

`limactl stop corus` stops the VM; `limactl delete corus` removes it.
