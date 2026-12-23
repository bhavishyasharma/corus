# corus and Open5GS, side by side

Measures corus against [Open5GS](https://open5gs.org) in a Linux VM on
macOS (Lima), each in turn on the same VM, network namespaces
([nf/upf/tests/netns.sh](../nf/upf/tests/netns.sh)) and UERANSIM. The
results and what they mean are in [docs/BENCHMARKS.md](../docs/BENCHMARKS.md).

```sh
bench/vm.sh                                                # the VM, once
bench/build.sh                                             # corus, gtp-load, pfcp-session
limactl shell corus -- sudo "$PWD/bench/install-open5gs.sh"    # once
limactl shell corus -- sudo "$PWD/bench/run.sh"
```

The VM sees the whole repository (a VM made by the old `lab/vm.sh` saw only
`lab/`: delete it with `limactl delete corus` and run `bench/vm.sh` again).
The corus NFs keep their managed objects in memory: corus-test-em creates
them from `corus/nrm/` at each start. PostgreSQL holds only the UDR's
subscribers.

Results go to `bench/out/results/results.txt` (`key=value` lines) and
`results.md` (the tables, from `report.py`), with every NF's log beside them.
Keep the host otherwise idle while it runs: the VM shares its CPUs.

## What it runs

1. **Control plane.** `BENCH_UES` subscribers in each core (the corus UDR's
   CLI; mongosh for Open5GS), then one `nr-gnb` and `nr-ue -n BENCH_UES`, all
   at once: each UE's time from its registration request to the accept and
   to its PDU session, from the UE log; the rate; the core's CPU time for it.
2. **Footprint.** The resident memory of the core's NFs, and of its
   database (PostgreSQL / MongoDB), idle and with the UEs.
3. **End to end.** One of those UEs pings the DN host and runs iperf3
   (TCP, up and down) through the core's UPF.
4. **User plane alone.** Each UPF with one session from `pfcp-session` (the
   corus SMF's own PFCP, which Open5GS's UPF accepts too), and `gtp-load`
   (nf/upf/examples/gtp-load.rs) in place of the gNB: UDP of each size in
   `BENCH_SIZES`, as fast as `BENCH_THREADS` threads can send, up (G-PDUs to
   N3, counted on N6) and down (to the UE address, G-PDUs counted at the gNB
   address); then 1000 ICMP echoes up through the UPF and back, one at a
   time.

Both cores get the same subscribers (Milenage K and OPc, DNN `internet`,
slice 1, 10 Gbit/s AMBRs), PLMN 001/01, UE pool 10.45.0.0/16, N2 and N3 on
10.200.0.1. Open5GS runs from its packages' configuration, edited only for
those addresses and with its NFs talking to the NRF directly (no SCP, as
corus).

## Settings

| Variable | Default | |
|---|---|---|
| `BENCH_UES` | 200 | UEs at once |
| `BENCH_SECONDS` | 10 | each traffic run |
| `BENCH_THREADS` | 2 | `gtp-load` sender threads |
| `BENCH_SIZES` | `128 512 1400` | IP packet sizes (octets) |
| `BENCH_PARTS` | `corus open5gs user-plane` | which parts run |
