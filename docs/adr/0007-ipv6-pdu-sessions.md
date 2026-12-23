# ADR 0007: IPv6 and IPv4v6 PDU sessions

- Status: accepted
- Date: 2026-12-06

## Context

corus's PDU sessions are IPv4 only: the SMF allocates an IPv4 address
from a pool per DNN, NAS and NGAP say IPv4, and the UPF's XDP programs
key everything by the UE's IPv4 address (downlink rules, rate limits,
usage counts). TS 23.501 §5.8.2.2 also allows IPv6 sessions (a /64 prefix
per session, the UE forming its addresses by stateless autoconfiguration
from the Router Advertisements the network sends) and IPv4v6 sessions
(both). An IPv6 UE learns its prefix only from a Router Advertisement,
which in 5GC comes from the SMF and reaches the UE over the user plane.

## Decision

- Session types (TS 24.501 §6.4.1): the SMF gives the UE the type it asks
  for if the DNN has addresses of that family, else the one it has, with
  cause #50 or #51 (IPv4 only, IPv6 only allowed). IPv4v6 when the DNN has
  both. NGAP's PDU Session Type follows.
- IPv6 addresses: a /64 per session from an IPv6 prefix pool per DNN
  (vendor data `ipv6-pool`, beside `pool`). The NAS PDU address carries
  the interface identifier (TS 24.501 §9.11.4.10) the UE uses for its
  link-local address; DNS servers go in the extended PCO (container
  0x0003) as IPv4 ones do (0x000D).
- Router Advertisements: the SMF sends them, over a GTP-U tunnel to the
  UPF (CP to UP data forwarding, TS 29.244): the session gets a PDR whose
  source interface is the CP function, on an F-TEID the UPF chooses, whose
  FAR sends the packets on down the gNB's tunnel: the UPF's existing tunnel
  action (`ACTION_TUNNEL`, toward the UE). The SMF has a GTP-U endpoint on
  its N4 address. It sends an RA when the user plane comes up (session
  establishment, service request, handover) and every few minutes while it
  is up. Router Solicitations are not forwarded to the SMF at first (that
  needs IPv6 uplink filters in the datapath): UEs get the unsolicited ones.
- Datapath: maps are keyed by a session index userspace assigns rather
  than the UE's IPv4 address (rate limits, usage, QoS flows), so one
  session's IPv4 and IPv6 traffic count and are limited together. Downlink
  IPv6 packets are matched by their destination's /64 in a map of their
  own; uplink IPv6 packets must come from the session's /64. The outer
  transport stays IPv4 (N3 and N9 over IPv6 are a later step). IPv6 SDF
  filters come after: IPv6 traffic is in the default QoS flow until then.
- N6: the uplink's routing gets an IPv6 rule and table like the IPv4 one,
  through EP_N6's IPv6 remoteAddress; the data network routes the UE
  prefixes to the UPF's N6 address.
- PFCP: UE IP Address carries the IPv6 address (the prefix's first
  address, with the prefix length the SMF allocates, /64); CHV6 and pools
  from upfInfo's `ipv6PrefixRanges` follow F2's IPv4 allocation.

## Steps

Each lands with its tests and passes CI before the next:

1. Datapath maps keyed by session index (no change in behaviour).
2. UPF: IPv6 UE addresses in PFCP; XDP forwards IPv6 inner packets both
   ways; IPv6 N6 routing. The CI datapath test sends ICMPv6 through it.
3. UPF: PDRs from the CP function (the RA path), as tunnels.
4. SMF and AMF: session types, IPv6 prefix pools, NAS and NGAP, the SMF's
   GTP-U endpoint and its Router Advertisements; tests in process.
5. UPF: CHV6 from upfInfo's `ipv6PrefixRanges` (a range's start is the
   first /64 of its start prefix, its end the last /64 of its end prefix).
6. IPv6 SDF filters (6a: the flow maps' remote is 16 octets, IPv4 ones
   IPv4-mapped, so a filter with any remote matches both families), then
   Router Solicitations (6b: an uplink PDR for ICMPv6 to ff02::2 whose FAR
   goes to the CP function, in a GTP-U tunnel to the SMF's N4 address; the
   UPF's flow route `ROUTE_CP` hands such packets to userspace, which
   tunnels them; the SMF answers with an advertisement), then N3 and N9
   over IPv6 (6c, below).

## N3 and N9 over IPv6 (step 6c)

Decided 2026-12-08: dual-stack transport, all in XDP.

- The UPF's N3 (and N9, which shares it) may have an IPv6 address beside
  its IPv4 one: a second `EP_N3` whose `localAddress` is IPv6. Each tunnel
  uses its peer's family: an F-TEID the UPF chooses carries the addresses
  the CP function asks for (V4, V6 or both, TS 29.244 §8.2.3); an Outer
  Header Creation's GTP-U/UDP/IPv6 (§8.2.56) sends over IPv6; Outer Header
  Removal takes GTP-U/UDP/IPv6 and GTP-U/UDP/IP.
- XDP decapsulates G-PDUs with an outer IPv6 header (UDP right after the
  fixed header; extension headers and fragments go to the kernel and
  userspace, as IPv4 fragments do) and encapsulates with one, computing
  the UDP checksum over the whole packet, which IPv6 requires (RFC 8200
  §8.1): a bounded loop the verifier can follow.
- Tunnel rules carry IPv6 outer addresses beside the IPv4 ones and say
  which family to use. Userspace resolves IPv6 next hops (the routing
  table and the neighbour table, the latter over netlink) as it does IPv4
  ones; GTP-U signalling (echo, error indication, end marker) has an IPv6
  socket too.
- The SMF asks for an N3 F-TEID of both families (CH with V4 and V6: the
  UPF assigns those it has), with Outer Header Removal GTP-U/UDP/IP, and
  gives the gNB what it got: an NGAP Transport Layer Address of 32, 128
  or 160 bits (TS 38.414 §5.1). It passes the gNB's addresses on to the
  UPF as they came, in an Outer Header Creation with one or both
  families; the UPF sends in a family its N3 has, IPv4 first.

In steps: 6c-1 PFCP, configuration, rule layouts, IPv6 decapsulation and
the IPv6 GTP-U socket; 6c-2 IPv6 encapsulation with its checksum and IPv6
next hops; 6c-3 the SMF and NGAP, and the CI datapath test over an IPv6
N3. XDP sums the T-PDU for the checksum with `bpf_csum_diff` (not
GPL-only), 512 octets at a time loaded into a per-CPU buffer, up to 4 KiB;
IPv6 next hops come from `/proc/net/ipv6_route` and an RTM_GETNEIGH dump,
prompted by a GTP-U Echo Request as for IPv4. The CI datapath test
(nf/upf/tests/datapath.sh) runs a session whose gNB has only an IPv6 address
and checks the UDP checksums of what the XDP program sends it.

## Prefix delegation and static prefixes (F1b)

Decided 2026-12-13.

- A UE may ask for a prefix for the network behind it with DHCPv6
  (TS 23.501 §5.8.2.2.4, RFC 8415, IA_PD). The SMF is the DHCPv6 server.
  The UE's messages to the servers' address (ff02::1:2, port 547) reach
  it as Router Solicitations do: an uplink PDR (8) with the SDF filter
  `permit out 17 from ff02::1:2 547 to assigned`, whose FAR is the
  solicitations' (5), to the CP function. The UPF needs nothing new: any
  uplink flow to the CP function is tunnelled to the SMF, from the UE's
  link-local address too. Answers go back as Router Advertisements do,
  from the router's link-local address.
- Prefixes come from the DNN's `ipv6-delegation-pool`, of
  `ipv6-delegated-length` (default /56). One per session, for as long as
  it lasts (infinite lifetimes, as the RA's /64). It is bound at the
  Solicit (Advertise, or Reply with Rapid Commit), given again on Request,
  Renew and Rebind, and freed on Release or when the session ends. More
  IA_PDs get NoPrefixAvail; IA_NA and IA_TA get NoAddrsAvail (the UE's
  addresses come from its /64). DNS servers (`dns6`) go to a UE that asks
  for them. The server's DUID is a DUID-UUID of the SMF's NF instance ID.
- The UPF routes the prefix to the session as a framed route: PDR 2's PDI
  again (Update PDR), with the subscription's framed routes and a
  Framed-IPv6-Route for the prefix. The datapath already takes uplink
  traffic from a framed route's addresses.
- The PCF is told (UE_IP_CH, which the SMF always reports):
  `addIpv6AddrPrefixes` when a prefix is delegated, `addRelIpv6AddrPrefixes`
  when it is released.
- A static /64 from the subscription (`staticIpAddress`: an `ipv6Prefix`
  of /64 or shorter, or the /64 of an `ipv6Addr`) is the session's /64,
  taken from the DNN's pool if it is one of its own, as a static IPv4
  address is.
- Not done: relaying to an external DHCPv6 server; the delegated prefix in
  Nsmf_EventExposure's UE_IP_CH; and a delegated prefix (or any framed
  route) at an uplink classifier, which takes the UE's own addresses only.

## Consequences

- UERANSIM, which the Kubernetes test attaches with, has little IPv6
  support: that test stays IPv4, and IPv6 sessions are tested in process
  (the AMF's tests drive the SMF) and in the datapath test.
- Until step 6b an IPv6 UE that only solicits waited for the next
  periodic Router Advertisement.
