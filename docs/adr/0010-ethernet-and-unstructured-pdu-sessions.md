# ADR 0010: Ethernet and Unstructured PDU sessions

- Status: accepted (built)
- Date: 2026-12-09

## Context

TS 23.501 §5.6.10 defines two PDU session types that are not IP:

- **Ethernet** (§5.6.10.2). The UE sends and receives Ethernet frames.
  The UPF acts on MAC addresses rather than IP addresses: it learns the
  MAC addresses behind the UE from its uplink frames, and it uses them to
  send downlink frames to the right session. Over N6, the frames are sent
  as they are, on an interface or VLAN for each data network, or through
  a tunnel. The SMF may tell the UPF to answer ARP and IPv6 Neighbour
  Solicitations for the UE's IP addresses (proxying) so that they are not
  broadcast over the radio.
- **Unstructured** (§5.6.10.3), "Non-IP" in PFCP. The payload has no
  structure the network looks at. N6 is a point-to-point tunnel: UDP/IPv6,
  TS 29.561 §12. The SMF gives the session an IPv6 prefix that the UE
  never sees, and the UPF tunnels the payloads between that address and a
  server in the data network.

In PFCP (TS 29.244):

- The Session Establishment Request's PDN Type (§8.2.79) says which type
  the session is: Ethernet (5) or Non-IP (4).
- §5.13 covers Ethernet:
  - A PDR's PDI may hold Ethernet PDU Session Information (§8.2.102). Its
    ETHI flag marks the downlink PDR that matches every frame for the
    session's learned MAC addresses.
  - A PDR's PDI may hold Ethernet Packet Filters (Table 7.5.2.2-3): MAC
    addresses, an Ethertype, a C-TAG and an S-TAG, and SDF filters for an
    IP packet inside. They classify frames into QoS flows.
  - A URR with the MACAR reporting trigger asks the UPF to report the MAC
    addresses it learns or forgets, in the Usage Report's Ethernet Traffic
    Information (MAC Addresses Detected, §8.2.103, and MAC Addresses
    Removed, §8.2.104). The URR's Ethernet Inactivity Timer (§8.2.105)
    says when an address is forgotten.
  - A Session Modification Request's Ethernet Context Information
    (Table 7.5.4.21-1) gives a new UPF the addresses the old one learned.
  - A PDR's Proxying IE (§8.2.97), with its ARP and INS flags, asks the
    UPF to answer ARP and IPv6 Neighbour Solicitation.
- For Unstructured sessions, the downlink PDR's PDI has the session's
  IPv6 address and Outer Header Removal UDP/IPv6. The uplink FAR has Outer
  Header Creation UDP/IPv6 for the data network's server. This is the N6
  tunnelling of ADR 0009 step 2, over IPv6.

corus supports IP PDU sessions only:

- The SMF rejects types 4 and 5 with cause #28, "unknown PDU session
  type". It picks a session's type from the data network's address pools.
  It does not read the subscription's `allowedSessionTypes`.
- The UPF ignores PDN Type. It keys every session by the UE's IP address:
  XDP finds the session from the inner source address on uplink and from
  the destination address on downlink. It sends uplink packets to the
  kernel to be routed, or redirects them itself. Downlink packets reach it
  through the N6 XDP program.

## Decision

Build Ethernet first, then Unstructured. Build it in these steps:

1. **Session types.**
   - SMF:
     - Read `pduSessionTypes` from the subscription's DNN configuration
       (TS 29.503), and the type that the data network supports from its
       configuration.
     - Accept Ethernet and Unstructured where both allow them. Reject
       others as now: cause #28, or #50/#51 for IP types narrowed by the
       DNN.
     - For Ethernet and Unstructured sessions, allocate no UE address. The
       PDU Session Establishment Accept carries no PDU address.
     - NGAP PDU Session Type: ethernet or unstructured.
     - N4: PDN Type 5 or 4.
     - The uplink PDR matches by F-TEID only. The downlink PDR has
       Ethernet PDU Session Information (ETHI) and no UE IP Address.
   - UPF: store the PDN Type. Refuse an Ethernet or Non-IP session that
     the UPF cannot serve, with cause "Service not supported" (§8.2.1).
     Until step 2 is built, that is every such session.
2. **Ethernet unicast datapath.**
   - Configuration: an Ethernet data network is an `EP_N6`, as in ADR
     0004 / D7, that vendor data lists the Network Instances of as
     `n6-ethernet-networks` (as `n6-network-instances` does for IP data
     networks). Its interface (or a VLAN interface on top of it) carries
     the data network's frames as they are. It should be in promiscuous
     mode, because downlink frames are addressed to UE-side MAC
     addresses, not to the interface's own; the UPF warns if it is not.
     Without `unsafe`, the UPF does not set the mode itself.
   - Uplink: `UplinkRule.ethernet` (the old padding) gives the data
     network's index in `ETHERNET_NETWORKS`, which holds its ifindex.
     After removing all the outer headers, XDP redirects the frame, as it
     is, out of that interface (`bpf_redirect`). If the frame's source MAC
     is not the session's in `MACS`, XDP also reports it to userspace
     (the `LEARNED` ring buffer). The frame is not held: the first frame
     from a new address (often an ARP request) is not lost. Userspace
     learns up to 64 addresses per session (TS 23.501 §5.6.10.2 lets the
     UPF bound this). An address that turns up behind another UE moves to
     it. The SDF-based uplink routes of ADR 0009 do not apply to Ethernet
     sessions.
   - Downlink: a new program, `upf_n6_ethernet`, is attached to each
     Ethernet data network's interface. It looks up (interface, VLAN ID,
     destination MAC) in `MACS`. A hit gives the session's index, and
     `ETHERNET_DOWNLINK` gives its `DownlinkRule`. The program then
     encapsulates the whole frame in GTP-U, as it does an IP packet. It
     passes group addresses (for step 3) and unknown unicast addresses to
     the kernel, which drops a frame that is not for this host.
   - Usage counting, the session AMBR, gating and buffering work as they
     do for IP sessions, by the session's index. Buffered frames are held
     and sent on whole.
   - This step announces no UP feature flag. Any flag for an Ethernet
     procedure (§8.2.25) is announced with the step that builds it.
3. **Broadcast, multicast and proxying.**
   - Flooding: `upf_n6_ethernet` copies a group-addressed frame it does
     not answer into the `BUFFERED` ring, flagged `BUFFERED_FLOOD`, with
     its interface in place of a session. Userspace sends a copy down the
     tunnel of each session of that data network whose downlink
     forwards. It does not page idle UEs for flooded frames. These frames
     are mostly ARP, Neighbour Discovery and DHCP, so their rate is low,
     and XDP cannot copy a frame. This needs no packet socket: binding
     one to an interface needs `unsafe` (`sockaddr_ll`).
   - Uplink broadcast and multicast frames go out of the data network's
     interface, as unicast ones do.
   - Proxying (TS 23.501 §5.6.10.2): the SMF sets Proxying (§8.2.97),
     ARP and INS, in an Ethernet session's uplink FAR when the DNN's
     `proxying` setting asks for it. The UPF also takes it in the
     ETHI PDR's PDI. The uplink program reports the IP address in each
     ARP frame (the sender's) and Neighbour Discovery frame (an
     advertisement's target, else the source) from a UE. Userspace puts
     it in `PROXIES` with the UE's MAC address. `upf_n6_ethernet` turns
     an ARP request, or a Neighbour Solicitation with a source link-layer
     address option, for such an address into the reply in place and
     sends it back out (`XDP_TX`), with the ICMPv6 checksum. Other
     solicitations are flooded.
4. **MAC address reporting.**
   - MACAR URRs: report addresses as they are learned (MAC Addresses
     Detected) and as they expire after the Ethernet Inactivity Timer (MAC
     Addresses Removed), in Session Report Requests.
     - Built in the UPF. The addresses already learned are reported when a
       URR first asks. Reports come with the usage report tick (each
       second), so several addresses go in one report (§5.13.5 NOTE). A
       report of addresses alone has no measurements (§5.2.2.3.1).
     - Activity: a `MACS` entry is a `MacEntry`, the session and when the
       uplink last had a frame from the address (`bpf_ktime_get_ns`).
       Userspace forgets an address whose time has not changed for the
       timer, with the addresses proxied with it.
     - A VLAN ID is reported as a C-TAG: the datapath keys addresses by the
       outer tag's VLAN ID and does not tell C-TAGs from S-TAGs.
   - Ethernet Context Information pre-loads `MACS` on a new UPF. Built: in
     a Session Modification Request, its addresses are learned for the
     session (not reported back).
   - The SMF passes the reports on as TS 29.512 events if the PCF asks
     for them (`UE_MAC_CH`, with `ueMac` and `relUeMac`). Otherwise it only
     logs them. Built:
     - The SMF adds MACAR to URR 1 of every Ethernet session, with the
       DNN's `ethernet-inactivity` (vsData, seconds; 0 or absent for no
       timer) as the Ethernet Inactivity Timer.
     - It sends one `SmPolicyUpdateContextData` per address, and applies
       the decision the PCF answers with.
     - The PCF asks for `UE_MAC_CH` for every Ethernet session and keeps
       the addresses reported. It does not yet use them, e.g. for a BSF
       binding by MAC address.
5. **Ethernet Packet Filters.**
   - Downlink PDRs with Ethernet Packet Filters classify frames into QoS
     flows. A new map, `ETH_FLOWS`, is keyed by (session, Ethertype, VLAN
     ID, peer MAC address), with zero meaning "any". It is looked up from
     the most specific key to the least, as `DL_FLOWS` is.
   - A filter that also has SDF filters for its IP payload uses
     `DL_FLOWS` on that payload.
   - The SMF builds the filters from the PCC rules' `ethFlowDescription`
     (TS 29.512).
   - Built in the UPF:
     - `ETH_FLOWS` maps an `EthFlowKey` (session, Ethertype, VLAN ID, the
       peer's MAC address) to the same `FlowValue` as `DL_FLOWS`. A
       filter with several source addresses gets one key per address.
       Of the keys a frame matches, the lowest precedence wins.
     - XDP looks it up (`eth_flow`, all eight combinations of the three
       fields or zero) only when the session's downlink rule says it has
       flows. A frame matching none keeps the rule's default QFI.
     - Uplink: a session with Ethernet flows accepts any of its QFIs. The
       UPF does not check uplink frames against the filters.
     - Refused with Rule creation/modification failure, naming the PDR:
       destination MAC addresses, MAC address ranges, SDF filters inside
       an Ethernet Packet Filter, and a filter given by its ID alone. The
       VLAN ID is the S-TAG's if there is one, else the C-TAG's, since
       the datapath keys frames by their outer tag.
   - Built in the SMF and PCF:
     - An Ethernet session's PCC rules take `ethFlowDescription`s only,
       and an IP session's `flowDescription`s only. Rules the UPF cannot
       match are left out and logged: the UE side's MAC address, ranges,
       `fDesc`, both a C-TAG and an S-TAG.
     - A bidirectional flow with the peer's MAC address becomes a
       downlink and an uplink filter, so that the UE's packet filter
       names the right address field.
     - The UE gets packet filter components (TS 24.501 Table
       9.11.4.13.1): source MAC address for downlink, destination MAC
       address for uplink, C-TAG or S-TAG VID, and Ethertype. The UPF gets
       Ethernet Packet Filters with the peer as the source address. The
       downlink PDRs have ETHI and no UE IP address.
     - `vlanTags` are read as 802.1Q Tag Control Information, four hex
       digits, with the VID in the low 12 bits, the C-TAG first and the
       S-TAG second. TS 29.514's OpenAPI does not give the encoding.
     - PCF: `[[pcc-rules.eth-flows]]` (`eth-type`, `peer-mac`, `vlan-id`)
       in place of `flows`, also in vsData. Such rules go only to
       Ethernet sessions and the others only to IP sessions. AF requests
       with `ethfDescs` are not supported.
6. **Unstructured sessions.**
   - First, add IPv6 to ADR 0009's N6 tunnels: UDP/IPv6 Outer Header
     Creation and Removal.
   - SMF: allocate an IPv6 address for the session from the data network's
     pool. The UE does not see it. Add Outer Header Creation UDP/IPv6 to
     the configured server on the uplink FAR, and Outer Header Removal
     UDP/IPv6 on the downlink PDR, whose PDI has the allocated address.
   - UPF XDP: downlink UDP/IPv6 to a Non-IP session's address loses its
     outer headers and then gets GTP-U. Uplink payloads get UDP/IPv6 and
     go out by ADR 0009's tunnel route. Neither direction parses the
     payload. A Non-IP session has one QoS flow, its default.
   - Built as follows:
     - The SMF's DNN takes `unstructured-server` (`[address]:port`,
       also in vsData); Unstructured needs it and an `ipv6-pool`. The
       session's address is its /64's `::1`. There is no Router
       Advertisement PDR, no interface identifier or IPv6 DNS server in
       the Accept, and PCC rules are ignored.
     - The UPF refuses a Non-IP session without an IPv6 UE address, or
       whose uplink FAR to the core has no UDP/IPv6 tunnel. Its XDP
       uplink sends the payload from the session's address, with the
       server's port as both ports; its N6 program takes UDP/IPv6 to the
       session's /64, strips the headers and sends the payload down.
     - The GTP-U encapsulation was moved out of line, with its headers
       built in a per-CPU map, to leave stack for the new paths.
     - Tests: n4_session `non_ip_sessions`; SMF `unstructured_takes_no_pcc_rules`;
       in the lab, a payload that is not IP goes to the DN host from
       `fd00:45:0:9::1` and the answer comes back to the gNB bare.

## Consequences

- Ethernet sessions bypass the kernel's IP routing completely: N6 is a
  layer-2 interface. The data network's switch, not the UPF, connects
  sessions with each other. UE-to-UE switching inside the UPF is 5G LAN
  (F11), which builds on this.
- Flooding broadcast and multicast frames from userspace keeps XDP simple
  and needs no TC program. A data network with heavy multicast would need
  a TC program with `bpf_clone_redirect` instead.
- Learned MAC addresses are UPF state. They are lost when the UPF
  restarts, until the UE sends again or the SMF restores them with
  Ethernet Context Information.
- Ethernet header compression (TS 24.501 §6.4.1.2, EHC) happens between
  the UE and the gNB. It does not touch the UPF.
- Unstructured sessions depend on IPv6 N6 tunnels. Building those also
  finishes the IPv6 part of ADR 0009 step 4.
