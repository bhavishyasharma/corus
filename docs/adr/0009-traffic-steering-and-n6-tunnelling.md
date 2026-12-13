# ADR 0009: Traffic steering and N6 tunnelling in the UPF

- Status: accepted (steps 1 to 3 built)
- Date: 2026-12-09

## Context

TS 29.244 gives the SMF three ways to send a PDU session's uplink
somewhere other than the data network's default route:

- **Traffic steering** (§5.4.8, feature TRST). A FAR names a Forwarding
  Policy Identifier (§8.2.23). The policy is configured in the UPF: for
  example, "send this traffic to the N6-LAN service chain at this next
  hop". Traffic that comes back from the N6-LAN matches PDRs whose Source
  Interface is SGi-LAN/N6-LAN. The UPF tells it apart "based on local
  configuration".
- **N6 routing information** (§5.4.8, last paragraph, and §8.2.56 NOTE 5).
  A FAR's Outer Header Creation for N6 is UDP/IPv4, UDP/IPv6, IPv4 or
  IPv6, addressed to a tunnel endpoint in the data network. This is how
  explicit N6 routing from AF influence (TS 23.501 §5.6.7) is carried.
  The return traffic arrives encapsulated, and a PDR's Outer Header
  Removal (§8.2.64) strips it.
- **Traffic redirection** (§5.4.7, feature TREU). A FAR's Redirect
  Information (§8.2.20) gives an IPv4 or IPv6 address, a URL or a SIP URI,
  or its Forwarding Policy names a destination configured in the UPF.

corus does none of these. A FAR's Forwarding Policy and Redirect
Information are ignored. Outer Header Creation is read only for GTP-U.
The uplink leaves XDP to the kernel's routing, by the UE's data network
(the policy routing table of its `EP_N6`, ADR 0004). XDP's uplink
classifier (`UL_FLOWS`, keyed like the downlink's QoS flows) already
picks a route per SDF: the default, local (to the UE's data network), a
GTP-U tunnel (N9), or the CP function. Steering is one more route.

## Decision

Build it in steps. Each step is IPv4 first, and each advertises its
feature only when complete.

1. **Forwarding policies (TRST).**
   - Configuration: the UPF's managed objects, as for data networks (D7).
     TS 28.541 has no class for a forwarding policy. Each is an `EP_N6`
     (its `localAddress` is on the N6-LAN interface, its `remoteAddress`
     is the first service function's address), and `corus-upf` vendor
     data lists the Forwarding Policy Identifiers each one serves
     (`n6-forwarding-policies`), as `n6-network-instances` does for data
     networks.
   - Uplink: a PDR whose FAR has a Forwarding Policy gets an uplink flow
     with a new route, `ROUTE_STEER`, and the policy's index. After
     removing GTP-U, XDP rewrites the Ethernet header with the next hop's
     MAC addresses and redirects the packet out of the policy's interface
     (`bpf_redirect`, as for downlink to N3). Userspace resolves the next
     hop from the neighbour table, as for gNBs. While the next hop is
     unresolved, the packet goes to the kernel, which routes it by the
     UE's data network.
   - Return traffic: the N6 XDP program is also attached to each policy's
     interface. A packet arriving there for a UE is downlink traffic from
     the N6-LAN: PDRs with Source Interface N6-LAN match it as they would
     Core. With the TRST note's "two pairs of PDRs" (§5.4.8 NOTE), uplink
     traffic coming back from the chain toward the data network is the
     kernel's to route, like any other uplink.
   - Tests: n4_session with the Memory datapath, and a lab network
     namespace "sf" (a service function) on its own veth. UDP to one port
     is steered there and must arrive. The function sends a reply to the
     UE back through the N6-LAN interface, and it must reach the gNB.
   - The SMF: a PCC rule's traffic control data (TS 29.512 §5.6.2.10,
     `refTcData`) with `trafficSteeringPolIdUl` gives the rule's uplink
     PDR its own FAR, with that Forwarding Policy. Downlink steering
     (`trafficSteeringPolIdDl`) is left for later.
2. **N6 tunnelling (Outer Header Creation and Removal on N6).**
   - Uplink: a FAR with Destination Interface Core and Outer Header
     Creation IPv4 (IP-in-IP, protocol 4, or 41 for an IPv6 inner packet)
     or UDP/IPv4 (with its port, used as the source port too) gives the
     flow `ROUTE_N6_TUNNEL` and the tunnel's index. XDP adds the outer
     header and redirects the packet to the next hop, as for steering.
     (Handing it to the kernel does not work: a received packet with a
     local source address is a martian.) Userspace resolves the tunnel:
     the N6 interface with the most specific route to the endpoint, the
     gateway there or the endpoint itself, its MAC address, and the
     source address the kernel would choose toward the endpoint. Until
     then the tunnel's packets are dropped. Tunnels get their index the
     first time a FAR names them and keep it (a deployment has few, and
     the map holds 256).
   - Downlink: a PDR from Core with Outer Header Removal IPv4 or UDP/IPv4
     is accepted. The N6 XDP program removes the outer header of packets
     from the endpoints of the FARs' tunnels (a map keyed by endpoint
     address and UDP source port, 0 for IP-in-IP), then handles the
     inner packet as downlink.
   - The SMF: `Rules::n6_tunnel` (explicit N6 traffic routing, TS 23.501
     §5.6.7) puts the Outer Header Creation on the uplink FAR and the
     Outer Header Removal on the downlink PDR.
   - Tests: n4_session (routes and indexes, a shared endpoint, IPv6
     refused). In the lab, the DN namespace terminates an IP-in-IP and a
     UDP tunnel (Python raw and UDP sockets) and answers through them.
3. **Traffic redirection (TREU) to an IPv4 address.**
   - A FAR to the core with Redirect Information (Redirect Address Type
     IPv4) gives its PDRs' uplink flows `ROUTE_REDIRECT` and the
     address's index. XDP puts the redirect address in the destination
     of matching uplink IPv4 packets, updating the IPv4, TCP and UDP
     checksums incrementally (RFC 1624), and records the original
     destination in an LRU map keyed by the connection (UE address and
     port, server address and port, protocol). The kernel routes the
     packet as any other. The N6 program, once any redirect exists, looks
     downlink IPv4 packets up in that map and puts the original address
     back as their source.
   - URL and SIP URI redirection need an HTTP or SIP answer from the
     UPF; IPv6 and port redirection (RATP) are not built. Those FARs are
     rejected with cause Rule creation/modification Failure, as other
     FARs the UPF cannot apply. The UPF announces TREU.
   - The SMF: a PCC rule's traffic control data with `redirectInfo`
     (TS 29.512 §5.6.2.13, enabled) gives its uplink PDR its own FAR
     with that Redirect Information.
   - Tests: n4_session (routes, the address's index, a URL refused);
     in the lab, UDP to an address no host has is redirected to the DN
     host, whose answer must reach the gNB from the original address,
     with good checksums.
4. **Later, on demand:** IPv6 for each step (and port redirection); Metadata for service
   function chaining (AFSFC); Header Enrichment (HTTP).
   - Built: UDP/IPv6 N6 tunnels (Outer Header Creation flag 0x08,
     Outer Header Removal 3), for ADR 0010's Unstructured sessions and
     for IP sessions alike. The UPF resolves the endpoint's route and
     neighbour from `/proc/net/ipv6_route`, like the IPv4 ones; its XDP
     program builds the outer headers in a per-CPU map and writes them
     with `bpf_xdp_store_bytes`. IP-in-IPv6 is still refused.

## Consequences

- Steering adds one branch after the uplink flow lookup, and one more
  redirect target (as many interfaces as policies) for the verifier to
  check. The downlink redirect already does the same.
- Forwarding policies are deployment configuration in the managed
  objects. The SMF only names them, as the specification intends.
- Each step changes the XDP programs, so CI's datapath lab job is the
  test that counts. The Memory datapath checks only the rules userspace
  writes.
