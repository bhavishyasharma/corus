# ADR 0011: Framed routing

- Status: accepted (built)
- Date: 2026-12-10

## Context

TS 23.501 §5.6.14 lets a PDU session carry traffic for networks behind
the UE, such as a router's LAN, not only for the UE's own addresses.
These are framed routes:

- The UDM's DnnConfiguration lists them (TS 29.503 `ipv4FrameRouteList`,
  `ipv6FrameRouteList`, FrameRouteInfo).
- The SMF gives them to the UPF in the PDI of the downlink PDR:
  Framed-Route (TS 29.244 §8.2.109) and Framed-IPv6-Route (§8.2.111), in
  RADIUS's text (RFC 2865 §5.22, RFC 3162 §2.5), if the UPF has FRRT
  (§8.2.25, octet 6 bit 6). Framed-Routing (§8.2.110) names a RADIUS
  routing protocol behaviour.
- The SMF also gives them to the PCF (TS 29.512 SmPolicyContextData),
  which puts them in its BSF binding (TS 29.521 PcfBinding). The BSF
  then finds the binding for an address in those networks.

The UPF keys downlink sessions by exact address: the IPv4 address in one
hash map and the IPv6 /64 in another. Its uplink check accepts only
packets from the UE's address or /64.

## Decision

- PFCP: `FramedRoute` (a network and prefix length), written as
  `network/len 0.0.0.0 1` (`:: 1` for IPv6): the gateway is the UE.
  Only the prefix is read; Framed-Routing is accepted and ignored, since
  the routes are static.
- UPF:
  - It advertises FRRT.
  - A downlink PDR's framed routes go to the session through that PDR's
    UE address of the same IP version. A route without one, or one that
    another session has, fails the PDR.
  - XDP has two longest-prefix-match tries, `FRAMED4` and `FRAMED6`. Each
    maps a network to its session's downlink key: the UE address for
    IPv4, the /64 for IPv6.
  - On N6, a packet whose destination is no UE's is looked up there, and
    the session's downlink rule applies.
  - On N3, the uplink check also accepts a source in one of the session's
    own framed routes.
  - The lookup is one non-inlined function, with its key in a per-CPU
    map, so it adds no stack to either program. A configuration flag
    skips it until some session has a route.
- SMF: it reads the routes from the subscription. It puts those of an
  IP version the session has an address of into the downlink PDR, never
  for Unstructured sessions, and gives all of them to the PCF.
- PCF and BSF: the binding carries the lists, and discovery by
  `ipv4Addr` or `ipv6Prefix` matches an address inside them.
- Operators provision the lists in the subscription's DnnConfiguration
  in the console (ADR 0005); the GUI offers them first.

## Consequences

- With several data networks, the UPF routes a UE's uplink by policy
  rules on its own IPv4 address. Framed networks' uplink uses the main
  routing table.
- The data network must route the framed networks to the UPF, as it
  does the UE pools.
- Routes do not move between sessions: a session must release a route
  before another can have it.
