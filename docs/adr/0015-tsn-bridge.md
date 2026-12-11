# ADR 0015: TSN bridge on the UPF (NW-TT bridge and port management)

- Status: accepted
- Date: 2026-12-11

## Context

5GS integration with TSN (TS 23.501 §5.28) makes the 5G system look like
one IEEE 802.1 bridge to a TSN network. Each UPF network instance that is
part of the bridge is one bridge, with a Bridge ID. The bridge has two
kinds of ports:

- **NW-TT ports:** the UPF's ports toward the TSN network on N6.
- **DS-TT ports:** one per PDU session, at the UE.

The TSN AF manages the bridge and its ports through two containers. The
SMF relays them, unchanged, between the PCF and the UPF:

- **PMIC:** Port Management Information Container, one port each.
- **UMIC:** User Plane Node Management Information Container, for the
  bridge.

UPF-COMPLIANCE F11 lists TSN. Three facts shape the scope:

- **The datapath is software XDP.** gPTP time synchronisation (residence
  time, ingress timestamps for the DS-TT), 802.1Qbv gate scheduling and
  stream gates need timestamps tied to a shared clock. A software
  datapath can only approximate them. Clock drift reporting
  (TS 29.244 §5.26.4) needs that clock too.
- **corus has the parts below it.** Ethernet PDU sessions and Ethernet
  data networks on N6 exist (ADR 0010). The SMF has a PCF association
  per session. The SBI models already include TS 29.512's TSN types:
  `TsnBridgeInfo`, `BridgeManagementContainer` and
  `PortManagementContainer`.
- **There is no TSN AF.** The PCF side toward a TSN AF
  (Npcf_PolicyAuthorization) is out of scope here. So is the DS-TT side
  in the UE (NAS port management containers, TS 24.501 §9.11.4.27).

### The PFCP side (TS 29.244 §5.26)

- **Feature.** TSN is UP Function Features octet 8, bit 7. This ADR
  claims no other TSC feature:
  - TSCTS (octet 12, bit 3): AF-requested time synchronisation;
  - DETNET (octet 12, bit 7);
  - DRTSC (octet 12, bit 4): direct reporting to the TSN AF over
    Nupf_EventExposure;
  - CN-TL (§5.26A).
- **Bridge information.** The SMF puts Create Bridge/Router Info (194),
  with BII, in the Session Establishment Request. The UPF answers with
  Created Bridge/Router Info (195), which holds:
  - Port Number (196): the DS-TT port it allocated for the session, as an
    Unsigned16 in the last two octets;
  - 5GS User Plane Node ID (198): the Bridge ID, an 8-octet value with
    the BID flag set.

  The UPF picks the bridge by the session's Network Instance. RII
  (DetNet) asks for a router port instead.
- **Management information.** TSC Management Information can carry a
  PMIC (202) with its NW-TT Port Number (197), or a UMIC (266):
  - The SMF sends it in a Session Modification Request (IE 199), one IE
    per container.
  - The UPF answers in the Session Modification Response (IE 200).
  - The UPF notifies in a Session Report Request (IE 201) with Report
    Type TMIR (octet 5, bit 5).
  - Any session of the bridge can carry the bridge's NW-TT containers.

### The NW-TT protocol (TS 24.539 §6, §8, §9)

- **Port management messages:**
  - MANAGE PORT COMMAND (1) carries a port management list.
  - MANAGE PORT COMPLETE (2) carries the results, as optional TLV-E IEs:
    capability (IEI 70), port status (71) and update result (72).
  - PORT MANAGEMENT NOTIFY (3) carries a port status.
  - PORT MANAGEMENT NOTIFY ACK (4).
- **User plane node messages:** the same shapes, with their own message
  types (MANAGE USER PLANE NODE COMMAND, COMPLETE, NOTIFY and NOTIFY
  ACK) and their own parameter names.
- **Operations:** get capabilities (1), read (2), set (3),
  subscribe-notify (4), unsubscribe (5), and delete parameter-entry (9).
  There are also selective read, subscribe-notify and unsubscribe (6–8).
- **Results:**
  - A read returns each parameter's value, or an error with a cause:
    not supported (1), invalid value (2), value unavailable (3).
  - A set returns the parameters set and the errors.
- **Parameters:**
  - Port: txPropagationDelay; traffic class table; gate control
    (0x0003–0x000D); LLDP local (0x0040–0x0063) and remote
    (0x00A0–0x00A6); PSFP (0x00D0–0x00E1); PTP (0x00E2–0x00E9);
    DetNet interfaces (0x00F0–0x00FC).
  - Bridge: User plane node Address (0x0001) and ID (0x0003); NW-TT
    port numbers (0x0004); static filtering entries (0x0012, 0x0013);
    LLDP (0x0020–0x0024); DS-TT port neighbour discovery
    (0x0050–0x0051).

## Decision

Build the NW-TT for TSN bridges, with bridge and port management. Do not
build:

- time synchronisation (gPTP);
- gate scheduling;
- per-stream filtering and policing (PSFP);
- DetNet;
- direct reporting (DRTSC);
- clock drift reporting.

The SMF requests bridge information and relays the containers between
N4 and the PCF.

### Configuration (UPF)

- The vsData `tsn-bridges` maps an Ethernet data network's `EP_N6` (by
  its id, as `n6-ethernet-networks` does; ADR 0010) to its bridge:
  - `bridge-id`: Unsigned64;
  - `nw-tt-port`: the NW-TT port number of the network's N6 interface.
    That interface is the bridge's one NW-TT port.
  - `ds-tt-ports`: the range DS-TT ports are allocated from. The default
    is 1000–65535; it must not contain the NW-TT port.
  - `bridge-address`: the bridge's MAC address. The default is the N6
    interface's address.
- One NW-TT port per bridge follows from ADR 0010's one interface (or
  VLAN) per Ethernet network.

### Session model (UPF)

- **Bridge information.** Create Bridge/Router Info with BII, on a
  session whose Ethernet network instance has a bridge, gets a DS-TT
  port from the bridge's range. It answers with Created Bridge/Router
  Info. The port goes back to the range when the session is deleted.
  BII without a bridge, or RII, fails the establishment with cause
  "Service not supported".
- **UP Function Features.** The UPF sets TSN when at least one bridge is
  configured.
- **TSC Management Information** in a Session Modification Request goes
  to the session's bridge:
  - A PMIC goes to the NW-TT port its NW-TT Port Number names. An
    unknown port gets an answer that reports each of its parameters as
    "not supported".
  - Each answering container goes in the Session Modification Response.
  - A malformed container fails the modification with "Mandatory IE
    incorrect".
- **Notifications.** A subscribed parameter whose value changes gives a
  NOTIFY. It goes in a Session Report Request (TMIR) on the session that
  subscribed. If that session is gone, it goes on another session of the
  same bridge. If none is left, the subscription ends.
- **State.** The bridge's settable parameters, subscriptions and
  learned neighbours live in UPF memory. They are node-level, not per
  session. They are lost on restart, and the TSN AF reads them again.

### NW-TT (module `nwtt`)

TS 24.539 messages are encoded and decoded in the UPF. The SMF treats the
containers as opaque.

- **Port parameters supported** (as the capability reports them):
  - **txPropagationDelay:** read only. Without gPTP Pdelay the value is
    unavailable (cause 3).
  - **Traffic class table:** read and set. It is stored and reported,
    but has no effect without gate scheduling.
  - **LLDP local parameters** (0x0040–0x0044, 0x0060–0x0061) and
    **remote parameters** (0x00A0–0x00A4): read, set where 802.1AB
    allows it (admin status, chassis ID and its subtype, transmit
    interval and hold), and subscribe-notify. The remote ones come from
    the LLDP agent below. System capabilities and management addresses
    (0x0062–0x0063, 0x00A5–0x00A6) are answered "not supported".
  - Every other port parameter is answered "not supported".
- **Bridge parameters supported:**
  - User plane node Address and User plane node ID;
  - NW-TT port numbers;
  - static filtering entries (0x0012), which are read, set and delete
    parameter-entry. They are applied as described below;
  - LLDP (0x0020–0x0024).

  DS-TT port neighbour discovery and port-map entries (0x0013) are
  answered "not supported".
- **Static filtering entries:**
  - An entry whose port is a DS-TT port installs its MAC address (and
    VID) on that session, as ADR 0010's learning does. It is marked
    static: it is not aged and does not move to another session.
    Downlink frames to that address then reach the session before the UE
    has sent from it.
  - An entry whose port is the NW-TT port changes nothing, because
    uplink already goes out of that port. It is stored and reported.
  - Deleting an entry removes the static address.
- **LLDP agent (IEEE 802.1AB) on the NW-TT port:**
  - It runs in userspace on an AF_PACKET socket bound to the N6
    interface. That needs `sockaddr_ll`. The workspace forbids `unsafe`,
    so the socket comes from a dependency that wraps it
    (`pnet_datalink`), not from code of ours.
  - It sends LLDPDUs carrying chassis ID, port ID, TTL and system
    capabilities (bridge). They go to
    01:80:C2:00:00:0E every `lldpV2MessageTxInterval`, as
    `lldpV2PortConfigAdminStatusV2` allows. The defaults are txAndRx and
    30 seconds.
  - It keeps the neighbour it hears, until that neighbour's TTL runs
    out.
- **XDP.** `upf_n6_ethernet` passes frames to the reserved link-local
  group addresses (01:80:C2:00:00:00 to 0F) to the kernel and the LLDP
  socket, instead of flooding them to sessions. Uplink frames to these
  addresses are dropped. 802.1Q bridges forward none of them, so this
  holds for every Ethernet data network, bridged or not. DS-TT neighbour
  discovery on the UE's behalf is not supported.

### SMF

- **DNN vsData `tsc`** (off by default). An Ethernet PDU session to such
  a DNN asks for bridge information (BII). The SMF keeps the Bridge ID
  and the DS-TT port in the SM context.
- **To the PCF.** If the PCF's policy lists the TSN_BRIDGE_INFO policy
  control request trigger, the SMF sends an SM policy update
  (`repPolicyCtrlReqTriggers: [TSN_BRIDGE_INFO]`) with `tsnBridgeInfo`
  (`bridgeId`, `dsttPortNum`). It sends one after establishment, and
  another whenever the UPF has NW-TT containers for the TSN AF. The
  containers go in `tsnBridgeManCont` and `tsnPortManContNwtts` (with
  `portNum`). That covers the Session Modification Response and the
  Session Report Request (TMIR).
- **From the PCF.** `tsnBridgeManCont` and `tsnPortManContNwtts` in an
  SM policy decision (at creation or in an update notification) go to
  the UPF in one Session Modification Request, as TSC Management
  Information. `tsnPortManContDstt` is for the UE. Without the NAS side,
  the SMF logs it and drops it.

## Steps

1. PFCP: the IEs above (194–202, 266, Report Type TMIR), with builders,
   parsers and tests.
2. UPF: the `nwtt` codec (TS 24.539 messages and the parameter values
   used), with tests.
3. UPF: bridges in configuration and vsData, DS-TT port allocation,
   Created Bridge/Router Info, the TSN feature, TSC Management
   Information in modification and report, and the NW-TT state, static
   filtering entries and notifications, with N4 tests.
4. UPF: the LLDP agent and the XDP handling of link-local group frames.
5. SMF: `tsc`, BII, and the relay to and from the PCF.
6. Lab: an Ethernet session on a bridged network:
   - the bridge information comes back;
   - a UMIC reads the bridge;
   - an LLDPDU from the host in `lan` shows up as the remote neighbour;
   - the UPF's LLDPDUs reach the host;
   - a static filtering entry steers frames to a session before the UE
     has sent from the address.

## Consequences

- An SMF can make corus the PSA of a 5GS TSN bridge. A TSN AF (or CNC)
  can see the bridge, its ports and its LLDP neighbours, and can set
  static filtering entries.
- The bridge has no time synchronisation and no scheduled traffic. It
  reports that honestly: those parameters are answered "not supported"
  or "value unavailable". A TSN network that needs bounded latency
  through the 5GS cannot get it from corus yet.
- Frames between two DS-TT ports leave by the NW-TT port. ADR 0010 has
  no local switching, so UE-to-UE traffic needs a hairpinning switch on
  N6.
- The SMF's relay is real, but nothing beyond the PCF consumes it until
  a TSN AF exists.
