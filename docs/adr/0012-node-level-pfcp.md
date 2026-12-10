# ADR 0012: User plane path failure, session sets, load and overload

- Status: accepted (built)
- Date: 2026-12-10

## Context

Three node-level PFCP features of TS 29.244 are not built (UPF-COMPLIANCE
F10):

- **User plane path failure and recovery** (§5.12, Node Report with UPFR
  and UPRR). The UPF supervises its GTP-U paths with Echo Requests (TS
  29.281 §7.2.1, §20). When a remote peer stops answering, it reports a
  User Plane Path Failure Report (§7.4.5.1.3) to the SMF. It reports a
  User Plane Path Recovery Report (§7.4.5.1.5) once the peer answers
  again. The peers are gNBs, or other UPFs over N9.
- **Session Set Modification** (§7.4.7, used with SMF sets in TS 23.527).
  The request has an Alternative SMF IP Address and selects sessions by
  CP IP Address, FQ-CSID or Group Id. The UPF then sends those sessions'
  reports to the alternative address.
- **Load and overload control** (§6.2.8, §6.2.9). The SMF advertises
  LOAD and OVRL in its CP Function Features (§8.2.58, octet 5 bits 1 and
  2). The UPF then adds Load Control Information (a sequence number and a
  load metric of 0 to 100) and Overload Control Information (the same,
  plus a validity Timer and OCI Flags) to session responses and Session
  Report Requests. With load information the SMF can pick a UPF. With
  overload information it sheds that percentage of new sessions until
  the timer runs out.

Today:

- The UPF sends Echo Requests only for GTP-U path QoS monitoring (ADR
  0008), and only to the paths an SMF asked about.
- It answers Session Set Modification with Service not supported.
- It sends no load or overload information, and has no session limit
  other than its datapath maps (65,536 entries each).
- The SMF has one UPF, so load information cannot choose between UPFs
  yet.

## Decision

1. **Path supervision.**
   - Every remote GTP-U peer that a session's FAR sends to gets an Echo
     Request every `gtpu-echo-interval-ms` (default 60 s, the shortest
     TS 29.281 allows; 0 turns supervision off).
   - An unanswered Echo Request is sent again after `gtpu-t3-ms`
     (default 3 s), up to `gtpu-n3` times (default 3). If none is
     answered, the path has failed.
   - Each SMF with sessions sending to that peer then gets a Node Report
     Request: Node Report Type UPFR, and a User Plane Path Failure Report
     with the peer.
   - Echo Requests continue at the interval. The first answer from a
     failed peer sends a UPRR Node Report with a User Plane Path Recovery
     Report.
   - Supervision shares the path QoS monitoring's echo sockets. It uses
     the upper half of the sequence numbers, and QoS monitoring the lower
     half.
   - The SMF logs both reports, with the number of its sessions that
     send to the peer. What to do about them (release the sessions,
     deactivate their user plane) is left for later.
2. **Session Set Modification.**
   - The UPF matches sessions by CP IP Address: the address of the CP
     F-SEID. It does not allocate or store FQ-CSIDs or Group Ids, so
     those match no session.
   - Matching sessions' reports go to the Alternative SMF IP Address
     from then on.
   - A request without the Alternative SMF IP Address gets Mandatory IE
     missing. One with none of the three selectors gets Conditional IE
     missing.
3. **Load and overload control.**
   - The UPF takes `max-sessions` (default 65,536). It refuses sessions
     beyond it with No resources available.
   - Its load metric is its sessions × 100 / `max-sessions`.
   - At or above `overload-threshold` percent (default 80), it is
     overloaded. The reduction metric is how far the load is from the
     threshold toward 100, as a percentage, with a 60-second Timer and
     AOCI set. Falling below the threshold sends a metric of 0.
   - Each change of either metric takes a new sequence number, counted
     from the UPF's recovery time stamp.
   - An SMF that advertised LOAD or OVRL gets the newest information in
     the next session response or Session Report Request it receives,
     once.
   - The SMF advertises LOAD and OVRL, keeps the newest information by
     sequence number, and logs the load. While an overload is valid, it
     rejects that percentage of new PDU session establishments with
     5GSM cause #26, insufficient resources.
   - The four UPF settings live in `[n4]` and in vsData.

## Consequences

- With the 60-second default, a failed gNB is reported after a little
  over a minute. Operators who want faster detection set a shorter
  interval.
- Supervising every peer sends one Echo Request per peer per interval,
  whether or not traffic flows.
- Load is the share of the session capacity in use, not CPU or traffic.
  Its main use, choosing between UPFs, needs SMF support for several
  UPFs.
