# ADR 0008: QoS monitoring in the UPF

- Status: accepted (steps 1 to 3 built)
- Date: 2026-12-08

## Context

TS 29.244 asks the UPF to measure QoS for the SMF in three ways:

- **Per QoS flow per UE** (§5.24.4, §5.39). The SMF provisions a Session
  Reporting Rule (SRR) holding QoS Monitoring per QoS flow Control
  Information: QFIs, the Requested QoS Monitoring (what to measure),
  Reporting Frequency (event triggered, periodic), thresholds, Minimum
  Wait Time and Measurement Period. The UPF answers with QoS Monitoring
  Reports in Session Report Requests. The parameters are:
  - packet delay (QFQM): DL, UL and round trip, UE to PSA. The UPF puts
    timestamps in the PDU Session Container (the QMP flag, TS 38.415) of
    downlink packets, or of dummy G-PDUs. The gNB adds the Uu and N3
    delays and returns them in uplink containers;
  - data rate (QMDRM): the flow's UL and DL throughput over its averaging
    window. This is the UPF's own count;
  - congestion information (QMCON) and available bitrate (QMABR): values
    the gNB reports in uplink containers. QMABR also needs direct
    reporting to an AF or a Local NEF (DRQOS).
- **Per GTP-U path** (§5.24.5, GPQM). In Association Setup or Update, the
  SMF asks for packet delay towards GTP-U peers or interface types. The
  UPF measures it with Echo Request round trips (RTT/2 plus its own
  processing time) and reports in Node Report Requests. With GTPUPM, a
  session's packet delay is the sum of the path delays (the "N3/N9 Delay
  Result" in the container, plus the Transport Delay Reporting IE on
  UL PDRs).
- **UE level measurements** (§5.15A, ULM) to a trace collection entity.
  These are packet delay monitoring sent elsewhere.

corus has none of this. The UPF does not parse SRRs, its XDP programs
neither read nor write the container's QMP fields, and the test gNB
(UERANSIM) sends no QMP. The UPF does already count each QoS flow's
octets per direction in XDP (the `USAGE` map, keyed by session and QFI),
and its N3 path already sends Echo Requests (for neighbour resolution and
path supervision).

## Decision

Build it in steps. Each step must be testable in CI without a gNB that
implements QMP, and each step advertises its feature flag only when it is
complete.

1. **SRRs and data rate monitoring (QMDRM).**
   - Create, Update and Remove SRR; a full replacement of the list on
     Update (§5.39.2).
   - The PFCP IEs: SRR ID, QoS Monitoring per QoS flow Control
     Information, Requested QoS Monitoring, Reporting Frequency, Packet
     Delay Thresholds, Data Rate thresholds, Minimum Wait Time,
     Measurement Period and QoS Monitoring Report/Measurement.
   - Data rate comes from the `USAGE` counters. The UPF samples them each
     averaging window (the QER's Averaging Window, else 2000 ms) and
     keeps the last rate. Event-triggered reports are sent at or above
     the threshold, no more often than the Minimum Wait Time. Periodic
     reports are sent each Measurement Period. A report is also sent when
     monitoring stops (§5.24.4.3).
   - The work is all in user space; XDP is unchanged.
   - Tests: the n4_session tests with the Memory datapath, plus a lab
     check that a periodic report carries a rate for traffic the test
     sends.
2. **Per GTP-U path packet delay (GPQM).**
   - GTP-U Path QoS Control Information in Association Setup and Update.
   - An Echo Request per monitored peer (and DSCP) each period, with the
     RTT measured in user space.
   - GTP-U Path QoS Reports in Node Report Requests: immediate, periodic
     and event-triggered (average, minimum and maximum, with the Minimum
     Wait Time).
   - Tests: the lab's gNB network namespace answers echoes, so this
     works in CI.
   - As built: the echoes go from sockets of their own on the N3
     addresses (ephemeral ports, which the XDP program passes up), one
     per second per path. Threshold checks use the last 10 delays. The
     UPF's processing time is taken as 0: the XDP datapath adds
     microseconds, below the reports' millisecond resolution.
3. **Per QoS flow packet delay (QFQM).**
   - Downlink: user space sends dummy G-PDUs (no T-PDU) with the QMP flag
     and a DL Sending Time Stamp (NTP). They go out each Measurement
     Period on each monitored flow's tunnel. This follows §5.24.4.3's
     dummy-packet option rather than stamping payload packets in XDP,
     which would need a wall clock in the program and would make the
     container grow at line rate.
   - Uplink: XDP checks for a container with the QMP flag. When present,
     it copies the timestamps and delay fields (DL delay result, UL
     delay result, UL sending time stamp, the received time) into a
     per-flow map before decapsulating. User space computes UL, DL and
     round-trip delay (TS 23.501 §5.33.3.2) and reports them like data
     rate, including a measurement failure when nothing comes back
     within the Measurement Period.
   - GTPUPM uses the step-2 path delays plus the "N3/N9 Delay Result".
   - Tests: the lab's scripted gNB (Python) answers QMP packets the way
     TS 38.415 describes. UERANSIM cannot.
   - As built: XDP does not copy the fields into a map. It passes an
     uplink G-PDU whose UL PDU session container has the QMP flag to
     userspace (one flag check; at most one such packet per second per
     monitored flow), which reads the time stamps, stamps T4 on receipt
     and forwards the T-PDU, if any. The N3 round trip is
     (T4 - T1) - (T3 - T2), so the gNB's clock need not be synchronised
     with the UPF's; each direction is half of it, plus the gNB's DL or UL
     Delay Result. A Measurement Period with no answer is reported as a
     measurement failure (PLMF). GTPUPM (Transport Delay Reporting, the
     N3/N9 Delay Result) is not built and not advertised.
4. **Later, each on demand:** congestion information (QMCON) and
   available bitrate (QMABR), which only relay values the gNB reports;
   direct reporting to an AF or a Local NEF (DRQOS, an SBI client in the
   UPF); UE level measurements (ULM, with trace); and Remaining Data
   Reporting.

The SMF side, as built (SMF compliance F8d): the PCF's QoS monitoring
data (TS 29.512 `QosMonitoringData`, which PCC rules name in
`refQosMon`) maps to SRR 1. There is one QoS Monitoring per QoS flow
Control Information per data in use, on the QFIs of the rules that
refer to it. The SMF creates the SRR at establishment, and updates or
removes it as policy updates change the data. The UPF's QoS Monitoring
Reports go to the data's `notifyUri` as `QOS_MON` event notifications,
or else to the PCF in `qosMonReports` (trigger `QOS_MONITORING`), and to
`QOS_MON` subscribers of Nsmf_EventExposure. A subscription alone does
not start any measuring: only the PCF's data does.

## Consequences

- The first two steps need no XDP changes, so they carry no verifier
  risk.
- Step 3 adds one more container shape to the XDP uplink parser, behind
  the QMP flag. The datapath's own packets need no changes.
- Packet delay depends on the gNB's clock and its QMP support. Lab tests
  can check the arithmetic and the reporting, but not real radio delay.
