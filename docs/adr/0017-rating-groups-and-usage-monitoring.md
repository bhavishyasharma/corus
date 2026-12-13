# ADR 0017: Rating groups and usage monitoring in the SMF

- Status: accepted
- Date: 2026-12-13

## Context

The PCF's SM policy decision (TS 29.512) carries two kinds of data that
the SMF ignores today:

- **Charging data** (`chgDecs`, `ChargingData`), referred to by PCC rules
  (`refChgData`). Each gives:
  - a rating group, and optionally a service identifier;
  - online and/or offline charging;
  - the metering method (volume, duration, both, or event);
  - the reporting level: per rating group, or per rating group and
    service.
- **Usage monitoring data** (`umDecs`, `UsageMonitoringData`), referred to
  by the session rule or by PCC rules (`refUmData`). Each gives:
  - a monitoring key (`umId`);
  - volume and time thresholds;
  - a monitoring time, and the threshold to apply after it;
  - the PCC rules excluded from session-level monitoring.

  The SMF reports to the PCF (trigger US_RE, `accuUsageReports`) when a
  threshold is reached, when the PCF asks, and when monitoring or the
  session ends.

How the SMF charges today:

- A PDU session has one usage rule at the UPF, URR 1, on every PDR. It
  measures everything: the session's totals, accounting, and charging.
- All the session's traffic is charged under one rating group (1).
- Online charging has one quota, enforced by URR 1. When it is used up,
  the UPF stops the whole session.
- The SMF sums the Usage Reports of a PFCP message into one measurement,
  whichever URR made them.

The UPF can do more:

- A PDR can name several URRs, and each URR measures only the PDRs that
  name it (UPF R3).
- Each URR has its own volume quota and threshold, and reports on its
  own. Time-based measurement is UPF R4b, used by H6b.

An uplink classifier (ADR 0016) measures its breakout with its own URR 1.

## Decision

### URRs

- **URR 1 stays the session's total.** It is on every PDR and has no
  quota. It feeds the session's usage, accounting (DN-AAA, RADIUS),
  condition changes and the usage the SMF queries.
- **A charging URR per reporting key.** The key is the rating group, or
  the rating group and service identifier when the reporting level is per
  service. Each charging URR goes on the PDRs of the PCC rules charged
  under that key.
- **A default rating group** (configured, 1 by default) for all other
  traffic:
  - the default PDRs;
  - PCC rules without charging data.

  It has a charging URR of its own.
- **A URR per usage monitoring key:**
  - A session-level key goes on every PDR except those of the excluded
    PCC rules.
  - A rule-level key goes on the PDRs of the rules that refer to it.
- **URR IDs:**
  - 1: the total.
  - From 2: charging and monitoring URRs. They are allocated in the SM
    context and freed when the last rule using them goes.
  - The IDs are kept with the context.
- **Removing a URR** returns its last usage in the Session Modification
  Response. That usage is reported (to the CHF or the PCF) as if the URR
  had reported it.
- **Usage reports are read per URR**, with each URR's own triggers.

At an uplink classifier, the routed rules' PDRs get the same charging and
monitoring URRs, with the same IDs. Usage is summed per URR ID across the
two UPFs. Quotas and thresholds are enforced at the anchor only, as in
ADR 0016.

### Charging (CHF, TS 32.291)

- `multipleUnitUsage` carries one entry per reporting key with usage. The
  rating group's entry has a `usedUnitContainer` for each service (with
  its `serviceId`), or one for the whole rating group.
- **Offline keys:** reported, never asked for units.
- **Online keys:**
  - The CHF grants per rating group (`multipleUnitInformation` has no
    service identifier), so an online rating group is measured whole, by
    one URR, which its quota goes on. Service-level reporting applies to
    offline keys.
  - The default rating group is always asked for: the CHF decides
    whether it is charged online.
  - The SMF asks for units for each key: in the initial request, and when
    a key first appears. Until the grant comes, the new key's traffic
    passes without a quota.
  - A grant for a key (`multipleUnitInformation`) goes to its URR: the
    volume quota and threshold.
  - The validity time is timed per key.
  - QUOTA_THRESHOLD, QUOTA_EXHAUSTED and VALIDITY_TIME report and ask for
    the key concerned only. A periodic report (TIME_LIMIT) and the
    charging conditions (H6) cover all keys.
- **Nothing more for a key** (a final unit indication to terminate, or a
  refusing result code):
  - The default rating group: the session is released, as now.
  - Any other key: its URR keeps a zero quota, so the UPF stops that
    traffic, and the SMF stops asking. A re-authorisation from the CHF
    asks again for every key.
- **A key no rule uses any more:** its last usage goes in the next
  request, and its URR goes.
- **A session in place when this is deployed:** no release has carried
  the single-URR layout, so it is not migrated. A context kept from
  before has no charging URRs at its UPF; on restore it is released
  (REACTIVATION_REQUESTED), and the UE sets it up again.

### Usage monitoring (PCF, TS 29.512)

- **The threshold.** Each monitoring key's volume threshold (total,
  uplink or downlink) goes to its URR as a Volume Threshold. When it is
  reached, the SMF sends the PCF an update with US_RE and an
  `accuUsageReports` entry for the key: the usage since the last report.
  The key is then disarmed until the PCF provides it again (in `umDecs`,
  even with the same threshold). Reports go only if the PCF armed US_RE.
- **Counting.** Monitoring URRs do not report periodically, so the UPF
  counts a threshold from the last report to the PCF. The SMF counts each
  key's usage from the UPF's reports, queries and removals. At an uplink
  classifier, monitoring URRs have no threshold and report periodically;
  their usage counts when it reaches the SMF, so a threshold crossed by
  it is seen at the next report.
- **A monitoring time** (`monitoringTime`, with `nextVolThreshold`): at
  that time the SMF takes the usage so far (Query URR). It reports it
  with the next report, separately from what comes after (`nextVolUsage`
  and its uplink and downlink parts). The next threshold then applies.
- **The PCF asks for the usage now** with `lastReqUsageData` (some keys
  by `refUmIds`, or all with `allUmIds`): the SMF takes the usage so far
  (Query URR) and reports it. The keys stay armed.
- **The session-level key** goes on the default PDRs and on the PCC
  rules' PDRs, except those in its `exUsagePccRuleIds`. Set or changed
  during the session, the default PDRs' URRs are updated.
- **A key removed** from the decision, or the session ending: the last
  usage of the key is reported. At the end of the session it goes in the
  SM policy delete request.
- **Time thresholds** (`timeThreshold`, `nextTimeThreshold`, H6b): the
  monitoring URR measures duration too, with TIMTH and the Time
  Threshold, and `inactivityTime` as its Inactivity Detection Time, so
  that time without traffic is not counted. Reports of a key monitored by
  time carry `timeUsage` (and `nextTimeUsage` after the monitoring
  time).

## Steps

1. **Rating groups, offline.**
   - Parse charging data and `refChgData`.
   - Charging URRs: the default rating group's and one per key, on their
     PDRs, also at an uplink classifier.
   - Usage reports read per URR.
   - `multipleUnitUsage` per key, with service identifiers at the
     service reporting level.
   - The default rating group in the configuration.
   - A key's URR removed when its last rule goes, its last usage
     reported.
   - Until step 2, online charging kept its single quota on URR 2, the
     default rating group's.
2. **Online per rating group.**
   - Units asked for per online key; grants to their URRs.
   - Validity, threshold and exhaustion per key.
   - Final units per key.
   - Re-authorisation for all keys.
3. **Usage monitoring.**
   - Parse usage monitoring data, `refUmData` and `exUsagePccRuleIds`.
   - Monitoring URRs with volume thresholds.
   - US_RE reports to the PCF, monitoring time, and reports on request.
   - Removal, and the report at release.
4. **Time (H6b).**
   - Charging and monitoring URRs measure duration.
   - Time quotas and thresholds, and the time used, per rating group.
   - The quota holding time: QHT, the quota given back, START, and units
     asked for again.
   - Monitoring by time, with the inactivity time.

## Consequences

- A session has more URRs, and each PDR names up to four: the total, a
  charging key, and a session-level and a rule-level monitoring key.
- The CHF sees each service's usage, and can grant, limit and stop each
  service on its own.
- The PCF can manage usage against a subscriber's allowance.
- Rating groups at the classifier are measured there but not limited
  there.
