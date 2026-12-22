# ADR 0020: The HSS and IMS subscriber data

- Status: accepted
- Date: 2026-12-17

## Context

corus is to get an IMS that is integrated with the 5GC from the start: its
NFs use service-based interfaces, not a SIP server with Diameter added on.
An IMS needs a subscriber database for IMS identities and service
profiles, and that database is the HSS:

- In 5GS the HSS keeps its IMS role: "HSS functionality for IMS shall
  continue to be as standalone regardless if it is co-located or
  implemented as part of the UDM" (TS 23.228 Annex Y.0). The 6G study keeps
  it too: "IMS subscriptions are stored and managed through the HSS"
  (TR 23.801-01 V0.11.0 §6.12.1.1.10).
- IMS nodes reach the HSS over SBI: N70 for the I-CSCF and S-CSCF, N71 for
  the IMS AS, N72 for the DCSF, all with `Nhss_ims*` (TS 23.228 Annex AA,
  TS 29.562). These replace Cx and Sh.
- The UDR's subscription data (`Nudr_DR`, TS 29.505 V20.0.0) has no IMS
  resources: no IMPI, IMPU, service profile or iFC.

What we want to avoid is two NFs that each hold subscriber data and need
to be kept in sync. The specifications avoid it by dividing the data
between HSS and UDM, so that no piece is held by both:

- A single repository holds the long-term key and the SQN. The key never
  crosses the HSS–UDM interface (NU1). If the key is in the 5GS-UDR, the
  UDM computes the HSS's vectors, IMS-AKA among them, through
  `Nudm_UEAuthentication_GetHssAv` (TS 23.632 §5.2.1 option 2, §5.2.3).
- The HSS gets 5GS state from the UDM when it needs it, and does not copy
  it: T-ADS, location, user state, reachability, IMEI, SRVCC data, P-CSCF
  restoration (TS 23.632 §5.4).
- In deployments without EPS, the HSS's data store "may store only IMS
  profile information and IMPI-IMSI associations" (TS 23.632 §5.4.0).
- "The 5GS-UDR and EPS-UDR may be collocated, forming a common
  repository". The HSS uses Ud with the EPS-UDR, and the HSS's Nudr access
  (NU2) "is not a replacement of the Ud interface" (TS 23.632 §4.1, §4.2).
- An SBI-capable HSS may be stateless, with its data in a UDR over Ud
  (TS 29.562 §5).
- Ud (TS 29.335) is LDAP for data access (RFC 4511, with RFC 5805
  transactions for one subscriber at a time) and SOAP over HTTP for
  subscriptions and notifications (Annex A). The directory schema is
  defined per application type (TS 29.335 §7.1), and its standardisation
  is out of 3GPP's scope (TS 23.335). The entities and relationships it
  uses follow the UDC Common Baseline Information Model (TS 32.182).

corus has no EPC today. If one is ever built, it will need an HSS for S6a
(and S6d, SWx), and that should be the same NF.

## Decision

### The HSS NF

A new NF, `nf/hss`. It is a UDC application front end and keeps no
subscriber data of its own: everything it reads or writes is in the UDR,
over Ud.

- **It serves the IMS over SBI.** `Nhss_imsUECM`, `Nhss_imsSDM`,
  `Nhss_imsUEAU` and `Nhss_imsEE` (TS 29.562), on N70, N71 and N72. It
  has no Diameter Cx or Sh.
- **It uses the UDM over NU1.** As a consumer (TS 23.632 §6.2):
  - `Nudm_UEAU` GetHssAv (`/{supi}/hss-security-information/IMS_AKA/generate-av`);
  - `Nudm_MT` (domain selection, location, user state, 5G-SRVCC info);
  - `Nudm_UECM` (P-CSCF restoration trigger, Get, Update);
  - `Nudm_SDM` and `Nudm_EE`.

  The identifier towards the UDM is an IMSI-based SUPI (TS 23.632 §4.4).
- **It serves `Nhss_*` to the UDM (TS 29.563) only once there is an EPC.**
  These services exist for EPS procedures: cancelling the MME, EPS vectors
  and monitoring events.
- **An EPC later adds Diameter to the same NF.** That means S6a, S6d and
  SWx (TS 29.272, TS 29.273). EPS profiles then go into the UDR over Ud
  like the IMS data. EPS vectors also come from the UDM (`EPS_AKA` in
  GetHssAv), so the HSS never handles K.
- **Discovery.** It registers with the NRF as NF type `HSS`, with
  `HssInfo` (IMPI and IMPU ranges, or an HSS Group ID). It discovers the
  UDM through the NRF (TS 23.632 §4.6).
- **Configuration.** From an `HSSFunction` (TS 28.705), as ADR 0021
  describes for the IMS NFs.

### The data store is the UDR

The UDR serves the same store over two interfaces. It is the 5GS-UDR and
the EPS-UDR collocated (TS 23.632 §4.1).

- **Nudr (N35) for the UDM, PCF and NEF.** This is unchanged:
  `Nudr_DR` over the TS 29.505 documents in `corus-subscriber-store`.
- **Ud (TS 29.335) for the HSS:**
  - An LDAP server: Bind (simple, with the FE or FE cluster identifier),
    Search, Add, Modify, Delete, Abandon, and RFC 5805 transactions.
  - SOAP Subscribe, which the HSS posts to the UDR, and SOAP Notify, which
    the UDR posts to the HSS when subscribed data changes. The UDR already
    follows the store's change feed for Nudr's `subs-to-notify`, and Ud
    notifications come from the same feed.
- **Our own directory schema, built on TS 32.182.** It has an end user
  (`udcEndUser`) with its identifiers (SUPI, IMSI, MSISDN, IMPI, IMPU),
  and under it the user's service data as documents (`udcDocument`): each
  holds one TS 29.562 data type as JSON, the same document the store
  keeps, so Ud adds no second representation. EPS profiles join them
  when there is an EPC. The layout is in `crates/ud` (`schema`). The IMS
  documents carry the data that `Nhss_ims*` serves:
  - implicit registration sets;
  - service profiles and iFC (or shared iFC set references);
  - PSIs;
  - repository data;
  - and the HSS's run-time state: the S-CSCF assignment, IMS registration
    state, restoration info, and IMS AS registrations.

  Repository data and subscriptions to changes are keyed: a subscriber
  has many, each a document below `cn=<resource>` (`key=<key>`). The HSS
  writes them: repository data is the IMS ASs' own data, as Sh's was.
- **No duplicates.** The IMSI and MSISDN in the Ud view are read from
  the same rows as the TS 29.505 documents. They are read-only over Ud.
- **No keys over Ud.** The keys stay in the 5G authentication
  subscription and are read only by the UDM. The encryption of K over Ud
  (TS 29.335 §8) therefore never comes up.
- **The HSS does not use NU2** (`Nudr` towards the 5GS-UDR). TS 23.632
  uses it only for EPS vectors and SRVCC data, and the UDM provides both.
- **The UDR serves `Nudr_GroupIDmap` for IMPI and IMPU.** The NRF uses it
  to resolve an IMS identity to an HSS Group ID (TS 23.501 §6.2.11,
  TS 23.228 AA.3.3).

ADR 0005 says the UDR serves its data through `Nudr_DR` "and nothing
else". This ADR adds Ud. Ud is specified by 3GPP, so the rule that NFs
expose only specified interfaces still holds.

### Provisioning

As in ADR 0005, provisioning writes the store through
`corus-subscriber-store`. It does not go through Ud or Nudr. The console
gains the IMS part of a subscriber:

- **IMS on or off.**
- **A service profile reference.** Operators keep a few profiles, not one
  per subscriber.
- **Identities.** By default they are derived as TS 23.003 §13 describes
  for a UE without an ISIM:
  - IMPI `<IMSI>@ims.mnc<MNC>.mcc<MCC>.3gppnetwork.org`;
  - a SIP IMPU in the same form;
  - a `tel:` IMPU from the MSISDN.

  Operators can set explicit IMPUs.

The MSISDN appears in both the 5G GPSIs and the IMS `tel:` IMPU. It is
stored once and checked on write, like the existing cross-document rules
of ADR 0005.

### Ud security

TS 29.335 §8 leaves Ud's security to the IP layer (TS 33.210). LDAP over
TLS is optional (RFC 4513). corus runs Ud inside the cluster network, as
it runs N35, and a deployment can add IPsec or a service mesh. LDAP
simple-bind passwords and SOAP UsernameTokens come from configuration.

## Alternatives considered

- **The HSS inside the UDM.** TS 23.228 Annex Y.0 allows it, and it would
  hold no more and no less data. It was rejected for three reasons:
  - It would mix two NF types, and their NRF profiles, in one NF.
  - It would put the IMS's load and failures on the UDM.
  - An EPC's HSS would then have to be built inside the UDM as well.
- **The HSS reading the store through `corus-subscriber-store`,** as the
  console does. This needs no new UDR interface, but it puts our private
  store layout inside a 3GPP NF. Ud keeps a defined boundary between
  front end and repository, and an HSS from another vendor could use it.
- **An HSS with its own database.** IMSI, MSISDN and IMPI associations
  would live in two places and have to be synchronised. This is the
  problem this ADR exists to avoid.
- **Diameter Cx and Sh for IMS nodes.** Annex AA makes them unnecessary,
  and TR 23.801-01 §6.12.3 rules out new Diameter reference points in
  6G.

## Consequences

- The UDR becomes an LDAP server and a SOAP client and server, besides its
  HTTP/2 SBI. That is a second protocol stack to build and test.
- The directory schema is corus's own, like any UDC schema. An HSS from
  another vendor would need to be adapted to it.
- The HSS is stateless and scales horizontally. Instances in an HSS Group
  share the UDR's data, so subscriptions to them are not bulk
  subscriptions (TS 29.562 §5).
- The UDM gains NU1 provider work: GetHssAv for `IMS_AKA`, the `Nudm_MT`
  operations, `restore-pcscf`, and the HSS as an `Nudm_SDM` and `Nudm_EE`
  consumer.
- The NRF gains `HSS` profiles, and the UDR gains `Nudr_GroupIDmap` for
  IMS identities.
- The design holds for Rel-20: the HSS, UDM and UDR specifications have
  only corrections there. It is not yet known whether Rel-21 (6G) will
  combine the 5G and 6G UDM or derive IMS identities from a 6G identity
  (TR 23.801-01 §6.12.1.1.12, KI#17). To keep those open, identity
  derivation and the HSS–UDM calls are kept behind their own modules.
