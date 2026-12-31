# ADR 0026: PRINS and roaming intermediaries

- Status: accepted
- Date: 2026-12-30

## Context

The SEPP protects N32-f with TLS (ADR 0025). That is right only without
roaming intermediaries (RIs: IPX providers, roaming hubs), or with ones
that route IP and no more. With an RI that reads or changes the messages,
"PRINS shall be used" (TS 33.501 §13.1.2):

- Each message, request or response, becomes the body of a `POST
  …/n32f-forward/v1/n32f-process` (TS 29.573 §5.3.2): a JWE whose
  authenticated data (`aad`) is the message in the clear, and whose
  ciphertext has the values that RIs may not see. The clear text has an
  `encBlockIndex` in their place.
- An RI changes nothing in place: it appends a JSON Patch, signed (JWS).
  The receiving SEPP checks the signature and whether that RI may change
  those parts, then applies it. At most two RIs change a message.
- The keys come from the TLS connection of the handshake (N32-c), which
  stays end to end between the SEPPs.

What RIs themselves do "is not normative" (TS 33.501 §13.2.4.8, NOTE 1).

## Decision

### When

`EP_N32`'s `withIPX` decides, for each partner's SEPP: true is PRINS, and
only PRINS is offered and taken; false is TLS, as now. The negotiation never
falls back from one to the other: a partner that wants the other is refused,
and the operators must agree.

### Keys and contexts

- After `exchange-capability` selects PRINS, `exchange-params` on the same
  connection agrees on the cipher suite (`A256GCM`, `A128GCM`; `ES256` for
  the RIs' signatures), the policies, and the RIs' certificates. Each side
  gives an N32-f context ID.
- The master key is that connection's TLS exporter's
  (`EXPORTER_3GPP_N32_MASTER`, 64 octets). reqwest does not give access to
  it, so N32-c gets a client of its own, on hyper and tokio-rustls, which
  are in the build already. The server side has the connection.
- Four keys and four IV salts by HKDF-Expand (TS 33.501 §13.2.4.4.1): for
  requests and responses, each way. The nonce is the salt and a 32-bit
  counter that is never reused: a new exchange, with new context IDs, well
  before it ends. The old context is kept a short while for messages on
  their way.
- The keys are bound to an "N32-Context-ID", and each SEPP has its own: TS
  33.501 does not say which is meant, nor how it is written. corus takes the
  receiving SEPP's, which is the one in the messages the key protects, as
  the 16 characters exchanged. HKDF's hash is not named either: SHA-256.
  Another vendor's SEPP may differ, so this is to be checked with the first
  one; it is in one function (`N32fContext::new`).
- PRINS needs TLS 1.3 on N32-c: TLS 1.2's exporter is bound to its
  connection only with an extension (RFC 7627) that a peer may lack.
- Both SEPPs may exchange the parameters at once. §5.2.3.2's rule (the first
  FQDN goes on) is for a request that comes while one's own awaits its
  answer. When one SEPP was not awaiting, both requests are taken, and the
  SEPPs could go by different ones: then the one that gives way exchanges
  once more.
- A message received twice is refused, by its counter, as is one more than
  65536 behind the latest.
- `n32f-terminate` ends a context, and `n32f-error` tells the peer of a
  message that could not be processed. As for TLS, contexts are kept in
  memory, and a lost one is negotiated again.

### What is encrypted

- Always (TS 33.501 §5.9.3.3): authentication vectors, cryptographic
  material, location, SMS content and access tokens. By default also SUPIs
  and GPSIs, which "should" be. The operator may add to these for a
  partner, not take away from the first.
- Which parts of which message those are (the "NF API data-type placement
  mapping") is made by `cargo xtask codegen` from the OpenAPI files, whose
  schemas name the types: `Supi`, `Ncgi`, `Av5gAka` and so on. A short list
  by hand adds what a schema does not tell. A test checks that every service
  partners may use has a mapping.
- A message that the mapping does not cover is not sent: to send it in the
  clear could break the first rule.
- Besides, whatever the mapping says: headers with tokens; anything that
  looks like a subscriber's or device's identity (`imsi-…`, such as in a
  resource's ID or a callback's path); values of any type, such as a
  patch's; and a value that is encrypted elsewhere in the message.
- The receiving SEPP checks a message against its own mapping. What should
  be encrypted and is not is a `POLICY_MISMATCH`; more encryption than
  needed is taken.
- A callback is known by `3gpp-Sbi-Callback` only (TS 29.500 has the NF send
  it), so one without it is not sent.
- The two SEPPs' encryption policies "shall be equal". Each compares the
  partner's with its own; a difference is refused, or only logged, as
  configured (TS 33.501 §13.2.3.6).

Open in the specification, so to be checked with the first other vendor's
SEPP (all in `reformat.rs` and `placement.rs`):

- `encBlockIndex` is from 0; Annex B's examples are from 1.
- An empty object or array is a leaf. Members named `0`, `1`, … are an
  array's items, unless an empty object comes at their pointer first.
- The access token request is a form, for which there is no rule: its fields
  are as JSON's.
- In the exchanged policy an array's items are `*` in a pointer.

### What RIs may change

- For each RI: its FQDN, its certificates, and the JSON paths it may
  change, with wildcards; nothing unless configured. The sending SEPP's RI
  is known from the exchange, the receiving SEPP's own RI from its
  configuration.
- What an RI may change is given by operation (or callback), as names of
  headers, path variables and query parameters, and JSON pointers into the
  body, with `*` for any one name. The partner's SEPP is told it in the
  parameter exchange (`isModifiableByIpx`). What the partner's RI may change
  is taken as the partner tells it, or, if configured (`partner-modifiable`),
  compared with that; the configured one then holds.
- What a patch did is seen from the message before and after it, not from
  its operations. An encrypted value may go, if its place may be changed; it
  may not come, move, or be replaced.
- The receiving SEPP refuses a message whose signature is wrong, whose
  patch goes beyond the policy, that lacks the entry of the RI it was given
  to (someone removed it), or that has more than two. Whatever the policy, a
  patch may not add, move or copy an `encBlockIndex`.
- After the patches, a message passes the same checks as over TLS: target,
  service, origin, purpose, token's PLMN and rate. An RI cannot make one
  that its operator's SEPP could not have sent.

### Getting through an RI

- N32-f goes to the RI as an HTTP proxy, over mutual TLS, with trust anchors
  of its own: those of RIs, by RI identifier, apart from the partners' (TS
  33.501 §5.9.3.2, §13.1.2).
- N32-c goes through it by HTTP `CONNECT`, with `3gpp-Connect-Req-Info` (TS
  29.573 §5.5.2), and in it the TLS connection to the partner's SEPP. An
  RI's refusal is reported with its reason.
- RIs' own errors (§5.5.3) are taken, if signed by the RI next to the SEPP,
  and answered to the NF: only 4xx and 5xx, as an RI may refuse for the
  partner but not say yes. An RI that rejects a message on N32-f itself does
  so on its TLS connection, without a signature; the NF gets the status and
  problem it suggests, if it does.
- An RI's error report, in a message of its own, may have the SEPP end the
  context, and begin again or not. If not, the SEPP does not until the
  partner does, or it is restarted. The answer to a report is not protected:
  with this SEPP's keys, the RI could pass it off to the partner as the
  answer to another request.
- A partner that has lost the context says so in the outer answer
  (`CONTEXT_NOT_FOUND`), and the context is negotiated again, whoever the
  `Server` header names: an RI may not relay it.

Read this way here, where the specifications leave room:

- `CONNECT` goes over TLS to the RI, as N32-f does; they speak of TCP only.
- The SEPP's own RI signs every message it passes on, even unchanged, or the
  partner refuses it. The receiver's RI need not, if it changes nothing.

### With the rest of the SEPP

Telescopic and hidden names (ADR 0025) are applied before a message is
protected, and undone after it is opened: RIs and policies see the names
the partner sees.

### corus has no RI

An RI is another company's system. The tests have a small one, which
patches and signs, and misbehaves on request; it is not a product.

### Managed objects

`withIPX` on `EP_N32`: PRINS with that partner. Without an RI of this
PLMN's (`intermediary`), the partner has the only ones. The rest is vendor data `corus-sepp`: the RIs
(FQDN, address, trust anchor, certificates for signatures), and for a
partner its RI, the encryption policy and the RI's modification policy.
`EP_N32.n32fPolicy` is a string without a defined content, so not used.

## Steps

1. **Contexts.** The N32-c client with the exporter, `exchange-params`,
   `n32f-terminate`, `n32f-error`, key derivation, renewal, replay
   protection. **Done** (`nf/sepp/src/{n32c,prins}.rs`); `prins` on a peer
   in the SEPP's own configuration turns it on, and no messages are sent to
   that peer yet.
2. **Messages.** The placement mapping from the OpenAPI files, reformatting
   both ways, JWE, the policies' exchange; two SEPPs without an RI. **Done**
   (`nf/sepp/src/{placement,reformat,jwe,n32f}.rs`,
   `xtask/src/codegen/placement.rs`). A partner's SEPP has
   `encrypt-identities` (true) and `policy-mismatch` (`refuse` or `warn`).
3. **Intermediaries.** TLS to the RI, `CONNECT`, signed modifications and
   their policy, RIs' errors; tests with one RI and with two. **Done**
   (`nf/sepp/src/{ri,modify}.rs`; the tests' RI is in
   `nf/sepp/tests/common`). The configuration has `[[intermediaries]]`, and
   a partner's SEPP its `intermediary`, `modifiable` and
   `partner-modifiable`.
4. **The roaming test** (AMF, two networks) over PRINS through an RI, as
   well as over TLS. `withIPX` is accepted from this step on. **Done**
   (`nf/amf/tests/visited_network_prins.rs`), with an RI of each PLMN's:
   neither can read who the UE is.

## Not done

- Requests that a roaming hub starts itself (TS 29.573 §5.5.3.5), such as to
  deregister a UE: it would speak for a partner without that partner's
  SEPP. They are refused.
- An RI's request to move to another RI (`alternativeRi`): it is logged only.
- Another of the partner's SEPPs than the one asked for, to which an RI leads
  a `CONNECT` (`p-sepp-fqdn`): the connection is refused.
- Security profiles (PSEPRO): 3GPP defines none.
- IPsec (NDS/IP) instead of TLS toward the RI: the operator's network can
  provide it below the SEPP.
- gzip on N32-f.
