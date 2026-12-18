# Offline long-term verification

An auditor needs to distinguish when a meter claims a reading occurred, when
an independent authority saw a commitment to the package, and when the
auditor is evaluating it. The Chargy EVQI profile keeps these times separate.
It wraps the original [Verification Evidence Package](VerificationEvidencePackage.md)
and produces a separate, optionally signed assessment. The original package,
its signatures and all four [report versions](VerificationReport.md) stay byte-identical.

## Reproduce the example

After installing the project dependencies, run

```sh
npm run build
node scripts/create-long-term-example.mjs
```

The example writes `historical-session.vepl`, `long-term.json` and
`long-term.cose` in `artifacts/long-term/`. All keys are publicly known
test keys. All dates and retirement rules are fictitious.

| Evaluation | Expected archive result |
| --- | --- |
| 2027, ES384 timestamp over the original VEP | `preserved` |
| 2030, ES384 deprecated | `renewalRequired` |
| 2045, no successor before the 2035 prohibition | `broken` |
| 2045, renewed with ML-DSA-65 and SHA-512 in 2031 | `preserved` |

The historical OCMF authorization can still be supported even though the
meter algorithm is forbidden for new use in the simulated 2045 policy.
A successful archive result alone says nothing about the energy balance.

## Producer and independent time authority

```ts
// Archive operator. Start with a signed VEP or a previously verified VEPL.
const request = createEvidenceTimeRequest(archive, "SHA-512");

// At the external authority, under its own clock and key controls.
const token = signEvidenceTimeRequest(request, trustedUtcMilliseconds, authorityKey);

// Back at the archive operator.
const candidate = appendEvidenceTimestamp(archive, token);
const report = await verifyLongTermEvidence(candidate, {
    trust: { trustedManifestSigner, trustedReportSigner },
    verification: localVerificationOptions,
    timeAuthorities: [previousAuthority, currentAuthority],
    policy: independentlyApprovedHistory,
    evaluatedAt: evaluationUtcMilliseconds
});
```

Send only the request to the authority. Never let the requesting archive
operator supply its issuance time. The authority must protect its private
key, operate a trustworthy clock and prevent backdating. A local signature
with an arbitrary timestamp cannot establish that these controls exist.
The library performs no network lookup. The serial COSE chain uses the
Chargy profile. Parallel rounds in v3 also accept the pinned RFC 3161
profile below. The library does not validate RFC 4998 Evidence Records,
certificate paths, CRLs or OCSP responses or operate a timestamp service.

Use independent public keys for the time authority and VEP producer.
The verifier rejects an authority key shared with the manifest or report
signer. The operator must also check organizational independence. Include
every previous authority needed by the chain. Retain the original public
keys and the provider implementations for offline verification.

Before renewal, verify the existing archive against its independently
stored `expectedArchiveSha512`. After renewal verify the new candidate
and record its new digest externally. An older valid prefix can otherwise
be replayed. Keep the prior archive until these checks succeed.
`appendEvidenceTimestamp` and `extractOriginalEvidencePackage` check
structure only. They convey no trust.

## External policy

All timestamps are integer UTC Unix milliseconds. Supply a policy ID,
positive integer version and the following two lists from a locally
authenticated source. The signed assessment contains their full snapshot
and the SHA-256 of the canonical JSON policy. Never use an assessment to
authorize its own rules, keys or evaluation time.

- `algorithms` contains exact names, `validFrom`, `deprecatedFrom` and
  `forbiddenFrom`. Use COSE algorithm names such as `ES384`, `ML-DSA-65`
  or `ML-DSA-44-Ed25519`, the timestamp digest names `SHA-384` and
  `SHA-512`, and the OCMF profile as recorded in the verified report.
  Set an unused retirement cutoff to null. The start and both retirement
  cutoffs are inclusive. Before the start the algorithm is forbidden.
  Each complete signature profile must be explicitly assessed, including
  its internal hash and any hybrid components. Rules are monotone within
  one policy version. Do not infer security from a key size or a name.
- `keys` contains `keyId`, `validFrom`, exclusive `validUntil`, inclusive
  `revokedFrom` or null, and inclusive `checkedThrough` for revocation coverage.
  Use `longTermKeyId(publicKey)` for COSE public-key thumbprints and the
  lowercase SHA-256 of DER SPKI for OCMF keys. A policy entry describes key
  history. It cannot grant an authority role or prove a meter binding.
  Earlier effective revocations from replayed evidence take precedence.
  Only use null for a revocation with a reviewed status history. Omit a key
  if its history is unknown.

Missing rules return `unknown`, expired status information returns `stale`.
The policy is the auditor's knowledge at review time, including retrospective
revocations. Retain older signed assessments when revising a policy. This
profile does not reconstruct the date a revocation first became public.

## Reading the result

- A trusted manifest signer is mandatory. The original VEP decoder enforces
  all present or required report signatures. The verifier reruns the original
  data with local verification options or the independently pinned VEP
  policy digest `approvedPolicySha256`. This digest is distinct from the
  long-term policy hash. Check `policyMatches`, `reportMatches` and
  `reproduced` independently of archive preservation.
- Each timestamp must cover the exact package and all earlier entries in
  order, including [endorsements](EvidenceEndorsements.md#in-the-timestamp-chain). Times must increase strictly and cannot be in the future. Unknown
  authorities, invalid signatures, malformed archives, wrong imprints or a
  mismatched externally pinned head cause verification to throw.
- The verifier checks the timestamp signature algorithm, key and imprint
  hash at issuance and at the next handover or evaluation. The continuity
  rule requires the key to remain valid through that handover. A prohibited
  algorithm, invalid key interval or effective revocation breaks continuity.
  A later timestamp cannot close that gap. Missing coverage leaves continuity
  unproven. A timely successor can replace a deprecated protector.
- `firstProvenAt` is the earliest supported upper bound on the existence
  of these bytes. An ordinary VEP has no such bound, even with signed
  `createdAt`. Broken or unproven chains return null. An archive timestamp
  establishes neither the actual meter clock nor the exact signature time.
- `manifest` and `reportSignature` compare the respective signer at the
  first supported proof and at evaluation. Expiry or deprecation of a
  producer is independent of continuity of the archive protection.
- `measurements` refers to **locally replayed** OCMF readings by JSON
  Pointer and document hash. A mathematical signature alone cannot establish
  historical authorization. `supported` requires a verified historical
  association covering that reading and acceptable key and algorithm
  assessments at both the claimed measurement and proof times. An invalid
  assessment at measurement yields `rejected`. A later revocation before
  the first proof can leave the result `unproven`. A measurement after
  the proof or evaluation is a `chronologyConflict`. Current-only bindings
  cannot establish historical support. Readings without verified OCMF
  metadata are counted in `unassessedReadings`, including other formats.
- The [JSON Schema](../schemas/long-term-verification-v1.schema.json) is
  available at `./long-term-verification.schema.json`. Use
  `serializeLongTermReport` for canonical JSON. `signLongTermReport`
  accepts only fresh frozen local results and attaches deterministic mCBOR
  in COSE_Sign1. `verifyLongTermReport` checks the exact expected result
  under a caller-selected signer. Regenerate the assessment independently
  to check its content. A signature on a negative finding remains valid.

## Historical signatures and publications in v2

Pass `history` to opt into the [v2 assessment](../schemas/long-term-verification-v2.schema.json)
exported as `./long-term-verification-v2.schema.json`. Omitting the option
keeps the v1 assessment and its OCMF-only measurement coverage. Both versions
use the same archive, time tokens, COSE content type and report functions.
Dispatch on the signed `@context`. Neither changes the original verification
report. The additional example files are `ev-history.vepl`, `ev-history.json`
and `ev-history.cose`. Run the [regression cases](../tests/SignatureHistory.tests.ts)
with `npm run test:node -- tests/SignatureHistory.tests.ts`.

```ts
const options: LongTermVerificationOptionsV2 = {
    evaluatedAt, policy, timeAuthorities, trust: { trustedManifestSigner },
    verification: { evPublicKeys, meterKeyTrust },
    history: { bindings: [{
        profile: "confirmation", role: "electricVehicle", subject: vehicleId,
        keyId: approvedKeySha256, validFrom, validUntil
    }] }
};
const result = await verifyLongTermEvidence(archive, options);
const counters = result.signatures.filter(s => s.role === "stationCountersignature");
```

Authorize the replay configuration, key histories and bindings independently.
Never populate the allowlist by copying a report or importing the input's
public keys. The signed assessment contains the ordered `history` snapshot
and its canonical JSON digest `historySha256`. Compare it and `policySha256`
to independently approved values. A binding is scoped to the exact profile,
role, subject and SHA-256 key fingerprint. Windows are UTC milliseconds
`[validFrom, validUntil)` at the event. Overlapping windows for one tuple
are rejected. Concurrent distinct authorized keys are allowed. The zero-based
`binding` index identifies the matching entry. Empty bindings grant no roles.

| Profile | Role and subject | Event used |
| --- | --- | --- |
| `measurement`, `confirmation`, `clockComparison`, `controlPilot`, `scheduledReading` | `electricVehicle` or `chargingStation` from the receipt policy and its session context | Receipt timestamp or scheduled request's `issuedAt` |
| Same receipt profile, countersigned | `stationCountersignature` and station ID | Countersigned event, no independent signing instant |
| `Alfen`, `GDFCrypt01`, `EMHCrypt01`, `BSMCrypt01`, `Mennekes`, `PCDF`, `EDL_40_P`, `ISA_EDL_40_P` | `meter` and meter identifier | Reading timestamp |
| `ChargePoint` | `stationSession` and signed station MAC plus hyphen and outlet | Session end matched to the signed JSON |

`signatures` uses zero-based session and local receipt or reading paths.
Only the fresh, offline replay contributes verification facts. An imported
result, key ID or declared role cannot supply the key fingerprint or the
message digest. `payloadSha256` hashes the actual verification input before
signature-specific hashing or truncation. For EV signatures the fingerprint
hashes the decoded public key bytes. For manufacturer signatures it hashes
the SEC1 encoding used for verification, including the point prefix. Keep
compressed and uncompressed representations distinct. OCMF continues to use
SPKI fingerprints in `measurements`. Use the exact algorithm labels in
`policy.algorithms`, for example `ECDSA-secp192r1-SHA256`.

The EV receipt policy must independently accept the signer, signed context
and usage. All primary signatures must have historical support for a
countersignature to be supported. A receipt signature alone cannot establish
correctness of the linked measurement, time synchronization or energy balance.
Inspect those findings separately in the replayed report. The profile covers
the listed receipts and vendor verifiers, excluding arbitrary document
envelopes. Invalid or unsupported vendor readings without locally verified
material remain in `unassessedReadings`. A signed session does not reduce
that count. Check the original verification findings for the failure reason.

`atEvent`, `atProof` and `atEvaluation` apply the same external history.
Both event and first proven archive time require a valid key and acceptable
algorithm for `supported`. A later retirement is visible separately. Missing
proof, missing authorization, unknown or stale history leaves support
unproven. A conflicting event time yields `chronologyConflict`. An effective
revocation, expiry or prohibition at proof time also rejects an otherwise
valid OCMF association in v2. These checks do not prove when a signer acted.

### WWCP/POI publication quorum

For embedded historical evidence, `publications` refers to a session, proof
check index, commit and selected checkpoint. The built-in verifier replays
the authenticated quorum with historically eligible checkpoint signatures.
The WWCP provider verifies cryptography, operator authorization, independent
holders and mandatory witnesses again. Supply the checkpoint key IDs and
algorithm names used by WWCP in the long-term policy. The earliest applicable
revocation from the provider or local policy wins. Candidate `eligibility`
describes policy only. Inspect `signedBy` and `witnessedBy` for the verified
quorum. Missing history yields `unproven` when the remaining possible quorum
could succeed. An impossible quorum yields `rejected`. A custom verifier
without this replay capability cannot establish checkpoint support.
An independent local historical meter policy without embedded proof checks
continues to use its own trust anchor. A successful replay says nothing about
the completeness of the operator's revocation history.

## Parallel time evidence in v3

Use the [v3 assessment](../schemas/long-term-verification-v3.schema.json)
with `history` and `timeQuorum`. For an unsigned package, see
[v4](#unsigned-packages-in-v4). A bare VEP or a serial VEPL under this
policy has no quorum and returns `unproven` until a parallel round exists.
Passing a parallel archive to an earlier verifier fails closed. The original
VEP, verification report, signatures and decision log stay byte-identical.

The [offline example](../scripts/create-long-term-example.mjs) creates
`ev-quorum.vepl`, `ev-quorum.json` and `ev-quorum.cose`. Two simulated
operators issue ES384 tokens for the same request and renew with separate
ML-DSA-65 keys and SHA-512. The 2045 replay checks both generations.

```ts
// Archive operator. Select only the required claims from the local replay.
const preliminary = await verifyLongTermEvidence(vep, optionsV2);
const targets = timeTargetsOf(preliminary).filter(t => t.kind === "event");
const request = createTimeRoundRequest(vep, targets, "SHA-384");

// Each COSE authority uses its own clock, uncertainty bound and signing key.
const voteA = signTimeRound(request, issuedAtA, uncertaintyMsA, authorityA);
// For a TSA, transmit only the DER query and retain its original binary reply.
const query = createRFC3161Request(timeRoundBytes(request), request.hash);
const response = await submitToIndependentTSA(query);
const tsaId = rfc3161KeyId(approvedTsaCertificate);
const archive = appendTimeRound(vep, request, [
    voteA, { format: "rfc3161", keyId: tsaId, bytes: response }
]);
const result = await verifyLongTermEvidence(archive, {
    ...optionsV2, timeAuthorities: [authorityA.publicKey()],
    timeQuorum: { required: 2, maxUncertaintyMs: 1000, authorities: [
        { holder: "A", keyId: longTermKeyId(authorityA) },
        { holder: "B", keyId: tsaId, certificate: approvedTsaCertificate, policyOid }
    ] }
});
```

The application implements transport and independently approves the TSA
certificate, COSE keys, policy OID, key histories and mapping to holders.
`timePolicySha256` covers the ordered holder list, SPKI or COSE key IDs,
certificate digests, policy OIDs, quorum size and uncertainty ceiling. Compare
it to the approved policy together with `historySha256` and `policySha256`.
Keep the approved certificates available offline. Embedded material cannot
authorize a signer. Two keys of the same holder count once. Distinct names
cannot establish organizational independence or independent clock sources.

### Time bounds and renewal

Each token binds the same request. The signed uncertainty is an absolute
bound in milliseconds. Use `issuedAt ± uncertaintyMs` as a closed interval.
A missing accuracy is never interpreted as zero. Keys, signature algorithms
and digest algorithms must cover the earliest possible issuance through the
upper bound of the next round, or through evaluation for the last round.
Assessment runs backwards. A retired or stale key cannot contribute to a
quorum. Invalid cryptography or an unknown pin aborts verification.

The eligible intervals must have a common intersection. A conflict among
eligible votes prevents approval even if some subset agrees. The verifier
uses the outer envelope as a conservative bound. For 1000 ± 10 ms and
1005 ± 10 ms this yields [990, 1015] ms. The package demonstrably existed
**by** 1015 ms under the chosen assumptions. The result establishes neither
the actual signing time nor the accuracy of the measuring instrument's clock.
An excessive uncertainty, a future endpoint or an insufficient quorum leaves
`firstProvenAt` null. A round whose stamped times all lie at or before the
evaluation time, but whose upper bound lies after it, is `unproven` with
`NOT_YET_SETTLED`: it is too fresh to prove anything yet, and evaluating it
again once the uncertainty has passed settles it. A stamped time after the
evaluation time stays `broken` with `FUTURE_TIME`, and a conflict between the
votes stays `broken` however fresh the round is. Consecutive envelopes must be strictly disjoint in
chronological order. A serial predecessor must predate the first envelope.

Renew with `createTimeRoundRequest(archive, [], "SHA-512")` and a fresh
quorum. The base is the complete original VEP or serial VEPL. Each new
request rehashes the base and **all** earlier entries under the selected
digest: the round files and, since 0.25.0, the
[endorsements after a round](EvidenceEndorsements.md#after-a-time-round). A new round cannot repair an earlier protection gap. Store
`expectedArchiveSha512` separately to detect a rollback to a valid prefix.

### Claims and decisions

`timeTargetsOf` derives session-relative paths and SHA-256 digests from
locally verified OCMF documents or manufacturer and EV signature payloads.
The base commitment also covers the original signatures. The verifier
reconstructs every requested path, kind and digest from a fresh replay.
An altered path or hash is rejected. This identifies individual claims
within a committed package. It does not create a detached proof for an
arbitrary measurement supplied outside the package.

`timeRounds` records each vote, time interval, policy checks, counted
holders and handover. `timeDecisions` records versioned `Time.Quorum`,
`Time.Target` and `Time.Continuity` decisions with JSON Pointers into the
same signed assessment. An event claimed after the existence bound yields
`EVENT_AFTER_PROOF`. Target support covers existence only. Check issuer
authorization, mathematical verification, clock consistency and metrology
separately. Use `signLongTermReport` and `verifyLongTermReport` for the
complete v3 result, including the decisions.

### RFC 3161 interoperability profile

This implementation accepts a limited offline subset of [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161),
[RFC 5816](https://www.rfc-editor.org/rfc/rfc5816) and [CMS](https://www.rfc-editor.org/rfc/rfc5652).
The query uses SHA-384 or SHA-512, requests the certificate, and omits
nonce and extensions. The accepted response is DER ContentInfo or a granted
TimeStampResp without status text. It has a single issuer-and-serial signer,
SHA-256 CMS digest, RSA PKCS#1 v1.5 (at least 2048 bits) or P-256 ECDSA,
and SigningCertificateV2 with one SHA-256 ESSCertIDv2. Allow no embedded
certificates or exactly the approved leaf. The leaf requires a critical
exclusive timestamping EKU and validity covering the entire interval.
The TSA name, if present, must match the certificate directory name.
The TSTInfo must include an explicit accuracy and the exact approved policy.
Fractional times and microsecond accuracy are rounded outwards to whole
milliseconds. Unsupported extensions, nonce, CRLs and other profiles fail.
Configure `SHA-256`, the selected imprint hash and `RSASSA-PKCS1-v1_5-SHA256`
or `ECDSA-secp256r1-SHA256` in the historical algorithm policy. The TSA key
ID is lowercase SHA-256 over DER SubjectPublicKeyInfo.

The [OpenSSL fixtures](../tests/fixtures/time/README.md) include RSA
and ECDSA responses. The [tests](../tests/TimeQuorum.tests.ts) check the
original DER query, message imprint, substituted certificate and policy,
signature corruption, time conflicts, rollover, hybrid renewal and rollback.

### Parallel archive format

The outer canonical STORE archive contains `base.vepl` and one to 64
consecutive `rounds/0001.json` entries. Each canonical JSON round contains
`request` and `tokens`. Each token supplies its format, key ID and lowercase
hex bytes. Limits are 32 votes, 4096 targets and 8 MiB per round, 65536
bytes per token, 256 configured keys and 50 MiB total. The request names
the hash, base digest, ordered previous digests and targets. `timeRoundBytes`
adds the domain context and emits canonical JSON. A COSE token signs the
canonical mCBOR representation of context, hash, digest, issuance and
uncertainty under `application/vnd.openchargingcloud.evqi-time-round+cbor`.

## Unsigned packages in v4

A package that a web application creates is unsigned: a browser holds no key
that could identify the operator of a website. Its time evidence can still be
assessed. Pass `trust: { allowUnsigned: true }` without a manifest signer,
together with `history` and `timeQuorum`. The result is the
[v4 assessment](../schemas/long-term-verification-v4.schema.json). It has the
shape of v3, with `@context` `longTermReportContextV4` and `manifest` set to
`null`.

```ts
const result = await verifyLongTermEvidence(archive, {
    trust: { allowUnsigned: true }, verification, policy, evaluatedAt,
    history: { bindings: [] }, timeAuthorities, timeQuorum
});
```

- Only a time quorum can give an unsigned package time evidence. Without
  `history` and `timeQuorum` the call throws. A package with a signed manifest
  still requires its trusted signer and yields v1, v2 or v3 as before; with
  `allowUnsigned` and no signer it is rejected.
- **What v4 shows.** The bytes of the package, and every endorsement before the
  round, existed by `firstProvenAt`. The replay and the measurement
  assessment are the same as in v3.
- **What v4 does not show.** Who produced the package. The verifier did not
  authenticate a producer. Signatures over the package, such as the
  [endorsement of a verification service](EvidenceEndorsements.md#service-flow),
  are checked separately with `verifyEvidenceEndorsements`.
- **Independence.** With no producer key, independence is only checked against
  the report signer, if one is trusted, and against every key that signed an
  endorsement in the chain.

### Which form a time stamp takes

- **Serial timestamps** (`appendEvidenceTimestamp`) carry only Chargy COSE
  tokens. Under a time quorum they give no quorum proof: with no round,
  `Time.Continuity` reports `NO_QUORUM_PROOF` and `firstProvenAt` stays null.
- **RFC 3161 tokens**, for example from the PTB, enter a chain only inside a
  time round, pinned by certificate and policy OID in the quorum.
- A verification service that stamps its endorsement therefore appends a time
  round, not a serial timestamp. One TSA alone meets a quorum of one; a quorum
  of two needs a second, independent holder.

## Serial wire profile

The outer `.vepl` uses the canonical STORE-only ZIP rules and 50 MiB total
limit of VEP v1. The closed inventory consists of `evidence.vep` and one
through 64 consecutive `timestamps/0001.cose` entries. Each token is at
most 65536 bytes. No entry is extracted to a filesystem.

Each tagged COSE_Sign1 uses the same protected header rules as the original
report with content type `application/vnd.openchargingcloud.evqi-evidence-timestamp+cbor`.
Its canonical mCBOR payload has exactly five fields. They are `@context`
(`https://open.charging.cloud/contexts/evqi/evidenceTimestamp/v1`),
`issuedAt`, `hash`, `packageDigest` and `previousDigests`. All digests are
lowercase hex. With each renewal the selected hash covers the full original
VEP and each preceding COSE byte string separately in chronological order.
Switching hashes therefore requires access to the original bytes. The
long-term report has a separate content type
`application/vnd.openchargingcloud.evqi-long-term-verification+cbor`.
Both profiles encode strings as text without metrological quantity tags.
