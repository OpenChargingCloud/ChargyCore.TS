# Offline long-term verification v1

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
The library performs no network lookup. This is a Chargy COSE profile.
It does not parse RFC 3161 tokens, RFC 4998 Evidence Records, certificate
chains, CRLs or OCSP responses. It provides no qualified timestamp service.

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
- Each timestamp must cover the exact package and all earlier tokens in
  order. Times must increase strictly and cannot be in the future. Unknown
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

## Wire profile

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
