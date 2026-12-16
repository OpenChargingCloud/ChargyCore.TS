# Endorsements of a Verification Evidence Package

A [Verification Evidence Package](VerificationEvidencePackage.md) records what
one application checked and found. Further parties can sign a statement about
the unchanged package afterwards: the checking application itself or a person,
for example at a calibration authority. Each such endorsement is a separate
COSE_Sign1 document over the SHA-512 of the package. It is stored as an entry
of the [long-term timestamp chain](LongTermVerification.md), so every later
timestamp covers it. The package itself stays byte-identical.

## Create, append and check

```ts
import {
    appendEvidenceEndorsement, appendEvidenceTimestamp, createEvidenceEndorsement,
    reproduceEvidencePackage, verifyEvidenceEndorsements
} from "@open-charging-cloud/chargy-core";

// The checking application replays the package it just created.
const reproduction = await reproduceEvidencePackage(vep, { trust, verification });
const byApp = createEvidenceEndorsement(vep, {
    role: "application", statement: "replayed", reproduction, application: appIdentity
}, installationKey);
let chain = appendEvidenceEndorsement(vep, byApp);
chain = appendEvidenceTimestamp(chain, tokenFromTimeAuthority);

// Later, at a calibration authority.
const byOfficer = createEvidenceEndorsement(chain, {
    role: "officer", statement: "acknowledged",
    authority: "Calibration office", reference: "File 4711/2026", claimedAt: Date.now()
}, officerKey);
chain = appendEvidenceEndorsement(chain, byOfficer);

const result = verifyEvidenceEndorsements(chain, { endorsers: [
    { role: "application", key: knownInstallationKey },
    { role: "officer", key: knownOfficerKey }
] });
result.endorsements.map(e => e.signature);  // "verified" | "unknownSigner" | "invalidSignature" | "roleMismatch"
```

`createEvidenceEndorsement` accepts a VEP, a timestamp chain or a time-round
archive and always binds the original VEP. The result is a detached document.
It can be stored on its own or appended with `appendEvidenceEndorsement`.

## Payload

The COSE payload is deterministic Metrological CBOR with the content type
`application/vnd.openchargingcloud.evqi-evidence-endorsement+cbor`. Its JSON
projection follows [`evidence-endorsement.schema.json`](../schemas/evidence-endorsement-v1.schema.json).
All fields are required. Optional values are explicit nulls.

| Field | Meaning |
| --- | --- |
| `@context` | `https://open.charging.cloud/contexts/evqi/evidenceEndorsement/v1` |
| `packageSha512` | SHA-512 of the unchanged VEP |
| `role` | `application` or `officer` |
| `statement` | `replayed` or `acknowledged` |
| `replay` | Outcome of the signer's local replay for `replayed`, otherwise null |
| `authority` | e.g. the calibration authority, or null |
| `reference` | e.g. a file number, or null |
| `claimedAt` | Signing time claimed by the signer in UTC milliseconds, or null |

- **`replayed`** requires the result object of a
  `reproduceEvidencePackage` call in the same process for exactly this
  package. Core records the outcome when the replay runs. A copied result
  object is rejected, and later changes to the original object do not alter
  what is signed. `replay` records `reproduced`, `reportMatches`, `policyMatches`,
  the SHA-256 of the canonical JSON of the packaged and the replayed report,
  the chargy-core version that replayed and optionally name, version and
  SHA-256 of the replaying [application identity](VerificationEvidencePackage.md#application-identity-in-manifest-v2).
  A negative outcome can be endorsed as well. The signature then authenticates
  that this signer could not reproduce the result.
- **`acknowledged`** states explicitly that the signer did not replay the
  package. It cannot carry a replay.
- Texts are trimmed, non-empty, at most 256 characters and free of control
  characters and unpaired surrogates. A decoder requires the canonical
  payload, the known context and content type, a key identifier and an empty
  unprotected header.

## In the timestamp chain

Endorsements and timestamps share one numbering in the chain archive:
`endorsements/0001.cose`, `timestamps/0002.cose`, `endorsements/0003.cose`
and so on, at most 64 entries in total. Each position holds exactly one entry.
A timestamp covers the original package and every earlier entry, endorsements
included. An endorsement can therefore be added after a timestamp without
breaking the chain, and the next timestamp covers it.

- A chain without endorsements is unchanged. Decoders before 0.24.0 reject a
  chain with endorsements as having an unexpected entry.
- `appendEvidenceEndorsement` rejects an endorsement of another package, a
  repeated endorsement and an archive with parallel time rounds. Add rounds
  after the last endorsement; each round covers the whole chain.
- `coveringTimestamps` and `coveringTimeRounds` in the result name the
  timestamps and rounds after the endorsement by index. They are structural.
  Only `verifyLongTermEvidence` authenticates the timestamps and assesses their
  continuity. A signed `claimedAt` is no evidence of time.
- `verifyLongTermEvidence` rejects a time authority whose key also signed an
  endorsement in the chain. Only a signature that verifies with the time
  authority's key counts. The key ID of an endorsement is unauthenticated, so an
  appended forgery that names the time authority cannot block the assessment.
  RFC 3161 authorities of a time quorum are not part of this check.

## Meaning and limits

- **Separate results.** Each endorsement is checked against locally selected
  keys per role. A key unknown to the verifier yields `unknownSigner`, a valid
  signature for a role the key is not trusted for yields `roleMismatch`. A
  structurally invalid archive throws. Never take endorser keys from the
  archive or the endorsement.
- **Never more valid.** An endorsement does not change the decoded package,
  its replay or the long-term assessment. Authenticate and replay the package
  separately. An endorsement adds who said what about these exact bytes.
- **Application key.** A browser installation key shows only that the same
  installation signed. It does not identify the operator of a website.
- **Personal data.** `authority` and `reference` are free text. Do not include
  names of drivers or other personal data.
