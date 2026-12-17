# Endorsements of a Verification Evidence Package

A [Verification Evidence Package](VerificationEvidencePackage.md) records what
one application checked and found. Further parties can sign a statement about
the unchanged package afterwards: the checking application itself, a service
that replays packages submitted to it, or a person, for example at a
calibration authority. Each such endorsement is a separate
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

## Service flow

A web application cannot hold a key that identifies the operator of a website.
In the service flow it therefore signs nothing:

1. The calibration authority checks a record in the web application.
2. On request, the web application creates the VEP locally, unsigned and with
   its [application identity](VerificationEvidencePackage.md#application-identity-in-manifest-v2).
3. After explicit consent it sends the package to a verification service. The
   package contains the original records, not only digests: the consent text
   names the operator and how long the service keeps the data.
4. The service replays the package with its own implementation, for example
   ChargyCore.NET, and its own policy.
5. If the findings match, it signs an endorsement with the role `service` and
   returns the chain. The web application checks it against the service key it
   knows and shows it.

```ts
// On the service, with chargy-core:
const reproduction = await reproduceEvidencePackage(submitted, { trust: { allowUnsigned: true }, verification });
if (reproduction.findingsMatch && reproduction.policyMatches) {
    const endorsement = createEvidenceEndorsement(submitted, {
        role: "service", statement: "replayed", reproduction, application: serviceIdentity,
        authority: "Operator of the service"
    }, serviceKey);
    return appendEvidenceEndorsement(submitted, endorsement);
}
```

The service key belongs to the operator of the service. A time authority, for
example the PTB, then timestamps the chain. It must use a key of its own: a
key that also signed an endorsement is rejected as time authority. The
endorsement states that this operator replayed these exact bytes with the
named implementation and obtained the same findings. It does not state that
the package was authenticated: `manifestSignature` is `unsigned` for a package
of a web application.

## Payload

The COSE payload is deterministic Metrological CBOR with the content type
`application/vnd.openchargingcloud.evqi-evidence-endorsement+cbor`. Its JSON
projection follows [`evidence-endorsement-v1.schema.json`](../schemas/evidence-endorsement-v1.schema.json).
All fields are required. Optional values are explicit nulls.

| Field | Meaning |
| --- | --- |
| `@context` | `https://open.charging.cloud/contexts/evqi/evidenceEndorsement/v1` |
| `packageSha512` | SHA-512 of the unchanged VEP |
| `role` | `application`, `service` or `officer` |
| `statement` | `replayed` or `acknowledged` |
| `replay` | Outcome of the signer's local replay for `replayed`, otherwise null |
| `authority` | e.g. the calibration authority, or null |
| `reference` | e.g. a file number, or null |
| `claimedAt` | Signing time claimed by the signer in UTC milliseconds, or null |

- **`replayed`** requires the result object of a
  `reproduceEvidencePackage` call in the same process for exactly this
  package. Core records the outcome when the replay runs. A copied result
  object is rejected, and later changes to the original object do not alter
  what is signed. A negative outcome can be endorsed as well. The signature
  then authenticates that this signer could not reproduce the result.
  `replay` records:

  | Field | Meaning |
  | --- | --- |
  | `reproduced` | `reportMatches` and `policyMatches` |
  | `reportMatches` | The replayed report equals the packaged one byte for byte |
  | `policyMatches` | The replay used the packaged policy |
  | `findingsMatch` | The reports are equal apart from `software`. Holds whenever `reportMatches` holds |
  | `originalReportSha256`, `actualReportSha256` | SHA-256 of the canonical JSON of the packaged and the replayed report |
  | `policySha256` | SHA-256 of the archived form of the policy the replay used |
  | `manifestSignature` | `verified` if the replay authenticated the package manifest with a locally trusted key, otherwise `unsigned` |
  | `implementation` | Name and version of the implementation that replayed |
  | `application` | The replaying [application identity](VerificationEvidencePackage.md#application-identity-in-manifest-v2), or null. It lists `implementation` as a component with the same version instead of chargy-core |

  A report names the implementation and version that produced it. Another
  version or another implementation, for example ChargyCore.NET, therefore
  never reproduces a report byte for byte. `findingsMatch` says whether
  everything else, every decision included, is equal.
- **`acknowledged`** states explicitly that the signer did not replay the
  package. It cannot carry a replay.
- Texts are trimmed, non-empty, at most 256 characters and free of control
  characters and unpaired surrogates. A signed endorsement has at most
  65536 bytes, like every entry of the chain, so list only the main artifacts
  in the application identity. A decoder requires the canonical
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
  endorsement in the chain: a COSE time authority as well as an RFC 3161 TSA
  pinned by its certificate in a time quorum. Only a signature that verifies
  with the time authority's key counts. The key ID of an endorsement is
  unauthenticated, so an appended forgery that names the time authority cannot
  block the assessment. The check compares keys, not organizations: a holder
  that endorses with one key and stamps with another is not detected.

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
  installation signed. It does not identify the operator of a website. Use the
  service flow for that.
- **Service.** A `service` endorsement is the statement of the operator of the
  service. Its value rests on an independent implementation and on the
  operator's key management. The verifier obtains the service key through a
  separate channel.
- **Personal data.** `authority` and `reference` are free text. Do not include
  names of drivers or other personal data.
