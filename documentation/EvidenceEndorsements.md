# Endorsements of a Verification Evidence Package

A [Verification Evidence Package](VerificationEvidencePackage.md) records what
one application checked and found. Further parties can sign a statement about
the unchanged package afterwards: the checking application itself, a service
that replays packages submitted to it, or a person, for example at a
calibration authority. Each such endorsement is a separate
COSE_Sign1 document over a digest of the package. It is stored as an entry
of the [long-term timestamp chain](LongTermVerification.md), so every later
timestamp covers it. The package itself stays byte-identical.

## Reproduce the example

After installing the project dependencies, run

```sh
npm run build
node scripts/create-endorsement-example.mjs
```

The [example](../scripts/create-endorsement-example.mjs) writes signed
packages, chains and assessments to `artifacts/endorsement-example/`, with a
`README.md` that lists each file and the key ID of each test key. All keys are
publicly known test keys. All times are simulated.

| Scenario | Files | Result |
| --- | --- | --- |
| Desktop application | `desktop.*` | A signed package with application identity, an application and an officer endorsement, two timestamps. The officer's preview equals the signed claim. Long-term report v1, `preserved`. |
| Verification service | `service*` | An unsigned package of a web application. The service replays it, signs with `applicationCheck: knownRelease` and adds a time round of two authorities. Long-term report v4 with `manifest: null`, signed by an auditor. |
| Signed refusal | `refusal*` | The service replays without the meter-key trust, so the findings differ. It signs `findingsMatch: false` and stores its report in the chain, which shows the differences. |

Two runs produce byte-identical files.

For tests of an application, [tests/fixtures/VerificationReportFlow](../tests/fixtures/VerificationReportFlow/README.md)
holds the flow of a web application and a verification service as checked-in
fixtures: an exported report, a deviating and a tampered one, and the service's
answers, confirmed, refused, by an unknown key and for another package. Its
`expected.json` lists what an application has to show for each.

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

Before a person signs, show them what they sign. `previewEvidenceEndorsement`
takes the same `evidence` and `input` and returns the payload that
`createEvidenceEndorsement` would sign, without a key. It applies the same
checks and throws in the same cases. The payload is frozen. The claim that
`verifyEvidenceEndorsements` later reports for the signed endorsement is equal
to it.

```ts
const preview = previewEvidenceEndorsement(chain, input);
// Show preview.packageDigest, preview.replay, preview.applicationCheck ... and ask.
const signed = createEvidenceEndorsement(chain, input, officerKey);
```

## Service flow

A web application cannot hold a key that identifies the operator of a website.
In the service flow it therefore signs nothing:

1. The calibration authority checks a record in the web application.
2. On request, the web application creates the VEP locally, unsigned and with
   its [application identity](VerificationEvidencePackage.md#application-identity-in-manifest-v2).
3. It sends the package to a verification service. The package contains the
   original records, not only digests. Sending it is the purpose of the request,
   so the web application shows a notice first and the user confirms the
   request: what is sent, to whom, for what purpose and how long the service
   keeps it.
4. The service replays the package with its own implementation, for example
   ChargyCore.NET, and its own policy. It may also compare the claimed
   application identity with the published releases.
5. It signs an endorsement with the role `service` and right after that
   obtains a [time round](LongTermVerification.md#parallel-time-evidence-in-v3)
   over the chain, so the round covers the endorsement. It returns the archive
   with its own replayed report.
6. The web application checks with `chainExtends(submitted, answer)` that the
   answer kept everything it sent and only added entries. It then checks the
   endorsement against the service key it knows, and the time round with
   `verifyLongTermEvidence`, which assesses an unsigned package as
   [report v4](LongTermVerification.md#unsigned-packages-in-v4). It shows both.
7. The answer stays open for further endorsements, for example an officer's
   or a second service's. Each is added after the round and covered by the
   next one ([after a time round](#after-a-time-round)).

A fresh round may read as `unproven` with `NOT_YET_SETTLED` until its time
uncertainty has passed, typically for some milliseconds. That is not a
verdict on the evidence: evaluate again, or show it as not settled yet.

```ts
// On the service, with chargy-core:
const reproduction = await reproduceEvidencePackage(submitted, { trust: { allowUnsigned: true }, verification });
const endorsement = createEvidenceEndorsement(submitted, {
    role: "service", statement: "replayed", reproduction, application: serviceIdentity,
    authority: "Operator of the service",
    // Only for a package with an application identity.
    // knownRelease names the release; the link and the digest of the manifest say what it was compared with.
    applicationCheck: { result: "knownRelease", release: { name, version, commit, artifacts },
                        reference: { uri: "https://releases.example.org/chargy-webapp/1.6.0/release.json",
                                     document: releaseManifestBytes } }
}, serviceKey);
// The service's own report goes into the chain beside its endorsement.
const chain = appendEvidenceEndorsement(submitted, endorsement, reproduction.actualReport);
// A time round, not a serial timestamp: only a round gives quorum evidence,
// and only a round can hold an RFC 3161 token, for example the PTB's.
const request = createTimeRoundRequest(chain);
const tokens = await fetchFromTimeAuthorities(request);  // RFC 3161 and COSE, by the service's backend
return appendTimeRound(chain, request, tokens);

// In the web application:
// `submitted` is what the web application sent, `archive` the answer.
if (!chainExtends(submitted, archive)) throw new Error("The answer dropped or replaced something");
const endorsements = verifyEvidenceEndorsements(archive, { endorsers: [{ role: "service", key: knownServiceKey }] });
const time = await verifyLongTermEvidence(archive, {
    trust: { allowUnsigned: true }, verification, policy, evaluatedAt: Date.now(),
    history: { bindings: [] }, timeAuthorities, timeQuorum
});
// time["@context"] is longTermReportContextV4, time.manifest is null.
```

The service signs a refusal as well. If the findings differ, the endorsement
records `findingsMatch: false`, and nothing else in it reads as a
confirmation. A refusal is therefore no longer an unauthenticated claim of
whoever answered: the signature binds the digest of the service's replayed
report (`actualReportDigest`). The service stores that report in the chain
beside its endorsement, so the archive explains the refusal on its own. A
refusal without its report is not accepted at all: `appendEvidenceEndorsement`
rejects a `replayed` endorsement with `findingsMatch: false` unless the report
comes with it, and reading a chain where it is missing fails, whatever the
role. `verifyEvidenceEndorsements` returns it as `report`, and
`verificationReportDifferences(packagedReport, report)` recomputes where it
differs. The list of differences itself is not signed.

The service key belongs to the operator of the service. Time authorities, for
example the PTB, then stamp the chain in a time round. Each must use a key of
its own: a key that also signed an endorsement is rejected as time authority.
A serial timestamp (`appendEvidenceTimestamp`) is not enough here. It takes
only Chargy COSE tokens, never an RFC 3161 token, and under a time quorum it
gives no quorum proof: `Time.Continuity` reports `NO_QUORUM_PROOF`. An
unsigned package cannot be assessed without a time quorum at all. The
endorsement states that this operator replayed these exact bytes with the
named implementation and obtained the same findings. It does not state that
the package was authenticated: `manifestSignature` is `unsigned` for a package
of a web application.

## Payload

The COSE payload is deterministic Metrological CBOR with the content type
`application/vnd.openchargingcloud.evqi-evidence-endorsement+cbor`. Its JSON
projection follows [`evidence-endorsement-v1.schema.json`](../schemas/evidence-endorsement-v1.schema.json).
All fields are required. Optional values are explicit nulls.

Every digest names its hash algorithm: `SHA-256`, `SHA-384` or `SHA-512`, a
colon and the lowercase hexadecimal value, for example `SHA-512:9216…`. A
decoder accepts any of the three and computes the package digest with the
algorithm it names. A new algorithm needs a new name, not a new field. Core
currently writes SHA-512 for the package and the reference of an application
check, and SHA-256 for reports and policy.

| Field | Meaning |
| --- | --- |
| `@context` | `https://open.charging.cloud/contexts/evqi/evidenceEndorsement/v1` |
| `packageDigest` | Digest of the unchanged VEP |
| `role` | `application`, `service` or `officer` |
| `statement` | `replayed` or `acknowledged`; a `service` signs only `replayed` |
| `replay` | Outcome of the signer's local replay for `replayed`, otherwise null |
| `applicationCheck` | Outcome of comparing the package's application identity with published releases, the release found and where the reference is published, or null |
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
  | `originalReportDigest`, `actualReportDigest` | Digests of the canonical JSON of the packaged and the replayed report, with the same algorithm |
  | `archivedPolicyDigest` | Digest of the archived policy file the replay used, `policies/verification.json`. With SHA-256 it equals the manifest's `policySha256` when `policyMatches` holds. It is not the report's `policySha256`, which covers only the report's smaller policy projection |
  | `manifestSignature` | `verified` if the replay authenticated the package manifest with a locally trusted key, otherwise `unsigned` |
  | `implementation` | Name and version of the implementation that replayed |
  | `application` | The replaying [application identity](VerificationEvidencePackage.md#application-identity-in-manifest-v2), or null. It lists `implementation` as a component with the same version instead of chargy-core |

  A report names the implementation and version that produced it. Another
  version or another implementation, for example ChargyCore.NET, therefore
  never reproduces a report byte for byte. `findingsMatch` says whether
  everything else, every decision included, is equal.
- **`acknowledged`** states explicitly that the signer did not replay the
  package. It cannot carry a replay. A `service` may not sign it: a service
  that does not replay has nothing to sign, so the builder, the decoder and the
  schema reject it.
- **`applicationCheck`** records that the signer compared the application
  identity claimed in the package with a reference of published releases, for
  example the signed release manifest of a release:
  - `result` is `knownRelease` or `unknownRelease`.
  - `release` names, for `knownRelease`, the release the identity belongs to:
    name, version, commit and every delivered file with size, SHA-256 and
    SHA-512, as the reference lists it. A reader sees which application and
    version were meant without fetching a list of releases. The name, version
    and commit must equal the identity's, and every artifact the identity lists
    must be one of these files with the same digests; the release may list
    more files. Core checks this against the package when signing and when
    reading. For `unknownRelease` it is null.
  - `reference` says where the reference document is published, `uri`, an
    https URL, and pins it with `digest`. A link alone proves nothing: the
    digest shows that a fetched document is the one the signer compared with.

  Both a statement and an application check are claims of the signer. A
  package without an application identity cannot carry a check; the decoder
  rejects it. `knownRelease` says that the claim matches a release, not that
  this release actually ran.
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

- A `replayed` endorsement can carry the signer's replayed report as
  `endorsements/NNNN.report.json`, with the same number. It is not an entry of
  its own: it takes no position and is not hashed by timestamps directly. The
  canonical JSON must have exactly the digest `replay.actualReportDigest`, so
  the signature binds it, and every later timestamp covers that signature.
  `appendEvidenceEndorsement(chain, endorsement, report)` adds it. A report
  beside an `acknowledged` endorsement, beside a timestamp or with another
  digest is rejected. Beside an endorsement with `findingsMatch: false` the
  report is required; a confirmation may omit it.
- A chain without endorsements is unchanged. Decoders before 0.24.0 reject a
  chain with endorsements as having an unexpected entry.
- `appendEvidenceEndorsement` rejects an endorsement of another package and a
  repeated endorsement. On an archive with time rounds it appends after the
  last round, see [after a time round](#after-a-time-round).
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


## After a time round

A [time round](LongTermVerification.md#parallel-time-evidence-in-v3) wraps
the chain as `base.vepl`. Since 0.25.0 endorsements may follow it: rounds and
endorsements share one numbering after the base, `rounds/0001.json`,
`endorsements/0002.cose`, `rounds/0003.json` and so on. The first entry is
always a round. Each round covers the base and every earlier entry,
endorsements included, so the next round covers an endorsement added after a
round. This is how an officer or a second service signs a package a service
already answered.

- `appendEvidenceEndorsement` adds an endorsement after the last round of an
  archive, with its report as `endorsements/NNNN.report.json`. The rules of
  the chain apply: it must bind the same original package, may not repeat any
  endorsement of the chain or the archive, and a refusal requires its report.
- Serial timestamps stay in the chain before the first round.
  `createEvidenceTimeRequest` and `appendEvidenceTimestamp` reject an archive;
  stamp it with `createTimeRoundRequest` and `appendTimeRound`.
- `verifyEvidenceEndorsements` lists the endorsements of the chain first, then
  those after the first round. `position` counts on across both, and
  `coveringTimeRounds` names only the rounds after an endorsement.
- `verifyLongTermEvidence` also rejects a time authority whose key signed an
  endorsement after a round.
- An archive with rounds only, as written before 0.25.0, is unchanged: each
  round's `previousDigests` then lists the earlier rounds, as before. Decoders
  before 0.25.0 reject an archive with an endorsement after a round.

`chainExtends(before, after)` tells whether `after` keeps everything in
`before` unchanged and in place: the same original package, every timestamp,
endorsement, stored report and round at its position, then only new entries.
Equal archives extend each other. Use it to check that an answer dropped or
replaced nothing. It authenticates nothing; verify the result as usual.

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
  separate channel. Read `findingsMatch` and `policyMatches` before showing a
  service endorsement as a confirmation: a signed refusal is a valid
  endorsement too.
- **Personal data.** `authority` and `reference` are free text. Do not include
  names of drivers or other personal data.
