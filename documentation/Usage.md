# Using Chargy Core

This guide shows how an application verifies charge transparency records with
`@open-charging-cloud/chargy-core`, and what each result means. For an overview
see the [project README](../README.md), for the data formats the
[format documentation](README.md).

- **Results:** [session dimensions](#session-verification-dimensions),
  [several files](#multi-file-verification),
  [energy plausibility](#station-energy-plausibility)
- **Trusted keys:** [meter-key evidence](#meter-key-evidence),
  [bindings checked elsewhere](#externally-verified-bindings),
  [OCMF sessions with a given key](#explicit-meter-key-handoff)
- **Reports and archives:** [verification reports](#machine-readable-verification-reports),
  [audit packages](#offline-audit-packages-and-decision-logs),
  [long-term verification](#long-term-verification),
  [measurement uncertainty](#measurement-uncertainty-and-ev-energy-balances)
- **Other:** [live sessions](#cumulative-live-session-pilot),
  [signing and verifying JSON](#signature-providers)

## Installation

The package is published on npm as
[`@open-charging-cloud/chargy-core`](https://www.npmjs.com/package/@open-charging-cloud/chargy-core):

```bash
npm install @open-charging-cloud/chargy-core@latest
```

For reproducible builds, pin a specific version:

```bash
npm install @open-charging-cloud/chargy-core@<version>
```

It is an ESM package with generated TypeScript declarations, so TypeScript
projects need no additional type packages:

```ts
import { Chargy } from "@open-charging-cloud/chargy-core";
```

Bundlers and Node.js select the matching build themselves, see
[runtime architecture](Development.md#runtime-architecture). XML and browser QR
import use DOM APIs. Shared HTML presentation and WWCP POI panels live in
[`@open-charging-cloud/chargy-gui`](https://github.com/OpenChargingCloud/ChargyGUI.TS).

## Session verification dimensions

After `Chargy.DetectAndConvertContentFormat`, each processed session exposes
`verificationResult.dimensions` (`ISessionVerificationDimensions`). The same
fields survive `toSessionVerificationResults(record)` and JSON serialization.
Use the freshly verified session. A stored result is only a claim until reimport.
Direct format verifiers and errors without a session can omit `dimensions`.

| Field | What the result covers |
|---|---|
| `format`, `verifierStatus` | Format recognition and the original verifier outcome before applying the energy rule. |
| `signatureScope`, `signature` | ChargePoint signs the session. For reading-based formats, any rejected signature yields `invalid`. Mixed valid and unchecked readings yield `partial`. Without usable evidence the result is `not-evaluated`. |
| `readings` | Counts of `valid`, `invalid` and `notEvaluated` reading signatures. One document can cover multiple readings. Inspect each reading's `result.status` for the cause, including `InvalidMeasurement`. |
| `publicKey`, `keyTrust` | Key conflicts, invalid, unsupported or missing keys take precedence over successful key use. Authorization defaults to `not-evaluated`. With an explicit policy see [meter-key evidence](#meter-key-evidence). |
| `completeness` | OCMF transaction boundaries in each displayed series. A single B must precede a final E, L, R, A or P. A verifier reporting too few readings also yields `incomplete`. Other formats yield `not-evaluated`. An ISA-EDL40 transaction without its signed end gets a [warning](EDL40/README.md#isa-edl40-signed-payload) instead. |
| `timestampOrder` | Strict increase within each series, comparing instants with explicit UTC offsets and up to millisecond precision. Equal or reversed times yield `non-increasing`. Clock accuracy and synchronization are separate questions. |
| `totalEnergyPlausibility` | The existing station import check described below. |
| `ev`, `evReconciliation` | Fresh EV verification status and computed `charge` and `discharge` verdicts. An unresolved comparison yields `unknown`. An absent comparison yields `not-evaluated`. |

For the [11 kWh PTB fixture](PTBContainer/README.md#reproducing-the-reference-checks)
with a limit of 10 kWh, existing consumers still see
`status === "InplausibleMeasurement"`. The independent fields retain
`signature === "valid"`, `completeness === "complete"` and
`totalEnergyPlausibility === "implausible"`. Repeating a signed start instead
gives valid signatures with incomplete boundaries. Neither case establishes
that a key was authorized for the meter or that an invoice is correct.

## Multi-file verification

Chargy verifies each CTR with its own keys, identities, `keyIdGeneration`
and proof evidence before combining sessions for display. A session's
`ctr` points to its own record. Use `getSessionSourceFile(session)` to
retrieve a copy of the expanded input. For reproducible verification,
retain the original ordered files, including archives and companion keys,
and supply the same external trust configuration on replay. A flattened
JSON export cannot preserve the in-memory associations.

## Station energy plausibility

`Chargy.DetectAndConvertContentFormat` reports `totalEnergyPlausibility` on
each session's `verificationResult`. For imported energy, `plausible` means
that the evaluated registers passed the effective rule. `implausible` means
a negative delta or a rule match. `not-evaluated` means the session signature
was not valid, no import register could be assessed, or the check was incomplete.
The default rule flags more than 1500 kWh per import register. Export registers
are separate. See the [11 kWh reference case](PTBContainer/README.md#reproducing-the-reference-checks).

`resolveEnergyUnit`, `stationReadingEnergy` and `stationDeltaEnergy` expose
the shared unit resolution and exact joule calculations. For example, the
[chargeIT fixture](../tests/fixtures/chargeIT/chargeIT-Testdata-02.chargy) uses
`WATT_HOUR`, code 30 and scale −1. Its delta is 648.4 Wh (2334240 J).
See [diagnostics and replay](VerificationReport.md#source-isolation-and-energy-diagnostics).

## Meter-key evidence

To check inclusion proofs embedded in a CTR or PTB container, supply an
independently provisioned trust anchor and authorized identity key IDs.
Chargy loads the optional `@open-charging-cloud/wwcp-poi` package (`^0.10.0`)
on demand. It also verifies [proofs for hybrid OCMF keys](VerificationReport.md#hybrid-meter-key-evidence).

```ts
import { createVerificationReport, createWWCPPOIEvidenceVerifier } from "@open-charging-cloud/chargy-core";

const verifier = createWWCPPOIEvidenceVerifier({
    trustAnchor, trustedIdentityKeyIds, historical: { requirePublication: true }
});
const report = await createVerificationReport(files, {
    meterKeyTrust: {
        association: "historical-attestation",
        evaluatedAt: Date.now(),
        verifiers: [verifier]
    }
});
console.log(report.sessions[0]?.dimensions.proofChecks);
```

The [v3 report profile](VerificationReport.md#embedded-proofs-in-v3)
describes the proof formats, local policy and replay. A proof can establish
a key assignment. Chargy still checks each original signed meter document.

### Externally verified bindings

Pass separately authorized bindings for one verification run. For example,
`checked` can be the result of WWCP/POI's `verifyHistoricalMeterEvidence`
under a locally authorized trust anchor and witness policy.

```ts
import { Chargy, createVerificationReport, type IMeterKeyTrustPolicy } from "@open-charging-cloud/chargy-core";

const meterKeyTrust: IMeterKeyTrustPolicy = {
    association: "historical-attestation",
    evaluatedAt: checked.checkedAt,
    bindings: checked.bindings,
    minimumOperators: 1
};
const ctr = await new Chargy({}, ["en"]).DetectAndConvertContentFormat(files, meterKeyTrust);
const report = await createVerificationReport(files, { meterKeyTrust });
const dimensions = report.sessions[0]?.dimensions;
console.log(dimensions?.keyTrust, dimensions?.keyEvidence?.documents);
```

Core rechecks each original OCMF document with the agreed key and
compares signed EVSE, meter and reading data with the displayed session.
`verified` requires historical coverage of every signed measurement instant.
The best possible result for a current snapshot is `current-only`.
The original signature verdict and legacy session status remain independent.
Never use an imported binding or report as its own trust anchor.

See the [v2 report profile](VerificationReport.md#meter-key-evidence-in-v2)
for revocation, conflict and quorum semantics, limitations and a reproducible example.

## Explicit meter-key handoff

`verifyOCMFSessionWithMeterKey(chargy, session, binding, options?)` (since 0.18.0) is an
API for a caller-authorized measurement key. The caller supplies an
`IMeterKeyBinding` after verifying its own trust evidence.
Importing JSON containing such fields never grants trust. `ocmfSessionMaterial`
extracts original OCMF documents and their original container-key description.

The verifier re-parses original signed documents with exactly that key,
checks every signed MS/EVSEID/CI association and compares the displayed readings
with newly parsed timestamp/value/unit/scale/OBIS data. It ignores cached green
validation fields and never modifies signed input. Container-key conflicts stay
explicit, including when the original signatures verify with the proven key.
A single start reading can be checked without inventing an end value. Result
readings have their own crypto-detail methods, including the first reading.

`verified`, `key-conflict`, `identity-conflict`, `record-conflict`,
`invalid-signature`, `unsupported` and `evidence-expired` remain separate results.
`historicalAssociation` is always `not-proven` for this current-snapshot API.
Expiry is checked before and after verification; cancellation discards pending
results. Applications must reread local authorization after asynchronous work
and preserve original input/public keys on export for conflict diagnostics.

The public fixture in `tests/fixtures/POISession` is copied from ChargyWebApp
commit 97da24d and retains its original provenance hashes. All keys are test keys.

### Historical original readings

`verifyHistoricalOCMFSession(chargy, session, bindings, options?)` checks each original
OCMF document with the unique caller-authorized historical key covering its original
reading timestamps. One signed document cannot silently use different keys between
readings. Different documents can have different authorized keys. Signed identity,
displayed values, source-key conflicts, cancellation and current observation expiry
remain enforced. Invalid signatures never produce a successful historical association.
Bindings use `association: "historical-attestation"` and explicit `measurementTimes`;
these are authorized API inputs, never authority granted by an imported JSON object.

### Original start price context

`readOCMFSessionPriceContext` reparses original OCMF and returns a unique start time,
EVSE/meter, exact start-document SHA-256 and original tariff texts. Discovery is not
signature verification. `verifyOCMFPriceStart` checks that document with an explicitly
authorized key. `compareOCMFPriceRates` compares declared gross currency and simple
unconditional rates against exact raw Bonner tariff-text decimals. It never uses
floating-point amounts for equality and does not validate taxes, steps, rounding,
conditional parking fees or a final invoice. This calculation runs without POI.

### Cumulative live-session pilot

`readLiveSessionDocument`, `verifyLiveSessionTransition`
and `verifyDocumentSignaturesWithKeys` validate original JSON/JCS envelopes,
exact predecessor references, fixed identities/document keys and cumulative
OCMF strings. Envelope-key continuity is distinct from externally authorized
CPO identity. `readOCMFSessionPriceContext.allTariffTexts` discovers all original
tariff texts without claiming their signatures were checked; callers compare
them only after all original meter signatures and associations pass.

### Independent CPO live-document authority

`verifyLiveSessionAuthority` checks original envelope identities/signatures
against independently supplied POI-authorized CPO document keys. Embedded keys do
not establish that authority. An updated document must also be authorized by the
previous completely signed key list; an old/new co-signed bridge supports rotation.
The `structureOnly` transition option is preparation only and never grants a
success verdict. Callers must finish independent authority and meter/price checks
before adoption. This API has no dependency on app storage or a POI package.

## Machine-readable verification reports

`createVerificationReport` runs the offline checks on copies of the input
bytes and returns a frozen report with SHA-256 input and policy digests,
session dimensions, individual readings and EV findings. The default is v1.
Supplying authorized meter-key bindings selects v2. Configuring verifiers
for embedded proofs selects v3.

```ts
import {
    createVerificationReport, serializeVerificationReport,
    encodeVerificationReportToMcbor, reproduceVerificationReport
} from "@open-charging-cloud/chargy-core";

const files = [{ name: "session.chargy", data }]; // data is a Uint8Array
const report = await createVerificationReport(files);
const json = serializeVerificationReport(report);
const mcbor = encodeVerificationReportToMcbor(report);
const reproduced = await reproduceVerificationReport(report, files);
```

For EVQI exchange, `signVerificationReportCose` wraps the Metrological CBOR
in COSE_Sign1. `verifyVerificationReportCose` authenticates the report with a
caller-selected key. A valid report signature can cover failed measurements.
See the [report profile and signing example](VerificationReport.md)
and [JSON Schema](../schemas/verification-report-v1.schema.json).

## Offline audit packages and decision logs

The [Verification Evidence Package](VerificationEvidencePackage.md)
preserves original files, verification settings, the report and a machine-readable
decision log in a single ZIP. Auditors can authenticate its COSE signatures,
replay with an independently approved policy and compare individual findings.
The [decision log](VerificationEvidencePackage.md#decision-log-v1-and-v2)
also works with existing reports v1 through v3.
Pass `application` to name the checking application, its components and the
hashes of its delivered files in [manifest v2](VerificationEvidencePackage.md#application-identity-in-manifest-v2).
These are claims that tell a reviewer which build to obtain for the replay.
[Endorsements](EvidenceEndorsements.md) let the application and,
for example, a calibration officer sign the unchanged package afterwards,
stating whether they replayed it. Later timestamps in the long-term chain cover them.
Run `node scripts/create-endorsement-example.mjs` after building for example
files of a desktop application, a verification service and a signed refusal.

## Long-term verification

[Long-term verification](LongTermVerification.md) preserves the
original VEP and renews its protection with independently signed COSE timestamps.
An offline assessment compares algorithm, key and revocation histories at
measurement, proof and evaluation time. It records gaps in protection and
supports migration to ML-DSA or hybrid signatures. Run
`node scripts/create-long-term-example.mjs` after building to exercise the
full path using simulated time authorities.

Pass `history: { bindings }` to `verifyLongTermEvidence` for the
[v2 assessment](LongTermVerification.md#historical-signatures-and-publications-in-v2).
It links CTR-EV receipts, station countersignatures and manufacturer signatures
to historical role assignments and rechecks WWCP/POI checkpoint and witness
quorums. The example also generates a signed EV assessment for offline review.

Add `timeQuorum` for [v3 time evidence](LongTermVerification.md#parallel-time-evidence-in-v3).
Combine independent COSE authorities and pinned RFC 3161 timestamps, check
time uncertainty and renew the complete archive. The signed assessment links
each time decision to the corresponding round, reading, event or signature.

## Measurement uncertainty and EV energy balances

An optional [v4 verification report](VerificationReport.md#energy-balances-in-v4)
propagates stated uncertainties through charging and V2G balances. It records
the contributions, correlations, exact variance and a guard-band decision
against an independently configured tolerance. The existing reconciliation
verdict and the cryptographic results remain separate.

## Signature providers

ChargyCore uses audited Noble implementations (`@noble/curves`, `@noble/hashes`, and `@noble/post-quantum`) for all cryptographic primitives, paired with a zero-dependency strict ASN.1 DER decoder (`src/ASN1.ts`). The common `SignatureSuite` API supports ECDSA over secp256k1, P-256, P-384 and P-521; Ed25519, Ed25519ctx, Ed25519ph, Ed448 and Ed448ph; and the FIPS 204 ML-DSA-44, ML-DSA-65 and ML-DSA-87 parameter sets. Legacy meter curves (`secp192r1`, `secp192k1`, `secp224k1`, `secp256r1`, `secp384r1`, `brainpoolP256r1`, `brainpoolP384r1`) are also verified exclusively on `@noble/curves` without `elliptic`, `asn1.js`, or `moment`.

Keys and signatures use `Uint8Array`, and every serialized JSON signature records its algorithm and encoding. For example:

```ts
import {
  generateSignatureKeyPair,
  signMessage,
  verifyJSONMessageSignatures
} from "@open-charging-cloud/chargy-core";

const keyPair = generateSignatureKeyPair("ML-DSA-65");
const record = { sessionId: "DE*TEST*E1", energy: 12.5 };

await signMessage(record, keyPair);
const valid = await verifyJSONMessageSignatures(record);
```

Use the distinct `Ed25519ph`, `Ed448ph`, or ML-DSA algorithm identifier when a protocol requires that variant. The generic `prehashed` option is intentionally rejected for these schemes so that pure and pre-hash signatures cannot be confused accidentally.
