# Chargy verification reports

A report records the findings of one offline Chargy Core run over an ordered
list of files. Its default context is `https://open.charging.cloud/contexts/ChargyVerificationReport/v1`.
Supplying `meterKeyTrust.bindings` selects `https://open.charging.cloud/contexts/ChargyVerificationReport/v2`.
Supplying `meterKeyTrust.verifiers` selects `https://open.charging.cloud/contexts/ChargyVerificationReport/v3`.
Choose one key trust mode per run. Adding a local energy balance rule selects
[v4](#energy-balances-in-v4) with or without either key trust mode. Supplying `dccTrust` or verifying a session that declares Digital Calibration Certificates selects
[v6](#digital-calibration-certificates-in-v5-and-v6) with offline PTB DCC v3.4.0 / `mCBOR-DCC`
verification, with or without key trust and energy balance rules. Archived v1 to v5 reports remain
byte-for-byte reproducible via `reproduceVerificationReport` and `reproduceEvidencePackage`.

For offline replay with original files, see the
[Verification Evidence Package](VerificationEvidencePackage.md). Its
[decision log](VerificationEvidencePackage.md#decision-log-v1) indexes rules
and evidence by report digest and JSON Pointer across all four versions.
This is a Chargy exchange profile for use with EVQI. The context is an identifier.
The reader needs no schema server, URL resolution or signing service.

The [long-term assessment](LongTermVerification.md) binds both original and
replayed report digests. It keeps historical policy decisions and independently
attested existence times separate from the original report's `createdAt`.

## Producer

```ts
import {
    createVerificationReport, serializeVerificationReport,
    encodeVerificationReportToMcbor, signVerificationReportCose,
    type IVerificationReportOptions
} from "@open-charging-cloud/chargy-core";
import type { CoseKey } from "@vanaheimr/cose";

async function issue(data: Uint8Array, options: IVerificationReportOptions,
                     signingKey?: CoseKey) {
    const report = await createVerificationReport([{ name: "session.chargy", data }], options);
    return {
        json: serializeVerificationReport(report),
        mcbor: encodeVerificationReportToMcbor(report),
        cose: signingKey && signVerificationReportCose(report, signingKey)
    };
}
```

Pass `{}` for the default verification rules. The optional `validationRules`
and `evPublicKeys` are copied before verification. Supply `createdAt: new Date()`
only if the report needs an issuance time. The default is `null`. A supplied
time is recorded in UTC with milliseconds and has no independent time attestation.

The producer copies the supplied bytes, hashes them and passes the copies to a
fresh verifier. A path alone is insufficient. Report objects are recursively
frozen. Only a fresh result from the same module instance can be signed using
this API. Parsing a report, cloning it or passing it across a worker boundary
does not preserve this ability. To issue a new signature, verify the files again.
This guard prevents accidental signing of imported claims. Anyone controlling
a signing key can independently construct claims.

## Reviewer

```ts
import {
    verifyVerificationReportCose, reproduceVerificationReport,
    type IVerificationReportOptions
} from "@open-charging-cloud/chargy-core";
import type { CoseKey } from "@vanaheimr/cose";

async function review(signed: Uint8Array, trustedSigner: CoseKey, data: Uint8Array,
                      policy: Omit<IVerificationReportOptions, "createdAt">) {
    const result = verifyVerificationReportCose(signed, trustedSigner);
    if (!result.verified) throw new Error(result.reason);

    const files = [{ name: "session.chargy", data }];
    if (!await reproduceVerificationReport(result.report, files, policy))
        throw new Error("Report differs from local verification");

    return result.report;  // inspect import status, findings and each dimension
}
```

1. Pin an authorized report signer's public key and its COSE algorithm independently.
   On failure the API returns only `verified: false` and a reason. Never retry
   rejected signed input as unsigned data.
2. Repeat the check with the same software version, input names, media types,
   original bytes, order, local rules and EV keys. Reproduction compares the
   entire canonical JSON, reusing the claimed `createdAt`. It can confirm
   failed checks too. Preserve the original files and the build manifest
   separately. The package version alone cannot identify a particular build.
3. Check `importStatus`, rejected inputs, record warnings and errors before
   assessing sessions. Look for expected session and meter IDs, signature
   scope, completeness, time order, plausibility and EV results. An empty
   session list supplies no positive evidence.
4. Establish authorization of each meter key separately. A verified report
   authenticates the signer's statement, including any negative findings.
   It establishes neither meter-key authorization nor billing correctness.

For unsigned exchange, `parseVerificationReport(json)` and
`decodeVerificationReportMcbor(bytes)` validate and freeze the data. Treat
the findings as claims until reproduced. The [JSON Schema](../schemas/verification-report-v1.schema.json)
(Draft 7) is also exported at `@open-charging-cloud/chargy-core/verification-report.schema.json`
and as `verificationReportSchema`. The reader additionally rejects duplicate
JSON members, invalid Unicode, inconsistent reading counts, invalid dates and
mismatched policy digests. Malformed input can throw during parsing or replay.

## Source isolation and energy diagnostics

The verifier evaluates each source CTR independently before assembling the
session list. Match sessions by input and position when identifiers repeat.
An order change can change the input digest list, the first record ID and
session positions. With unchanged original evidence and local policy, each
session retains its own verdict. `getSessionSourceFile(session)` returns a
copy of the expanded source for a live import. It may contain several sessions.
Keep the original archives, companion files and external policy for replay.
Serializing the combined display record discards the in-memory source map.
`CloneCTR` preserves it. A dual CTR compares two originals. Retain both
documents because the station session alone cannot reproduce vehicle evidence.

The chargeIT/EMH unit code and decimal scale of the measurement are signed
for each raw sample. Every sample must carry exactly these values; a
differing per-sample descriptor makes the reading invalid. A prefixed display
symbol or `alreadyScaled: true` cannot override those bytes. Other station formats honor `alreadyScaled` and the EDL40 and
PCDF defaults. The legacy unit aliases are limited to station quantities.
The normative Metrological Text parser for EV receipts is unchanged.

No schema version changes. All four profiles retain their existing fields
and energy tags. Corrected results can differ from older reports, including
`energyDelta`, status, counts and diagnostic arrays. Verify an archived
signature over its original bytes. To compare verifier versions, rerun
the ordered inputs and retain both reports and their software versions.

| Location | Interpretation |
|---|---|
| `sessions[].errorCodes` | Import-register diagnostics from `verificationResult.energyIssues`, including `ENERGY_INSUFFICIENT_READINGS` and `ENERGY_RULE_UNAVAILABLE`. Conflicting external keys give `AMBIGUOUS_EXTERNAL_KEY`. |
| `readings[].errorCodes` | `ENERGY_UNIT_MISSING`, `ENERGY_UNIT_UNKNOWN`, `ENERGY_UNIT_CONFLICT`, `ENERGY_UNIT_AMBIGUOUS`, `ENERGY_INVALID_SCALE`, `ENERGY_INVALID_VALUE` or `ENERGY_OUT_OF_RANGE`. Unavailable energy is `null`. |
| `sessions[].evFindingCodes` | EV authorization findings, including `EV_SIGNATURE_AMBIGUOUS_KEY` for conflicting key claims. |
| `recordErrorCount` | Includes unscoped meter conflicts. Inspect the live CTR's `errors` for `AMBIGUOUS_METER_KEY`. |

Use the [normalization cases](../tests/EnergyNormalization.tests.ts) and
[source isolation cases](../tests/ImportIsolation.tests.ts) for replay.

## Meter-key evidence in v2

The [v2 schema](../schemas/verification-report-v2.schema.json) is exported as
`verificationReportSchemaV2` and `@open-charging-cloud/chargy-core/verification-report-v2.schema.json`.
Omitting the policy retains the original v1 bytes and `keyTrust: "not-evaluated"`.
An explicit policy with zero bindings requests a check and yields `missing`
for a supported OCMF session. A stored result never enables authorization on reimport.

### Trust boundary

In v2 the application selects the authorized operators and authenticates bindings
**outside Chargy Core**. For WWCP/POI this includes checking the anchor, key
statement, signed commit, inclusion proof, historical association and any
required checkpoints or witnesses. Core accepts the resulting
`IMeterKeyBinding[]`. It never promotes embedded `poiEvidence`, operator
names or a report signature into an independent proof. The caller must
ensure each operator ID represents a distinct authorized principal. The
operator quorum here counts those principals. WWCP/POI identity-key and
witness quorums are separate checks.

Pass the [same policy](../README.md#meter-key-evidence) to
`createVerificationReport(files, { meterKeyTrust })` and
`reproduceVerificationReport(report, files, { meterKeyTrust })`.
`policy.meterKeyTrustSha256` hashes the complete ordered policy as canonical
UTF-8 JSON, including unused bindings, time, quorum and revocations. Use
plain JSON-compatible values. Keep that policy and upstream proof material
separately for replay. A claim can be structurally consistent and still
use a key the reviewer never authorized.

### Decision rules

- All times are Unix milliseconds. Supply a trusted `evaluatedAt` explicitly
  for the run. The current observation must satisfy
  `verifiedAt <= evaluatedAt <= validUntil`. Replay uses the reviewer's
  supplied time. Re-evaluating at a later time can yield a different result.
  Neither the report creation time nor the meter clock supplies trusted time.
- Choose one association per run. Historical bindings list exact
  `measurementTimes`. An optional `attestationValidUntil` bounds those
  instants, even when the archived statement has since expired. A current
  snapshot can confirm only the association at evaluation time.
- Each matching source must agree on the canonical DER SPKI for the
  entire signed document. Each instant requires `minimumOperators` distinct
  roaming network operator IDs (default 1). Duplicate votes, conflicting
  keys and expired matching observations fail closed. Rotation is supported
  between documents. A conflicting container key remains visible even if
  the authorized key verifies the signature.
- Supply `revocations: [{ spkiSha256, effectiveAt }]` for known revocations.
  Use the lowercase SHA-256 of DER SPKI, distinct from the OCMF EC point
  digest. The earliest matching effective time is inclusive. Historical
  checks compare it with each signed instant, snapshots with `evaluatedAt`.
  Core does no online revocation lookup. An omitted list supplies no revocation data.
- The current profile covers single-meter OCMF sessions with signed meter
  serial number and EVSE identity. Supported keys include ECDSA P-256/SHA-256,
  P-384/SHA-384 and P-521/SHA-512 (uncompressed points in SPKI), Ed25519, Ed448, ML-DSA-44,
  ML-DSA-65, ML-DSA-87 and the [five composite profiles](OCMF/README.md#hybrid-ocmf-signatures).
  EdDSA, ML-DSA and composite keys accept raw bytes or matching DER SPKI.
  Each document is reparsed under the selected key. The check
  compares the original readings, including transaction markers and status,
  with the displayed data. This leaves the normal import verdict intact.

Inspect `dimensions.keyEvidence.documents[]` for all document SHA-256 values,
measurement instants, statuses and sources. Each source records the operator,
commit, revision, tree root, statement digests, validity dates and key fingerprint.
`signaturesValid` refers only to the authorized-key recheck. It is `null`
when no signature verdict is available. The session reports the first failed
document in measurement order. Review every document for simultaneous failures.

| `keyTrust` | Interpretation |
|---|---|
| `verified` | Every original signature and historical assignment passed under the supplied policy. |
| `current-only` | Every signature and current assignment passed. Historical coverage remains unproven. |
| `missing`, `ambiguous`, `insufficient-quorum` | Missing coverage, repeated operator or too few distinct operators. |
| `evidence-expired`, `revoked` | Evidence outside its validity interval or key revoked at the relevant time. |
| `key-conflict`, `identity-conflict`, `record-conflict` | Disagreement over keys, signed identity or displayed readings. |
| `invalid-signature`, `unsupported` | Signature failure or input outside the supported profile. |

### Historical reference

The [test policy](../tests/fixtures/VerificationReport/historical.key-policy.json)
contains the two public bindings returned by WWCP_POI.TS 0.7.0
(`765cb30edbb6f22b50884b68235f63bda487af2c`) for
[historical-session.chargy](../tests/fixtures/POISession/historical-session.chargy).
The test anchor comes from that repository's `tests/vectors/history-session.json`.
The external check used its test identity keys, an RNO checkpoint and
`2026-11-01T00:16:21.000Z` as evaluation time. Both signed readings from
June 1 precede the historical statement's expiry. The current observation
still covers the November evaluation. The [v2 reference report](../tests/fixtures/VerificationReport/historical.report.json)
is reproduced by `npm run test:node -- tests/MeterKeyTrust.tests.ts`.
These fixtures are for tests only.

## Embedded proofs in v3

The [v3 schema](../schemas/verification-report-v3.schema.json) is exported as
`verificationReportSchemaV3` and `@open-charging-cloud/chargy-core/verification-report-v3.schema.json`.
The [example policy](../README.md#meter-key-evidence) works for both report
creation and `Chargy.DetectAndConvertContentFormat(files, meterKeyTrust)`.
The document checks and quorum rules above apply after proof verification.

### Inputs and local trust

At the record or session level, `publicKeyEvidence` is an array of proof
objects or JSON strings. A record-level array requires a single session.
Alternatively, a `poiEvidence` object uses the context
`https://open.charging.cloud/contexts/chargy/poiEvidence/v1` and a matching
`EVSEId`. A record with multiple sessions requires a unique `sessionId` on
the wrapper. Supplied session and roaming network IDs must match.

| Local association | Field in `poiEvidence` | Best key trust result |
|---|---|---|
| `current-snapshot` | `chargingStationProof` | `current-only` |
| `historical-attestation` | `historicalEvidence` | `verified` |

`verifyPublicKeyEvidence` dispatches the original proof text by exact
`@context` to one registered `IPublicKeyEvidenceVerifier`. Duplicate JSON
keys, ambiguous handlers and mismatched bindings fail verification.
`createWWCPPOIEvidenceVerifier` uses the optional WWCP/POI package offline.
The application selects the anchor and identity keys. Its `keyStatementJSON`
overrides the wrapper's `bootstrap.keyStatement.keyStatement`. Either
statement must authenticate under local trust. Direct proofs need a local
statement. Never adopt an anchor supplied with the measurements.

The historical policy can require publication, trusted witnesses and a
witness count, and supply revocations by key ID. These checks are independent
of the meter SPKI revocation list and the operator quorum.

### Hybrid meter-key evidence

WWCP/POI 0.8.0 verifies both current and historical proofs for the
[five OCMF composite profiles](OCMF/README.md#hybrid-ocmf-signatures).
Use `spki-der` (the default). Chargy Core requires WWCP/POI `^0.8.0`; the
0.7.x provider could not verify composite assignments.

```ts
const verifier = createWWCPPOIEvidenceVerifier({
    trustAnchor, trustedIdentityKeyIds,
    keyAlgorithm: "MLDSA65-ECDSA-P384-SHA512",
    historical: { requirePublication: true, requiredWitnesses: 1, trustedWitnessesJSON }
});
```

The optional local `keyAlgorithm` must match every selected binding exactly.
It does not select among multiple published keys. Supply `keyId` for that
case. Omit the algorithm restriction when a permitted rotation changes
profiles. For a current snapshot omit `historical`.

The v3 schema is unchanged. Check the policy digest in
`dimensions.proofChecks[].verifierPolicySha256`, the checkpoint and witnesses
in `publications`, and the complete DER SPKI digest in
`dimensions.keyEvidence.documents[].sources[].spkiSha256`. Compare that
digest with the authenticated `keyId` for **each** reading. A compromised
component may occur in multiple composite keys. Revoke each affected
composite ID separately.

The [fixture manifest](../tests/fixtures/POISession/composite/manifest.json),
external test policy and five PTB containers are byte copies from
[WWCP_POI.TS v0.8.0](https://github.com/OpenChargingCloud/WWCP_POI.TS/tree/20fdabe290f28de873733608017d7a7d95504f7c/tests/vectors/composite)
(commit `20fdabe`), unchanged since commit `9a34ab3`.
Each file represents an independent test history with public test keys.
Use only the external policy for trust. The input's bootstrap anchor is
never an authority.

The lockfile installs the published WWCP/POI 0.8.0, so these checks run in
every CI leg as part of the regular suites. To run only them after `npm ci`:

```sh
npm run test:node -- tests/WWCPComposite.tests.ts tests/PublicKeyEvidence.tests.ts tests/SignatureHistory.tests.ts
npm run test:browser -- -t 'witnessed composite'
```

### Reviewer checks

Each `dimensions.proofChecks[]` entry records the location, context, SHA-256
of the UTF-8 proof text, verifier policy digest, status and failure reason.
Successful checks identify commits and, when available, publication type,
checkpoint ID and witnesses. A missing provider gives `unsupported` with
`provider-unavailable`. A rejected proof prevents key authorization for
the session. Inspect `keyTrust` and `keyEvidence.documents` separately
to assess the signed measurements. The original signature verdict survives.

Replay the [historical PTB container](../tests/fixtures/POISession/historical-session.chargy)
with the [test trust configuration](../tests/fixtures/VerificationReport/poi-trust.json),
`historical: { requirePublication: true }` and `evaluatedAt: 1793492181000`.
Compare the [v3 reference report](../tests/fixtures/VerificationReport/historical.embedded.report.json)
using `npm run test:node -- tests/PublicKeyEvidence.tests.ts`. The report
binds the local policy by digest. Replay requires the original files and
independently authorized policy. The fixture keys are for tests only.

## Evidence and wire formats

| Field | Interpretation |
|---|---|
| `inputs[]` | Basename, declared media type or `null`, byte length and lowercase SHA-256 of each original file, including rejected files. |
| `policySha256` | SHA-256 of the UTF-8 RFC 8785 serialization of `policy`. The effective total-energy rule contains operator, threshold, unit and warning level, or is `null` if disabled. |
| `policy.evPublicKeysSha256` | SHA-256 of the RFC 8785 bytes of the ordered caller-supplied EV key array. Omission gives `null`. An explicit empty list has its own digest. |
| `importStatus` | `record` for a processed CTR, `unsupported` for other objects such as URLs, or the import error code. Record counts describe the resulting record and can include source diagnostics. |
| `sessions[]` | Session identifiers, legacy status, [verification dimensions](../README.md#session-verification-dimensions), available error codes, EV finding codes and measurement series in verification order. |
| `readings[].ocmf` | For verified OCMF readings, SHA-256 of the raw UTF-8 OCMF document, SHA-256 of its raw payload when available, signature algorithm and SHA-256 of the uncompressed EC point (`04 || X || Y`) when available. These evidence digests use SHA-256 independently of the meter's signature algorithm. |
| `energyDelta`, `readings[].energy` | Decimal text in joules, e.g. `39600000 J` for 11 kWh. Unavailable quantities and non-energy channels yield `null`. The direction distinguishes charge and discharge. |

The JSON writer uses RFC 8785 with no trailing newline. Metrological CBOR
preserves the same data model. Only non-null quantities at
`sessions/*/measurements/*/energyDelta` and
`sessions/*/measurements/*/readings/*/energy` use tag 44252. Identifiers remain
text even if they look like quantities. The decoder requires byte equality
after deterministic re-encoding, including quantity tags.

COSE_Sign1 uses tag 18 with the exact embedded Metrological CBOR payload,
empty external AAD and an empty unprotected map. The protected map contains
exactly the following entries in deterministic encoding.

| Label | Value |
|---|---|
| 1 (`alg`) | The explicit COSE algorithm of the configured key |
| 3 (`content type`) | `application/vnd.openchargingcloud.chargy-verification-report+cbor` (Chargy profile) |
| 4 (`kid`) | Raw SHA-256 COSE Key Thumbprint of the signer's public key (RFC 9679) |

Signatures provide no confidentiality. Although the report omits directory
paths, raw measurement documents and key material, filenames, identifiers,
timestamps, digests and energy values may still identify a charging session.

## Interoperability example

The [input](../tests/fixtures/POISession/completed-session-with-evse-proof.chargy)
has two signed OCMF readings and a delta of 11 kWh. The sample uses the
default policy, no issuance time and the package version recorded in the JSON.

- [Canonical JSON](../tests/fixtures/VerificationReport/ptb.json)
- [Metrological CBOR](../tests/fixtures/VerificationReport/ptb.mcbor)
- [COSE_Sign1 with ES384](../tests/fixtures/VerificationReport/ptb.cose)
- [Test public COSE_Key](../tests/fixtures/VerificationReport/signer-public.cose), load with `CoseKey.parse(bytes)`

The disposable signer is a test key. The sample carries no PTB endorsement.
From a repository checkout run `npm run test:node -- tests/VerificationReport.tests.ts`.
The tests compare both serializations byte for byte and independently verify
the COSE Sig_structure with Node/OpenSSL. When the package version changes,
the test compares the frozen vector with the live report after accounting
for the version field. Production replay always compares the full version.

## Energy balances in v4

The [v4 schema](../schemas/verification-report-v4.schema.json) is exported as
`verificationReportSchemaV4` and `@open-charging-cloud/chargy-core/verification-report-v4.schema.json`.
Opt in with a locally chosen rule. The following settings apply to the
`full-session-ctr-ev.json` test fixture only.

```ts
const report = await createVerificationReport(files, {
    validationRules: {
        ...existingRules,
        chargingSession: {
            ...existingRules.chargingSession,
            energyBalance: {
                tolerance: "120 Wh",
                coverageFactor: "2",
                unlistedCorrelations: "independent",
                alignmentUncertainty: "1 Wh"
            }
        }
    }
});
const charge = report.sessions[0]?.energyBalances?.charge;
```

Keep the existing rules when adding this option. As with other options, a
supplied rules object replaces the defaults. The rule applies to every
evaluated direction in the run. Omit it to preserve the original report
profile. The policy digest binds the normalized configuration. The evidence
package also preserves the supplied validation rules for replay.

### Reading the budget

Each direction with a reconciliation result records the common interval,
meter IDs and a budget. A null direction has no reconciliation result.
Charging subtracts vehicle energy from station energy. V2G reverses those
signs. The same interval endpoints are used as in the original
reconciliation. Loss estimates exist only in the unsigned `evReconciliation`
summary, so a direction that needs one has no terms and reads
`BALANCE_UNAVAILABLE`. That covers every measuring point except a reference
meter, including all BMS balances. The original `withinTolerance` verdict is a
check against the sum of stated uncertainties. It stays `unknown` while no
signed station uncertainty exists. The v4 decision
answers a separate question about a tolerance supplied by the auditor.

- Use `station.begin`, `station.end`, `vehicle.begin`, `vehicle.end` and,
  for a clock match with nonzero time uncertainty, `alignment`. A report
  with loss or auxiliary terms is rejected. Each term records its
  sensitivity sign, nominal energy, uncertainty, source and input k.
- Station endpoints carry no uncertainty and no source. No station meter
  signature covers `measurementUncertainty`, so an unsigned value would set
  the tolerance. With a station endpoint in the budget, the decision is
  `notEvaluated` with `UNCERTAINTY_UNAVAILABLE`. EV measurements retain the
  original Metrological Text including any distribution
  and coverage probability. Divide each magnitude by its declared k, using
  k = 1 when absent. A meter-level estimate without an explicit relation
  to the endpoint is never added automatically.
- A clock match with nonzero time uncertainty requires `alignmentUncertainty`,
  the independently estimated standard energy uncertainty for the entire
  interval. Its nominal contribution is zero. No power curve is inferred.
- Use `correlations: [{ a: "station.begin", b: "station.end", rho: "0.9" }]`
  for correlations of the standardized contributions before applying their
  signs. Each unordered pair occurs at most once. The matrix must be positive
  semidefinite. Choose `unlistedCorrelations: "unknown"` to require all pairs
  explicitly or `"independent"` to set the other coefficients to zero.
  Common offsets can cancel. A shared relative gain error still scales the delta.
- Use `quantization: [{ id: "station.begin", step: "1 Wh", included: false }]`
  to add an independent, uniformly distributed rounding contribution of
  variance q²/12. Set `included: true` when already included. No quantization
  error is inferred from printed digits. Correlated quantization errors
  require a separate model.

### Decision rule and limits

`calculateEnergyBalance(terms, policy)` also accepts standalone signed sums.
The model supports up to 16 terms, one quantization entry per term and up
to 120 distinct correlations. Use decimal strings with up to 64 digits
on each side of the decimal point for factors, percentages and correlations.
Provide finite metrological energies within the supported mCBOR range.

For signed contributions cᵢuᵢ, compute V = Σᵢⱼ cᵢuᵢρᵢⱼcⱼuⱼ plus the independent
rounding variances. The `varianceJoulesSquared` field is an exact integer or
reduced fraction. Standard and expanded uncertainty fields are display values
in joules with 34 significant digits and half-even rounding. With residual R,
external tolerance T and output coverage factor k, compare the square of
T − |R| against k²V using exact fractions and the sign of the margin.

| Condition, U = k√V | Decision |
| --- | --- |
| Absolute residual plus U ≤ T | `conforming` |
| Absolute residual minus U > T | `nonConforming` |
| Otherwise, with a complete model | `indeterminate` |
| Missing data or inconsistent assumptions | `notEvaluated` with reason |

This is one configurable numerical rule. It establishes neither legal
conformity nor calibration, independence of meters or cryptographic trust.
Check those dimensions separately. The EV meter's `calibrated` declaration
and optional DCC hash and URL are recorded as claims. No URL is fetched and
no certificate signature, issuer, calibration scope or correction is evaluated.

The decoder checks signs, source metadata, interval ordering and recomputes
the budget. Replay with original files to authenticate and reconstruct inputs.
In mCBOR the normalized residual, standard and expanded uncertainties and
term energies use tag 44252. Source text and policy strings remain unchanged.
See the [tests](../tests/MeasurementUncertainty.tests.ts) for boundary cases.

## Digital Calibration Certificates in v5 and v6

### Frozen v5 (`ChargyVerificationReport/v5`)

Supplying `dccTrust` (`IDCCTrustPolicy`) in `ChargyCore.TS 0.26.0` selected
`https://open.charging.cloud/contexts/ChargyVerificationReport/v5`
([schema](../schemas/verification-report-v5.schema.json)). Archived v5 reports
remain valid and byte-for-byte reproducible when replayed via
`reproduceVerificationReport` / `reproduceEvidencePackage` (which preserve the
archived report version and its `VerificationDecisionLog` v1).

v5 added two closed fields:

- `policy.dccTrustSha256`: SHA-256 digest of the canonical JSON snapshot of
  the caller's pinned laboratory keys and DCC policy (`snapshotDCCTrustPolicy`).
  No embedded laboratory key is trusted without being pinned here (zero TOFU).
- `sessions[].dccVerification`: per-meter PTB DCC v3.4.0 / D-SI v2.3.0
  verification outcomes (`meters[]`, sorted by `(role, meterId)`), directional
  DCC-authenticated GUM energy balances (`balances.charge` / `balances.discharge`
  when an `energyBalance` policy is configured), 4-wire cable/connector
  resistance checks (`connectorCheck`), and finding codes.

### Separated Verification Dimensions & Unauthenticated Display in v6 (`ChargyVerificationReport/v6`)

Fresh reports select `https://open.charging.cloud/contexts/ChargyVerificationReport/v6`
([schema](../schemas/verification-report-v6.schema.json)) whenever `dccTrust` is
supplied **or** any verified session declares or attaches a Digital Calibration
Certificate (`dccHash`, `dccUrl`, `dccXml`, or a companion XML/`mCBOR-DCC` file).
When `dccTrust` is omitted on a session with DCC references, Core evaluates those
certificates under the empty laboratory trust policy (`{ trustedKeys: [] }`),
hashes that empty policy into `policy.dccTrustSha256` for deterministic replay,
and never trusts any certificate without an explicitly pinned laboratory key
(zero TOFU). Sessions without DCC references and without `dccTrust` continue to
emit v1 to v4 byte-identically, and archived v1–v5 reports replay in their
original version without automatic upgrade.

v6 extends `sessions[].dccVerification` with:

- `declaredMeters[]`: all declared station and vehicle meter DCC references
  (`role`, `meterId`, `dccHash`, `dccUrl`, `hasInlineXml`), sorted by
  `(role, meterId)`. `dccUrl` is an informational hint only; Core performs zero
  network calls.
- Five orthogonal fields on each `meters[]` entry:
  - `binding`: `"match" | "mismatch" | "undeclared"`
  - `schema`: `"valid" | "invalid"`
  - `signature`: `"intact" | "invalid" | "unsigned" | "notCheckable"` (`"notCheckable"` when a signed XMLDSig or `COSE_Sign` envelope omits embedded key material and no laboratory trust anchor matches)
  - `signer`: `"trusted" | "unknown" | "noTrustAnchors"`
  - `contentBasis`: `"authenticated" | "unauthenticated"`
- Descriptive metadata (certificate ID, laboratory, dates, device/model/firmware,
  ranges, uncertainties, and algorithms) is populated for every schema-valid DCC
  and explicitly marked `contentBasis: "unauthenticated"` whenever `signer` is
  not `"trusted"`, so GUIs and reports can present unverified certificate claims
  without conflating them with authenticated calibration proof.
- Severity & session status mapping: `noTrustAnchors` (with intact or
  `notCheckable` signature) yields `"informational"` findings and session DCC
  status `"not-evaluated"`; an `unknown` laboratory signer yields `"warning"`;
  tampered/invalid signatures, hash mismatches, unsigned DCCs, and invalid
  schemas yield `"error"` and `"invalid"`.

The parser (`parseVerificationReport`) enforces that `trusted === (status === "verified")`,
that trusted v6 meters satisfy `binding !== "mismatch" && schema === "valid" && signature === "intact" && signer === "trusted" && contentBasis === "authenticated"`,
rejects duplicate `meters` or `declaredMeters`, rejects `contentBasis: "authenticated"` when
`signer !== "trusted"`, allows a station or vehicle delta term in
`dccVerification.balances` to carry an uncertainty only when backed by a
`trusted: true` DCC meter, and recomputes every GUM budget identically to v4/v5.
v6 reports emit `VerificationDecisionLog` v2
([schema](../schemas/verification-decision-log-v2.schema.json)), which adds per-meter
`DCC.Certificate` rules pointing to `/binding`, `/schema`, `/signature`, `/signer`,
and `/policy/dccTrustSha256` alongside `Metrology.EnergyBalance`. VEP archives pin
and replay `dccTrust` via `evidencePolicySha256` and `reproduceEvidencePackage`.
See [DCCVerification.tests.ts](../tests/DCCVerification.tests.ts).
