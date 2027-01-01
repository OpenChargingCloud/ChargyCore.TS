# Chargy Core - TypeScript

[![CI](https://github.com/OpenChargingCloud/ChargyCore.TS/actions/workflows/ci.yml/badge.svg)](https://github.com/OpenChargingCloud/ChargyCore.TS/actions/workflows/ci.yml)
[![Nightly](https://github.com/OpenChargingCloud/ChargyCore.TS/actions/workflows/nightly.yml/badge.svg)](https://github.com/OpenChargingCloud/ChargyCore.TS/actions/workflows/nightly.yml)
[![Audit: PTB / EU MID / EU CRA / EU NIS2](https://img.shields.io/badge/Audit-PTB%20%2F%20EU%20MID%20%2F%20EU%20CRA%20%2F%20EU%20NIS2-informational.svg)](documentation/AUDIT.md)

Chargy Core is a transparency software library for the validation of secure and transparent e-mobility charging processes, as defined by the *German Calibration Law ("Eichrecht")* in combination with the [Alternative Fuels Infrastructure Regulation (AFIR)](https://transport.ec.europa.eu/transport-themes/clean-transport/alternative-fuels-sustainable-mobility-europe/alternative-fuels-infrastructure_en) and the new [Measuring instruments (MID)](https://single-market-economy.ec.europa.eu/single-market/goods/european-standards/harmonised-standards/measuring-instruments-mid_en) of the European Commission and the [European Digital Quality Infrastructure](https://www.qi-digital.de/en/). The software allows you to verify the cryptographic signatures of energy measurements within charge detail records and comes with a couple of useful extentions to simplify the entire process for endusers and operators.

This software is written as a modern ESM TypeScript package with generated declaration files, providing shared core functionality for the Chargy Desktop, Web & Mobile applications.


## Release status

**0.27.0 was released on npm on 2026-12-22.** This minor release requires Node.js 24.11.0
or later and adds orthogonal PTB DCC verification dimensions (`binding`,
`schema`, `signature` including `"notCheckable"`, `signer`, `contentBasis`),
automatic evaluation of declared and companion DCCs without laboratory keys
(still strictly zero-TOFU), station & vehicle `declaredMeters` exposure
(`collectSessionDeclaredDCCs`), **Verification Report v6**
(`./verification-report-v6.schema.json`), **Verification Decision Log v2**
(`./verification-decision-log-v2.schema.json` with per-meter `DCC.Certificate`
rules), and session cost provenance (`getSessionCostEvidence`). With
`reportVersion: 7` it writes the auditable **Verification Report v7**
(`./verification-report-v7.schema.json`) and **Verification Decision Log v3**
(`./verification-decision-log-v3.schema.json`) with billing provenance,
verifier source hashes and locked dependency identities. It moves to
`@open-charging-cloud/wwcp-poi` 0.9.0, which shares COSE, Metrological CBOR,
DCC and Noble with Chargy Core, and to `@vanaheimr/dcc` 0.5.0, so an mCBOR-DCC
signature with an unprotected X.509 `x5chain` is now `invalid`. Sessions without DCCs and without `dccTrust` stay
byte-identical to v1–v4, and archived v1–v5 reports replay in their original
version without automatic upgrade; decoders up to 0.26.0 reject v6 and v7
reports and v2 and v3 decision logs (see the
[changelog](CHANGELOG.md#0270---2026-12-22)). The tag `v0.27.0` was first set
on 2026-12-21 without an npm release and has been moved to this release.

0.26.0 was released on npm on 2026-12-21. This minor release adds offline verification
of PTB Digital Calibration Certificates (**DCC v3.4.0 / D-SI v2.3.0** XML and
binary `mCBOR-DCC` with RFC 9052 `COSE_Sign` Tag `98`, classical, post-quantum
`ML-DSA` / `HashML-DSA` / `SLH-DSA` / `HashSLH-DSA` and RFC 10073 hybrid
composite signatures via `@vanaheimr/dcc` `^0.3.0`), **Verification Report v5**
(`./verification-report-v5.schema.json`) with VEP policy binding and offline
replay, DOM-free DCC session detail summaries (`buildDCCSessionDetailSummary`)
and localized `DCC_*` diagnostic codes. Reports and packages created without
`dccTrust` stay byte-identical to v1–v4; decoders up to 0.25.1 reject v5
reports and archives (see the
[changelog](CHANGELOG.md#0260---2026-12-21)).

0.25.1 was released on npm on 2026-12-19. This patch release is built from a clean
checkout, so the published package can be rebuilt byte for byte from its tag
again: the source maps of 0.24.0 to 0.25.0 embedded two sources with CRLF line
endings. Chargy Core's own code and API are unchanged; `file-type` moves to
22.4.0 (see the
[changelog](CHANGELOG.md#0251---2026-12-19)).

0.25.0 was released on npm on 2026-12-18. This minor release completes the chain for
the verification service. Endorsements may follow a time round, so an officer or
a second service can sign a package a service already answered, and
`chainExtends` checks that an answer kept everything that was sent. A service
signs only what it replayed, a fresh time round reads as not yet settled
instead of broken, and reports of the .NET port name themselves
`ChargyCore.NET`. Decoders up to 0.24.1 reject archives with an endorsement
after a time round, reports named `ChargyCore.NET` and the new time round
reason (see the [changelog](CHANGELOG.md#0250---2026-12-18)).

0.24.1 was released on npm on 2026-12-18. This patch release adds
`applicationBuildDigest`, one digest over all delivered files of a build, so an
application identity, a checked release and a release manifest can be compared
by one value. No format changes (see the
[changelog](CHANGELOG.md#0241---2026-12-18)).

0.24.0 was released on npm on 2026-12-18. This minor release adds what the Chargy
apps need for signed verification reports: a Verification Evidence Package can
record the checking application (manifest v2), and signed endorsements by the
application, a verification service or an officer can be appended to its
long-term chain. Packages without these additions stay byte-identical, but
decoders of 0.23.0 and earlier reject packages and chains that use them (see the
[changelog](CHANGELOG.md#0240---2026-12-17)).

0.23.0 was released on npm on 2026-12-14. This minor release is a security fix with
two breaking changes: EV reconciliation no longer uses the station reading
uncertainty or declared loss estimates, which no signature covers, so an edited
charge transparency record can no longer set its verdict. Only a reference meter
still yields a residual; other measuring points report the signed difference
with the verdict `unknown`. The optional `@open-charging-cloud/wwcp-poi`
provider must now be `^0.8.0`. Only 0.23.0 and later receive security updates
(see [`SECURITY.md`](SECURITY.md) and the
[changelog](CHANGELOG.md#0230---2026-12-14) for details and migration notes).

0.22.2 was released on npm on 2026-12-09. It stopped a charge transparency
record read as JSON from showing a forged EDL40, PCDF or BSM reading as validly
signed (see the [changelog](CHANGELOG.md#0222---2026-12-09)).

0.22.1 was released on npm on 2026-12-09. It moved to `@vanaheimr/cose` 0.16.1,
which verifies Ed25519 strictly by RFC 8032.

0.22.0 was released on npm on 2026-12-09. This minor release contains one breaking
change: `Ed25519ctx` now needs a non-empty context (RFC 8032), for signing and
verifying alike; use `Ed25519` for signatures without a context. It also reports
a malformed charge transparency record as `InvalidSessionFormat` instead of
importing it, and moves to `@noble/curves` 2.5.0, `@noble/hashes` 2.5.0 and
`@noble/post-quantum` 0.8.0, with a single copy of each. See the
[changelog](CHANGELOG.md#0220---2026-12-09) for details and migration notes.

0.21.1 stopped a charge transparency record read as JSON from bringing its own
verification results along (see the
[changelog](CHANGELOG.md#0211---2026-12-05)).

0.19.0 moved measurement rendering to `ChargyGUI.TS` and introduced
`BuildMeasurementDetails()`. It removed `elliptic`, `asn1.js` and `moment`
and added a strict DER decoder (`src/ASN1.ts`),
archive resource limits, PTB/EU CRA audit documentation (`documentation/AUDIT.md`),
deterministic CycloneDX/SPDX SBOM generation, and reproducible build verification.
See the [changelog](CHANGELOG.md#0190---2026-11-29) for the complete changes
and [migration guidance](CHANGELOG.md#migration).


## Benefits of Chargy

1. Chargy comes with __*meta data*__. True charging transparency is more than just signed smart meter values. Chargy allows you to group multiple signed smart meter values to entire charging sessions and to add additional meta data like EVSE information, geo coordinates, tariffs, ... within your backend in order to improve the user experience for the ev drivers.
2. Chargy verifies signatures against supplied keys. Applications establish trust in those keys separately. See [explicit meter-key handoff](#explicit-meter-key-handoff-in-0180).
3. Chargy is __*Open Source*__. In contrast to other vendors in e-mobility, we belief that true transparency is only trustworthy if the entire process and the required software is open and reusable under a fair copyleft license (AGPL).
4. Chargy is __*open for your contributions*__. We currently support adapters for the protocols of different charging station vendors like chargeIT mobility, ABL (OCMF), chargepoint. The certification at the Physikalisch-Technische Bundesanstalt (PTB) is provided by chargeIT mobility. If you want to add your protocol or a protocol adapter feel free to read the contributor license agreement and to send us a pull request.


## Supported Charge Transparency Data Formats

The [verification matrix and threat model](documentation/Traceability.md)
([Deutsch](documentation/Traceability.de.md)) link each selected requirement
to its implementation, test cases and residual risks. Run `npm run audit:verify`
from a source checkout to check the links against actual test outcomes.

Run `npm run test:properties` to exercise the [executable invariants](documentation/invariants.json).
The [replay guide](documentation/SoftwareAudit.md#property-tests) explains fixed examples,
seeded generation and how to reproduce a minimized counterexample.

The [software audit guide](documentation/SoftwareAudit.md) describes the enforced
module boundaries and offline release signature check. Run `npm run audit:package`
to build a local preview with source, test results, SBOMs and the npm tarball.

ChargyCore.TS supports a broad range of charge transparency data formats used by charging stations, energy meters, backend systems, and invoice-related exports.

Currently supported formats include:
- **Alfen** charge transparency data
- **Bauer** energy meter data (2 format variants)
- **ChargePoint** transparency data (2 format variants)
- **EDL40** and **ISA-EDL40 SML** data
- **EMH** energy meter data
- **GDFCrypt01** P-256 signatures over the 320-byte representation
- **Mennekes** XML
- **OCMF**, versions v1.1 to v1.4
  - Bonner Eichrechtstage (BET) **Tariff Text** Extensions including tariff changes
  - **ECDSA** with P-256/SHA-256, P-384/SHA-384 and P-521/SHA-512 for authorized meter keys,
    and secp192k1 and secp192r1 with SHA-256 for older meters
  - **EdDSA** with Ed25519 and Ed448
  - **Post-Quantum Cryptography** with ML-DSA-44, ML-DSA-65 and ML-DSA-87
  - **Hybrid Post-Quantum Cryptography** with ML-DSA and Ed25519, Ed448 or ECDSA P-384
    ([five composite signature profiles](documentation/OCMF/README.md#hybrid-ocmf-signatures))
- **Porsche Charging Data Format (PCDF)**
- **PTB Digital Calibration Certificates (DCC v3.4.0 / D-SI v2.3.0)** as
  companion XML (W3C XMLDSig) or deterministic binary `mCBOR-DCC` (`COSE_Sign`
  CBOR Tag `98` / Tag `55799`), verified offline against pinned laboratory keys
  for GUM energy-balance uncertainty budgets, V2G import/export bias curves and
  4-wire HPC connector resistance diagnostics

Detailed per-format documentation (data structures, signed payloads and signature verification) is available in [`documentation/`](documentation/README.md).

The long-standing, consumer-oriented CTR data model is described in the draft
[Charge Transparency Record format specification](documentation/CTR_Format.md).
CTR connects signed technical evidence with charging sessions, tariffs, costs,
and PDF/A-3 invoices so EV drivers can assess a bill without having to understand
each meter vendor's cryptographic format.
Additional draft CTR extension specifications are available for
[legally relevant log messages](documentation/CTR_Legally_Relevant_Log_Messages.md)
and [time synchronization sources](documentation/CTR_Time_Synchronization_Sources.md),
including event pagination, hash chaining, NTS source information, clock
quality, and significant time-source changes.


## Supported Data Representations

ChargyCore.TS accepts multiple data representations in order to simplify the validation of individual charge transparency files as well as larger collections of transparency data, for example data sets attached to monthly invoices or exported from backend systems.

Supported representations include:
- **Plain Files** containing a single charge transparency data set.
- **chargeIT Container Format**, a JSON-based container format for a single charging session (2 format variants).
- **Chargy Container Format**, a JSON-based container format for multiple charging sessions.
- **SAFE XML Container Format**, an XML-based container format for a single charging session, optionally enriched with additional Chargy metadata about the charging session.
- **PTB Container Format**, a JSON-based container format for a single charging session.
- [**EDL XML**](documentation/XML/README.md) with multiple signed 320-byte readings
- **OCPI** OCMF signed values and the Chargy `ocpi-2.1` Alfen and BSM wrapper
- **Archive formats** such as ***tar, ZIP, tar.gz***, and similar formats that combine or compress multiple charge transparency files.
- **QR-Code images**, such as ***PNG, JPG, JPEG or SVG files***, where the QR-Code represents a charge transparency data set.
- **PDF/A-3** files transporting a charge transparency file as an embedded additional data stream.

This allows applications to pass transparency data to ChargyCore.TS in the form in which it was originally received, without having to manually unpack, decode, or normalize every file beforehand.


## Applications based on this library

ChargyCore separates verification from HTML rendering. XML and browser QR import use DOM APIs. Shared HTML presentation and WWCP POI panels live in the separate `ChargyGUI.TS` package, which is consumed by the applications:

- [Chargy Web App](https://github.com/OpenChargingCloud/ChargyWebApp/) (node.js), live demo at [https://chargy.charging.cloud](https://chargy.charging.cloud)
- [Chargy Desktop App](https://github.com/OpenChargingCloud/ChargyDesktopApp/) (Electron)
- [Chargy Mobile Apps](https://github.com/OpenChargingCloud/ChargyMobileApp/) (Android/iOS)

For PTB / EU MID, EU CRA, and EU NIS2 audit guidance (software separation, threat model, traceability matrix, cryptographic inventory, SBOM and cross-OS reproducible builds), see [`documentation/AUDIT.md`](documentation/AUDIT.md) (English), [`documentation/AUDIT.de.md`](documentation/AUDIT.de.md) (Deutsch), and [`SECURITY.md`](SECURITY.md).


## Usage

This package is published on npm as [`@open-charging-cloud/chargy-core`](https://www.npmjs.com/package/@open-charging-cloud/chargy-core)

First install it e.g. via npm
```bash
npm install @open-charging-cloud/chargy-core@latest
```

or, for reproducible builds, pin a specific version:
```bash
npm install @open-charging-cloud/chargy-core@<version>
```

Basic Import (TypeScript / ESM) TypeScript
```ts
import { Chargy } from "@open-charging-cloud/chargy-core";
```
The package ships as a modern ESM package and includes generated TypeScript declarations, so it can be used directly in TypeScript projects without additional type packages.


### Signature providers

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


### Runtime Architecture

ChargyCore is consumed in different JavaScript runtimes. The browser-based Chargy WebApp and Electron renderer processes have Web APIs such as `DOMParser`, `Blob`, `TextEncoder`, `ImageData`, `DOMMatrix`, `Path2D`, and browser worker loading semantics. Node.js-based tests, command line tools, server-side verification, and build-time checks do not provide the same environment.

For that reason the package ships two JavaScript builds behind one public import:

```text
dist/browser/index.js
dist/node/index.js
```

The runtime-specific file is selected through conditional package exports in `package.json`. Browser bundlers should resolve the `browser` condition and receive `dist/browser/index.js`. Node.js resolves the `node` condition and receives `dist/node/index.js`.

This split is especially important for PDF.js. Browser contexts should use the normal `pdfjs-dist` build, because the browser already provides the canvas and DOM APIs PDF.js expects. Node.js should use `pdfjs-dist/legacy/build/pdf.mjs`, because the legacy build contains Node-oriented setup for the missing canvas-related globals and avoids the modern browser-only assumptions.

Keeping these paths separate has several advantages:

- Browser bundles do not include the Node/legacy PDF.js path as an unused lazy chunk.
- Node tests and CLI-style usage do not depend on browser-only PDF.js behavior.
- Chargy apps do not need local Webpack aliases or test polyfills for ChargyCore internals.
- Bundle checks can verify that the browser build only references browser PDF.js imports and the Node build only references legacy PDF.js imports.

When adding runtime-sensitive dependencies, avoid branching on runtime inside shared source code if that would make bundlers see both implementations. Prefer a small adapter under `src/` and let the build or conditional exports select the runtime-specific implementation.


## Development

ChargyCore requires **Node.js 24.11.0 or later**. The build uses tsup 9,
which supports Node 24 starting with 24.11.0 and Node 26 or later.
CI tests the minimum on Linux, current Node 24 on Windows and Node 26 on Linux.
Use `npm ci` for the locked dependency tree.

```bash
npm ci
npm run typecheck
npm run lint
npm run build
npm run test:node
npm run test:bundle
npm run test:browser
npm test
npm run verify
npm run sbom
npm run verify:reproducible
```

The build emits the package into `dist/`. `npm run sbom` writes CycloneDX 1.6 (`artifacts/sbom.cdx.json`) and SPDX 2.3 (`artifacts/sbom.spdx.json`) SBOMs; `npm run verify:reproducible` performs a two-pass clean-build byte-for-byte reproducibility check and generates `artifacts/SHA256SUMS.txt`, `artifacts/SHA512SUMS.txt`, and `artifacts/build-manifest.json`.


### Expected Test Flow

For code changes, use the full verification flow before publishing or handing a package to the Chargy apps:

```bash
npm run verify
```

`verify` runs the following checks:

- `npm run typecheck`: validates the TypeScript sources and test/config TypeScript files.
- `npm run lint`: runs the strict type-aware ESLint setup and fails on every warning or error.
- `npm test`: runs all runtime checks:
  - `npm run test:node`: runs the Chargy fixture tests in Vitest's Node environment and uses the Node PDF.js adapter.
  - `npm run build`: creates both package builds.
  - `npm run test:bundle`: checks the generated bundles so the browser build only references the browser PDF.js path and the Node build only references the legacy PDF.js path.
  - `npm run test:browser`: packs the current build, compiles and runs a strict NodeNext consumer, and verifies both signed readings from a SAFE XML fixture in Chromium using the packed browser entry.
- `npm run build`: recreates the final publishable `dist/` output.

For dependency, build, export, PDF.js, or browser-facing changes, run the individual steps while iterating and finish with `npm run verify`. The browser test requires Playwright's Chromium browser; if it is missing locally, run:

```bash
npx playwright install chromium
```

## Publishing

Version 0.27.0 was released on npm on 2026-12-22. The commands below record the release
procedure. For a future release, choose a new version and replace the version,
tag and archive names below; published versions are immutable. Update
package.json, package-lock.json and the release notes, then validate the source
and inspect the package before approving a release:

```bash
npm ci
npx playwright install chromium
npm run verify
npm run test:coverage
npm run sbom
npm run verify:reproducible
npm pack --dry-run
npm pack
```

After release approval, finalize this README and the changelog with the actual
release status and date, rebuild and check the final archive. Commit the
reviewed release files, then tag and push that exact commit to each configured
remote:

```bash
git tag -s v0.27.0 -m "v0.27.0"
git push origin master v0.27.0
git push git1 master v0.27.0
git push git2 master v0.27.0
```

Publish the inspected archive only after that separate approval:

```bash
npm login
npm whoami
npm publish ./open-charging-cloud-chargy-core-0.27.0.tgz --access public
```

Applications can update to `@open-charging-cloud/chargy-core@^0.27.0` (or consume
`@open-charging-cloud/chargy-gui` for shared HTML presentation and WWCP POI panels),
refresh their lockfile and verify a clean install. The proof verifier loads
`@open-charging-cloud/wwcp-poi` `^0.9.0` on demand as an optional dependency.


## Funding

This Open Source project is partially funded by the [NGI Zero Commons Fund](https://nlnet.nl/commonsfund/) as part of our [EVQI project](https://nlnet.nl/project/EVQI/).

We also appreciate any additional funding and long-term support for the Chargy family, for example via [GitHub Sponsors](https://github.com/sponsors/GraphDefined), as it helps us keep the project sustainable, independent and useful for the entire e-mobility community.

<center>
  <img src="images/NGI0_tag.svg" height="30">
</center>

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
| `completeness` | OCMF transaction boundaries in each displayed series. A single B must precede a final E, L, R, A or P. A verifier reporting too few readings also yields `incomplete`. Other formats yield `not-evaluated`. An ISA-EDL40 transaction without its signed end gets a [warning](documentation/EDL40/README.md#isa-edl40-signed-payload) instead. |
| `timestampOrder` | Strict increase within each series, comparing instants with explicit UTC offsets and up to millisecond precision. Equal or reversed times yield `non-increasing`. Clock accuracy and synchronization are separate questions. |
| `totalEnergyPlausibility` | The existing station import check described below. |
| `ev`, `evReconciliation` | Fresh EV verification status and computed `charge` and `discharge` verdicts. An unresolved comparison yields `unknown`. An absent comparison yields `not-evaluated`. |

For the [11 kWh PTB fixture](documentation/PTBContainer/README.md#reproducing-the-reference-checks)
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
See the [report profile and signing example](documentation/VerificationReport.md)
and [JSON Schema](schemas/verification-report-v1.schema.json).

## Offline audit packages and decision logs

The [Verification Evidence Package](documentation/VerificationEvidencePackage.md)
preserves original files, verification settings, the report and a machine-readable
decision log in a single ZIP. Auditors can authenticate its COSE signatures,
replay with an independently approved policy and compare individual findings.
The [decision log](documentation/VerificationEvidencePackage.md#decision-log-v1)
also works with existing reports v1 through v3.
Pass `application` to name the checking application, its components and the
hashes of its delivered files in [manifest v2](documentation/VerificationEvidencePackage.md#application-identity-in-manifest-v2).
These are claims that tell a reviewer which build to obtain for the replay.
[Endorsements](documentation/EvidenceEndorsements.md) let the application and,
for example, a calibration officer sign the unchanged package afterwards,
stating whether they replayed it. Later timestamps in the long-term chain cover them.
Run `node scripts/create-endorsement-example.mjs` after building for example
files of a desktop application, a verification service and a signed refusal.

## Long-term verification

[Long-term verification](documentation/LongTermVerification.md) preserves the
original VEP and renews its protection with independently signed COSE timestamps.
An offline assessment compares algorithm, key and revocation histories at
measurement, proof and evaluation time. It records gaps in protection and
supports migration to ML-DSA or hybrid signatures. Run
`node scripts/create-long-term-example.mjs` after building to exercise the
full path using simulated time authorities.

Pass `history: { bindings }` to `verifyLongTermEvidence` for the
[v2 assessment](documentation/LongTermVerification.md#historical-signatures-and-publications-in-v2).
It links CTR-EV receipts, station countersignatures and manufacturer signatures
to historical role assignments and rechecks WWCP/POI checkpoint and witness
quorums. The example also generates a signed EV assessment for offline review.

Add `timeQuorum` for [v3 time evidence](documentation/LongTermVerification.md#parallel-time-evidence-in-v3).
Combine independent COSE authorities and pinned RFC 3161 timestamps, check
time uncertainty and renew the complete archive. The signed assessment links
each time decision to the corresponding round, reading, event or signature.

## Measurement uncertainty and EV energy balances

An optional [v4 verification report](documentation/VerificationReport.md#energy-balances-in-v4)
propagates stated uncertainties through charging and V2G balances. It records
the contributions, correlations, exact variance and a guard-band decision
against an independently configured tolerance. The existing reconciliation
verdict and the cryptographic results remain separate.

## Station energy plausibility

`Chargy.DetectAndConvertContentFormat` reports `totalEnergyPlausibility` on
each session's `verificationResult`. For imported energy, `plausible` means
that the evaluated registers passed the effective rule. `implausible` means
a negative delta or a rule match. `not-evaluated` means the session signature
was not valid, no import register could be assessed, or the check was incomplete.
The default rule flags more than 1500 kWh per import register. Export registers
are separate. See the [11 kWh reference case](documentation/PTBContainer/README.md#reproducing-the-reference-checks).

`resolveEnergyUnit`, `stationReadingEnergy` and `stationDeltaEnergy` expose
the shared unit resolution and exact joule calculations. For example, the
[chargeIT fixture](tests/fixtures/chargeIT/chargeIT-Testdata-02.chargy) uses
`WATT_HOUR`, code 30 and scale −1. Its delta is 648.4 Wh (2334240 J).
See [diagnostics and replay](documentation/VerificationReport.md#source-isolation-and-energy-diagnostics).

## Meter-key evidence

To check inclusion proofs embedded in a CTR or PTB container, supply an
independently provisioned trust anchor and authorized identity key IDs.
Chargy loads the optional `@open-charging-cloud/wwcp-poi` package (`^0.10.0`)
on demand. It also verifies [proofs for hybrid OCMF keys](documentation/VerificationReport.md#hybrid-meter-key-evidence).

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

The [v3 report profile](documentation/VerificationReport.md#embedded-proofs-in-v3)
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

See the [v2 report profile](documentation/VerificationReport.md#meter-key-evidence-in-v2)
for revocation, conflict and quorum semantics, limitations and a reproducible example.

## Explicit meter-key handoff in 0.18.0

`verifyOCMFSessionWithMeterKey(chargy, session, binding, options?)` is an additive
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
