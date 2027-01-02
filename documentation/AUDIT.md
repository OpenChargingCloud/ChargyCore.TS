# Audit Guide for ChargyCore.TS (EU MID / PTB, EU CRA & EU NIS2)

> **Language / Sprache:** **English (`AUDIT.md`)** | [Deutsch (`AUDIT.de.md`)](AUDIT.de.md)

### Executable requirements and threat model

Start with the [support matrix and threat model](Traceability.md). The
[machine-readable matrix](audit-matrix.json) uses stable project IDs.
These identify engineering requirements, not legal clauses. For example,
`CHARGY-XML-001` links the EDL reader, EMH verifier, original vector and
specific Node tests to the container ambiguity scenario. Check cryptographic
integrity separately from meter authorization, time accuracy and completeness.

Run `npm run audit:verify` in the source checkout. It enforces schema,
references, documentation freshness and coverage and requires exactly one
passing result per referenced file and test title. Archive
`artifacts/audit-evidence.json` with the matrix and build manifests.
The evidence records HEAD and whether the working tree has changes.
The local record is unsigned. Use a clean checkout for revision comparisons.
The packed guides need the matching source checkout for links to code and tests.

`selection.linked` counts a Node test once even if it supports several
requirements. Inspect `selection.suites[].unmapped` for the remaining titles
and their actual statuses. Each technical exclusion needs an exact file,
title and reason in [test-exclusions.json](test-exclusions.json). The evidence
check rejects unclassified, duplicated, stale or skipped entries. An exclusion
does not satisfy a requirement. `CHARGY-BSM-001` through `003` separate unit codes, scales and
field structure. `CHARGY-ENERGY-002` and `003` cover unit conflicts and the
six comparison operators at the limit.

Before signing, the [audit preview](SoftwareAudit.md) checks declared
sources, tests and vectors against the source inventory. Each static npm
file must have the same SHA-256 digest in the snapshot and build manifest.

### Comparing reports between runtimes

`CHARGY-REPORT-002` checks input views and timestamp binding in Node.
Run `npm run build` and `npm run test:browser` for the additional comparison
between packed Node and Chromium entries. Check `evidence/audit-browser.json`
for the 19 cases and `evidence/report-parity.json` for the
[portable vectors](VerificationReport.md#portable-test-vectors). Both
runtimes verify the other runtime's ES384 signature against their local
report. A filtered run produces no aggregate evidence.

### Independent verification with ChargyCore.NET

After the packed comparison, run `npm run test:differential` with the
[pinned .NET sources](VerificationReport.md#independent-differential-tests).
Inspect `artifacts/report-differential.json`. Check the corpus and assembly
SHA-256 digests, each producer's report and log hashes, and the values at
the reported JSON Pointers. A successful wire check means .NET could read
the TS report and reconstruct the log. Only `matched` means both verifiers
also reached the same findings from the original files and policies.

Manual CI runs `npm run test:differential -- --baseline`. A green regression
run has `conformant: false` when the baseline lists a known difference.
At the pinned revisions it lists two: ChargyCore.NET still accepts a file with an
unpaired surrogate. The other 17 cases match, v7 included.
Review each new difference before changing the baseline. Archive this separate
result with the matching vectors. It is not part of the signed audit ZIP.

The v7 reports of ChargyCore.NET carry an inventory of its own C# sources and
NuGet packages. Review `wireChecks` and `conformant` separately.
`conformant: true` requires every case to be `matched`.

### Tariff and cost provenance

`getSessionCostEvidence(session)` returns one entry for each present field
among `chargingTariffs`, `chargingPeriods` and `totalCosts`.
`source: "alfen-container"` identifies outer metadata outside the AP meter
signature (`meterSignature: "not-covered"`). Other session fields and JSON
round trips yield `source: "session"` and `meterSignature: "not-evaluated"`.
In both cases `verification: "not-evaluated"` means no independent tariff
or invoice check was performed. Consult `getSessionSourceFile(session)` for
the original bytes. Provenance follows the imported field reference and
cannot attest to later edits. This runtime query leaves report formats
v1 through v6 unchanged. See `CHARGY-COST-001`.

### Executable invariants and fuzzing

Run `npm run test:properties` for the [invariant profile](invariants.json).
The [matrix](Traceability.md) connects each predicate to threats, modules and
its test. Inspect `invariant` in each corresponding `audit-evidence.json` entry
for the generator version, seed, fixed examples and executed run count.
The [replay guide](SoftwareAudit.md#property-tests) describes the generator
domains and failure artifacts. These bounded checks do not prove universal validity.

### Software separation and signed release dossier

`npm run audit:check` checks [module ownership and allowed imports](software-boundaries.json),
dependency cycles and mappings for implementation modules and Node suites.
`audit:verify` writes `artifacts/module-graph.json`. Review indirect effects with
`npm run audit:impact -- src/SignatureCrypto.ts`. Static checks cannot isolate
processes or inspect third-party code.

Use the [software audit guide](SoftwareAudit.md) to verify a release offline
before extraction with an independently authenticated key, revision and version.
`npm run audit:package` produces a preview with an ephemeral key. The dossier
covers software, test outcomes, SBOMs and the npm package. Individual charging
sessions still need their own verification evidence.

For changes run `npm run audit:impact -- src/OCPI.ts`. Check shared helpers,
new files and indirect dependencies manually. Update the JSON, run
`npm run audit:generate` and review both translations before verification.
Keep an ID for the same property. Assign a new ID when the acceptance
criterion changes. The matrix covers selected controls, not every code path.

This document is the central technical audit guide for the **`@open-charging-cloud/chargy-core`** (`ChargyCore.TS`) library. It is written for legal metrology conformity assessment bodies (**Physikalisch-Technische Bundesanstalt (PTB)**, in particular Working Group 8.51 Metrological Software / Department 2.3), **EU CRA notified bodies**, and **EU NIS2-regulated charging infrastructure operators (CPOs, municipal utilities, eMSPs)** as well as their cybersecurity auditors.

> This guide maps technical evidence to review tasks. Assess the actual product, deployment and operator obligations separately.

---

## 1. Subject of Assessment, Regulatory Scope & Authorities

| Attribute | Value |
|---|---|
| Package name | `@open-charging-cloud/chargy-core` |
| Package version | See [package.json](../package.json). Record the commit and any local changes. |
| License | `AGPL-3.0-only` ([`LICENSE`](../LICENSE)) |
| Target runtimes | Node.js `>= 24.11.0` (`dist/node/index.js`) & Browser ESM (`dist/browser/index.js`) |
| Language / Build | TypeScript 6 (`strict: true`, `noImplicitAny`, `strictNullChecks`), `tsup`, ESLint `strictTypeChecked` (`--max-warnings=0`) |
| Security policy | [`SECURITY.md`](../SECURITY.md) (GitHub Private Vulnerability Reporting + PGP `0xC6CBE6A4`) |

### 1.1 Separation of Regulatory Regimes & Authorities

| Regime | Assessment Level | Competent Authority (DE / EU) | Role of `ChargyCore.TS` & Audit Focus |
|---|---|---|---|
| **EU MID (Dir. 2014/32/EU)**, German MessEG / MessEV, **WELMEC 7.2**, **PTB-A 50.7** | **Product** (legal metrology) | **PTB** / MID Notified Body (Modules B/D/F) | **Subject under evaluation (Layer A and participating interfaces)**: cryptographic signature verification, faithful measurement reconstruction, software separation, software identification & freeze |
| **EU CRA (Reg. (EU) 2024/2847)** | **Product** (cybersecurity of products with digital elements) | **CRA Notified Body** (Art. 39 ff.) / Market surveillance authority | **Software component** (distinction between `AGPL-3.0-only` open-source library / Open-Source Software Steward under Art. 24 vs. commercial manufacturer under Art. 13): security-by-design, risk assessment, SBOM, reproducible builds, vulnerability handling (Annex I & VII) |
| **EU NIS2 (Dir. (EU) 2022/2555)** & German BSIG | **Entity / Operator** *(no notified body)* | **BSI** (national supervisory authority) & operator auditors | **Supply-chain & cryptography evidence** for regulated operators in the Energy sector (Annex I Sector 1 Electricity, including recharging point operators per Dir. (EU) 2019/944 Art. 2(33)): Art. 21(2)(d)/(e)/(f)/(h) & Art. 23 |
| **EU AFIR (Reg. (EU) 2023/1804)** *(context)* | **Charging infrastructure / price transparency** | National market / regulatory authorities | Context for Layer C extensions ([`src/SessionPriceContext.ts`](../src/SessionPriceContext.ts), [`src/OCMF_BET_TariffTextExtension.ts`](../src/OCMF_BET_TariffTextExtension.ts)) |

---

## 2. Software Separation & Layered Architecture (WELMEC 7.2 / PTB-A 50.7)

### 2.1 Three-Layer Ecosystem

The three components handle verification, presentation and execution. Record the deployed components in the assessment plan.

```mermaid
flowchart TD
    subgraph Shells["Layer 3: Platform Shells"]
        Web["ChargyWebApp (Browser)"]
        Desktop["ChargyDesktopApp (Electron / CLI / HTTP API)"]
        Mobile["ChargyMobileApp (Cordova iOS/Android)"]
    end

    subgraph GUI["Layer 2: ChargyGUI.TS (@open-charging-cloud/chargy-gui)"]
        Renderer["DOM Renderer (measurementDetailsRenderer, domHelpers, SessionElementRegistry)"]
        POI["WWCP-POI Trust UI & Panels (sessionPOIPanel, stationProofPanel, trustManagement, ...)"]
    end

    subgraph Core["Layer 1: ChargyCore.TS (@open-charging-cloud/chargy-core)"]
        LR["Layer A: Legally Relevant Core (signature verification, hashing, signed reading parsers, plausibility)"]
        CC["Layer B: Container & Convenience Layer (ZIP/TAR/GZIP/BZIP2, PDF/A-3, QR Code, URLs, I18N)"]
        EXP["Layer C: Experimental / Extensions (PQC ML-DSA, LiveLink, COSE, BET Tariff, QI-Digital)"]
    end

    Web --> GUI
    Desktop --> GUI
    Mobile --> GUI
    GUI --> Core
```

**Scope of separation**
- The GUI renders verification results. XML import in `src/FormatDetection.ts` uses `DOMParser` and the browser [QR adapter](../src/qrcode/browser.ts) uses canvas. The [bundle test](../tests/build/bundle-conditions.test.js) checks `dist/node/index.js` for `innerHTML`, `document.createElement` and `requestFullscreen`.
- [IMeasurementDetailModel](../src/MeasurementDetails.ts) uses TypeScript `readonly` properties. OCMF includes label resolvers. The [verification report](VerificationReport.md) stores a separate frozen snapshot for machine processing.
- `ChargyCore.TS` never attaches DOM nodes to measurement or session objects (no `GUI` property on `IChargingSession`); presentation mapping is maintained externally via `SessionElementRegistry` (`WeakMap`) in `ChargyGUI.TS`.
- `ChargyCore.TS` makes **no trust-anchor decisions** (no root CA store, no persistent PKI database); it verifies purely mathematically against the public key supplied in the record or explicitly handed in by the caller.

### 2.2 Internal Layer Classification Inside `ChargyCore.TS`

A, B and C describe responsibilities. A file can serve several roles. The Node and browser builds each combine these roles. Include all functions and dependencies used by the assessed path in change reviews.

#### Layer A — Legally Relevant Core (metrologically & cryptographically relevant verification core)
Review the following modules and any shared functions from B and C used by the verification path. See Section 8 for change assessment.

| Domain | Source Files | Responsibility |
|---|---|---|
| **Cryptography & Encoding** | `src/SignatureCrypto.ts`, `src/ASN1.ts`, `src/interfaces/secp224k1.ts`, `src/interfaces/CryptoUtils.ts` | Signature verification (`@noble/curves`, `@noble/hashes`, `@noble/post-quantum`), strict zero-dependency ASN.1 DER decoding (SPKI & `ECDSA-Sig-Value`), legacy `secp224k1`, canonical JSON (RFC 8785) |
| **Abstract Verifier Base & Detail Model** | `src/ACrypt.ts`, `src/MeasurementDetails.ts` | Curve instantiation, shared verification helpers and detail model builder (`BuildMeasurementDetails`), DOM-free output (`IMeasurementDetailModel`) |
| **Signed Measurement Formats** | `src/OCMF.ts`, `src/OCMFTypes.ts`, `src/OCMFDocuments.ts`, `src/OCMFRecords.ts`, `src/OCMFSessionVerification.ts`, `src/OCMFSignatureValidation.ts`, `src/OCMFAlgorithms.ts`, `src/Alfen.ts`, `src/BSMCrypt01.ts`, `src/chargeIT.ts`, `src/chargePoint.ts`, `src/EDL40.ts`, `src/EMHCrypt01.ts`, `src/GDFCrypt01.ts`, `src/Mennekes.ts`, `src/PCDF.ts` | Parsing signed payloads, reconstructing hash inputs, cryptographic signature verification, meter reading and status evaluation (including disjoint 64-bit serialization `SetUInt64D`/`SetInt64D` and strict duplicate JSON key rejection in OCMF) |
| **Legal Metrology Envelopes & Plausibility** | `src/SAFE_XML.ts`, `src/PTBContainer.ts`, `src/MeterKeyVerification.ts`, `validationRules.json` | SAFE XML processing, PTB OCMF container, authoritative meter-key binding, plausibility rules (energy/time/power bounds; `1500 kWh` e-truck limit as non-metrological warning) |
| **Metrological Data Models & Helpers** | `src/interfaces/IChargeTransparencyRecord.ts`, `src/interfaces/chargyInterfaces.ts`, `src/interfaces/chargyLib.ts` | Faithful data structures (`IChargeTransparencyRecord`, `IChargingSession`, `IMeasurement`, `IMeasurementValue`, verification results), UTC timestamp parsing, strict 64-bit encoders, RFC 8259 duplicate-key scanner, hash utilities |
| **Dispatch and shared verification paths** | `src/chargy.ts`, `src/RecordVerification.ts`, `src/RecordIndex.ts`, `src/SessionVerification.ts`, `src/EnergyQuantities.ts`, `src/LiveLinkPublicKeys.ts` | Verifier selection, key conflicts, session verdict and plausibility, conversion to joules and `readPublicKey` for caller-authorized keys |

For [report v7](VerificationReport.md#audit-profile-v7), change only the
outer price of the Alfen fixture. The field digest must change while both
meter readings remain valid. Compare `software.components` to the authenticated
build manifest and the package URLs to CycloneDX. Compute the trust pin from
local inputs with `evidencePolicySha256`. Test a different evaluation time
and an unapproved pin. Check the v3 decision pointers and VEP replay.
The archived software and policy fields are claims until independently checked.

For an [import review](SoftwareArchitecture.md#import-and-verification-boundaries),
trace a receipt from `ImportScopes.ts` and `ImportKeys.ts` through
`FormatDetection.ts` to `RecordVerification.ts`. For live links,
`LiveLinkImport.ts` checks the document and log messages before optional
meter verification. `CTRMerge.ts` combines results only after each record
has been checked. Use `ImportIsolation.tests.ts` to check original bytes,
key conflicts and archive depth. The sixth GZIP layer must fail and a new
call with five layers must succeed. Decision logs retain `chargy.ts` as the
stable public entry point.

#### Layer B — Container & Convenience Layer
These modules select documents and pass original data, keys and metadata to the verifiers. Check which fields the signature covers and which originate in the container.

| Domain | Source Files | Responsibility & Security Boundaries |
|---|---|---|
| **Format Detection & Archive Extraction** | `src/FormatDetection.ts`, `src/ArchiveExtraction.ts`, `src/ImportMedia.ts`, `src/XMLContainer.ts`, `src/OCPI.ts` | Detection of JSON/XML/OCMF/PCDF/ZIP/TAR/GZIP/BZIP2/PDF/A-3; per-call isolated `RecordIndex` (use the returned record for concurrent calls); hard DoS limits: `MAX_ARCHIVE_NESTING_DEPTH = 5`, `MAX_ARCHIVE_ENTRIES = 1000`, `MAX_DECOMPRESSED_BYTES = 50 MiB` (including streaming BZIP2 abort & STORED ZIP length checks); `resolveURLs = false` secure default |
| **PDF/A-3 Attachment Extraction** | `src/pdfjs/browser.ts`, `src/pdfjs/node.ts`, `src/pdfjs/runtime.ts` | Extraction of embedded `.chargy`, `.xml`, `.json`, and `.csv` attachments from PDF/A-3 invoices via `pdfjs-dist` (`#pdfjs-runtime`, clean browser vs. Node-legacy split, fail-closed handling of corrupted PDFs) |
| **QR Code Extraction** | `src/qrCodeReader.ts`, `src/qrcode/browser.ts`, `src/qrcode/node.ts`, `src/qrcode/runtime.ts`, `src/qrcode/types.ts` | Decoding QR code images (PNG/JPEG/SVG) via `jsqr` (`#qrcode-runtime`, optional `@napi-rs/canvas` / `pngjs` / `jpeg-js` in Node) |
| **Public Key Files, URLs & Localization** | `src/interfaces/IPublicKeyInfo.ts`, `src/interfaces/IURL.ts`, `i18n.json`, `src/index.ts`, `src/declarations.d.ts` | Standalone public-key file detection, URL validation (`is-url-superb`), multilingual message catalog |

#### Layer C — Experimental / Extensions
These extensions share code with A. Check changes to `OCMF*.ts`, `SignatureCrypto.ts`, `EnergyQuantities.ts` and `LiveLinkPublicKeys.ts` for effects on existing formats.

| Domain | Source Files | Status & Boundary |
|---|---|---|
| **Post-Quantum & EdDSA in OCMF / JSON** | `src/SignatureCrypto.ts` (`ML-DSA-44/65/87`, `Ed25519*`, `Ed448*`), `src/OCMFSignatureValidation.ts`, `src/OCMFAlgorithms.ts` | Chargy extension beyond baseline OCMF; uses `@noble/post-quantum` (FIPS 204) and `@noble/curves` |
| **Charge Transparency LiveLink & COSE Keys** | `src/DocumentSignatures.ts`, `src/LiveLinkPublicKeys.ts`, `src/LiveSessionContinuity.ts`, `src/interfaces/IChargeTransparencyLiveLink.ts` | Document signatures on LiveLink JSON, COSE_Key (RFC 9052 via `@vanaheimr/cose` & `@vanaheimr/metrological-cbor`), CPO key rotation & live session continuity |
| **CTR-EV Vehicle Verification, mCBOR & COSE** | `src/EVSignaturePolicy.ts`, `src/EnergyQuantities.ts`, `src/EVMetrologicalCBOR.ts`, `src/EVClockAlignment.ts`, `src/EVMeasurementVerification.ts`, `src/EVConfirmationVerification.ts`, `src/ScheduledReadingVerification.ts`, `src/EVReconciliation.ts`, `src/EVDualCTRMerge.ts`, `src/interfaces/IChargeTransparencyRecordEV.ts`, [`documentation/CTR_EV_JCS.md`](CTR_EV_JCS.md) | Vehicle-side Charge Transparency Record verification: pinned-key JCS signature profile v1 (`CTR_EV_JCS.md`), exact Joule arithmetic, schema-path-enforced Metrological CBOR (Tag 44252) & `COSE_Sign1` + RFC 9338 countersignatures (incl. detached payloads), clock-step alignment, confirmation & scheduled-reading verification, charge/discharge reconciliation, and conflict-preserving dual-CTR merge |
| **Tariff & Price Binding** | `src/SessionPriceContext.ts`, `src/OCMF_BET_TariffTextExtension.ts` | Evaluation of the Bonn Eichrecht Days (BET) tariff text extension and session price binding |
| **QI-Digital & PTB DCC v3.4.0 Verification** | `src/DCCVerification.ts`, `src/DCCTypes.ts`, `src/DCCDocuments.ts`, `src/DCCCalibration.ts`, `src/DCCSessionVerification.ts`, `src/DCCSummary.ts`, `src/QIDigital_DCC.ts`, `src/QIDigital_DCoC.ts`, `src/QIDigital_DCoA.ts` | Offline PTB DCC v3.4.0 / D-SI v2.3.0 XSD, XMLDSig & binary `mCBOR-DCC` (`COSE_Sign` Tag `98` / Tag `55799`) verification (classical, `ML-DSA`, `HashML-DSA`, `SLH-DSA`, RFC 9909 `HashSLH-DSA` & RFC 10073 hybrid composite via `@vanaheimr/dcc`) against caller-pinned laboratory keys; `dccHash` & serial/model/firmware binding, temporal & operating-range enforcement, uncertainty understatement rejection, DCC-backed GUM energy balances, V2G import/export bias & 4-wire HPC connector resistance diagnostics |

---

## 3. Threat Model & Trust Boundaries (EU CRA Annex I & VII / WELMEC 7.2)

### 3.1 Trust Boundaries

```mermaid
flowchart LR
    Untrusted["Untrusted Inputs (.chargy, .xml, .pdf, .zip, .bz2, QR PNG, JSON)"]
    TB1["Trust Boundary 1: Layer B (Archive limits, fail-closed parsers, no network when resolveURLs=false)"]
    TB2["Trust Boundary 2: Layer A (ASN.1 DER, duplicate-key rejection, cryptography, plausibility)"]
    Out["Pure Data Model (IChargeTransparencyRecord / IMeasurementDetailModel — no HTML/DOM)"]
    Host["Trust Boundary 3: Caller / GUI / Trust Store (PKI, physical meter-key match, rendering)"]

    Untrusted --> TB1 --> TB2 --> Out --> Host
```

### 3.2 Adversary Model & Risk Assessment

**Assumed adversary:** An external or malicious party (e.g. compromised backend, forged invoice attachment, tampered archive) able to supply arbitrary input bytes to `ChargyCore.TS` — **without** possession of the private key sealed inside the legally verified energy meter.

| Threat / Attack Vector | Risk Without Mitigation | Technical Control in `ChargyCore.TS` | Automated Evidence |
|---|---|---|---|
| **Signature forgery / payload tampering** | Altered kWh, tariff, or timestamp values appear valid | Mathematical verification via `@noble/*`, strict DER (`src/ASN1.ts`), strict EdDSA (`zip215: false`), no silent curve fallbacks | Format suites, [`tests/ASN1.tests.ts`](../tests/ASN1.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts) |
| **JSON duplicate-key smuggling (plain or Unicode-escaped `"RV"`)** | Signed raw bytes carry a different value than `JSON.parse()` exposes | Iterative RFC 8259 scanner `parseJSONWithoutDuplicateKeys` rejects duplicate and Unicode-escaped duplicate keys in OCMF payload & signature fail-closed | [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **Unpaired surrogates in JSON (`"\ud83d"`)** | UTF-8 cannot represent the text, so implementations sign and hash different bytes | `parseJSONText` refuses such JSON and OCMF data when it is read, `canonicalJSONStringify` refuses it as RFC 8785 requires | [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts), [`tests/CanonicalJSON.test.ts`](../tests/CanonicalJSON.test.ts) |
| **64-bit signature-reconstruction collision (`-1` vs. `2^64-1`)** | Distinct numeric values serialize to identical hash input bytes | Disjoint bounds in `SetUInt64D` (`[0, 2^64-1]`) and `SetInt64D` (`[-2^63, 2^63-1]`), out-of-range values fail closed (`InvalidMeasurement`) | [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) |
| **Substituted / rogue public key in container** | Attacker embeds their own keypair matching a forged signature | `RecordIndex.addMeter()` fails closed on conflicting keys for the same `energyMeterId`; `verifyOCMFSessionWithMeterKey()` verifies strictly against externally authorized keys and flags `key-conflict` | [`tests/MeterKeyVerification.tests.ts`](../tests/MeterKeyVerification.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) |
| **DoS via archive bombs (ZIP, GZIP, BZIP2, nesting)** | Browser/server OOM crash or CPU exhaustion | Hard bounds: depth `<= 5`, entries `<= 1000`, size `<= 50 MiB`; streaming abort for GZIP and BZIP2 (`decodeBzip2WithinLimit`); STORED ZIP length check | [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **DoS via deeply nested XML or SML** | The reader blocks the application for minutes or exhausts the stack | `checkXMLLimits` (`src/ResourceLimits.ts`) before parsing: `<= 100` levels, `<= 128` attributes per element, well-formed only; SML lists `<= 64` levels, lengths within the data (`src/EDL40.ts`) | [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts), [`tests/EDL40.tests.ts`](../tests/EDL40.tests.ts) |
| **Cross-request state leakage under concurrency** | Parallel `Promise.all()` calls mix up sessions or meters | Per-call isolated `RecordIndex` in `processChargeTransparencyRecord()` | [`tests/chargyInterfaces.tests.ts`](../tests/chargyInterfaces.tests.ts) |
| **XSS / code injection via measurement metadata** | Script injection through `TT`, `GI`, XML text, or filenames | Separate HTML rendering and checks for selected DOM operations in the Node bundle. The GUI must treat metadata as text. | [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **Unintended network fetches (SSRF / tracking)** | Embedded URLs trigger silent outbound HTTP requests | `resolveURLs = false` by default; outbound fetches only when explicitly enabled by the caller | [`tests/SimpleURLs.tests.ts`](../tests/SimpleURLs.tests.ts) |

### 3.3 Explicit Non-Goals (Out of Core Scope)
- **Meter trust anchors / PKI** — The application provisions trusted identities. Core can verify signed assignments under that policy. Physical correspondence with a meter label requires independent inspection.
- **Host runtime integrity:** Compromised operating systems, browser extensions, Node.js binaries, or dependencies altered outside `package-lock.json` are outside the library's control boundary.
- **Pre-meter physical tampering:** Hardware tampering upstream of the legally calibrated meter's signing unit falls under measuring-instrument type approval.

---

## 4. Technical evidence mapping (EU MID, EU CRA and EU NIS2)

### 4.1 Measuring software and verifiability

References include [WELMEC Guide 7.2:2025](https://www.welmec.org/welmec/documents/guides/7.2/2025/WELMEC_Guide_7.2_2025.pdf) and [PTB-A 50.7](https://www.ptb.de/cms/fileadmin/internet/fachabteilungen/abteilung_2/2.3_elektrische_energiemesstechnik/2.34/download_234/ptb-a50_7.pdf#page=8). This mapping supports review. Justify type P or U, risk class and applicable extensions for the specific measuring system.

| WELMEC 7.2 / PTB Requirement | Technical Implementation in `ChargyCore.TS` | Verification Evidence |
|---|---|---|
| **P1 / U1 — Documentation** | Describe the measuring system, data flows, interfaces and supported formats. | [Architecture](SoftwareArchitecture.md), Sections 2 and 5 |
| **P2 / U2 — Software identification** | Record version, commit and digests. Check identification on the deployed system separately. | [Build manifest](../scripts/verify-reproducible-build.mjs), Section 7 |
| **Calculation accuracy** | Check signed Alfen scales and differences above `2^53`. Energy limits are compared in joules. | [Alfen](../tests/ALFEN.tests.ts), [Energy](../src/EnergyQuantities.ts) |
| **P3 / P4 — User and communication interfaces** | Review inputs, commands and parameters at system level. Core rechecks imported readings against original documents where supported by the format. | [CTR reimport](../tests/CTRJSONReverification.tests.ts), [Key binding](../tests/MeterKeyVerification.tests.ts) |
| **Plausibility** | `chargingSession.totalEnergy.rule` checks imported energy per register. Exceeding the limit changes session status to `InplausibleMeasurement` and preserves individual signature results. | [Rules](../validationRules.json), [Thresholds](../tests/PTBContainer.tests.ts), Section 9 |
| **Extension S — Software separation** | Identify relevant functions, parameters and protective interfaces in the product. A/B/C roles alone do not establish separation. | Sections 2 and 8 |
| **Extension T — Protection of Transmitted Data** | Verification of meter-signed payloads. Assess key provenance and unsigned envelope fields separately. | Section 5.1 (Traceability Matrix) |
| **Extension L — Storage of measurement data** | Recheck archived readings and historical key associations. Review storage and retention in the complete system. | [Reimport](../tests/CTRJSONReverification.tests.ts), [historical binding](../tests/MeterKeyVerification.tests.ts) |
| **Extension I — Instrument-specific requirements** | Select applicable requirements for the instrument category. | Product assessment plan |
| **PTB-A 50.7 Sec. 3.1.1.3 B — Transparency Software** | `BuildMeasurementDetails` supplies data for display. Assess invoice comparison by non-experts and user instructions in the actual product. | [`src/MeasurementDetails.ts`](../src/MeasurementDetails.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) |

### 4.2 EU CRA (Regulation (EU) 2024/2847 — Product Cybersecurity & Annex VII)

> **Role Clarification (Art. 13 vs. Art. 24 EU CRA):** Published as an `AGPL-3.0-only` open-source library, `ChargyCore.TS` supports both commercial manufacturers integrating the library into a product with digital elements (e.g. desktop/mobile transparency apps under **Art. 13**) and Open-Source Software Steward duties (**Art. 24**). The matrix below maps the essential requirements of **Annex I Part I & II** as well as the technical documentation elements of **Annex VII**:

| EU CRA Requirement | Technical Implementation in `ChargyCore.TS` | Verification Evidence |
|---|---|---|
| **Annex I Part I (1) — Security-by-Design, No Known Exploitable Vulnerabilities** | Zero `elliptic` (CVE-burdened), zero `asn1.js`, zero `moment`; uses audited `@noble/*` libraries, dedicated strict zero-dependency ASN.1 DER parser (`src/ASN1.ts`), lockfile-pinned dependencies | `npm audit --omit=dev --audit-level=high` in CI (`supply-chain-audit`); [`package-lock.json`](../package-lock.json) |
| **Annex I Part I (2)(a)/(b) — Secure-by-Default Configuration** | `resolveURLs = false` by default; no silent fallbacks for unknown curves or algorithms; strict fail-closed rejection | [`src/FormatDetection.ts`](../src/FormatDetection.ts), [`tests/SimpleURLs.tests.ts`](../tests/SimpleURLs.tests.ts), [`tests/OCMFModernSignatures.tests.ts`](../tests/OCMFModernSignatures.tests.ts) |
| **Annex I Part I (2)(e)/(f) — Integrity & Confidentiality** | Verification flows operate read-only on public keys; canonical JSON serialization (RFC 8785); strict EdDSA (`zip215: false`); duplicate JSON key rejection | [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts), [`tests/CanonicalJSON.test.ts`](../tests/CanonicalJSON.test.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **Annex I Part I (2)(g)/(i) — Availability & DoS Hardening** | Hard archive limits: depth `<= 5`, entries `<= 1000`, size `<= 50 MiB`; streaming abort for GZIP & BZIP2; XML: depth `<= 100`, attributes per element `<= 128`; SML lists: depth `<= 64`; separate keys times documents: `<= 2,000` checks | [`src/ArchiveExtraction.ts`](../src/ArchiveExtraction.ts), [`src/ResourceLimits.ts`](../src/ResourceLimits.ts), [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **Annex I Part I (2)(j) — Attack Surface Minimization** | Separate rendering, bundle checks for selected DOM operations, strict TypeScript and ESLint | [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js), [`eslint.config.js`](../eslint.config.js) |
| **Annex I Part II (1) — Machine-Readable SBOM** | Deterministic generation of **CycloneDX 1.6** (`sbom.cdx.json`) **and** **SPDX 2.3** (`sbom.spdx.json`) resolved from the root `package.json` dependency graph (including optional runtime packages such as `pngjs`), with spec-compliant hash identifiers (`SHA-512` in CycloneDX, `SHA512` in SPDX), PURLs, licenses, dependency graph, automated structural + `SOURCE_DATE_EPOCH` determinism checks, and offline validation against the SHA-256-pinned official schemas (`schemas/`) | [`scripts/generate-sbom.mjs`](../scripts/generate-sbom.mjs), [`scripts/validate-sboms.mjs`](../scripts/validate-sboms.mjs), [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js), CI job `supply-chain-audit` |
| **Annex I Part II (2)/(5) & Art. 14 — Vulnerability Handling & Notification Readiness** | Confidential reporting via GitHub Private Vulnerability Reporting and PGP (`0xC6CBE6A4`); clear supported-version table (`>= 0.28.0` only). When integrated into commercial products, the versioning and advisory structure supports **24h early warning / 72h notification** to ENISA/CSIRT under Art. 14 CRA | [`SECURITY.md`](../SECURITY.md), [`CHANGELOG.md`](../CHANGELOG.md) |
| **Annex I Part II (8) & Annex VII — Technical Documentation & Reproducibility** | Intended purpose, architecture (Section 2), risk assessment (Section 3), traceability matrix (Section 5), crypto inventory (Section 6), plus **Cross-OS Reproducible Builds (Linux vs. Windows vs. macOS)** including tarball digests | [`scripts/verify-reproducible-build.mjs`](../scripts/verify-reproducible-build.mjs), [`scripts/compare-cross-os-builds.mjs`](../scripts/compare-cross-os-builds.mjs), [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) |

### 4.3 EU NIS2 (Directive (EU) 2022/2555 & German BSIG) — Supply-Chain Evidence for Operators (CPOs / Utilities / eMSPs)

Charge Point Operators (CPOs), municipal utilities, and energy suppliers fall under **EU NIS2** in the **Energy sector (Annex I Sector 1 Electricity)**. Although NIS2 **does not involve product certification by a notified body**, regulated operators must demonstrate software supply-chain security during supervisory audits (e.g. BSI). `ChargyCore.TS` provides directly auditable artifacts for these obligations:

| NIS2 Article (Dir. 2022/2555) | Operator Obligation (CPO / eMSP) | Concrete Evidence Provided by `ChargyCore.TS` |
|---|---|---|
| **Art. 21(2)(d) — Supply-Chain Security** | Traceability of components, third-party dependencies, and supplier build integrity | Deterministic & **offline schema-validated CycloneDX 1.6 & SPDX 2.3 SBOMs**, lockfile-pinned dependencies (`package-lock.json`), **Cross-OS Reproducible Builds (Linux/Windows/macOS)** with `SHA512SUMS.txt` & `TARBALL-SHA512SUMS.txt`, automated `npm audit` gate |
| **Art. 21(2)(e) — Security in Acquisition, Development & Maintenance incl. Vulnerability Handling** | Structured vulnerability disclosure, patching, and secure development lifecycle | [`SECURITY.md`](../SECURITY.md) (Private Vulnerability Reporting + PGP `0xC6CBE6A4`), strict static analysis (`tsc`, `eslint --max-warnings=0`), documented patch & PTB-freeze rules (Section 8), complete [`CHANGELOG.md`](../CHANGELOG.md) |
| **Art. 21(2)(f) — Effectiveness checks** | Node, bundle and Chromium tests on Linux and Windows, with additional build comparison on macOS | Per-run JUnit reports and branch thresholds in [vitest.config.ts](../vitest.config.ts) |
| **Art. 21(2)(h) — Policies and Procedures for Cryptography and Encryption** | Complete transparency over algorithms, key lengths, legacy constraints, and post-quantum readiness | Full cryptographic inventory (Section 6) clearly isolating legacy calibration-law curves (`secp192r1`/`secp224k1`, rejected in OCMF), zero `elliptic`, and a built-in **NIST FIPS 204 post-quantum migration path (`ML-DSA-44/65/87`)** |
| **Art. 23 — Incident Reporting Obligations (24h / 72h / 1 month)** | Operators must assess impact and report significant incidents to national authorities within strict deadlines | Confidential coordination via [`SECURITY.md`](../SECURITY.md) and GitHub Security Advisories with exact affected version ranges, enabling operators to complete impact assessment within the 24h / 72h windows |

---

## 5. Traceability Matrix (Requirement / Format → Code → Positive & Negative Tests)

### 5.1 Signed Measurement & Container Formats

| Format / Domain | Layer | Source File(s) & Key Symbols | Positive Test Cases (Valid Proofs) | Negative & Edge-Case Tests (Tampering / Rejection) |
|---|---|---|---|---|
| **OCMF (v0.1 – v1.4)** | A | [`src/OCMF.ts`](../src/OCMF.ts) (`OCMF`, `TryToParseOCMFDocuments`), [`src/OCMFRecords.ts`](../src/OCMFRecords.ts), [`src/OCMFSessionVerification.ts`](../src/OCMFSessionVerification.ts) (`OCMFv1_x`, `VerifyChargingSession`, `BuildMeasurementDetails`) | [`tests/OCMF.tests.ts`](../tests/OCMF.tests.ts), [`tests/OCMFVersions.tests.ts`](../tests/OCMFVersions.tests.ts), [`tests/OCMFSessionIdentity.tests.ts`](../tests/OCMFSessionIdentity.tests.ts), [`tests/OCMFTariffText.tests.ts`](../tests/OCMFTariffText.tests.ts) | [`tests/OCMFDiagnostics.tests.ts`](../tests/OCMFDiagnostics.tests.ts), [`tests/OCMFErrorPropagation.tests.ts`](../tests/OCMFErrorPropagation.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts), [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts) |
| **OCMF Modern & PQC Signatures (Ed25519, Ed448, ML-DSA)** | C | [`src/OCMFSignatureValidation.ts`](../src/OCMFSignatureValidation.ts), [`src/OCMFAlgorithms.ts`](../src/OCMFAlgorithms.ts), [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts) (`getSignatureSuite`) | [`tests/OCMFModernSignatures.tests.ts`](../tests/OCMFModernSignatures.tests.ts) (Ed25519, Ed448, ML-DSA-44/65/87, SHA-384/SHA-512) | [`tests/OCMFModernSignatures.tests.ts`](../tests/OCMFModernSignatures.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts) (tampered payload, wrong key, invalid encoding, rejected Brainpool / 192-bit curves) |
| **ALFEN (incl. SAFE XML & QR PNG)** | A | [`src/Alfen.ts`](../src/Alfen.ts) (`Alfen`, `AlfenCrypt01`) | [`tests/ALFEN.tests.ts`](../tests/ALFEN.tests.ts) (SAFE XML, QR PNG/JPEG, signed negative scale `signed-negative-scale.alfen`) | [`tests/ALFEN.tests.ts`](../tests/ALFEN.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (implausible energy, 64-bit bounds, tampered signature/payload) |
| **BAUER BSMCrypt01** | A | [`src/BSMCrypt01.ts`](../src/BSMCrypt01.ts) (`BSMCrypt01`) | [`tests/BSMCrypt01.tests.ts`](../tests/BSMCrypt01.tests.ts) (`secp256r1`, status bits, meter readings) | [`tests/BSMCrypt01.tests.ts`](../tests/BSMCrypt01.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (tampered fields, BSM energy plausibility, invalid signature) |
| **chargeIT (Legacy & Modern)** | A | [`src/chargeIT.ts`](../src/chargeIT.ts) (`ChargeIT`) | [`tests/chargeIT.tests.ts`](../tests/chargeIT.tests.ts) (EMH, BSM, Alfen inside chargeIT envelope) | [`tests/chargeIT.tests.ts`](../tests/chargeIT.tests.ts) (invalid signature, malformed/incomplete containers) |
| **ChargePoint (`secp224k1` / `secp256r1`)** | A | [`src/chargePoint.ts`](../src/chargePoint.ts) (`ChargePoint`, `ChargePointCrypt01`), [`src/interfaces/secp224k1.ts`](../src/interfaces/secp224k1.ts) | [`tests/ChargePoint.tests.ts`](../tests/ChargePoint.tests.ts), [`tests/secp224k1.tests.ts`](../tests/secp224k1.tests.ts) | [`tests/ChargePoint.tests.ts`](../tests/ChargePoint.tests.ts), [`tests/secp224k1.tests.ts`](../tests/secp224k1.tests.ts) (off-curve points, invalid signatures, wrong keys) |
| **EDL40 / ISA-EDL40** | A | [`src/EDL40.ts`](../src/EDL40.ts) (`EDL40Crypt01`) | [`tests/EDL40.tests.ts`](../tests/EDL40.tests.ts) (raw SML, PDF/A-3, `secp192r1`) | [`tests/EDL40.tests.ts`](../tests/EDL40.tests.ts) (signature errors, corrupted payloads) |
| **EMHCrypt01** | A | [`src/EMHCrypt01.ts`](../src/EMHCrypt01.ts) (`EMHCrypt01`) | [`tests/EMHCrypt01.tests.ts`](../tests/EMHCrypt01.tests.ts) (320-byte structure, `secp192r1`) | [`tests/EMHCrypt01.tests.ts`](../tests/EMHCrypt01.tests.ts) (invalid signatures / status flags / 64-bit bounds) |
| **Mennekes EDL40 XML** | A | [`src/Mennekes.ts`](../src/Mennekes.ts) (`Mennekes`, `MennekesCrypt01`) | [`tests/Mennekes.tests.ts`](../tests/Mennekes.tests.ts) (XML & PDF/A-3, `secp192r1`) | [`tests/Mennekes.tests.ts`](../tests/Mennekes.tests.ts) (invalid signatures, malformed XML) |
| **PCDF (Porsche Charging Data Format)** | A | [`src/PCDF.ts`](../src/PCDF.ts) (`PCDF`, `PCDFCrypt01`) | [`tests/PCDF.tests.ts`](../tests/PCDF.tests.ts) (DC session, signature verification) | [`tests/PCDF.tests.ts`](../tests/PCDF.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) (tampered fields, fuzz mutations, invalid signatures/headers) |
| **SAFE XML & KEBA** | A | [`src/SAFE_XML.ts`](../src/SAFE_XML.ts) (`SAFEXML`), [`src/XMLContainer.ts`](../src/XMLContainer.ts) | [`tests/SAFE.tests.ts`](../tests/SAFE.tests.ts), [`tests/SAFE_withChargyExtensions.tests.ts`](../tests/SAFE_withChargyExtensions.tests.ts), [`tests/KEBA.tests.ts`](../tests/KEBA.tests.ts) (incl. PDF/A-3) | [`tests/SAFE.tests.ts`](../tests/SAFE.tests.ts) (malformed XML namespaces, tampered payloads) |
| **PTB OCMF Container** | A | [`src/PTBContainer.ts`](../src/PTBContainer.ts) (`PTB`) | [`tests/PTBContainer.tests.ts`](../tests/PTBContainer.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) | [`tests/PTBContainer.tests.ts`](../tests/PTBContainer.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (begin and end signatures, legacy records, schema errors) |
| **OCPI CDR Container** | B | [`src/OCPI.ts`](../src/OCPI.ts) (`OCPI`) | [`tests/OCPI.tests.ts`](../tests/OCPI.tests.ts) | [`tests/OCPI.tests.ts`](../tests/OCPI.tests.ts) |
| **Meter-Key Binding (POI → Core)** | A | [`src/MeterKeyVerification.ts`](../src/MeterKeyVerification.ts) (`verifyOCMFSessionWithMeterKey`, `verifyHistoricalOCMFSession`) | [`tests/MeterKeyVerification.tests.ts`](../tests/MeterKeyVerification.tests.ts) | [`tests/MeterKeyVerification.tests.ts`](../tests/MeterKeyVerification.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts) (key conflict, foreign meter, non-canonical keys, algorithm/CT mismatch, key switch within one historical document, expired attestation) |
| **OCMF BET Tariff Text Extension** | C | [`src/OCMF_BET_TariffTextExtension.ts`](../src/OCMF_BET_TariffTextExtension.ts), [`src/SessionPriceContext.ts`](../src/SessionPriceContext.ts) | [`tests/OCMF_BET_TariffTextExtension.tests.ts`](../tests/OCMF_BET_TariffTextExtension.tests.ts) | [`tests/OCMF_BET_TariffTextExtension.tests.ts`](../tests/OCMF_BET_TariffTextExtension.tests.ts) (invalid tariff syntax, decimal precision) |
| **Charge Transparency LiveLink, Document Signatures & COSE Keys** | C | [`src/DocumentSignatures.ts`](../src/DocumentSignatures.ts), [`src/LiveLinkPublicKeys.ts`](../src/LiveLinkPublicKeys.ts), [`src/LiveSessionContinuity.ts`](../src/LiveSessionContinuity.ts) | [`tests/ChargeTransparencyLiveLink.tests.ts`](../tests/ChargeTransparencyLiveLink.tests.ts), [`tests/DocumentSignatures.tests.ts`](../tests/DocumentSignatures.tests.ts), [`tests/LiveLinkPublicKeys.tests.ts`](../tests/LiveLinkPublicKeys.tests.ts), [`tests/LiveSessionContinuity.tests.ts`](../tests/LiveSessionContinuity.tests.ts), [`tests/LiveCPOAuthority.tests.ts`](../tests/LiveCPOAuthority.tests.ts) | Same suites explicitly verify: unregistered COSE curves, un-cosigned key rotations, tampered document signatures, unknown key IDs, malformed encodings |
| **CTR-EV (Vehicle Measurements, JCS Profile v1, mCBOR Tag 44252, COSE_Sign1, Dual-CTR & Reconciliation)** | C | [`src/EVSignaturePolicy.ts`](../src/EVSignaturePolicy.ts), [`src/EnergyQuantities.ts`](../src/EnergyQuantities.ts), [`src/EVMetrologicalCBOR.ts`](../src/EVMetrologicalCBOR.ts), [`src/EVClockAlignment.ts`](../src/EVClockAlignment.ts), [`src/EVMeasurementVerification.ts`](../src/EVMeasurementVerification.ts), [`src/EVConfirmationVerification.ts`](../src/EVConfirmationVerification.ts), [`src/ScheduledReadingVerification.ts`](../src/ScheduledReadingVerification.ts), [`src/EVReconciliation.ts`](../src/EVReconciliation.ts), [`src/EVDualCTRMerge.ts`](../src/EVDualCTRMerge.ts), [`documentation/CTR_EV_JCS.md`](CTR_EV_JCS.md) | [`tests/EVExtensionsM1.tests.ts`](../tests/EVExtensionsM1.tests.ts), [`tests/EVExtensionsM2.tests.ts`](../tests/EVExtensionsM2.tests.ts), [`tests/EVMetrologicalCBOR.tests.ts`](../tests/EVMetrologicalCBOR.tests.ts), [`tests/browser/browser-entry.test.js`](../tests/browser/browser-entry.test.js), [`scripts/test-packed-consumer.mjs`](../scripts/test-packed-consumer.mjs) | Pinned-key role/keyId mismatch, unauthorized `excludedProperties`, case-sensitive SI prefix (`mWh` vs `MWh`), clock-step segmentation, confirmation `rawPayloadHash` mismatch, conflicting dual-CTR originals, plain-text mandatory mCBOR fields, non-canonical JCS round-trip rejection, detached COSE payloads, malformed `label 11` countersignature headers |

### 5.2 Cross-Cutting, Security & WELMEC / CRA / NIS2 Requirements

#### Session verification dimensions

[`Chargy`](../src/chargy.ts) recomputes [`verificationResult.dimensions`](../src/SessionVerification.ts) for each imported session. `verifierStatus` retains the outcome before the plausibility rule. Existing applications can keep using `status`. Without the separately authorized bindings in section 5.1, `keyTrust` remains `not-evaluated`.

| Test case | Expected independent observations |
|---|---|
| [11 kWh with a 10 kWh limit](../tests/PTBContainer.tests.ts) | `signature=valid`, `totalEnergyPlausibility=implausible`, `keyTrust=not-evaluated`. |
| [The same signed start document twice](../tests/PTBContainer.tests.ts) | Two valid reading signatures, `completeness=incomplete`, `timestampOrder=non-increasing`. Counts refer to readings even when they share a document. |
| [ChargePoint and OCMF](../tests/SessionVerification.tests.ts) | ChargePoint signs the session. OCMF checks the displayed B and E/L/R/A/P transaction boundaries per series. Increasing timestamps provide no evidence of clock accuracy. |
| [Reimport](../tests/CTRJSONReverification.tests.ts) | One valid and one unchecked reading yield `signature=partial`. Individual reasons appear in `values[].result.status` where available. |
| [CTR-EV](../tests/EVGoldenFixturesAndCoverage.tests.ts) | `ev=warning` with `evReconciliation.charge=unknown` and the exact signed difference. The station reading uncertainty and the declared loss estimates are not covered by any signature: they set no tolerance and absorb no energy, even when inflated. The energy balance cannot authorize a key. |

#### Multi-file imports and energy quantities

Run `npm run test:node -- tests/ImportIsolation.tests.ts tests/EnergyNormalization.tests.ts tests/PublicKeyEvidence.tests.ts tests/OCMFComposite.tests.ts`.

1. Compare `signed-reading.json` alone, alongside an unrelated CTR and in
   reverse order. [RecordIndex](../src/RecordIndex.ts) builds a separate meter index
   for each record. [CTRSource](../src/CTRSource.ts) associates receipts
   with their original document by object identity. Check the pipeline,
   issuer, external pins, signature and countersignature independently.
   The derived dual CTR is a comparison view. Verify both original documents.
2. With two different keys for one ID in one source, expect
   `ambiguousPublicKey`. Across independent records, the unscoped meter
   lookup returns `null` and reports `AMBIGUOUS_METER_KEY`. The signatures
   retain their source-local results. A POI proof supplied with one file
   cannot authorize a session in the other, even with identical session IDs.
3. Check [EnergyQuantities](../src/EnergyQuantities.ts) against the original
   [chargeIT input](../tests/fixtures/chargeIT/chargeIT-Testdata-02.chargy).
   `(116765 − 110281) × 10⁻¹ Wh = 648.4 Wh = 2334240 J`. A `> 0 Wh`
   warning and a valid signature must coexist. Check all six comparisons
   at equality and test export registers separately.
4. DLMS codes 30 (Wh) and 22/25 (J) identify the base quantity. Preserve
   case for milli and mega. Apply the per-reading EMH scale or BSM `RCR_SF`
   once. EDL40 and PCDF already supply scaled values. Strict EV metrological
   text retains its own grammar. Confirmations and reconciliation compare
   joules before rounding any displayed kWh. Reject conversions beyond
   the fixed-point Metrological CBOR limits.
5. Replay the [report diagnostics](VerificationReport.md#source-isolation-and-energy-diagnostics)
   from the ordered inputs. The P-521 check uses `ECDSA-secp521r1-SHA512`
   and a 133-byte uncompressed point in DER SPKI, including its leading `04`.

#### Meter-key evidence and verification reports v2 and v3

With an explicit `meterKeyTrust` policy, [MeterKeyTrust](../src/MeterKeyTrust.ts) checks each original OCMF document with the key assigned to the EVSE, meter and measurement instant. The application authorizes operators and supplies verified bindings (v2) or configures local proof verifiers (v3). Chargy Core counts distinct authorized operators per instant. The application must establish their independence. Embedded POI data, stored findings and report signatures grant no authority.

For [v3](VerificationReport.md#embedded-proofs-in-v3), run `npm run test:node -- tests/PublicKeyEvidence.tests.ts tests/OCMFComposite.tests.ts`. Compare `proofChecks` in the [reference report](../tests/fixtures/VerificationReport/historical.embedded.report.json) against the original proof and local test policy. Check that changing the anchor or commit prevents authorization. For each [hybrid OCMF profile](OCMF/README.md#hybrid-ocmf-signatures), altering either component must invalidate the signature. The fixture keys are for tests only.

For [composite meter keys](VerificationReport.md#hybrid-meter-key-evidence), run
`npm run test:node -- tests/WWCPComposite.tests.ts` with the locked WWCP/POI 0.11.0.
For each of the five profiles, compare the SHA-256 digest of the complete DER SPKI
at both readings with the `canonicalId` in the [fixture manifest](../tests/fixtures/POISession/composite/manifest.json).
The published checkpoint must identify the independently authorized witness.
A mismatched `keyAlgorithm`, insufficient witness quorum or revocation effective
at the last reading must prevent authorization. The unmodified measurement
signatures remain valid. Chargy Core requires WWCP/POI `^0.8.0`, because 0.7.x
cannot verify these assignments.

Run `npm run test:node -- tests/MeterKeyTrust.tests.ts` to repeat the [reference check](../tests/MeterKeyTrust.tests.ts). The [test bindings](../tests/fixtures/VerificationReport/historical.key-policy.json) cover both readings. Compare document hashes, key fingerprints, historical statements and validity times in the [v2 report](../tests/fixtures/VerificationReport/historical.report.json) with the authorized sources. Replay with an independently supplied evaluation time and revocation list.

| Counterexample | Expected finding |
|---|---|
| Current assignment without historical coverage | `current-only` |
| Only the start has historical coverage | `missing` for the end |
| Same operator twice at one instant | `ambiguous` |
| Revocation effective exactly at the end | Start `verified`, end `revoked` |
| Rotation between documents | Check both signatures independently. A conflicting container key remains visible as `key-conflict`. |

#### Machine-readable verification report v1

[Report generation](../src/VerificationReport.ts) hashes the same bytes it passes to a fresh verifier. Review the [schema and consistency checks](../src/VerificationReportSchema.ts) and [Metrological CBOR and COSE code](../src/VerificationReportCose.ts) against the [wire profile](VerificationReport.md).

### Review uncertainty and the guard-band decision

Run `npm run test:node -- tests/MeasurementUncertainty.tests.ts tests/EVExtensionsM2.tests.ts`.
For the [v4 balance](VerificationReport.md#energy-balances-in-v4) of
`full-session-ctr-ev.json`, check the common interval and the signed
difference of 25 kWh − 24.9 kWh = 0.1 kWh. The EV meter measures at the
inlet, and the declared 0.1 kWh cable loss is unsigned. The charge budget
therefore has no terms and reads `notEvaluated` with `BALANCE_UNAVAILABLE`.
A reference meter needs no loss term. The tests build its budget from
station, vehicle and alignment terms. The station endpoints carry no
uncertainty, because no meter signature covers it. The decision is
`notEvaluated` with `UNCERTAINTY_UNAVAILABLE`, and with
`ALIGNMENT_UNCERTAINTY_UNAVAILABLE` when the policy omits the required
alignment term. The compatibility check reads `unknown`. The guard-band
arithmetic itself is covered by the direct budget tests.

Review the evidence for correlation and quantization assumptions separately.
EV meter calibration claims and DCC references are unverified. They do not
authorize a correction or establish metrological traceability.

### Review long-term cryptographic evidence

After building, run `node scripts/create-long-term-example.mjs` and
`npm run test:node -- tests/LongTermVerification.tests.ts`. Check the
[VEPL profile](LongTermVerification.md) against independently selected time
authorities, effective revocation dates and algorithm cutoffs. The example
uses public keys and simulated times. Confirm that the original VEP is
unchanged and that the SHA-512 renewal covers every earlier COSE token.
Keep an independent archive head digest to detect rollback.

Compare the simulated 2045 outcomes with and without renewal. Confirm that an
expired protector cannot be repaired after the cutoff. Check `firstProvenAt`
as an upper bound on existence, separate from meter and producer timestamps.
Inspect replay, OCMF authorization and `unassessedReadings` independently.
The COSE time authority and external status history require separate review.

For [v2](LongTermVerification.md#historical-signatures-and-publications-in-v2),
run `npm run test:node -- tests/SignatureHistory.tests.ts` and regenerate
`ev-history.json` from `ev-history.vepl`. Compare `policySha256` and
`historySha256` with independently approved values. Check the signed bytes,
key, role, subject and exclusive end of each authorization window. Revoke
the primary signer and inspect the station countersignature. Check that a
ChargePoint session signature leaves individual readings unassessed.
In `publications`, distinguish candidates from verified holders. Revoke a
mandatory witness before the first proof and inspect both the quorum and
the dependent OCMF association. Missing status data must never grant trust.

For [v3](LongTermVerification.md#parallel-time-evidence-in-v3), run
`npm run test:node -- tests/TimeQuorum.tests.ts` and independently check the
[OpenSSL vectors](../tests/fixtures/time/README.md). Approve TSA leaves,
policy OIDs, holder independence and revocation histories externally.
Compare `timePolicySha256` against the approved configuration. Check that
two keys of the same holder count once and inconsistent intervals give no
usable proof. In `ev-quorum.json` follow the `timeDecisions` pointers. The
first existence bound is 2027-01-01T00:00:00.013Z. Verify that the ML-DSA
renewal covers the full base and every prior round before retirement.

### Review the evidence package and decision log

1. With WWCP/POI installed, run `npm run build` and `node scripts/create-evidence-example.mjs`.
   Inspect the [package](VerificationEvidencePackage.md) in `artifacts/evidence-example/`.
   The example uses publicly known test keys. Select manifest and report signers independently in production.
2. Use `decodeVerificationEvidencePackage` to check both signatures, the complete
   inventory and the regenerated log. Match original inputs by ordinal. Rejected
   files and personal information can be present in plaintext.
3. Run `reproduceEvidencePackage` with local settings or an independently approved
   full policy digest. Never approve the digest from the package itself.
   Remove local trust anchors and inspect the `keyTrust` difference. A negative finding can reproduce.
4. Resolve the [decision log](VerificationEvidencePackage.md#decision-log-v1-and-v2)
   JSON Pointers against the report. Check that the chargeIT exclusion rule
   `>= 648.4 Wh` triggers at exactly 2334240 J while the signature remains valid.
   Run `npm run test:node -- tests/VerificationEvidencePackage.tests.ts tests/VerificationDecisionLog.tests.ts`.

Run `npm run test:node -- tests/VerificationReport.tests.ts`. The [tests](../tests/VerificationReport.tests.ts) reproduce the sample, independently check the ES384 signature with Node/OpenSSL and reject altered bytes, wrong keys and missing quantity tags. Verify with a separately authorized report key, replay with the original inputs and local policy, then assess each dimension. Even a correctly signed report can identify invalid meter signatures. Meter-key authorization remains a separate check.

#### Cross-cutting requirements and test evidence

| Requirement | Normative Reference | Source File(s) | Positive & Negative Test Suites |
|---|---|---|---|
| **Strict ASN.1 DER Decoding** | PTB-A 50.7, EU CRA Annex I | [`src/ASN1.ts`](../src/ASN1.ts) (`decodeDERSubjectPublicKeyInfo`, `decodeDERECDSASignature`) | [`tests/ASN1.tests.ts`](../tests/ASN1.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (valid SPKI/ECDSA DER; rejection of trailing bytes, non-minimal lengths, indefinite length, negative/redundant zero integers, non-minimal OIDs) |
| **Canonical JSON & Signature Primitives** | WELMEC 7.2, EU CRA Annex I | [`src/interfaces/CryptoUtils.ts`](../src/interfaces/CryptoUtils.ts), [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts) | [`tests/CanonicalJSON.test.ts`](../tests/CanonicalJSON.test.ts), [`tests/CryptoUtils.test.ts`](../tests/CryptoUtils.test.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (RFC 8785 sorting/numbers, ECDSA/EdDSA/ML-DSA sign+verify, rejection of malformed keys/signatures) |
| **Archive Bomb Protection, Duplicate-JSON-Key Rejection & Adversarial Fuzzing** | EU CRA Annex I Part I (2)(g)/(i)/(j), EU NIS2 Art. 21 | [`src/ArchiveExtraction.ts`](../src/ArchiveExtraction.ts) (`MAX_ARCHIVE_NESTING_DEPTH`, `MAX_ARCHIVE_ENTRIES`, `MAX_DECOMPRESSED_BYTES`, `decodeBzip2WithinLimit`), [`src/interfaces/chargyLib.ts`](../src/interfaces/chargyLib.ts) (`parseJSONWithoutDuplicateKeys`), [`src/OCMFDocuments.ts`](../src/OCMFDocuments.ts) | [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) (streaming GZIP & BZIP2 bombs > 50 MiB, lied STORED ZIP headers, ZIP > 1000 entries, nesting depth > 5, plain & Unicode-escaped duplicate JSON keys in signed OCMF, prototype pollution, corrupted ZIP/TAR/PDF/QR/XML files, 500+ seeded fuzz mutations across ASN.1/OCMF/Alfen/PCDF) |
| **Presentation separation** | WELMEC 7.2 (Software Separation), EU CRA Annex I | [`src/ACrypt.ts`](../src/ACrypt.ts), [`src/MeasurementDetails.ts`](../src/MeasurementDetails.ts), [`src/chargy.ts`](../src/chargy.ts) | [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js) (no `innerHTML`/`document.createElement`/`requestFullscreen` in `dist/node/index.js`, LF-only & no host paths), [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts), [`tests/browser/browser-entry.test.js`](../tests/browser/browser-entry.test.js) |
| **Timestamps & Timezone Accuracy** | PTB-A 50.7 (Time values) | [`src/interfaces/chargyLib.ts`](../src/interfaces/chargyLib.ts) (`parseUTC`, `parseTimestamp`, `formatDuration`) | [`tests/Timestamps.tests.ts`](../tests/Timestamps.tests.ts) (UTC, offsets, DST, malformed date strings) |
| **Public Key Files, URLs & Data Structures** | WELMEC 7.2 | [`src/interfaces/IPublicKeyInfo.ts`](../src/interfaces/IPublicKeyInfo.ts), [`src/interfaces/IURL.ts`](../src/interfaces/IURL.ts), [`src/FormatDetection.ts`](../src/FormatDetection.ts) | [`tests/PublicKeyFiles.tests.ts`](../tests/PublicKeyFiles.tests.ts), [`tests/SimpleURLs.tests.ts`](../tests/SimpleURLs.tests.ts), [`tests/chargyInterfaces.tests.ts`](../tests/chargyInterfaces.tests.ts), [`tests/MetrologicalTypes.tests.ts`](../tests/MetrologicalTypes.tests.ts), [`tests/data-structures.test.ts`](../tests/data-structures.test.ts) |
| **Per-Call Isolation, 64-Bit Bounds, Energy Plausibility (1500 kWh / BSM / Negative Deltas) & Merge Key Conflicts** | PTB-A 50.7, WELMEC 7.2 | [`src/RecordVerification.ts`](../src/RecordVerification.ts), [`src/CTRMerge.ts`](../src/CTRMerge.ts) (`RecordIndex`, `assessTotalEnergy`), [`src/EnergyQuantities.ts`](../src/EnergyQuantities.ts) (`stationEnergyDirection`), [`src/interfaces/chargyLib.ts`](../src/interfaces/chargyLib.ts) (`SetUInt64D`, `SetInt64D`), [`validationRules.json`](../validationRules.json) | [`tests/chargyInterfaces.tests.ts`](../tests/chargyInterfaces.tests.ts) (parallel imports, CTR merge), [`tests/ALFEN.tests.ts`](../tests/ALFEN.tests.ts) (`signed-negative-scale.alfen`), [`tests/EDL40.tests.ts`](../tests/EDL40.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (`-1` vs. `2^64-1`, BSM & negative-delta plausibility, meter-key conflict) |
| **Packed Consumer Verification (`NodeNext` & Chromium E2E)** | WELMEC 7.2, EU CRA Annex I | [`scripts/test-packed-consumer.mjs`](../scripts/test-packed-consumer.mjs), [`tests/browser/consumer.mts`](../tests/browser/consumer.mts), [`tests/browser/browser-entry.test.js`](../tests/browser/browser-entry.test.js) | Installs the real `npm pack` tarball without source aliases, compiles & executes a strict `NodeNext` consumer (`skipLibCheck: false`), and verifies Alfen/SAFE XML, OCMF+publicKey, QR PNG, PDF/A-3 (`pdfjs-dist`), and Ed25519/ML-DSA-65 in headless Chromium |
| **Systematic Branch Coverage & CI Gates in Core & CTR-EV Modules** | PTB-A 50.7, EU CRA Annex I, EU NIS2 Art. 21(2)(f) | 19 core modules (`src/ASN1.ts`, `src/SignatureCrypto.ts`, `src/ACrypt.ts`, `src/interfaces/secp224k1.ts`, `src/interfaces/CryptoUtils.ts`, `src/DocumentSignatures.ts`, `src/OCMF.ts`, `src/OCMFAlgorithms.ts`, `src/OCMFDocuments.ts`, `src/OCMFRecords.ts`, `src/OCMFSessionVerification.ts`, `src/OCMFSignatureValidation.ts`, `src/chargeIT.ts`, `src/MeterKeyVerification.ts`, `src/LiveLinkPublicKeys.ts`, `src/PTBContainer.ts`, `src/PCDF.ts`, `src/SAFE_XML.ts`, `src/LiveSessionContinuity.ts`) + 9 CTR-EV modules (`src/EVSignaturePolicy.ts`, `src/ScheduledReadingVerification.ts`, `src/EnergyQuantities.ts`, `src/EVConfirmationVerification.ts`, `src/EVMeasurementVerification.ts`, `src/EVReconciliation.ts`, `src/EVClockAlignment.ts`, `src/EVMetrologicalCBOR.ts`, `src/EVDualCTRMerge.ts`), [`vitest.config.ts`](../vitest.config.ts) | [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts), [`tests/EVExtensionsM1.tests.ts`](../tests/EVExtensionsM1.tests.ts), [`tests/EVExtensionsM2.tests.ts`](../tests/EVExtensionsM2.tests.ts), [`tests/EVMetrologicalCBOR.tests.ts`](../tests/EVMetrologicalCBOR.tests.ts), [`tests/EVGoldenFixturesAndCoverage.tests.ts`](../tests/EVGoldenFixturesAndCoverage.tests.ts) — **22 mandatory per-file branch gates** (core: 82–95 %; CTR-EV/mCBOR/COSE: 72–85 %), enforced in CI (`npm run test:coverage`) |

---

## 6. Cryptographic Inventory, Key Lengths & Deliberate Constraints

### 6.1 Signature Algorithms & Elliptic Curves

| Algorithm / Curve | Standard / OID | Public Key Size | Signature Size | Hash | Implementation | Classification & Intended Use |
|---|---|---|---|---|---|---|
| **ECDSA `secp192r1` (P-192)** | SEC 2 / FIPS 186-4 (`1.2.840.10045.3.1.1`) | 192 bit (25 B comp. / 49 B uncomp.) | 48 B (raw) / DER | SHA-256 | `@noble/curves` (`weierstrass` + `ecdsa` in [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts)) | **Legacy Calibration Law** — Alfen, EDL40, EMHCrypt01, Mennekes, GDFCrypt01, PCDF, OCMF; verification with a warning |
| **ECDSA `secp192k1`** | SEC 2 (`1.3.132.0.31`) | 192 bit (25 B comp. / 49 B uncomp.) | 48 B (raw) / DER | SHA-256 | `@noble/curves` (`weierstrass` + `ecdsa` in [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts)) | **Legacy Calibration Law** — OCMF, verification with a warning |
| **ECDSA `secp224k1`** | SEC 2 (`1.3.132.0.32`) | 224 bit (29 B comp. / 57 B uncomp.) | 56 B (raw) / DER | SHA-256 >> 31 (225 bit) | [`src/interfaces/secp224k1.ts`](../src/interfaces/secp224k1.ts) (BigInt Weierstrass) | **Legacy Calibration Law** — ChargePoint, select Alfen records |
| **ECDSA `secp256r1` (P-256)** | FIPS 186-4 (`1.2.840.10045.3.1.7`) | 256 bit (33 B comp. / 65 B uncomp.) | 64 B (raw) / DER | SHA-256 | `@noble/curves/nist.js` (`p256`) | **Standard (Legal Metrology & LiveLink)** — OCMF default, BSMCrypt01, ChargePoint, document signatures |
| **ECDSA `secp256k1`** | SEC 2 (`1.3.132.0.10`) | 256 bit (33 B comp. / 65 B uncomp.) | 64 B (raw) / DER | SHA-256 | `@noble/curves/secp256k1.js` | **Standard** — OCMF, chargeIT, document signatures, COSE |
| **ECDSA `secp384r1` (P-384)** | FIPS 186-4 (`1.3.132.0.34`) | 384 bit (49 B comp. / 97 B uncomp.) | 96 B (raw) / DER | SHA-256 (OCMF spec) / SHA-384 (extension) | `@noble/curves/nist.js` (`p384`) | **Standard / Extension** — OCMF, Alfen, ChargePoint, document signatures |
| **ECDSA `secp521r1` (P-521)** | FIPS 186-4 (`1.3.132.0.35`) | 521 bit (67 B comp. / 133 B uncomp.) | 132 B (raw) / DER | SHA-512 | `@noble/curves/nist.js` (`p521`) | **Extension** — OCMF, Alfen, ChargePoint, document signatures |
| **EdDSA `Ed25519` / `Ed25519ctx` / `Ed25519ph`** | RFC 8032 (`1.3.101.112`) | 256 bit (32 B) | 64 B (raw) | SHA-512 (internal) | `@noble/curves/ed25519.js` (`zip215: false`) | **Experimental / Extension** — OCMF extension & document signatures |
| **EdDSA `Ed448` / `Ed448ph`** | RFC 8032 (`1.3.101.113`) | 456 bit (57 B) | 114 B (raw) | SHAKE256 (internal) | `@noble/curves/ed448.js` (`zip215: false`) | **Experimental / Extension** — OCMF extension & document signatures |
| **ML-DSA-44** | NIST FIPS 204 (Cat. 2) | 1,312 bytes | 2,420 bytes (raw) | SHAKE256 (internal) | `@noble/post-quantum/ml-dsa.js` | **Experimental (Post-Quantum)** — OCMF extension & document signatures |
| **ML-DSA-65** | NIST FIPS 204 (Cat. 3) | 1,952 bytes | 3,309 bytes (raw) | SHAKE256 (internal) | `@noble/post-quantum/ml-dsa.js` | **Experimental (Post-Quantum)** — OCMF extension & document signatures |
| **ML-DSA-87** | NIST FIPS 204 (Cat. 5) | 2,592 bytes | 4,627 bytes (raw) | SHAKE256 (internal) | `@noble/post-quantum/ml-dsa.js` | **Experimental (Post-Quantum)** — OCMF extension & document signatures |

### 6.2 Hash Functions & Canonicalization

| Primitive | Output Size | Implementation | Usage |
|---|---|---|---|
| **SHA-256** | 256 bit (32 B) | Web Crypto / `@noble/hashes/sha2.js` | Default payload digest (OCMF, EMH, BSM, EDL40, Mennekes, Alfen, PCDF, ChargePoint), key ID derivation, checksums |
| **SHA-384** | 384 bit (48 B) | Web Crypto / `@noble/hashes/sha2.js` | P-384 extension (OCMF, ChargePoint, Alfen, document signatures) |
| **SHA-512** | 512 bit (64 B) | Web Crypto / `@noble/hashes/sha2.js` | P-521 extension, document signatures, PTB/release integrity checksums |
| **RFC 8785 Canonical JSON** | variable | [`src/interfaces/CryptoUtils.ts`](../src/interfaces/CryptoUtils.ts) (`canonicalJSONBytes`) | Deterministic byte representation for JSON document signatures |

### 6.3 Deliberate Constraints, Legacy Risks & Fail-Closed Decisions

1. **Legacy key strengths below 128-bit security (`secp192r1`, `secp192k1`, `secp224k1`):**
   - `secp192r1` and `secp192k1` (~96-bit security) and `secp224k1` (~112-bit) no longer meet modern BSI TR-02102-1 recommendations for new devices, but remain legally required to verify **installed field chargers** holding valid PTB type-examination certificates.
   - Valid signatures on these curves keep their result `ValidSignature` in every format, OCMF included. The session additionally gets the warning `Verification_OutdatedCryptography` in `verificationResult.warnings`, with the algorithms in `details` (see [`src/SessionVerification.ts`](../src/SessionVerification.ts)). The warning is not part of a verification report. Whether an algorithm was acceptable at a given time is decided by the policy of the [long-term verification](LongTermVerification.md).
2. **Explicit rejection of Brainpool curves in OCMF:**
   - `ECDSA-brainpool256r1-SHA256`, `ECDSA-brainpool384r1-SHA256`, and `ECDSA-brainpool384r1-SHA384` are rejected fail-closed with `UnknownSignatureFormat` rather than falling back to unaudited third-party implementations.
3. **OCMF specification quirk `ECDSA-secp384r1-SHA256`:**
   - OCMF specifies `ECDSA-secp384r1-SHA256`, where SHA-256 caps collision strength at 128 bits (below P-384's 192-bit curve strength). ChargyCore supports it for spec compatibility while also providing `ECDSA-secp384r1-SHA384` and `ECDSA-secp521r1-SHA512` with matched hash strength.
4. **ECDSA `lowS` behavior:**
   - **Verification** sets `lowS: false` because installed meters in the field emit non-normalized high-S signatures. **Signing** helpers default to `lowS: true`.
5. **Strict EdDSA verification (`zip215: false`):**
   - Ed25519 and Ed448 are verified exclusively in strict RFC 8032 mode (`zip215: false`) to prevent signature malleability and small-subgroup ambiguity.
6. **Strict ASN.1 DER parser (`src/ASN1.ts`):**
   - Rejects BER, indefinite-length encodings, non-minimal lengths/OIDs, trailing bytes, and non-canonical `INTEGER` padding/sign encodings.
7. **Signing helpers strictly for tests / external tools:**
   - `SignatureSuite.sign` / `generateSignatureKeyPair` (`src/SignatureCrypto.ts`) and `signJSONMessage` (`src/interfaces/CryptoUtils.ts`) are **never invoked** anywhere in the measurement verification pipeline.

---

## 7. SBOM, Checksums & Cross-OS Reproducible-Build Verification (Linux vs. Windows vs. macOS)

To ensure full traceability for PTB freeze identification (SHA-512), **EU CRA Annex I Part II** (machine-readable SBOM & supply-chain integrity), and **EU NIS2 Art. 21(2)(d)**, deterministic scripts (zero-dependency, except the Ajv-based schema validation) are included in the repository and run automatically in GitHub Actions.

### 7.1 Local & CI Commands

| Command | Script | Purpose |
|---|---|---|
| `npm run verify` | `typecheck && lint && test && build` | Type checking, ESLint, Node and bundle tests, packed package under NodeNext and Chromium, build |
| `npm run verify:reproducible` | [`scripts/verify-reproducible-build.mjs`](../scripts/verify-reproducible-build.mjs) | Runs **two clean builds including `npm pack`**, compares **all published files plus the uncompressed `.tar` and compressed `.tgz` byte-for-byte** (SHA-512), and writes `artifacts/SHA256SUMS.txt`, `artifacts/SHA512SUMS.txt`, `artifacts/TARBALL-SHA256SUMS.txt`, `artifacts/TARBALL-SHA512SUMS.txt`, and `artifacts/build-manifest.json` |
| `npm run verify:cross-os` | [`scripts/compare-cross-os-builds.mjs`](../scripts/compare-cross-os-builds.mjs) | Compares `build-manifest.json` outputs across independent OS builds (Linux, Windows, macOS) for 100 % byte identity of all published files plus `.tar` and `.tgz` digests, producing JSON and Markdown reports |
| `npm run checksums` | [`scripts/verify-reproducible-build.mjs`](../scripts/verify-reproducible-build.mjs) (`--checksums-only`) | Generates checksum manifests for the current build and tarball without running a second build pass |
| `npm run sbom` | [`scripts/generate-sbom.mjs`](../scripts/generate-sbom.mjs) | Generates deterministic **CycloneDX 1.6** (`artifacts/sbom.cdx.json`) and **SPDX 2.3** (`artifacts/sbom.spdx.json`) SBOMs directly from `package.json` and `package-lock.json` (supports `SOURCE_DATE_EPOCH`) |
| `npm run sbom:validate` | [`scripts/validate-sboms.mjs`](../scripts/validate-sboms.mjs) | Validates `artifacts/sbom.cdx.json` and `artifacts/sbom.spdx.json` **100% offline** against the SHA-256-pinned official schemas in `schemas/` (Ajv 8, strict mode; optional `--remote` for hash-verified online retrieval) |

### 7.2 CI Enforcement ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml))

Alongside the multi-OS / multi-Node verification matrix (`ubuntu-latest` Node 24.11.0 & 26, `windows-latest` Node 24), three dedicated supply-chain jobs run on every push and pull request. `ci.yml` and `nightly.yml` grant the `GITHUB_TOKEN` only `contents: read`, except that the `macos` job, which checks out no code, may start and cancel workflow runs (`actions: write`) and the comparison may read their artifacts (`actions: read`). Every checkout uses `persist-credentials: false`, so `npm ci`, `npm install` and the test suites run without a stored repository credential:

1. **`supply-chain-audit` (`ubuntu-latest`, Node 24):**
   - `npm ci` (strict lockfile installation)
   - `npm run verify:reproducible` (two-pass build & tarball determinism across all published files + `npm pack` archive)
   - Independent GNU coreutils verification: `sha256sum -c artifacts/SHA256SUMS.txt`, `sha512sum -c artifacts/SHA512SUMS.txt`, `sha256sum -c artifacts/TARBALL-SHA256SUMS.txt`, `sha512sum -c artifacts/TARBALL-SHA512SUMS.txt`
   - Deterministic SBOM generation (`SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" npm run sbom`) and byte-for-byte repeatability check (`cmp -s`)
   - `npm run sbom:validate` (offline validation against the SHA-256-pinned official CycloneDX 1.6 and SPDX 2.3 schemas in `schemas/`)
   - `npm run test:coverage` checks all per-file thresholds in `vitest.config.ts`.
   - `npm audit --omit=dev --audit-level=high` on the production dependency tree
   - Uploads `sbom.cdx.json`, `sbom.spdx.json`, `SHA256SUMS.txt`, `SHA512SUMS.txt`, `TARBALL-SHA256SUMS.txt`, `TARBALL-SHA512SUMS.txt`, and `build-manifest.json` as `audit-supply-chain-artifacts`
2. **`reproducible-build-matrix` (`ubuntu-latest`, `windows-latest`, `macos-latest`, all on Node 24 & `TZ=UTC`):**
   - Independently executes `npm ci` + `npm run verify:reproducible` on all three operating systems and uploads each platform's `build-manifest.json` and SHA-256/SHA-512 manifests
   - The `macos` job starts the macOS build as a separate run ([`macos-if-available.yml`](../.github/workflows/macos-if-available.yml)) and waits for it. If GitHub has no macOS runner free, macOS is skipped with a warning and only Linux and Windows are compared; the report lists the platforms it covers. A macOS build that ran and failed fails the CI run.
3. **`reproducible-build-compare` (`ubuntu-latest`, after `reproducible-build-matrix` and `macos`):**
   - Directly compares `SHA256SUMS.txt` and `SHA512SUMS.txt` across Linux, Windows, and macOS via `cmp -s`
   - Runs `scripts/compare-cross-os-builds.mjs --github-summary` to assert 100 % byte-for-byte identity of all published files plus `.tar` and `.tgz` across `linux/x64`, `win32/x64`, and `darwin/arm64`, writes the digest table to the GitHub Actions Step Summary, and uploads `cross-os-reproducibility-report.json` / `.md` as `cross-os-reproducibility-report`

### 7.3 Step-by-Step Auditor Verification Runbook (PTB / CRA / NIS2)

The commands below assume a POSIX shell and GNU coreutils. For offline verification, provision dependencies and Playwright Chromium with its system libraries in advance. Use the CI run’s JUnit reports for test counts and skips. Use `artifacts/build-manifest.json` for the package file count and digests.

```bash
set -e
# 1. Set RELEASE to the signed tag under review and authenticate the signing key independently.
git verify-tag "${RELEASE:?}"
git checkout --detach "refs/tags/$RELEASE"
git rev-parse HEAD
node --version
npm --version
git status

# 2. Install locked dependencies from package-lock.json
npm ci
npx playwright install chromium
npm run test:node -- tests/PTBContainer.tests.ts

# 3. Run full verification (typecheck, ESLint --max-warnings=0, Node/bundle/browser tests)
npm run verify

# 4. Check branch coverage and thresholds
npm run test:coverage

# 5. Verify two-pass reproducibility and generate SHA-256/SHA-512 manifests + tarball
npm run verify:reproducible

# 6. Independently verify checksums using system coreutils
sha256sum -c artifacts/SHA256SUMS.txt
sha512sum -c artifacts/SHA512SUMS.txt
sha256sum -c artifacts/TARBALL-SHA256SUMS.txt
sha512sum -c artifacts/TARBALL-SHA512SUMS.txt

# 7. Generate deterministic CycloneDX 1.6 and SPDX 2.3 SBOMs and validate them offline against the SHA-256-pinned schemas
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" npm run sbom
npm run sbom:validate
```

Compare SHA-512 digests with independently obtained reference values. Package digests exclude external runtime imports such as `decimal.js`, `@noble/curves` and `@vanaheimr/cose`. Also record the deployed application’s resolved dependencies, lockfile, SBOM and effective validation rules.

---

## 8. Software Identification, PTB Freeze & Change Classification

### 8.1 Change Classification (WELMEC 7.2 / PTB Freeze)

Use these categories for internal change review. Assess effects on the verified data flow, including runtime dependencies and configuration.

| Change Class | Affected Paths | Metrological Impact | Required Action |
|---|---|---|---|
| **Type 1 — Verification path** | Parsers, key binding, `chargy.ts`, `EnergyQuantities.ts`, cryptography, rules | Can affect results or display | Review impact, reference cases, digests and approval with the responsible body |
| **Type 2 — Adapters and extensions** | B or C | Can affect document selection, metadata or shared functions | Review data flows and regression tests. Use type 1 if verification is affected. |
| **Type 3 — No runtime effect** | For example, documentation only | Package digest can change even with identical bundles | Compare bundle digests and assess changes to build scripts separately |

### 8.2 Coordinated Vulnerability Disclosure
- **Reporting channel:** Confidentially via GitHub Private Vulnerability Reporting or PGP-encrypted email to `info@graphdefined.com` (Key ID `0xC6CBE6A4`, Fingerprint `3CD0 09F4 0008 616A 91D0 7646 2DD3 B48B C6CB E6A4`, see [`SECURITY.md`](../SECURITY.md)).
- **Release order:** Fix and test data stay private until fixed versions of Core and the apps are published. Details and the advisory follow after that, see [`SECURITY.md`](../SECURITY.md#how-a-fix-is-released).
- **Operator transparency:** Security fixes are shipped as explicitly versioned releases with full `git diff`, SBOM diff, and updated checksum manifests — explicitly accounting for legal-metrology re-certification cycles.

---

## 9. Transparent Disclosure: Known Limitations & Scope Boundaries

For an objective audit assessment, known boundaries and deliberate exclusions are explicitly documented:

| Item | Current State | Assessment & Rationale |
|---|---|---|
| **PTB container** | [Reference case](../tests/fixtures/POISession/completed-session-with-evse-proof.chargy) with 1000 and 1011 kWh, distinct B/E signatures and an 11 kWh delta | [Tests](../tests/PTBContainer.tests.ts) cross-check both digests and signatures with Node/OpenSSL. The repeated start document tests envelope mapping only. `ValidSignature` alone establishes neither completeness nor key authorization. |
| **Coverage** | `GDFCrypt01.ts`, `OCPI.ts`, `XMLContainer.ts` | Node branch gates are 80%, 90% and 92% respectively. The GDF vector is synthetic. The EDL example comes from the XML documentation. Neither constitutes manufacturer certification. |
| **Imported energy** | `verificationResult.totalEnergyPlausibility` on `Chargy` import, default rule `> 1500 kWh` | Evaluated registers yield `plausible` or `implausible`. Missing valid session signatures, suitable readings or a usable rule yield `not-evaluated`. Negative import deltas are implausible even without a rule. Export is separate. |
| **Extensions** | `ML-DSA`, `EdDSA`, `LiveLink`, BET | Specify the assessed profile and test coverage per runtime. Review shared functions under Section 8. |
