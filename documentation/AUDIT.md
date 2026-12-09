# Audit Guide for ChargyCore.TS (EU MID / PTB, EU CRA & EU NIS2)

> **Language / Sprache:** **English (`AUDIT.md`)** | [Deutsch (`AUDIT.de.md`)](AUDIT.de.md)

This document is the central technical audit guide for the **`@open-charging-cloud/chargy-core`** (`ChargyCore.TS`) library. It is written for legal metrology conformity assessment bodies (**Physikalisch-Technische Bundesanstalt (PTB)**, in particular Working Group 8.51 Metrological Software / Department 2.3), **EU CRA notified bodies**, and **EU NIS2-regulated charging infrastructure operators (CPOs, municipal utilities, eMSPs)** as well as their cybersecurity auditors.

> **Regulatory Note (Multi-Regime Separation):** In practice, **EU MID**, **EU CRA**, and **EU NIS2** fall under **separate conformity assessment bodies and supervisory authorities** — PTB assesses legal metrology only, not EU CRA product cybersecurity or NIS2 operator obligations. This guide intentionally documents all three perspectives inside **one consistent, non-contradictory technical reference** so manufacturers, notified bodies, and operators can rely on the exact same verifiable evidence base.

---

## 1. Subject of Assessment, Regulatory Scope & Authorities

| Attribute | Value |
|---|---|
| Package name | `@open-charging-cloud/chargy-core` |
| Current version | `0.22.2` (see [`package.json`](../package.json)) |
| License | `AGPL-3.0-only` ([`LICENSE`](../LICENSE)) |
| Target runtimes | Node.js `>= 22.18` (`dist/node/index.js`) & Browser ESM (`dist/browser/index.js`), 100 % DOM- and HTML-free |
| Language / Build | TypeScript 6 (`strict: true`, `noImplicitAny`, `strictNullChecks`), `tsup`, ESLint `strictTypeChecked` (`--max-warnings=0`) |
| Security policy | [`SECURITY.md`](../SECURITY.md) (GitHub Private Vulnerability Reporting + PGP `0xC6CBE6A4`) |

### 1.1 Separation of Regulatory Regimes & Authorities

| Regime | Assessment Level | Competent Authority (DE / EU) | Role of `ChargyCore.TS` & Audit Focus |
|---|---|---|---|
| **EU MID (Dir. 2014/32/EU)**, German MessEG / MessEV, **WELMEC 7.2**, **PTB-A 50.7** | **Product** (legal metrology) | **PTB** / MID Notified Body (Modules B/D/F) | **Subject under evaluation (Layer A)**: cryptographic signature verification, faithful measurement reconstruction, software separation, software identification & freeze |
| **EU CRA (Reg. (EU) 2024/2847)** | **Product** (cybersecurity of products with digital elements) | **CRA Notified Body** (Art. 39 ff.) / Market surveillance authority | **Software component** (distinction between `AGPL-3.0-only` open-source library / Open-Source Software Steward under Art. 24 vs. commercial manufacturer under Art. 13): security-by-design, risk assessment, SBOM, reproducible builds, vulnerability handling (Annex I & VII) |
| **EU NIS2 (Dir. (EU) 2022/2555)** & German BSIG | **Entity / Operator** *(no notified body)* | **BSI** (national supervisory authority) & operator auditors | **Supply-chain & cryptography evidence** for regulated operators in the Energy sector (Annex I Sector 1 Electricity, including recharging point operators per Dir. (EU) 2019/944 Art. 2(33)): Art. 21(2)(d)/(e)/(f)/(h) & Art. 23 |
| **EU AFIR (Reg. (EU) 2023/1804)** *(context)* | **Charging infrastructure / price transparency** | National market / regulatory authorities | Context for Layer C extensions ([`src/SessionPriceContext.ts`](../src/SessionPriceContext.ts), [`src/OCMF_BET_TariffTextExtension.ts`](../src/OCMF_BET_TariffTextExtension.ts)) |

---

## 2. Software Separation & Layered Architecture (WELMEC 7.2 / PTB-A 50.7)

### 2.1 Three-Layer Ecosystem

To keep the legally relevant software portion that must be audited and frozen by metrology bodies as small, well-bounded, and maintainable as possible, the Chargy ecosystem is strictly separated into three layers:

```mermaid
flowchart TD
    subgraph Shells["Layer 3: Platform Shells (not legally relevant)"]
        Web["ChargyWebApp (Browser)"]
        Desktop["ChargyDesktopApp (Electron / CLI / HTTP API)"]
        Mobile["ChargyMobileApp (Cordova iOS/Android)"]
    end

    subgraph GUI["Layer 2: ChargyGUI.TS (@open-charging-cloud/chargy-gui)"]
        Renderer["XSS-free DOM Renderer (measurementDetailsRenderer, domHelpers, SessionElementRegistry)"]
        POI["WWCP-POI Trust UI & Panels (sessionPOIPanel, stationProofPanel, trustManagement, ...)"]
    end

    subgraph Core["Layer 1: ChargyCore.TS (@open-charging-cloud/chargy-core) — 100 % DOM-free"]
        LR["Layer A: Legally Relevant Core (signature verification, hashing, signed reading parsers, plausibility)"]
        CC["Layer B: Container & Convenience Layer (ZIP/TAR/GZIP/BZIP2, PDF/A-3, QR Code, URLs, I18N)"]
        EXP["Layer C: Experimental / Extensions (PQC ML-DSA, LiveLink, COSE, BET Tariff, QI-Digital)"]
    end

    Web --> GUI
    Desktop --> GUI
    Mobile --> GUI
    GUI --> Core
```

**Core separation guarantees:**
- `ChargyCore.TS` contains **zero DOM access, HTML construction, `innerHTML`, `document.createElement`, or Fullscreen APIs**. This boundary is automatically enforced on every build by [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js) against `dist/node/index.js`.
- For detailed display of verified measurements, `ChargyCore.TS` returns pure, immutable, data-only structures (`IMeasurementDetailModel` in [`src/MeasurementDetails.ts`](../src/MeasurementDetails.ts)); all HTML rendering happens exclusively in `ChargyGUI.TS`.
- `ChargyCore.TS` never attaches DOM nodes to measurement or session objects (no `GUI` property on `IChargingSession`); presentation mapping is maintained externally via `SessionElementRegistry` (`WeakMap`) in `ChargyGUI.TS`.
- `ChargyCore.TS` makes **no trust-anchor decisions** (no root CA store, no persistent PKI database); it verifies purely mathematically against the public key supplied in the record or explicitly handed in by the caller.

### 2.2 Internal Layer Classification Inside `ChargyCore.TS`

Every source file under `src/` is unambiguously assigned to exactly one of the following three layers:

#### Layer A — Legally Relevant Core (metrologically & cryptographically relevant verification core)
These modules form the narrow subject of assessment under WELMEC 7.2 / PTB-A 50.7. Any modification in this layer may affect cryptographic or metrological outcomes and requires change evaluation and updated hash sign-off (see Section 8).

| Domain | Source Files | Responsibility |
|---|---|---|
| **Cryptography & Encoding** | `src/SignatureCrypto.ts`, `src/ASN1.ts`, `src/interfaces/secp224k1.ts`, `src/interfaces/CryptoUtils.ts` | Signature verification (`@noble/curves`, `@noble/hashes`, `@noble/post-quantum`), strict zero-dependency ASN.1 DER decoding (SPKI & `ECDSA-Sig-Value`), legacy `secp224k1`, canonical JSON (RFC 8785) |
| **Abstract Verifier Base & Detail Model** | `src/ACrypt.ts`, `src/MeasurementDetails.ts` | Curve instantiation, shared verification helpers and detail model builder (`BuildMeasurementDetails`), DOM-free output (`IMeasurementDetailModel`) |
| **Signed Measurement Formats** | `src/OCMF.ts`, `src/Alfen.ts`, `src/BSMCrypt01.ts`, `src/chargeIT.ts`, `src/chargePoint.ts`, `src/EDL40.ts`, `src/EMHCrypt01.ts`, `src/GDFCrypt01.ts`, `src/Mennekes.ts`, `src/PCDF.ts` | Parsing signed payloads, reconstructing hash inputs, cryptographic signature verification, meter reading and status evaluation (including disjoint 64-bit serialization `SetUInt64D`/`SetInt64D` and strict duplicate JSON key rejection in OCMF) |
| **Legal Metrology Envelopes & Plausibility** | `src/SAFE_XML.ts`, `src/PTBContainer.ts`, `src/MeterKeyVerification.ts`, `validationRules.json` | SAFE XML processing, PTB OCMF container, authoritative meter-key binding, plausibility rules (energy/time/power bounds; `1500 kWh` e-truck limit as non-metrological warning) |
| **Metrological Data Models & Helpers** | `src/interfaces/IChargeTransparencyRecord.ts`, `src/interfaces/chargyInterfaces.ts`, `src/interfaces/chargyLib.ts` | Faithful data structures (`IChargeTransparencyRecord`, `IChargingSession`, `IMeasurement`, `IMeasurementValue`, verification results), UTC timestamp parsing, strict 64-bit encoders, RFC 8259 duplicate-key scanner, hash utilities |

#### Layer B — Container & Convenience Layer (non-metrological preprocessing)
These modules extract or normalize input data **before** handing it to Layer A. They can **never** positively influence a cryptographic verdict — manipulated containers at worst fail closed with a parse error, never producing a false-positive valid signature. Because they directly face untrusted inputs, they are a primary focus of **EU CRA** and **EU NIS2** reviews.

| Domain | Source Files | Responsibility & Security Boundaries |
|---|---|---|
| **Format Detection & Archive Extraction** | `src/chargy.ts`, `src/XMLContainer.ts`, `src/OCPI.ts` | Detection of JSON/XML/OCMF/PCDF/ZIP/TAR/GZIP/BZIP2/PDF/A-3; per-call isolated `RecordIndex` (no shared mutable state across concurrent imports); hard DoS limits: `MAX_ARCHIVE_NESTING_DEPTH = 5`, `MAX_ARCHIVE_ENTRIES = 1000`, `MAX_DECOMPRESSED_BYTES = 50 MiB` (including streaming BZIP2 abort & STORED ZIP length checks); `resolveURLs = false` secure default |
| **PDF/A-3 Attachment Extraction** | `src/pdfjs/browser.ts`, `src/pdfjs/node.ts`, `src/pdfjs/runtime.ts` | Extraction of embedded `.chargy`, `.xml`, `.json`, and `.csv` attachments from PDF/A-3 invoices via `pdfjs-dist` (`#pdfjs-runtime`, clean browser vs. Node-legacy split, fail-closed handling of corrupted PDFs) |
| **QR Code Extraction** | `src/qrCodeReader.ts`, `src/qrcode/browser.ts`, `src/qrcode/node.ts`, `src/qrcode/runtime.ts`, `src/qrcode/types.ts` | Decoding QR code images (PNG/JPEG/SVG) via `jsqr` (`#qrcode-runtime`, optional `@napi-rs/canvas` / `pngjs` / `jpeg-js` in Node) |
| **Public Key Files, URLs & Localization** | `src/interfaces/IPublicKeyInfo.ts`, `src/interfaces/IURL.ts`, `i18n.json`, `src/index.ts`, `src/declarations.d.ts` | Standalone public-key file detection, URL validation (`is-url-superb`), multilingual message catalog |

#### Layer C — Experimental / Extensions
These modules implement emerging standards, research features, and pilots (e.g. post-quantum cryptography, live transparency, tariff/price binding, QI-Digital) for which **no final PTB type-examination certificate is assumed yet**. They are cleanly isolated and do not interfere with any existing legal-metrology verification path.

| Domain | Source Files | Status & Boundary |
|---|---|---|
| **Post-Quantum & EdDSA in OCMF / JSON** | `src/SignatureCrypto.ts` (`ML-DSA-44/65/87`, `Ed25519*`, `Ed448*`), `src/OCMF.ts` | Chargy extension beyond baseline OCMF; uses `@noble/post-quantum` (FIPS 204) and `@noble/curves` |
| **Charge Transparency LiveLink & COSE Keys** | `src/DocumentSignatures.ts`, `src/LiveLinkPublicKeys.ts`, `src/LiveSessionContinuity.ts`, `src/interfaces/IChargeTransparencyLiveLink.ts` | Document signatures on LiveLink JSON, COSE_Key (RFC 9052 via `@vanaheimr/cose` & `@vanaheimr/metrological-cbor`), CPO key rotation & live session continuity |
| **CTR-EV Vehicle Verification, mCBOR & COSE** | `src/EVSignaturePolicy.ts`, `src/EnergyQuantities.ts`, `src/EVMetrologicalCBOR.ts`, `src/EVClockAlignment.ts`, `src/EVMeasurementVerification.ts`, `src/EVConfirmationVerification.ts`, `src/ScheduledReadingVerification.ts`, `src/EVReconciliation.ts`, `src/EVDualCTRMerge.ts`, `src/interfaces/IChargeTransparencyRecordEV.ts`, [`documentation/CTR_EV_JCS.md`](CTR_EV_JCS.md) | Vehicle-side Charge Transparency Record verification: pinned-key JCS signature profile v1 (`CTR_EV_JCS.md`), exact Joule arithmetic, schema-path-enforced Metrological CBOR (Tag 44252) & `COSE_Sign1` + RFC 9338 countersignatures (incl. detached payloads), clock-step alignment, confirmation & scheduled-reading verification, charge/discharge reconciliation, and conflict-preserving dual-CTR merge |
| **Tariff & Price Binding** | `src/SessionPriceContext.ts`, `src/OCMF_BET_TariffTextExtension.ts` | Evaluation of the Bonn Eichrecht Days (BET) tariff text extension and session price binding |
| **QI-Digital (DCC / DCoC / DCoA)** | `src/QIDigital_DCC.ts`, `src/QIDigital_DCoC.ts`, `src/QIDigital_DCoA.ts` | Prototype data models for Digital Calibration Certificates and Declarations of Conformity |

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
| **64-bit signature-reconstruction collision (`-1` vs. `2^64-1`)** | Distinct numeric values serialize to identical hash input bytes | Disjoint bounds in `SetUInt64D` (`[0, 2^64-1]`) and `SetInt64D` (`[-2^63, 2^63-1]`), out-of-range values fail closed (`InvalidMeasurement`) | [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) |
| **Substituted / rogue public key in container** | Attacker embeds their own keypair matching a forged signature | `RecordIndex.addMeter()` fails closed on conflicting keys for the same `energyMeterId`; `verifyOCMFSessionWithMeterKey()` verifies strictly against externally authorized keys and flags `key-conflict` | [`tests/MeterKeyVerification.tests.ts`](../tests/MeterKeyVerification.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) |
| **DoS via archive bombs (ZIP, GZIP, BZIP2, nesting)** | Browser/server OOM crash or CPU exhaustion | Hard bounds: depth `<= 5`, entries `<= 1000`, size `<= 50 MiB`; streaming abort for GZIP and BZIP2 (`decodeBzip2WithinLimit`); STORED ZIP length check | [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **Cross-request state leakage under concurrency** | Parallel `Promise.all()` calls mix up sessions or meters | Per-call isolated `RecordIndex` in `processChargeTransparencyRecord()` | [`tests/chargyInterfaces.tests.ts`](../tests/chargyInterfaces.tests.ts) |
| **XSS / code injection via measurement metadata** | Script injection through `TT`, `GI`, XML text, or filenames | 100 % DOM-/HTML-free core, no `innerHTML`/`eval`/`new Function`, prototype-pollution resilience | [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **Unintended network fetches (SSRF / tracking)** | Embedded URLs trigger silent outbound HTTP requests | `resolveURLs = false` by default; outbound fetches only when explicitly enabled by the caller | [`tests/SimpleURLs.tests.ts`](../tests/SimpleURLs.tests.ts) |

### 3.3 Explicit Non-Goals (Out of Core Scope)
- **Meter trust anchors / PKI:** `ChargyCore.TS` proves mathematical consistency against a given public key, **not** whether that key physically belongs to a specific charger or trusted operator (responsibility of `ChargyGUI.TS`, `@open-charging-cloud/wwcp-poi`, or end-user comparison with the meter label).
- **Host runtime integrity:** Compromised operating systems, browser extensions, Node.js binaries, or dependencies altered outside `package-lock.json` are outside the library's control boundary.
- **Pre-meter physical tampering:** Hardware tampering upstream of the legally calibrated meter's signing unit falls under measuring-instrument type approval.

---

## 4. Normative Compliance Matrices (EU MID, EU CRA & EU NIS2)

### 4.1 EU MID (2014/32/EU), MessEG/MessEV, WELMEC 7.2 (Risk Class C) & PTB-A 50.7

| WELMEC 7.2 / PTB Requirement | Technical Implementation in `ChargyCore.TS` | Verification Evidence |
|---|---|---|
| **P1 — Software Identification** | Unambiguous package version ([`package.json`](../package.json)), deterministic SHA-256 / SHA-512 checksums across all 15 published files & the `.tgz` tarball (`artifacts/SHA512SUMS.txt`, `artifacts/TARBALL-SHA512SUMS.txt`) | [`scripts/verify-reproducible-build.mjs`](../scripts/verify-reproducible-build.mjs), Sections 7 & 8 |
| **P2 — Correctness of Algorithms & Calculations** | Exact decimal arithmetic via `decimal.js` (no IEEE-754 rounding errors on energy/price deltas), signed Alfen scale byte (`getInt8(45)`), UTC/offset-accurate timestamp ordering, audited `@noble/*` primitives | [`tests/ALFEN.tests.ts`](../tests/ALFEN.tests.ts), [`tests/Timestamps.tests.ts`](../tests/Timestamps.tests.ts), [`tests/MetrologicalTypes.tests.ts`](../tests/MetrologicalTypes.tests.ts) |
| **P3 / P4 — Protection Against Fraud & Inadmissible Influence** | Fail-closed on all signature, ASN.1, duplicate-key, 64-bit range, and key-conflict violations; cached `validationStatus` fields are never trusted during authorized re-verification (`verifyOCMFSessionWithMeterKey`) | [`tests/MeterKeyVerification.tests.ts`](../tests/MeterKeyVerification.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **Parameter Separation (Readings vs. Plausibility)** | [`validationRules.json`](../validationRules.json) (`maxChargingSessionTotalEnergy: 1500 kWh` for e-trucks / MCS) emits only a **plausibility warning** (`InplausibleMeasurement`), never alters readings, and can never turn an invalid signature valid | [`src/chargy.ts`](../src/chargy.ts), [`validationRules.json`](../validationRules.json), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) |
| **Extension S — Software Separation** | Three-tier separation (Core vs. GUI vs. Shell) plus internal Layer A / B / C classification; 100 % DOM-free core via `IMeasurementDetailModel` | Section 2, [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js) |
| **Extension T — Protection of Transmitted Data** | End-to-end cryptographic verification of meter-signed payloads independent of transport containers (SAFE XML, ZIP, TAR, PDF/A-3, QR PNG, PTB Container) | Section 5.1 (Traceability Matrix) |
| **Extension I — Long-Term Storage** | Deterministic verification of archived records independent of host timezone (`TZ=UTC` in tests & CI) and with point-in-time historical key bindings (`verifyHistoricalOCMFSession`) | [`tests/MeterKeyVerification.tests.ts`](../tests/MeterKeyVerification.tests.ts), [`vitest.config.ts`](../vitest.config.ts) |
| **PTB-A 50.7 Sec. 3.1.1.3 B — Transparency Software** | Complete, unaltered presentation model of raw payload, hash input, public key, signature components (`r`/`s` or raw), and verification verdict for GUI rendering (`BuildMeasurementDetails`) | [`src/MeasurementDetails.ts`](../src/MeasurementDetails.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) |

### 4.2 EU CRA (Regulation (EU) 2024/2847 — Product Cybersecurity & Annex VII)

> **Role Clarification (Art. 13 vs. Art. 24 EU CRA):** Published as an `AGPL-3.0-only` open-source library, `ChargyCore.TS` supports both commercial manufacturers integrating the library into a product with digital elements (e.g. desktop/mobile transparency apps under **Art. 13**) and Open-Source Software Steward duties (**Art. 24**). The matrix below maps the essential requirements of **Annex I Part I & II** as well as the technical documentation elements of **Annex VII**:

| EU CRA Requirement | Technical Implementation in `ChargyCore.TS` | Verification Evidence |
|---|---|---|
| **Annex I Part I (1) — Security-by-Design, No Known Exploitable Vulnerabilities** | Zero `elliptic` (CVE-burdened), zero `asn1.js`, zero `moment`; uses audited `@noble/*` libraries, dedicated strict zero-dependency ASN.1 DER parser (`src/ASN1.ts`), lockfile-pinned dependencies | `npm audit --omit=dev --audit-level=high` in CI (`supply-chain-audit`); [`package-lock.json`](../package-lock.json) |
| **Annex I Part I (2)(a)/(b) — Secure-by-Default Configuration** | `resolveURLs = false` by default; no silent fallbacks for unknown curves or algorithms; strict fail-closed rejection | [`src/chargy.ts`](../src/chargy.ts), [`tests/SimpleURLs.tests.ts`](../tests/SimpleURLs.tests.ts), [`tests/OCMFModernSignatures.tests.ts`](../tests/OCMFModernSignatures.tests.ts) |
| **Annex I Part I (2)(e)/(f) — Integrity & Confidentiality** | Verification flows operate read-only on public keys; canonical JSON serialization (RFC 8785); strict EdDSA (`zip215: false`); duplicate JSON key rejection | [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts), [`tests/CanonicalJSON.test.ts`](../tests/CanonicalJSON.test.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **Annex I Part I (2)(g)/(i) — Availability & DoS Hardening** | Hard archive limits: depth `<= 5`, entries `<= 1000`, size `<= 50 MiB`; streaming abort for GZIP & BZIP2 | [`src/chargy.ts`](../src/chargy.ts), [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) |
| **Annex I Part I (2)(j) — Attack Surface Minimization** | 100 % DOM-/HTML-free core (no XSS sinks, no `innerHTML`, no `eval`); strict TypeScript & ESLint (`--max-warnings=0`) | [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js), [`eslint.config.js`](../eslint.config.js) |
| **Annex I Part II (1) — Machine-Readable SBOM** | Deterministic generation of **CycloneDX 1.6** (`sbom.cdx.json`) **and** **SPDX 2.3** (`sbom.spdx.json`) resolved from the root `package.json` dependency graph (including optional runtime packages such as `pngjs`), with spec-compliant hash identifiers (`SHA-512` in CycloneDX, `SHA512` in SPDX), PURLs, licenses, dependency graph, automated structural + `SOURCE_DATE_EPOCH` determinism checks, and offline validation against the SHA-256-pinned official schemas (`schemas/`) | [`scripts/generate-sbom.mjs`](../scripts/generate-sbom.mjs), [`scripts/validate-sboms.mjs`](../scripts/validate-sboms.mjs), [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js), CI job `supply-chain-audit` |
| **Annex I Part II (2)/(5) & Art. 14 — Vulnerability Handling & Notification Readiness** | Confidential reporting via GitHub Private Vulnerability Reporting and PGP (`0xC6CBE6A4`); clear supported-version table (`>= 0.22.2` only). When integrated into commercial products, the versioning and advisory structure supports **24h early warning / 72h notification** to ENISA/CSIRT under Art. 14 CRA | [`SECURITY.md`](../SECURITY.md), [`CHANGELOG.md`](../CHANGELOG.md) |
| **Annex I Part II (8) & Annex VII — Technical Documentation & Reproducibility** | Intended purpose, architecture (Section 2), risk assessment (Section 3), traceability matrix (Section 5), crypto inventory (Section 6), plus **Cross-OS Reproducible Builds (Linux vs. Windows vs. macOS)** including tarball digests | [`scripts/verify-reproducible-build.mjs`](../scripts/verify-reproducible-build.mjs), [`scripts/compare-cross-os-builds.mjs`](../scripts/compare-cross-os-builds.mjs), [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) |

### 4.3 EU NIS2 (Directive (EU) 2022/2555 & German BSIG) — Supply-Chain Evidence for Operators (CPOs / Utilities / eMSPs)

Charge Point Operators (CPOs), municipal utilities, and energy suppliers fall under **EU NIS2** in the **Energy sector (Annex I Sector 1 Electricity)**. Although NIS2 **does not involve product certification by a notified body**, regulated operators must demonstrate software supply-chain security during supervisory audits (e.g. BSI). `ChargyCore.TS` provides directly auditable artifacts for these obligations:

| NIS2 Article (Dir. 2022/2555) | Operator Obligation (CPO / eMSP) | Concrete Evidence Provided by `ChargyCore.TS` |
|---|---|---|
| **Art. 21(2)(d) — Supply-Chain Security** | Traceability of components, third-party dependencies, and supplier build integrity | Deterministic & **offline schema-validated CycloneDX 1.6 & SPDX 2.3 SBOMs**, lockfile-pinned dependencies (`package-lock.json`), **Cross-OS Reproducible Builds (Linux/Windows/macOS)** with `SHA512SUMS.txt` & `TARBALL-SHA512SUMS.txt`, automated `npm audit` gate |
| **Art. 21(2)(e) — Security in Acquisition, Development & Maintenance incl. Vulnerability Handling** | Structured vulnerability disclosure, patching, and secure development lifecycle | [`SECURITY.md`](../SECURITY.md) (Private Vulnerability Reporting + PGP `0xC6CBE6A4`), strict static analysis (`tsc`, `eslint --max-warnings=0`), documented patch & PTB-freeze rules (Section 8), complete [`CHANGELOG.md`](../CHANGELOG.md) |
| **Art. 21(2)(f) — Assessing the Effectiveness of Risk-Management Measures** | Continuous, reproducible technical verification rather than paper-only assertions | Automated CI across 3 OSes & 3 Node versions: 513 Node tests (45 suites), 8 bundle/SBOM tests, 8 packed Chromium E2E tests (including signed CTR-EV), **22 enforced branch-coverage gates** (13 core crypto/trust modules at 82–95 % + 9 CTR-EV/mCBOR/COSE modules at 72–85 %), and adversarial/fuzz suites (`tests/AdversarialSecurity.tests.ts`) |
| **Art. 21(2)(h) — Policies and Procedures for Cryptography and Encryption** | Complete transparency over algorithms, key lengths, legacy constraints, and post-quantum readiness | Full cryptographic inventory (Section 6) clearly isolating legacy calibration-law curves (`secp192r1`/`secp224k1`, rejected in OCMF), zero `elliptic`, and a built-in **NIST FIPS 204 post-quantum migration path (`ML-DSA-44/65/87`)** |
| **Art. 23 — Incident Reporting Obligations (24h / 72h / 1 month)** | Operators must assess impact and report significant incidents to national authorities within strict deadlines | Confidential coordination via [`SECURITY.md`](../SECURITY.md) and GitHub Security Advisories with exact affected version ranges, enabling operators to complete impact assessment within the 24h / 72h windows |

---

## 5. Traceability Matrix (Requirement / Format → Code → Positive & Negative Tests)

### 5.1 Signed Measurement & Container Formats

| Format / Domain | Layer | Source File(s) & Key Symbols | Positive Test Cases (Valid Proofs) | Negative & Edge-Case Tests (Tampering / Rejection) |
|---|---|---|---|---|
| **OCMF (v0.1 – v1.4)** | A | [`src/OCMF.ts`](../src/OCMF.ts) (`OCMF`, `OCMFv1_x`, `TryToParseOCMFDocuments`, `VerifyChargingSession`, `BuildMeasurementDetails`) | [`tests/OCMF.tests.ts`](../tests/OCMF.tests.ts), [`tests/OCMFVersions.tests.ts`](../tests/OCMFVersions.tests.ts), [`tests/OCMFSessionIdentity.tests.ts`](../tests/OCMFSessionIdentity.tests.ts), [`tests/OCMFTariffText.tests.ts`](../tests/OCMFTariffText.tests.ts) | [`tests/OCMFDiagnostics.tests.ts`](../tests/OCMFDiagnostics.tests.ts), [`tests/OCMFErrorPropagation.tests.ts`](../tests/OCMFErrorPropagation.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts), [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts) |
| **OCMF Modern & PQC Signatures (Ed25519, Ed448, ML-DSA)** | C | [`src/OCMF.ts`](../src/OCMF.ts), [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts) (`getSignatureSuite`) | [`tests/OCMFModernSignatures.tests.ts`](../tests/OCMFModernSignatures.tests.ts) (Ed25519, Ed448, ML-DSA-44/65/87, SHA-384/SHA-512) | [`tests/OCMFModernSignatures.tests.ts`](../tests/OCMFModernSignatures.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts) (tampered payload, wrong key, invalid encoding, rejected Brainpool / 192-bit curves) |
| **ALFEN (incl. SAFE XML & QR PNG)** | A | [`src/Alfen.ts`](../src/Alfen.ts) (`Alfen`, `AlfenCrypt01`) | [`tests/ALFEN.tests.ts`](../tests/ALFEN.tests.ts) (SAFE XML, QR PNG/JPEG, signed negative scale `signed-negative-scale.alfen`) | [`tests/ALFEN.tests.ts`](../tests/ALFEN.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (implausible energy, 64-bit bounds, tampered signature/payload) |
| **BAUER BSMCrypt01** | A | [`src/BSMCrypt01.ts`](../src/BSMCrypt01.ts) (`BSMCrypt01`) | [`tests/BSMCrypt01.tests.ts`](../tests/BSMCrypt01.tests.ts) (54 tests: `secp256r1`, status bits, meter readings) | [`tests/BSMCrypt01.tests.ts`](../tests/BSMCrypt01.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (tampered fields, BSM energy plausibility, invalid signature) |
| **chargeIT (Legacy & Modern)** | A | [`src/chargeIT.ts`](../src/chargeIT.ts) (`ChargeIT`) | [`tests/chargeIT.tests.ts`](../tests/chargeIT.tests.ts) (EMH, BSM, Alfen inside chargeIT envelope) | [`tests/chargeIT.tests.ts`](../tests/chargeIT.tests.ts) (invalid signature, malformed/incomplete containers) |
| **ChargePoint (`secp224k1` / `secp256r1`)** | A | [`src/chargePoint.ts`](../src/chargePoint.ts) (`ChargePoint`, `ChargePointCrypt01`), [`src/interfaces/secp224k1.ts`](../src/interfaces/secp224k1.ts) | [`tests/ChargePoint.tests.ts`](../tests/ChargePoint.tests.ts), [`tests/secp224k1.tests.ts`](../tests/secp224k1.tests.ts) | [`tests/ChargePoint.tests.ts`](../tests/ChargePoint.tests.ts), [`tests/secp224k1.tests.ts`](../tests/secp224k1.tests.ts) (off-curve points, invalid signatures, wrong keys) |
| **EDL40 / ISA-EDL40** | A | [`src/EDL40.ts`](../src/EDL40.ts) (`EDL40Crypt01`) | [`tests/EDL40.tests.ts`](../tests/EDL40.tests.ts) (raw SML, PDF/A-3, `secp192r1`) | [`tests/EDL40.tests.ts`](../tests/EDL40.tests.ts) (signature errors, corrupted payloads) |
| **EMHCrypt01** | A | [`src/EMHCrypt01.ts`](../src/EMHCrypt01.ts) (`EMHCrypt01`) | [`tests/EMHCrypt01.tests.ts`](../tests/EMHCrypt01.tests.ts) (320-byte structure, `secp192r1`) | [`tests/EMHCrypt01.tests.ts`](../tests/EMHCrypt01.tests.ts) (invalid signatures / status flags / 64-bit bounds) |
| **Mennekes EDL40 XML** | A | [`src/Mennekes.ts`](../src/Mennekes.ts) (`Mennekes`, `MennekesCrypt01`) | [`tests/Mennekes.tests.ts`](../tests/Mennekes.tests.ts) (XML & PDF/A-3, `secp192r1`) | [`tests/Mennekes.tests.ts`](../tests/Mennekes.tests.ts) (invalid signatures, malformed XML) |
| **PCDF (Porsche Charging Data Format)** | A | [`src/PCDF.ts`](../src/PCDF.ts) (`PCDF`, `PCDFCrypt01`) | [`tests/PCDF.tests.ts`](../tests/PCDF.tests.ts) (DC session, signature verification) | [`tests/PCDF.tests.ts`](../tests/PCDF.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) (tampered fields, fuzz mutations, invalid signatures/headers) |
| **SAFE XML & KEBA** | A | [`src/SAFE_XML.ts`](../src/SAFE_XML.ts) (`SAFEXML`), [`src/XMLContainer.ts`](../src/XMLContainer.ts) | [`tests/SAFE.tests.ts`](../tests/SAFE.tests.ts), [`tests/SAFE_withChargyExtensions.tests.ts`](../tests/SAFE_withChargyExtensions.tests.ts), [`tests/KEBA.tests.ts`](../tests/KEBA.tests.ts) (incl. PDF/A-3) | [`tests/SAFE.tests.ts`](../tests/SAFE.tests.ts) (malformed XML namespaces, tampered payloads) |
| **PTB OCMF Container** | A | [`src/PTBContainer.ts`](../src/PTBContainer.ts) (`PTB`) | [`tests/PTBContainer.tests.ts`](../tests/PTBContainer.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) | [`tests/PTBContainer.tests.ts`](../tests/PTBContainer.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (schema violations, invalid/missing OCMF pairs; see Section 9 for 3 legacy skips) |
| **OCPI CDR Container** | B | [`src/OCPI.ts`](../src/OCPI.ts) (`OCPI`) | [`tests/OCPI.tests.ts`](../tests/OCPI.tests.ts) | [`tests/OCPI.tests.ts`](../tests/OCPI.tests.ts) |
| **Meter-Key Binding (POI → Core)** | A | [`src/MeterKeyVerification.ts`](../src/MeterKeyVerification.ts) (`verifyOCMFSessionWithMeterKey`, `verifyHistoricalOCMFSession`) | [`tests/MeterKeyVerification.tests.ts`](../tests/MeterKeyVerification.tests.ts) | [`tests/MeterKeyVerification.tests.ts`](../tests/MeterKeyVerification.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts) (key conflict, foreign meter, non-canonical keys, algorithm/CT mismatch, key switch within one historical document, expired attestation) |
| **OCMF BET Tariff Text Extension** | C | [`src/OCMF_BET_TariffTextExtension.ts`](../src/OCMF_BET_TariffTextExtension.ts), [`src/SessionPriceContext.ts`](../src/SessionPriceContext.ts) | [`tests/OCMF_BET_TariffTextExtension.tests.ts`](../tests/OCMF_BET_TariffTextExtension.tests.ts) | [`tests/OCMF_BET_TariffTextExtension.tests.ts`](../tests/OCMF_BET_TariffTextExtension.tests.ts) (invalid tariff syntax, decimal precision) |
| **Charge Transparency LiveLink, Document Signatures & COSE Keys** | C | [`src/DocumentSignatures.ts`](../src/DocumentSignatures.ts), [`src/LiveLinkPublicKeys.ts`](../src/LiveLinkPublicKeys.ts), [`src/LiveSessionContinuity.ts`](../src/LiveSessionContinuity.ts) | [`tests/ChargeTransparencyLiveLink.tests.ts`](../tests/ChargeTransparencyLiveLink.tests.ts), [`tests/DocumentSignatures.tests.ts`](../tests/DocumentSignatures.tests.ts), [`tests/LiveLinkPublicKeys.tests.ts`](../tests/LiveLinkPublicKeys.tests.ts), [`tests/LiveSessionContinuity.tests.ts`](../tests/LiveSessionContinuity.tests.ts), [`tests/LiveCPOAuthority.tests.ts`](../tests/LiveCPOAuthority.tests.ts) | Same suites explicitly verify: unregistered COSE curves, un-cosigned key rotations, tampered document signatures, unknown key IDs, malformed encodings |
| **CTR-EV (Vehicle Measurements, JCS Profile v1, mCBOR Tag 44252, COSE_Sign1, Dual-CTR & Reconciliation)** | C | [`src/EVSignaturePolicy.ts`](../src/EVSignaturePolicy.ts), [`src/EnergyQuantities.ts`](../src/EnergyQuantities.ts), [`src/EVMetrologicalCBOR.ts`](../src/EVMetrologicalCBOR.ts), [`src/EVClockAlignment.ts`](../src/EVClockAlignment.ts), [`src/EVMeasurementVerification.ts`](../src/EVMeasurementVerification.ts), [`src/EVConfirmationVerification.ts`](../src/EVConfirmationVerification.ts), [`src/ScheduledReadingVerification.ts`](../src/ScheduledReadingVerification.ts), [`src/EVReconciliation.ts`](../src/EVReconciliation.ts), [`src/EVDualCTRMerge.ts`](../src/EVDualCTRMerge.ts), [`documentation/CTR_EV_JCS.md`](CTR_EV_JCS.md) | [`tests/EVExtensionsM1.tests.ts`](../tests/EVExtensionsM1.tests.ts), [`tests/EVExtensionsM2.tests.ts`](../tests/EVExtensionsM2.tests.ts), [`tests/EVMetrologicalCBOR.tests.ts`](../tests/EVMetrologicalCBOR.tests.ts), [`tests/browser/browser-entry.test.js`](../tests/browser/browser-entry.test.js), [`scripts/test-packed-consumer.mjs`](../scripts/test-packed-consumer.mjs) | Pinned-key role/keyId mismatch, unauthorized `excludedProperties`, case-sensitive SI prefix (`mWh` vs `MWh`), clock-step segmentation, confirmation `rawPayloadHash` mismatch, conflicting dual-CTR originals, plain-text mandatory mCBOR fields, non-canonical JCS round-trip rejection, detached COSE payloads, malformed `label 11` countersignature headers |

### 5.2 Cross-Cutting, Security & WELMEC / CRA / NIS2 Requirements

| Requirement | Normative Reference | Source File(s) | Positive & Negative Test Suites |
|---|---|---|---|
| **Strict ASN.1 DER Decoding** | PTB-A 50.7, EU CRA Annex I | [`src/ASN1.ts`](../src/ASN1.ts) (`decodeDERSubjectPublicKeyInfo`, `decodeDERECDSASignature`) | [`tests/ASN1.tests.ts`](../tests/ASN1.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (valid SPKI/ECDSA DER; rejection of trailing bytes, non-minimal lengths, indefinite length, negative/redundant zero integers, non-minimal OIDs) |
| **Canonical JSON & Signature Primitives** | WELMEC 7.2, EU CRA Annex I | [`src/interfaces/CryptoUtils.ts`](../src/interfaces/CryptoUtils.ts), [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts) | [`tests/CanonicalJSON.test.ts`](../tests/CanonicalJSON.test.ts), [`tests/CryptoUtils.test.ts`](../tests/CryptoUtils.test.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (RFC 8785 sorting/numbers, ECDSA/EdDSA/ML-DSA sign+verify, rejection of malformed keys/signatures) |
| **Archive Bomb Protection, Duplicate-JSON-Key Rejection & Adversarial Fuzzing** | EU CRA Annex I Part I (2)(g)/(i)/(j), EU NIS2 Art. 21 | [`src/chargy.ts`](../src/chargy.ts) (`MAX_ARCHIVE_NESTING_DEPTH`, `MAX_ARCHIVE_ENTRIES`, `MAX_DECOMPRESSED_BYTES`, `decodeBzip2WithinLimit`), [`src/interfaces/chargyLib.ts`](../src/interfaces/chargyLib.ts) (`parseJSONWithoutDuplicateKeys`), [`src/OCMF.ts`](../src/OCMF.ts) | [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts), [`tests/AdversarialSecurity.tests.ts`](../tests/AdversarialSecurity.tests.ts) (streaming GZIP & BZIP2 bombs > 50 MiB, lied STORED ZIP headers, ZIP > 1000 entries, nesting depth > 5, plain & Unicode-escaped duplicate JSON keys in signed OCMF, prototype pollution, corrupted ZIP/TAR/PDF/QR/XML files, 500+ seeded fuzz mutations across ASN.1/OCMF/Alfen/PCDF) |
| **DOM-/HTML-Free Core Separation** | WELMEC 7.2 (Software Separation), EU CRA Annex I | [`src/ACrypt.ts`](../src/ACrypt.ts), [`src/MeasurementDetails.ts`](../src/MeasurementDetails.ts), [`src/chargy.ts`](../src/chargy.ts) | [`tests/build/bundle-conditions.test.js`](../tests/build/bundle-conditions.test.js) (no `innerHTML`/`document.createElement`/`requestFullscreen` in `dist/node/index.js`, LF-only & no host paths), [`tests/SecurityHardening.tests.ts`](../tests/SecurityHardening.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts), [`tests/browser/browser-entry.test.js`](../tests/browser/browser-entry.test.js) |
| **Timestamps & Timezone Accuracy** | PTB-A 50.7 (Time values) | [`src/interfaces/chargyLib.ts`](../src/interfaces/chargyLib.ts) (`parseUTC`, `parseTimestamp`, `formatDuration`) | [`tests/Timestamps.tests.ts`](../tests/Timestamps.tests.ts) (UTC, offsets, DST, malformed date strings) |
| **Public Key Files, URLs & Data Structures** | WELMEC 7.2 | [`src/interfaces/IPublicKeyInfo.ts`](../src/interfaces/IPublicKeyInfo.ts), [`src/interfaces/IURL.ts`](../src/interfaces/IURL.ts), [`src/chargy.ts`](../src/chargy.ts) | [`tests/PublicKeyFiles.tests.ts`](../tests/PublicKeyFiles.tests.ts), [`tests/SimpleURLs.tests.ts`](../tests/SimpleURLs.tests.ts), [`tests/chargyInterfaces.tests.ts`](../tests/chargyInterfaces.tests.ts), [`tests/MetrologicalTypes.tests.ts`](../tests/MetrologicalTypes.tests.ts), [`tests/data-structures.test.ts`](../tests/data-structures.test.ts) |
| **Per-Call Isolation, 64-Bit Bounds, Energy Plausibility (1500 kWh / BSM / Negative Deltas) & Merge Key Conflicts** | PTB-A 50.7, WELMEC 7.2 | [`src/chargy.ts`](../src/chargy.ts) (`RecordIndex`, `hasInplausibleChargingSessionTotalEnergyMeasurement`), [`src/interfaces/chargyLib.ts`](../src/interfaces/chargyLib.ts) (`SetUInt64D`, `SetInt64D`), [`validationRules.json`](../validationRules.json) | [`tests/chargyInterfaces.tests.ts`](../tests/chargyInterfaces.tests.ts) (parallel imports, CTR merge), [`tests/ALFEN.tests.ts`](../tests/ALFEN.tests.ts) (`signed-negative-scale.alfen`), [`tests/EDL40.tests.ts`](../tests/EDL40.tests.ts), [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) (`-1` vs. `2^64-1`, BSM & negative-delta plausibility, meter-key conflict) |
| **Packed Consumer Verification (`NodeNext` & Chromium E2E)** | WELMEC 7.2, EU CRA Annex I | [`scripts/test-packed-consumer.mjs`](../scripts/test-packed-consumer.mjs), [`tests/browser/consumer.mts`](../tests/browser/consumer.mts), [`tests/browser/browser-entry.test.js`](../tests/browser/browser-entry.test.js) | Installs the real `npm pack` tarball without source aliases, compiles & executes a strict `NodeNext` consumer (`skipLibCheck: false`), and verifies Alfen/SAFE XML, OCMF+publicKey, QR PNG, PDF/A-3 (`pdfjs-dist`), and Ed25519/ML-DSA-65 in headless Chromium |
| **Systematic Branch Coverage & CI Gates in Core & CTR-EV Modules** | PTB-A 50.7, EU CRA Annex I, EU NIS2 Art. 21(2)(f) | 13 core modules (`src/ASN1.ts`, `src/SignatureCrypto.ts`, `src/ACrypt.ts`, `src/interfaces/secp224k1.ts`, `src/interfaces/CryptoUtils.ts`, `src/DocumentSignatures.ts`, `src/OCMF.ts`, `src/MeterKeyVerification.ts`, `src/LiveLinkPublicKeys.ts`, `src/PTBContainer.ts`, `src/PCDF.ts`, `src/SAFE_XML.ts`, `src/LiveSessionContinuity.ts`) + 9 CTR-EV modules (`src/EVSignaturePolicy.ts`, `src/ScheduledReadingVerification.ts`, `src/EnergyQuantities.ts`, `src/EVConfirmationVerification.ts`, `src/EVMeasurementVerification.ts`, `src/EVReconciliation.ts`, `src/EVClockAlignment.ts`, `src/EVMetrologicalCBOR.ts`, `src/EVDualCTRMerge.ts`), [`vitest.config.ts`](../vitest.config.ts) | [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts), [`tests/OCMFAndMeterKeyBranchCoverage.tests.ts`](../tests/OCMFAndMeterKeyBranchCoverage.tests.ts), [`tests/EVExtensionsM1.tests.ts`](../tests/EVExtensionsM1.tests.ts), [`tests/EVExtensionsM2.tests.ts`](../tests/EVExtensionsM2.tests.ts), [`tests/EVMetrologicalCBOR.tests.ts`](../tests/EVMetrologicalCBOR.tests.ts), [`tests/EVGoldenFixturesAndCoverage.tests.ts`](../tests/EVGoldenFixturesAndCoverage.tests.ts) — **22 mandatory per-file branch gates** (core: 82–95 %; CTR-EV/mCBOR/COSE: 72–85 %), enforced in CI (`npm run test:coverage`); 513 tests in 45 Node suites, 8 bundle/SBOM tests, and 8 packed Chromium browser tests |

---

## 6. Cryptographic Inventory, Key Lengths & Deliberate Constraints

### 6.1 Signature Algorithms & Elliptic Curves

| Algorithm / Curve | Standard / OID | Public Key Size | Signature Size | Hash | Implementation | Classification & Intended Use |
|---|---|---|---|---|---|---|
| **ECDSA `secp192r1` (P-192)** | SEC 2 / FIPS 186-4 (`1.2.840.10045.3.1.1`) | 192 bit (25 B comp. / 49 B uncomp.) | 48 B (raw) / DER | SHA-256 | `@noble/curves` (`weierstrass` + `ecdsa` in [`src/SignatureCrypto.ts`](../src/SignatureCrypto.ts)) | **Legacy Calibration Law** — Alfen, EDL40, EMHCrypt01, Mennekes, GDFCrypt01, PCDF; **rejected in OCMF** |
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

1. **Legacy key strengths below 128-bit security (`secp192r1`, `secp224k1`):**
   - `secp192r1` (~96-bit security) and `secp224k1` (~112-bit) no longer meet modern BSI TR-02102-1 recommendations for new devices, but remain legally required to verify **installed field chargers** holding valid PTB type-examination certificates.
   - Inside **OCMF**, `ECDSA-secp192k1-SHA256` and `ECDSA-secp192r1-SHA256` are deliberately **rejected** (`VerificationResult.UnknownSignatureFormat`, see [`src/OCMF.ts`](../src/OCMF.ts#L2136-L2141)).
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
| `npm run verify` | `typecheck && lint && test && build` | Full static analysis (`tsc`, `eslint --max-warnings=0`), Node tests (41 suites, 423 tests), bundle tests (7), packed `NodeNext` & Chromium consumer tests (7 tests incl. PDF/A-3 & QR PNG), and build |
| `npm run verify:reproducible` | [`scripts/verify-reproducible-build.mjs`](../scripts/verify-reproducible-build.mjs) | Runs **two clean builds including `npm pack`**, compares **all 14 published files plus the uncompressed `.tar` and compressed `.tgz` byte-for-byte** (SHA-512), and writes `artifacts/SHA256SUMS.txt`, `artifacts/SHA512SUMS.txt`, `artifacts/TARBALL-SHA256SUMS.txt`, `artifacts/TARBALL-SHA512SUMS.txt`, and `artifacts/build-manifest.json` |
| `npm run verify:cross-os` | [`scripts/compare-cross-os-builds.mjs`](../scripts/compare-cross-os-builds.mjs) | Compares `build-manifest.json` outputs across independent OS builds (Linux, Windows, macOS) for 100 % byte identity of all 14 published files plus `.tar` and `.tgz` digests, producing JSON and Markdown reports |
| `npm run checksums` | [`scripts/verify-reproducible-build.mjs`](../scripts/verify-reproducible-build.mjs) (`--checksums-only`) | Generates checksum manifests for the current build and tarball without running a second build pass |
| `npm run sbom` | [`scripts/generate-sbom.mjs`](../scripts/generate-sbom.mjs) | Generates deterministic **CycloneDX 1.6** (`artifacts/sbom.cdx.json`) and **SPDX 2.3** (`artifacts/sbom.spdx.json`) SBOMs directly from `package.json` and `package-lock.json` (supports `SOURCE_DATE_EPOCH`) |
| `npm run sbom:validate` | [`scripts/validate-sboms.mjs`](../scripts/validate-sboms.mjs) | Validates `artifacts/sbom.cdx.json` and `artifacts/sbom.spdx.json` **100% offline** against the SHA-256-pinned official schemas in `schemas/` (Ajv 8, strict mode; optional `--remote` for hash-verified online retrieval) |

### 7.2 CI Enforcement ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml))

Alongside the multi-OS / multi-Node verification matrix (`ubuntu-latest` Node 22.18 & 26, `windows-latest` Node 24), three dedicated supply-chain jobs run on every push and pull request:

1. **`supply-chain-audit` (`ubuntu-latest`, Node 22.18):**
   - `npm ci` (strict lockfile installation)
   - `npm run verify:reproducible` (two-pass build & tarball determinism across all 14 published files + `npm pack` archive)
   - Independent GNU coreutils verification: `sha256sum -c artifacts/SHA256SUMS.txt`, `sha512sum -c artifacts/SHA512SUMS.txt`, `sha256sum -c artifacts/TARBALL-SHA256SUMS.txt`, `sha512sum -c artifacts/TARBALL-SHA512SUMS.txt`
   - Deterministic SBOM generation (`SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" npm run sbom`) and byte-for-byte repeatability check (`cmp -s`)
   - `npm run sbom:validate` (offline validation against the SHA-256-pinned official CycloneDX 1.6 and SPDX 2.3 schemas in `schemas/`)
   - `npm run test:coverage` (enforcing all 13 per-file branch-coverage gates)
   - `npm audit --omit=dev --audit-level=high` on the production dependency tree
   - Uploads `sbom.cdx.json`, `sbom.spdx.json`, `SHA256SUMS.txt`, `SHA512SUMS.txt`, `TARBALL-SHA256SUMS.txt`, `TARBALL-SHA512SUMS.txt`, and `build-manifest.json` as `audit-supply-chain-artifacts`
2. **`reproducible-build-matrix` (`ubuntu-latest`, `windows-latest`, `macos-latest`, all on Node 22.18 & `TZ=UTC`):**
   - Independently executes `npm ci` + `npm run verify:reproducible` on all three operating systems and uploads each platform's `build-manifest.json` and SHA-256/SHA-512 manifests
3. **`reproducible-build-compare` (`ubuntu-latest`, after `reproducible-build-matrix`):**
   - Directly compares `SHA256SUMS.txt` and `SHA512SUMS.txt` across Linux, Windows, and macOS via `cmp -s`
   - Runs `scripts/compare-cross-os-builds.mjs --github-summary` to assert 100 % byte-for-byte identity of all 14 published files plus `.tar` and `.tgz` across `linux/x64`, `win32/x64`, and `darwin/arm64`, writes the digest table to the GitHub Actions Step Summary, and uploads `cross-os-reproducibility-report.json` / `.md` as `cross-os-reproducibility-report`

### 7.3 Step-by-Step Auditor Verification Runbook (PTB / CRA / NIS2)

An independent auditor can verify any release commit on a clean machine (fully offline after a single `npm ci`):

```bash
# 1. Check out the exact release tag or commit
git checkout <release-tag-or-commit>
git status

# 2. Install locked dependencies from package-lock.json
npm ci

# 3. Run full verification (typecheck, ESLint --max-warnings=0, Node/bundle/browser tests)
npm run verify

# 4. Enforce all 13 core branch-coverage gates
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

The resulting SHA-512 hashes of `dist/node/index.js`, `dist/browser/index.js`, and the `.tgz` tarball can be compared directly against the release record or type-examination certificate.

---

## 8. Software Identification, PTB Freeze & Change Classification

### 8.1 Change Classification (WELMEC 7.2 / PTB Freeze)

Because the cryptographic digests of a certified transparency software release are part of its legal metrology documentation, **no silent auto-updates occur**. Every change is classified unambiguously using the layer boundaries defined in Section 2.2:

| Change Class | Affected Paths | Metrological Impact | Required Action |
|---|---|---|---|
| **Type 1 — Legally Relevant** | Source files in **Layer A** (`src/OCMF.ts`, `src/ASN1.ts`, `src/SignatureCrypto.ts`, format verifiers, `src/MeterKeyVerification.ts`, metrological core interfaces) | Modifies the *Legally Relevant Core* and changes the frozen core SHA-512 checksums | New uniquely versioned release, updated `SHA512SUMS.txt` + SBOM, change assessment / supplement notification to the competent metrology body (PTB) prior to deployment in certified transparency software |
| **Type 2 — Container / Convenience / Security Hardening** | **Layer B** (`src/chargy.ts` archive limits, `src/pdfjs/*`, `src/qrcode/*`, `i18n.json`) or **Layer C** (Experimental) | Does not alter mathematical signature verification of individual readings; updates the combined `dist/` bundle checksum | New versioned release with complete `git diff` proof (unchanged Layer A files verifiable via `git diff <old-tag>..<new-tag> -- <Layer-A-paths>`), updated SBOM & `SHA512SUMS.txt` |
| **Type 3 — Non-Runtime Change** | `tests/**`, `scripts/**`, `.github/**`, `documentation/**` | Zero change to `dist/node/index.js`, `dist/browser/index.js`, or `dist/index.d.ts` (identical bundle hashes!) | Directly verifiable via unchanged `dist/` SHA-512 digests |

### 8.2 Coordinated Vulnerability Disclosure
- **Reporting channel:** Confidentially via GitHub Private Vulnerability Reporting or PGP-encrypted email to `info@graphdefined.com` (Key ID `0xC6CBE6A4`, Fingerprint `3CD0 09F4 0008 616A 91D0 7646 2DD3 B48B C6CB E6A4`, see [`SECURITY.md`](../SECURITY.md)).
- **Operator transparency:** Security fixes are shipped as explicitly versioned releases with full `git diff`, SBOM diff, and updated checksum manifests — explicitly accounting for legal-metrology re-certification cycles.

---

## 9. Transparent Disclosure: Known Limitations & Scope Boundaries

For an objective audit assessment, known boundaries and deliberate exclusions are explicitly documented:

| Item | Current State | Assessment & Rationale |
|---|---|---|
| **3 skipped legacy tests in [`tests/PTBContainer.tests.ts`](../tests/PTBContainer.tests.ts)** | `test.skip` for 3 tests referencing older legacy fixtures `ptb-simple.json` / `ptb-simple-signature_invalid.json` | The active PTB container code path is thoroughly verified via `ptb-ocmf-testdata-01.json`, the schema-violation test, and [`tests/CoreBranchCoverage.tests.ts`](../tests/CoreBranchCoverage.tests.ts) at **89.55 % branch coverage** (`src/PTBContainer.ts`, CI gate ≥ 85 %); no verification blind spot. |
| **Low-coverage modules outside the primary audit core** | `src/GDFCrypt01.ts` (~7 % branch), `src/OCPI.ts` (~16 % branch), `src/XMLContainer.ts` (0 %), `src/QIDigital_*.ts` (type prototypes) | `OCPI.ts` and `XMLContainer.ts` are Layer B containers (cannot elevate signature trust); `QIDigital_*.ts` are Layer C data-model prototypes. `GDFCrypt01.ts` is a rare legacy verifier; vendor reference fixtures should be added prior to any GDF-specific type examination. |
| **Energy plausibility limit `1500 kWh` in [`validationRules.json`](../validationRules.json)** | Raised from `500 kWh` to `1500 kWh` | Required for heavy-duty e-truck (MCS) charging sessions; acts solely as a post-verification plausibility warning (`InplausibleMeasurement`) and never alters cryptographic signature verdicts. |
| **Layer C extensions (`ML-DSA`, `EdDSA`, `LiveLink`, `BET Tariff`)** | Fully tested (including Chromium E2E) and explicitly classified as **Layer C (Experimental)** | Outside classic MID/PTB legacy meter scope; clearly separated so notified bodies can bound MID assessment strictly to Layer A. |
