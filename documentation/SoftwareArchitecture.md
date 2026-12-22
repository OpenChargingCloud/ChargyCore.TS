# Chargy - Transparency Software for E-Mobility Applications

Chargy is a transparency software family for secure and transparent e-mobility charging processes, as defined by the German *Eichrecht* (MessEG / MessEV, EU MID 2014/32/EU, WELMEC 7.2, PTB-A 50.7). It allows end users to verify the cryptographic signatures of energy measurements within charge detail records and provides structured metadata extensions to simplify the entire verification workflow for drivers and operators.

For the detailed PTB / EU MID, EU CRA, and EU NIS2 audit guide, threat model, layer boundaries, traceability matrix, cryptographic inventory, SBOM and cross-OS reproducible-build procedures, see [`AUDIT.md`](AUDIT.md) (English) or [`AUDIT.de.md`](AUDIT.de.md) (Deutsch).

## Introduction and Goals

As a driver of electric vehicles you have to tackle a couple of well-known challenges: Where and when did I charge my vehicle and will I receive a correct invoice for this process? To solve these issues, the German *Eichrecht* defines a legal foundation for how to measure time and energy in a trustworthy way, how to sign and store these measurements via digital signatures, and how to deliver this data to end users. You can think of it as a digital receipt of the charging time, amount of consumed energy, and resulting costs. Later in time an end user can use a *transparency software* to verify the correctness of these receipts and prove possible discrepancies.

Although the high demands on correctness and transparency in e-mobility charging are obvious, historically no Open Source transparency software was available. Without inspectable source code, even experienced end users could not distinguish between a faulty receipt and bugs inside a closed-source verification tool.

## Scope of the Work

It is the legal duty of charging station vendors and operators to provide all required tools to verify a charging receipt. Chargy is such a tool and helps end users understand the origin and composition of charging records across Web, Desktop (Windows, Linux, macOS), and Mobile (iOS, Android) platforms, as well as headless CLI / server verification.

## Software Separation (WELMEC 7.2 / PTB-A 50.7)

To keep the metrologically relevant verification code minimal, auditable, and strictly separated from presentation logic, the Chargy architecture is split into three layers:

1. **`ChargyCore.TS` (`@open-charging-cloud/chargy-core`)** — metrological parsing, signature verification (`@noble/curves`, `@noble/hashes`, `@noble/post-quantum`, strict ASN.1 DER), and typed detail models (`IMeasurementDetailModel`).
2. **`ChargyGUI.TS` (`@open-charging-cloud/chargy-gui`)** — DOM rendering of measurement details and shared WWCP-POI trust & verification UI panels.
3. **Platform Shells (`ChargyWebApp`, `ChargyDesktopApp`, `ChargyMobileApp`)** — Thin Browser, Electron, and Apache Cordova host applications.

The Core package includes input adapters. XML parsing uses `DOMParser` and
the browser QR reader uses canvas. The Node and browser builds each combine
verification, adapters and extensions. Shared functions such as energy
conversion and key decoding must be included in change assessment. See
[the audit guide](AUDIT.md) for the scope of each review.

## Stakeholders

| Role | Description | Expectations |
|------|-------------|--------------|
| EV Drivers | End users charging electric vehicles | A simple and vendor-independent way to understand and verify their charging measurements and costs. |
| Open Source Community | Initiative of GraphDefined, chargeIT mobility and Wiedergrün | Providing an open, auditable, and standardized solution. |
| PTB (Working Group 8.51 Metrology Software) | National Metrology Institute of the Federal Republic of Germany | Regulatory verification of the software according to [PTB-A 50.7, Abschnitt 3.1.1.3 Buchstabe B](https://oar.ptb.de/files/download/56d6a9e2ab9f3f76468b4619) and published [here](https://www.ptb.de/cms/ptb/fachabteilungen/abt2/fb-23/ag-234/info-center-234/via-234000.html). |
| Charging Station Vendors | Responsible for regulatory compliance | Data models and protocols for the verification of charging processes. |
| Charging Station Operators (CPOs) | Responsible for technical and legal operation | Providing a common verification software to e-mobility providers across multiple station vendors. |
| E-Mobility Providers (EMPs) | Legal entity selling energy to EV drivers | Providing trustworthy verification software to customers and integrating verification into billing pipelines. |

## Constraints

Chargy operates within a highly regulated environment. The following constraints apply:

### Technical Constraints

| Constraint | Description, Background |
|------------|-------------------------|
| Cross-Platform Runtimes | `ChargyCore.TS` must run identically in Node.js (`>= 24.11.0`, CLI/server/Electron main) and modern browsers (WebApp, Electron renderer, Cordova WebView) without DOM dependencies in the verification kernel. |
| Heterogeneous & Legacy Cryptography | Legacy certified charging stations use curves such as `secp192r1` or `secp224k1` and often export raw public keys instead of X.509 certificate chains, while modern formats use `secp256r1`, `secp256k1`, `secp384r1`, `secp521r1`, `Ed25519`, `Ed448`, and post-quantum `ML-DSA-44/65/87`. |
| Deterministic & Offline Verifiability | All verification works completely offline by default (`resolveURLs = false`) and builds reproducibly with SHA-256/SHA-512 manifests and CycloneDX/SPDX SBOMs. |

### Regulatory Constraints

| Constraint | Description, Background |
|------------|-------------------------|
| Frozen Versions | The cryptographic hash value (SHA-512) of a specific software version is part of the legal documentation. Silent automatic updates without user/audit control are not permitted. |
| Smart Meter Regulations | Some charging station vendors implement measurement via smart meters, introducing additional regulatory requirements. |
| Accessibility | Public-sector charging station operators must comply with [EU Directive 2016/2102](https://eur-lex.europa.eu/legal-content/EN/TXT/PDF/?uri=CELEX:32016L2102) on web and mobile accessibility. |

## Approach

`ChargyCore.TS` provides a verification kernel that parses and verifies the diverse vendor formats of German *Eichrecht* charging stations and produces uniform `IChargeTransparencyRecord` and `IMeasurementDetailModel` outputs. Shared UI presentation lives in `ChargyGUI.TS`, while platform-specific packaging is handled by `ChargyWebApp` (Browser), `ChargyDesktopApp` (Electron), and `ChargyMobileApp` (Apache Cordova).

## Architecture

The following architecture describes the entities, actors, and data flows:

![](DataFlow.svg)

| Entity | Description |
|--------|-------------|
| Charging Station Operator | The operator of charging stations providing charging infrastructure. |
| EV Driver | An end user who charges an electric vehicle and wants to verify the resulting measurement and billing record. |
| Charging Station | A device that records and digitally signs energy consumption measurements. |
| Charge Transparency Record | A data record about the charging process including at least charging time, consumed energy, and digital signatures, optionally enriched with signed or unsigned metadata. |
| Public Key(s) / Trust Anchors | Public keys and signed trust anchor documents identifying authentic charging stations and meters. |
| Public Charging Station Register | Trusted metadata / WWCP-POI registry publishing signed charging station and meter key proofs (verified outside the core in `ChargyGUI.TS` / `@open-charging-cloud/wwcp-poi`). |

## Processing Steps

The following diagram illustrates the data processing and verification pipeline within the transparency software:

![](SoftwareArchitecture.svg)

### Import and verification boundaries

`Chargy.DetectAndConvertContentFormat` owns the state of one import. All
modules below belong to the existing `importer` layer. Their runtime imports
are checked in [the boundary tests](../tests/build/software-boundaries.test.js).

| Stage | Implementation | Review point |
|---|---|---|
| Expand input | [ImportMedia](../src/ImportMedia.ts), [ArchiveExtraction](../src/ArchiveExtraction.ts) | Expand PDF attachments, archives and QR images in that order. One archive budget tracks depth and extracted bytes across levels. Each expansion step limits entries. |
| Select parsers | [FormatDetection](../src/FormatDetection.ts), [ImportKeys](../src/ImportKeys.ts), [ImportScopes](../src/ImportScopes.ts) | Collect detached keys before processing documents. Keep container membership by object identity. Format certainty only selects a parser. |
| Check live links | [LiveLinkImport](../src/LiveLinkImport.ts) | Check document and log signatures before adding defaults. Only an explicit call to `TryToParseLiveLinkMeterValues` sends the readings through record verification. |
| Verify each source | [RecordIndex](../src/RecordIndex.ts), [RecordVerification](../src/RecordVerification.ts) | Index the cloned record. Preserve original session references for proof lookup. Evaluate station, DCC, EV, energy and key evidence separately. |
| Combine verified records | [CTRMerge](../src/CTRMerge.ts), [CTRSource](../src/CTRSource.ts) | Keep original and verified views separate. The combined index serves legacy lookups only. Preserve invalid siblings and report conflicting meter keys. |

[Chargy](../src/chargy.ts) publishes the completed original, processed record
and index together. Concurrent callers should use the returned record.
The public synchronous `MergeChargeTransparencyRecords` combines existing
records without running verification. Decision logs retain `chargy.ts` as
the public entry point so archived logs can be reproduced byte for byte.
