# Chargy Core — Documentation

This folder documents the charge-transparency data formats that ChargyCore.TS can
parse and cryptographically verify, plus the container/representation formats
that transport them and the overall software architecture.

For an overview of the project and its ecosystem see the
[project README](../README.md).

## Guides

- [Usage.md](Usage.md) — verify records in an application, understand the
  results, supply trusted keys, create reports and sign data.
- [Development.md](Development.md) — build, test and release the library, and
  how the browser and Node.js builds differ.
- [VerificationReport.md](VerificationReport.md),
  [VerificationEvidencePackage.md](VerificationEvidencePackage.md),
  [EvidenceEndorsements.md](EvidenceEndorsements.md) and
  [LongTermVerification.md](LongTermVerification.md) — reports, evidence
  packages, endorsements and long-term archives.

## Charge Transparency Record format

- [Charge Transparency Record (CTR) Format](CTR_Format.md) — draft
  specification of the long-standing JSON/JSON-LD data model, including
  sessions, infrastructure, measurements, signatures, public keys, tariffs,
  verifier results, extensions, and legacy compatibility. CTR connects signed
  technical evidence with charging sessions, tariffs, costs and PDF/A-3
  invoices, so EV drivers can assess a bill without having to understand each
  meter vendor's cryptographic format.

## Live discovery formats

- [Charge Transparency LiveLink](ChargeTransparencyLiveLink/README.md) —
  JSON/JSON-LD discovery document for HTTPS, Server-Sent Events and WebSocket
  endpoints that provide live charge-transparency data, optionally carrying the
  signed meter values of the running session.

## Signed meter value / signature formats

These formats carry the legally relevant, cryptographically signed meter
readings. Each document describes the data structure, the signed payload and the
signature verification.

| Format | Documentation | Summary |
|--------|---------------|---------|
| ALFEN | [Alfen/README.md](Alfen/README.md) | Compact, line-oriented signed meter values, usually transported inside a SAFE XML container. |
| BAUER BSM-WS36A | [BSM/README.md](BSM/README.md) | JSON snapshots of the BAUER Electronic smart meter (secp256r1), embedded in chargeIT containers. |
| ChargePoint | [chargePoint/README.md](chargePoint/README.md) | Separate payload / signature / public-key files, also read from archive containers. |
| EDL40 / ISA-EDL40 | [EDL40/README.md](EDL40/README.md) | SML-based signed meter readings used in German calibration-law contexts. |
| EMHCrypt01 | [EMH/README.md](EMH/README.md) | EMH metering readings (secp192r1, 320-byte payload), embedded in chargeIT containers. |
| GraphDefined (GDFCrypt01) | [GraphDefined/README.md](GraphDefined/README.md) | GraphDefined signature format. *(documentation pending)* |
| Mennekes EDL40 XML | [Mennekes/README.md](Mennekes/README.md) | XML signed charging processes (secp192r1, 320-byte payload). |
| OCMF | [OCMF/README.md](OCMF/README.md) | Open Charge Metering Format, legacy v0.1 through v1.4, incl. Bonner Eichrechtstage Tariff Text extensions. |
| PCDF | [PCDF/README.md](PCDF/README.md) | Porsche Charging Data Format — a single signed DC charging session. |

### Supported variants and algorithms

- **Alfen** charge transparency data
- **Bauer** energy meter data (2 format variants)
- **ChargePoint** transparency data (2 format variants)
- **EDL40** and **ISA-EDL40 SML** data
- **EMH** energy meter data
- **GDFCrypt01** P-256 signatures over the 320-byte representation
- **Mennekes** XML
- **OCMF**, versions v0.1 to v1.4
  - Bonner Eichrechtstage (BET) **Tariff Text** Extensions including tariff changes
  - **ECDSA** with P-256/SHA-256, P-384/SHA-384 and P-521/SHA-512 for authorized meter keys,
    and secp192k1 and secp192r1 with SHA-256 for older meters
  - **EdDSA** with Ed25519 and Ed448
  - **Post-Quantum Cryptography** with ML-DSA-44, ML-DSA-65 and ML-DSA-87
  - **Hybrid Post-Quantum Cryptography** with ML-DSA and Ed25519, Ed448 or ECDSA P-384
    ([five composite signature profiles](OCMF/README.md#hybrid-ocmf-signatures))
- **Porsche Charging Data Format (PCDF)**
- **PTB Digital Calibration Certificates (DCC v3.4.0 / D-SI v2.3.0)** as
  companion XML (W3C XMLDSig) or deterministic binary `mCBOR-DCC` (`COSE_Sign`
  CBOR Tag `98` / Tag `55799`), verified offline against pinned laboratory keys
  for GUM energy-balance uncertainty budgets, V2G import/export bias curves and
  4-wire HPC connector resistance diagnostics

## Container & representation formats

These formats are envelopes that group and transport one or more signed meter
values.

| Format | Documentation | Summary |
|--------|---------------|---------|
| chargeIT | [chargeIT/README.md](chargeIT/README.md) | JSON container for a single charging session (old & new variant); carries BSM, EMH or ALFEN signed values. |
| SAFE XML | [SAFE_XML/README.md](SAFE_XML/README.md) | SAFE e.V. XML envelope carrying ALFEN/OCMF/EDL40 signed data, plus Chargy's `<chargingStation>` metadata extension. |
| PTB OCMF Container | [PTBContainer/README.md](PTBContainer/README.md) | JSON envelope wrapping two signed OCMF records plus public key and location data. |
| Namespace-less XML | [XML/README.md](XML/README.md) | A separate, namespace-less XML container of unknown origin (not the SAFE container). |

## Supported data representations

ChargyCore.TS accepts multiple data representations in order to simplify the validation of individual charge transparency files as well as larger collections of transparency data, for example data sets attached to monthly invoices or exported from backend systems.

Supported representations include:
- **Plain Files** containing a single charge transparency data set.
- **chargeIT Container Format**, a JSON-based container format for a single charging session (2 format variants).
- **Chargy Container Format**, a JSON-based container format for multiple charging sessions.
- **SAFE XML Container Format**, an XML-based container format for a single charging session, optionally enriched with additional Chargy metadata about the charging session.
- **PTB Container Format**, a JSON-based container format for a single charging session.
- [**EDL XML**](XML/README.md) with multiple signed 320-byte readings
- **OCPI** OCMF signed values and the Chargy `ocpi-2.1` Alfen and BSM wrapper
- **Archive formats** such as ***tar, ZIP, tar.gz***, and similar formats that combine or compress multiple charge transparency files.
- **QR-Code images**, such as ***PNG, JPG, JPEG or SVG files***, where the QR-Code represents a charge transparency data set.
- **PDF/A-3** files transporting a charge transparency file as an embedded additional data stream.

This allows applications to pass transparency data to ChargyCore.TS in the form in which it was originally received, without having to manually unpack, decode, or normalize every file beforehand.

## CTR extension proposals

- [Legally Relevant Log Messages](CTR_Legally_Relevant_Log_Messages.md) — draft
  specification for event semantics, pagination, stream manifests, hash chaining,
  signatures, and completeness checks.
- [Time Synchronization Sources](CTR_Time_Synchronization_Sources.md) — draft
  specification for clock snapshots, NTS source metadata, uncertainty, drift,
  quality policies, and significant time-source changes.

## Architecture & Audit

- [Traceability.md](Traceability.md) (English) /
  [Traceability.de.md](Traceability.de.md) (Deutsch) — requirements and threats
  with their implementation, tests and residual risks.
- [SoftwareAudit.md](SoftwareAudit.md) — how to review a software release.
- [AUDIT.md](AUDIT.md) (English) / [AUDIT.de.md](AUDIT.de.md) (Deutsch) — PTB
  (EU MID / WELMEC 7.2 / PTB-A 50.7), EU CRA, and EU NIS2 audit guide, threat
  model, layer separation, traceability matrix, cryptographic inventory, SBOM,
  and cross-OS reproducible-build verification.
- [SoftwareArchitecture.md](SoftwareArchitecture.md) — overall library
  architecture (also available as `SoftwareArchitecture.svg` / `.pdf`).
- Data flow overview: `DataFlow.svg` / `DataFlow.png` / `DataFlow.pdf`.
