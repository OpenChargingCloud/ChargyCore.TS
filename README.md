# ChargyCore for TypeScript

[![CI](https://github.com/OpenChargingCloud/ChargyCore.TS/actions/workflows/ci.yml/badge.svg)](https://github.com/OpenChargingCloud/ChargyCore.TS/actions/workflows/ci.yml)
[![Nightly](https://github.com/OpenChargingCloud/ChargyCore.TS/actions/workflows/nightly.yml/badge.svg)](https://github.com/OpenChargingCloud/ChargyCore.TS/actions/workflows/nightly.yml)
[![Audit: PTB / EU MID / EU CRA / EU NIS2](https://img.shields.io/badge/Audit-PTB%20%2F%20EU%20MID%20%2F%20EU%20CRA%20%2F%20EU%20NIS2-informational.svg)](documentation/AUDIT.md)

**Was my electric vehicle charged with the energy I am paying for?**
Charging stations sign their meter readings so that drivers can check this
themselves. Chargy Core reads these signed records, whatever vendor they come
from, and verifies them: offline, in the browser and in Node.js.

It is the shared verification library of the Chargy transparency software
family, written as a modern ESM TypeScript package. It is made for the *German
Calibration Law ("Eichrecht")*, the
[Alternative Fuels Infrastructure Regulation (AFIR)](https://transport.ec.europa.eu/transport-themes/clean-transport/alternative-fuels-sustainable-mobility-europe/alternative-fuels-infrastructure_en),
the European rules for [measuring instruments (MID)](https://single-market-economy.ec.europa.eu/single-market/goods/european-standards/harmonised-standards/measuring-instruments-mid_en)
and the [European Digital Quality Infrastructure](https://www.qi-digital.de/en/).


## What it can do

- **Read the formats in the field.** The signed meter data of many vendors,
  from plain files to ZIP archives, QR codes and PDF invoices
  ([list below](#supported-formats)).
- **Verify signatures.** Classical curves including those of older meters,
  post-quantum ML-DSA and hybrid signatures, all based on the
  [Noble](https://paulmillr.com/noble/) libraries.
- **Show what exactly was checked.** Signature, key, completeness, time order
  and energy plausibility are
  [separate results](documentation/Usage.md#session-verification-dimensions).
  A valid signature alone does not mean that the key belongs to the meter.
  Applications decide which keys they trust, or check
  [proofs from a public register](documentation/Usage.md#meter-key-evidence).
- **Group readings into charging sessions** with location, EVSE and tariff, so
  that a driver can compare them with an invoice.
- **Compare station and vehicle.** Receipts of the vehicle, digital calibration
  certificates (PTB DCC) and measurement uncertainties can be included.
- **Write reports an auditor can reproduce.** Deterministic
  [verification reports](documentation/VerificationReport.md),
  [evidence packages](documentation/VerificationEvidencePackage.md) with the
  original files, [endorsements](documentation/EvidenceEndorsements.md) and
  [long-term archives](documentation/LongTermVerification.md).

Chargy Core makes no network calls by default and produces no HTML. It returns
data, and applications decide how to show it.


## Supported formats

| Signed meter data | |
|---|---|
| [OCMF](documentation/OCMF/README.md) | v0.1 to v1.4, with tariff texts, post-quantum and hybrid signatures |
| [EDL40 / ISA-EDL40](documentation/EDL40/README.md) | SML-based readings |
| [Alfen](documentation/Alfen/README.md), [BAUER](documentation/BSM/README.md), [ChargePoint](documentation/chargePoint/README.md), [EMH](documentation/EMH/README.md), [Mennekes](documentation/Mennekes/README.md) | Formats of these vendors |
| [PCDF](documentation/PCDF/README.md) | Porsche Charging Data Format |
| GDFCrypt01 | GraphDefined signature format |

| Containers and files | |
|---|---|
| [Chargy / CTR](documentation/CTR_Format.md) | Several sessions with their metadata, tariffs and costs |
| [chargeIT](documentation/chargeIT/README.md), [SAFE XML](documentation/SAFE_XML/README.md), [PTB container](documentation/PTBContainer/README.md), [EDL XML](documentation/XML/README.md), OCPI | One session or several readings |
| ZIP, tar, tar.gz and similar | Many files at once, for example for a monthly invoice |
| PNG, JPEG, SVG | QR codes with transparency data |
| PDF/A-3 | Invoices with an embedded transparency file |
| PTB DCC | [Digital calibration certificates](documentation/VerificationReport.md#digital-calibration-certificates-in-v5-and-v6) as XML or binary mCBOR |

The [documentation overview](documentation/README.md) describes each format with
its signed data and the way it is verified.


## Getting started

```bash
npm install @open-charging-cloud/chargy-core
```

```ts
import { Chargy, IsAChargeTransparencyRecord } from "@open-charging-cloud/chargy-core";

const chargy = new Chargy({}, ["en"]);
const result = await chargy.DetectAndConvertContentFormat([{ name: "session.chargy", data }]); // data: Uint8Array

if (IsAChargeTransparencyRecord(result))
    for (const session of result.chargingSessions ?? [])
        console.log(session["@id"], session.verificationResult?.status, session.verificationResult?.dimensions);
```

The package contains its TypeScript declarations and separate builds for
browsers and Node.js (24.11.0 or later). The [usage guide](documentation/Usage.md)
explains the results, trusted keys, reports and signing.


## The Chargy ecosystem

```text
  ChargyWebApp      ChargyDesktopApp      ChargyMobileApp        applications
        └──────────────────┼──────────────────┘
                     ChargyGUI.TS                                presentation
                           │
                     ChargyCore.TS                               verification
                           │
     COSE.TS · DCC.TS · MetrologicalCBOR.TS · WWCP_POI.TS        building blocks
```

Verification and presentation are separate packages on purpose: the part that
matters for legal metrology stays small and can be reviewed on its own.

| Project | Role |
|---|---|
| **Applications** | |
| [Chargy Web App](https://github.com/OpenChargingCloud/ChargyWebApp) | For the browser, live at [chargy.charging.cloud](https://chargy.charging.cloud) |
| [Chargy Desktop App](https://github.com/OpenChargingCloud/ChargyDesktopApp) | For Windows, macOS and Linux (Electron) |
| [Chargy Mobile App](https://github.com/OpenChargingCloud/ChargyMobileApp) | For Android and iOS |
| **Libraries** | |
| [ChargyGUI.TS](https://github.com/OpenChargingCloud/ChargyGUI.TS) | Shared user interface of the three applications |
| **ChargyCore.TS** | This library |
| [ChargyCore.NET](https://github.com/OpenChargingCloud/ChargyCore.NET) | C# port for servers, backends and .NET applications |
| [ChargyCore.RS](https://github.com/OpenChargingCloud/ChargyCore.RS) | Rust port |
| [Conformance Tests](https://github.com/OpenChargingCloud/ChargyConformanceTests) | Shared test data that checks whether all of them reach the same verdict |
| **Building blocks** | |
| [WWCP_POI.TS](https://github.com/OpenChargingCloud/WWCP_POI.TS) | Optional: proofs of which key belongs to which charging station and meter |
| [COSE.TS](https://github.com/Vanaheimr/COSE.TS) | Binary signatures (RFC 9052) |
| [DCC.TS](https://github.com/Vanaheimr/DCC.TS) | Digital calibration certificates of the PTB |
| [MetrologicalCBOR.TS](https://github.com/Vanaheimr/MetrologicalCBOR.TS) | Measured values with unit and uncertainty |


## Documentation

| I want to … | Read |
|---|---|
| use the library | [Usage guide](documentation/Usage.md) |
| understand a data format | [Format documentation](documentation/README.md) |
| understand the architecture | [Software architecture](documentation/SoftwareArchitecture.md) |
| audit the software | [Audit guide](documentation/AUDIT.md) ([Deutsch](documentation/AUDIT.de.md)), [requirements and tests](documentation/Traceability.md) ([Deutsch](documentation/Traceability.de.md)), [reviewing a release](documentation/SoftwareAudit.md) |
| build, test or release it | [Development guide](documentation/Development.md) |
| see what changed | [Changelog](CHANGELOG.md) |
| report a vulnerability | [Security policy](SECURITY.md) |


## Release status

The latest release on [npm](https://www.npmjs.com/package/@open-charging-cloud/chargy-core)
is **0.28.0** of 2027-01-01 ([changes](CHANGELOG.md#0280---2027-01-01)).
While the version is below 1.0.0, a minor version can contain breaking changes.
They come first in the [changelog](CHANGELOG.md). The
[security policy](SECURITY.md#supported-versions) names the supported versions.


## Contributing

True transparency needs software that everyone can inspect and reuse. Chargy is
therefore Open Source, and your contributions are welcome. If you want to add
your protocol or an adapter for it, read [how to contribute](CONTRIBUTING.md)
and send us a pull request. The certification at the Physikalisch-Technische
Bundesanstalt (PTB) is provided by chargeIT mobility.

Chargy Core is licensed under the [GNU Affero General Public License v3.0](LICENSE).


## Funding

This Open Source project is partially funded by the [NGI Zero Commons Fund](https://nlnet.nl/commonsfund/) as part of our [EVQI project](https://nlnet.nl/project/EVQI/). We also appreciate any additional funding and long-term support for the Chargy family, for example via [GitHub Sponsors](https://github.com/sponsors/GraphDefined), as it helps us keep the project sustainable, independent and useful for the entire e-mobility community.

<center>
  <img src="images/NGI0_tag.svg" height="30">
</center>
