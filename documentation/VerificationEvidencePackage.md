# Verification Evidence Package v1

The EVQI `evidence` profile captures one offline Chargy Core run in a ZIP file
with the suggested extension `.vep`. It includes the original inputs, verification
policy, [report](VerificationReport.md) and [decision log](#decision-log-v1-and-v2).
An auditor can inspect the contents with a ZIP reader, authenticate the package
and replay it using a separately installed verifier. Reports v1 through v3 keep
their existing wire formats. Report [v4](VerificationReport.md#energy-balances-in-v4)
adds an optional energy balance policy and uncertainty budgets.
A package that names the checking application uses
[manifest v2](#application-identity-in-manifest-v2).

## Try a historical key check

From the repository root with dependencies including WWCP/POI installed, run

```sh
npm run build
node scripts/create-evidence-example.mjs
```

The example writes `artifacts/evidence-example/historical-session.vep`,
`verification.json` and `decisions.json`. It checks a historical meter key with
a required publication. Both ES384 signing keys are **public test fixtures**
that anyone can use. The script fails if either signature fails, the meter key
is unverified or replay differs.

## Create and review

```ts
import {
    createVerificationEvidencePackage, decodeVerificationEvidencePackage,
    evidencePolicySha256, reproduceEvidencePackage
} from "@open-charging-cloud/chargy-core";

// Producer. Use the same input files and options as createVerificationReport.
const bytes = await createVerificationEvidencePackage(files, {
    verification,
    signing: { manifestKey, reportKey },
    softwareEvidence: { buildManifest, cyclonedxSBOM }
});

// Auditor. Select public COSE keys and local policy independently.
const trust = { trustedManifestSigner, trustedReportSigner };
const opened = decodeVerificationEvidencePackage(bytes, trust);
const comparison = await reproduceEvidencePackage(bytes, { trust, verification: localPolicy });

// Alternatively approve an exact configuration out of band before replay.
const approvedPolicySha256 = evidencePolicySha256(localPolicy);
const replay = await reproduceEvidencePackage(bytes, { trust, approvedPolicySha256 });
```

- **Capture** takes owned copies of the input bytes and runs a new verifier.
  Each file requires data. Preserve ZIPs and PTB containers as supplied.
  The report records basenames, media types, byte counts and SHA-256 digests in
  input order. Even rejected files and repeated basenames retain their own slots.
  Omit `createdAt` for a null date. Signing and software evidence are optional.
- **Decode** verifies the archive, inventory, report encoding, input hashes,
  signatures, projections and regenerated log. It returns the archived policy
  as text for inspection. This step authenticates producer claims only when
  the corresponding signature is verified. It does not evaluate meter data.
- **Replay** verifies the package again, runs trusted local code with the
  original report timestamp, and compares canonical reports and policies
  separately. `reproduced` requires both `reportMatches` and `policyMatches`.
  Even an invalid measurement can reproduce. `differences` lists the first 100
  differing report JSON Pointers, with `truncated` indicating more. A change to
  the full policy alone can yield an empty report diff. `findingsMatch` says
  whether the reports are equal apart from `software`, so it separates a changed
  software version or another implementation from changed findings. A report
  names its implementation in `software.name`: `@open-charging-cloud/chargy-core`
  for ChargyCore.TS, `ChargyCore.NET` for the independent .NET port or
  `ChargyCore.RS` for the independent Rust port, each with its own version (`verificationImplementations`). Any other name is rejected.
- **Authorization** defaults to local verification options, including the usual
  Chargy defaults when omitted. Only an independently obtained SHA-256 pin
  enables restoration of the archived options. **Never copy the pin from
  the package being checked.** The package signer's authority and the meter
  key trust decision are separate. The built-in WWCP/POI adapter is restored
  from data. Custom verifier callbacks cannot be archived. Install the same
  provider version locally for comparable results.

## Wire profile

The [manifest schema](../schemas/verification-evidence-package-v1.schema.json)
describes the JSON projection. The authoritative `manifest.mcbor` is the
deterministic Metrological CBOR encoding of the same object without quantity
tags. The decoder reconstructs it from the report and actual bytes. It checks
the exact encoded bytes and canonical UTF-8 `manifest.json`. Every artifact
has a role, path, byte length and lowercase hexadecimal SHA-384. Inventory
order follows this table, independently of ZIP entry order.

| Path | Contents |
| --- | --- |
| `inputs/0001.bin` onwards | Original bytes, one-based ordinal matching the report input index plus one |
| `policies/verification.json` | Canonical validation rules, EV public keys and meter trust options or null for absent key settings |
| `reports/verification.mcbor` | Authoritative report including quantity tags |
| `reports/verification.json` | Canonical report projection |
| `reports/decisions.json` | Canonical decision log |
| `reports/verification.cose` | Optional signed report |
| `software/build.json` | Optional producer build manifest |
| `software/sbom.cdx.json` | Optional CycloneDX SBOM |
| `software/sbom.spdx.json` | Optional SPDX SBOM |
| `software/application.json` | Application identity, manifest v2 only |

The manifest's `policySha256` hashes the complete policy file. The report's
`policySha256` hashes its smaller report policy projection. The two hashes
serve different purposes. The package includes no implicit network lookups.
Supplied build and SBOM bytes are integrity protected by a signed manifest.
Their contents, dependencies and correspondence to a binary require independent
review. This profile does not bundle an executable, prove the original build
environment, or provide a trusted timestamp or long-term signature renewal.
For independent COSE time attestations, pinned RFC 3161 tokens and renewals,
wrap the unchanged VEP in a [long-term evidence archive](LongTermVerification.md).
The [parallel profile](LongTermVerification.md#parallel-time-evidence-in-v3)
binds selected readings, events and signatures. Quorum decisions reside in
the separate long-term assessment, preserving the original decision log.

`manifest.cose` is tagged COSE_Sign1 with attached `manifest.mcbor`, empty
unprotected headers and protected algorithm, public-key thumbprint and
`application/vnd.openchargingcloud.evqi-evidence-manifest+cbor` content type.
The optional report signature uses the [report profile](VerificationReport.md).
Every present signature needs a matching locally selected key with explicit
algorithm. Supplying a key requires that signature. An absent manifest
signature requires explicit `{ allowUnsigned: true }` and no expected manifest
signer. Use this only for untrusted inspection or testing. Anyone can rewrite
an unsigned package and recompute its hashes.

ZIP entries use sorted ASCII paths, version 1.0, STORE, CRC-32, zero flags,
1980-01-01 00:00 and no extra fields, descriptors, comments or ZIP64.
The complete archive including headers is limited to 50 MiB and 1,000 entries.
The reader compares the canonical ZIP bytes, rejects duplicate paths and
unexpected entries, and never extracts files to disk. Repacking can invalidate
the package. Use the dedicated API for VEPs. Ordinary charging-data import
skips identified evidence packages.

**Privacy:** Original files and policies can reveal identities, locations,
account data and private trust configuration. Export only approved public
verification material. Do not include credentials. The package has no encryption.

## Application identity in manifest v2

Chargy Core does not run on its own. A web, desktop or mobile application
selects the files and rules and displays the result. Pass its self-description
as `application` to record it in `software/application.json`:

```ts
import { applicationArtifact, createVerificationEvidencePackage } from "@open-charging-cloud/chargy-core";

const bytes = await createVerificationEvidencePackage(files, {
    verification, signing: { manifestKey },
    application: {
        application: { name: "ChargyWebApp", version: "1.6.0", commit: fullGitCommit },
        components:  [{ name: "@open-charging-cloud/chargy-gui", version: "0.8.1" }],
        artifacts:   [applicationArtifact("chargyWebApp-bundle.js", bundleBytes)],
        runtime:     { kind: "browser", description: null },
        origin:      "https://chargy.example.org"
    }
});
const opened = decodeVerificationEvidencePackage(bytes, trust);
opened.application;  // normalized claims, or null for manifest v1
```

- **Manifest v2.** The identity selects the manifest context
  `https://open.charging.cloud/contexts/evqi/verificationEvidencePackage/v2`
  and the artifact role `applicationIdentity`. A package without it stays
  byte-identical to manifest v1. Decoders before 0.24.0 reject v2 packages as
  having an unexpected entry. Validate the JSON projection against
  [`verification-evidence-package-v2.schema.json`](../schemas/verification-evidence-package-v2.schema.json)
  and the identity against [`application-identity.schema.json`](../schemas/application-identity-v1.schema.json).
- **Normalization.** Optional `commit`, `description` and `origin` become
  `null`. Components are sorted by name and artifacts by path, and duplicates
  are rejected. Chargy Core adds itself with the version that produced the
  report. A different claimed chargy-core version is rejected, not replaced.
  When decoding, the identity must list the implementation the report names
  in `software`, with that version: a package of ChargyCore.NET lists
  `ChargyCore.NET`, not chargy-core.
  Texts are trimmed, non-empty and free of control characters and unpaired
  surrogates. Artifact paths are relative with forward slashes and without
  `.` or `..` segments. A commit is 40 or 64 lowercase hexadecimal digits.
  `applicationArtifact(path, bytes)` computes length, SHA-256 and SHA-512.
  The caller's input is validated and copied before the first `await`.
- **Decoding.** The decoder requires the exact canonical JSON of the normalized
  identity and the chargy-core version of the report. The manifest binds its
  SHA-384 like every other artifact. Format checks hold even for a consistently
  rewritten unsigned package. A signed manifest additionally authenticates the
  producer of the claims.
- **Meaning.** Every field is a claim of the producing application. A modified
  build can report the hashes of an original. The identity tells a reviewer
  which build to obtain independently for `reproduceEvidencePackage` and helps
  explain a differing replay. It proves neither that the named build ran nor
  that its files are unmodified. Replay does not consult the identity.
- **Build digest.** `applicationBuildDigest(identity.artifacts)` pins all
  delivered files with one value, `SHA-512:…` unless another algorithm
  (`SHA-256`, `SHA-384`) is chosen. It is the hash of the UTF-8 bytes of the
  artifact list sorted by path, written without whitespace and with the keys of
  each object in the order `bytes`, `path`, `sha256`, `sha512`:

  ```text
  [{"bytes":18,"path":"assets/index.js","sha256":"145b…","sha512":"dedd…"},…]
  ```

  The same files give the same digest in any order, and a release that lists
  exactly these files gives it too. An identity without files has none (`null`).
  The digest is derived, not stored, so it changes no format. Like the
  artifacts it is a claim: it names the build, it does not prove that it ran.
  A known answer for other implementations is in
  `tests/ApplicationIdentity.tests.ts`.
- **Privacy.** `origin` and `runtime.description` are free text, and everyone
  who receives the package can read them. A web application may record the full
  user agent of the browser in `runtime.description`. It names the browser, its
  version and the operating system, which helps to explain a differing replay.
  Some mobile browsers and web views add the device model, so an application may
  record a shorter form. Do not add device names, user names or local paths.

To sign a statement about a finished package, for example after replaying it,
use a separate [endorsement](EvidenceEndorsements.md). It leaves the package unchanged.

## Decision log v1 and v2

`createVerificationDecisionLog(report)` derives a deterministic index of the
decisions exposed by a validated report. `serializeVerificationDecisionLog`
returns canonical JSON. `verifyVerificationDecisionLog(json, report)` compares
that exact string to the regenerated log. It assumes a valid report and does
not authenticate it. In a signed VEP the manifest covers the log directly.

Reports v7 emit [decision log v3](../schemas/verification-decision-log-v3.schema.json).
It adds `Billing.Evidence`, `Software.Components` and `Trust.Configuration`.
Set `verification.reportVersion` to `7` at package creation. The manifest
keeps only the software name and version. Component hashes remain inside the
report, whose bytes are bound by the manifest. The decoder compares the v7
configuration digest with the exact archived policy bytes. For replay,
supply a local policy or an independently approved digest. Never take the
approval pin from the package itself.

Reports v1 through v5 emit `VerificationDecisionLog` v1
([schema](../schemas/verification-decision-log-v1.schema.json)). Reports v6 emit
`VerificationDecisionLog` v2
([schema](../schemas/verification-decision-log-v2.schema.json)), which preserves
all v1 rules and adds per-meter `DCC.Certificate` decisions (`implementation:
"DCCVerification.ts"`) pointing to `/binding`, `/schema`, `/signature`,
`/signer`, and `/policy/dccTrustSha256`.

The decision schemas list the stable rule IDs. `reportSha256` binds canonical
report JSON and `policySha256` copies the report policy digest. Each entry gives
the rule ID, rule version, source module, result, reason and JSON Pointers into
that report. Use indices even when session IDs are identical. Resolve source
filenames under `src/` in the matching software release. Rule version 1
describes the mapping of the reported decision to the log. It does not identify
a binary.

The log separates signature validity, key use, trust, proof publications,
per-document associations, completeness, timestamp order, measurement results,
EV findings and both reconciliation directions. Original finding codes and
proof failures are retained. For dimensions without a more specific diagnostic,
the reason is the normalized status. This is a report-derived explanation,
with no trace of intermediate cryptographic operations or hidden verifier state.

For report v4 and later, `Metrology.EnergyBalance` links the per-direction
budget and local rule (referencing `/sessions/<i>/dccVerification/balances/<dir>`
and `/policy/dccTrustSha256` when DCC-authenticated in v5/v6). Its `guardBand`
records the direction, residual, exact variance, coverage factor, displayed
expanded uncertainty and tolerance. Recompute the decision with the variance to
avoid display rounding at a boundary.

For example, the chargeIT fixture with an exclusion rule of `>= 648.4 Wh`
yields `Session.Signature = valid` and `Energy.ImportLimit = implausible`.
The shared decimal comparison records `ENERGY_RULE_MATCHED` with both operands
equal to `2334240 J`. Export counters are independent of this import rule.
Skipped evaluations record the relevant precondition, missing delta or prior
implausible register. The final session status remains a separate decision.

The npm package exports the schemas at `./verification-evidence-package.schema.json`,
`./verification-evidence-package-v2.schema.json`,
`./verification-decision-log.schema.json`, and
`./verification-decision-log-v2.schema.json`. Schema validation checks shape.
Use the decoder and replay API for cross-file integrity and verification.
