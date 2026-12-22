# Reviewing a ChargyCore.TS software release

This dossier covers one software build. A [verification evidence package](VerificationEvidencePackage.md)
covers the input and decision of an individual verification. Their signatures serve different purposes.
A software signature attests to the included bytes. It does not certify the meter, authorize a
charging transaction or establish regulatory compliance.

## Verify before extraction

Use an independently reviewed copy of `scripts/verify-software-audit.mjs`, Node.js and the release
signer's independently authenticated Ed25519 public key. Obtain the expected full Git commit
and package version from the approved release record. Keep the signature alongside the ZIP.

```sh
node verify-software-audit.mjs "$ZIP" trusted-release.pem "$COMMIT" "$VERSION"
```

The verifier reads `$ZIP.sig.json`, recomputes both hashes over every byte of the ZIP and checks
the signature, public key fingerprint and expected release identity before reading the embedded
manifest. It needs no npm installation, network access or archive extraction. A nonzero exit
means stop. The adjacent `.public.pem` is useful for comparison. Trusting it solely because it
arrived alongside the ZIP would allow substitution of the entire delivery.

A preview requires an explicit final argument `preview`. It uses a fresh in-memory key, even
on a clean checkout. Use its exported public key only to test integrity. It cannot establish
publisher identity or pass release verification.

## Inspect the evidence

1. After authentication, inspect `manifest.json`. Check the mode, revision, version, working tree
   flag and the installed and locked WWCP-POI versions (`provider` and `locked`). Each other entry
   has a byte count and SHA-256 and SHA-512 digests. The ZIP contains the source tree under
   `source/`, including the lockfile, fixtures, CI configuration, audit guides and schemas.
2. Follow a requirement from [Traceability](Traceability.md) to its positive and negative tests,
   then locate each passing title in `evidence/audit-evidence.json`. Review the residual risks.
   The three reports `audit-tests.json`, `audit-bundle.json` and `audit-browser.json` retain
   passing and skipped cases. Inspect `coverage-summary.json` by module. An assigned module
   or test suite does not imply exhaustive behavior or branch coverage.
3. Review `evidence/module-graph.json` against [software-boundaries.json](software-boundaries.json).
   Inspect the emitted runtime imports, library dependencies and requirement IDs. Use
   `npm run audit:impact -- src/SignatureCrypto.ts` for direct and transitive impact.
4. Compare the included npm tarball with `evidence/build-manifest.json` and the tarball
   checksums. The four checksum lists use paths relative to a build checkout, with the
   tarball under `artifacts/`. The CycloneDX and SPDX SBOMs describe the lockfile. A preview
   with a locally substituted WWCP-POI provider can differ from that inventory.
5. Inspect [the report comparison vectors](VerificationReport.md#portable-test-vectors)
   in `evidence/report-parity.json` alongside the Chromium test outcomes.
   The test keys used for mutual verification in Node and Chromium are public
   fixture material. Only the external software audit signature attests to
   the dossier. CI also compares the exported vectors across Linux and Windows.
6. For independent reproduction, use a clean checkout of the recorded revision, the same
   Node/npm environment, `npm ci`, `npx playwright install chromium`, then `npm run audit:package`.
   Compare published file and tarball hashes and individual test outcomes. Offline rebuilds
   need a prepopulated dependency and browser cache. The ZIP omits Git history, node_modules
   and browser binaries. Cross-OS comparison remains a separate CI check.

## Enforced module boundaries

`npm run audit:check` checks the matrix and the directed layer policy. Every implementation
module needs one owner and a requirement. Declaration-only files are listed separately.
Each Node suite must contribute a case. `npm run audit:verify` also runs coverage and checks
that each linked title passes exactly once in its file. Regenerate the bilingual tables with
`npm run audit:generate` and review their diff after editing the matrix or layer policy.

The checker parses transpiled TypeScript, including re-exports, side-effect imports and
literal dynamic imports. It resolves both Node and browser adapter targets. It rejects
unreviewed packages, forbidden directions, cycles, computed imports and direct network APIs
outside `Network.ts`. Resource limits and COSE primitives are independent of the importer.
Type-only dependencies disappear before analysis. This static check cannot isolate a process,
inspect third-party behavior or detect every indirect use of a global capability. Review
injected resolvers, dependencies and adapter implementations separately.

## Property tests

Use `npm ci` in the matching source checkout and run `npm run test:properties`.
Each [profile entry](invariants.json) defines a predicate over the inputs generated
by the matching test in `tests/Invariants.tests.ts`. Fixed examples run separately
before generation. The [matrix](Traceability.md) lists the implementation and
threats for each ID. Passing these finite tests gives evidence within the tested
domains. It cannot establish a universal proof.

| IDs | Domain and independent check |
|---|---|
| 001, 003, 004 | Generated P-256 receipts signed with deterministic test scalars. Change the quantity, reorder independent sessions, reuse explicit IDs, derive hex or base64 IDs or withhold the issuer. Compare against individual imports. |
| 002, 005, 008 | A signed PTB fixture with embedded POI evidence. Separate imported claims from local test bindings, vary revocation times and change operator coverage at start and end. The stand-in bindings exercise the trust decision after proof verification. |
| 006 | Integer counters up to 10⁷⁰, signed deltas, nine unit spellings and scales from −18 to +18. An integer coefficient and decimal exponent give the reference in joules. |
| 007 | Two absolute uncertainties in joules, coverage factor 2 and five correlation coefficients. The stored integer `rho` encodes twice the correlation. Compare exact squared margins before rounding and reverse term order. |
| 009, 011 | Round-trip reports through JSON, Metrological CBOR and COSE, change the input bytes on replay, flip a signature bit and truncate the envelope. |
| 010, 012 | Nested JSON with equivalent escaped names and minimal DER integer pairs with extra padding, trailing bytes or truncation. |

Nightly runs use the workflow run number as seed and 1,024 generated cases per ID.
To run a larger sample locally in a POSIX shell, use
`CHARGY_PROPERTY_SEED=51212 CHARGY_PROPERTY_RUNS=1024 npm run test:properties`.
For a generated failure, keep the exact source revision and lockfile. Download
`artifacts/counterexamples/<ID>.json` from CI or use the local copy. Replay with
the recorded ID, seed and shrink path. For example, in PowerShell run

```powershell
$failure = Get-Content -Raw artifacts/counterexamples/CHARGY-INV-006.json | ConvertFrom-Json
$env:CHARGY_INVARIANT = $failure.id
$env:CHARGY_PROPERTY_SEED = [string]$failure.seed
$env:CHARGY_PROPERTY_PATH = $failure.path
try { npm run test:properties }
finally { Remove-Item Env:CHARGY_INVARIANT, Env:CHARGY_PROPERTY_SEED, Env:CHARGY_PROPERTY_PATH }
```

Review the minimized `example` and add it to that ID's `examples` array before
fixing the defect. Confirm the failure on the old code and the fix on the new
code. The explicit input survives generator changes that invalidate a shrink path.
Run `npm run audit:generate` and `npm run audit:verify` without overrides.
The audit gate checks the default seed, locked generator version, exact generated
and fixed counts and zero skipped inputs. A targeted replay cannot satisfy the gate.

## Build and sign

`npm run audit:package` produces a signed preview under `artifacts/software-audit/`. It
captures tracked working files, including the repository's public test key fixtures.
A preview may add non-ignored files from explicit package and schema declarations,
module rules, matrix implementations, named suites and fixture paths, and selected
audit helpers. Missing or disallowed references, links and new PEM private keys stop
assembly. Keep all operational credentials outside the checkout. The builder checks
static npm files against the source SHA-256 digests and requires source for every
executed suite. Check `evidence/audit-evidence.json` for `selection.suites[].unmapped`
and distinguish unique linked tests from the number of requirement links.
Review a dirty preview against its
included source snapshot. HEAD alone cannot reproduce uncommitted changes.

Inspect `evidence/build-manifest.json` under `verificationComponents` for the
source SHA-256 values, lockfile digest and selected package URLs. Compare
them to the [v7 report](VerificationReport.md#audit-profile-v7) and verify
the source bytes against the signed inventory. SBOM validation checks each
listed package URL and SHA-512 against CycloneDX. Local previews include
the component generator and the explicit test classification exceptions.

The builder runs type checking, lint, two builds and npm pack comparisons, the matrix
and Node coverage checks, bundle and packed Chromium tests, and both SBOM validations.
It rejects changes to the captured inputs during the run. The ZIP uses sorted paths,
fixed timestamps and stored entries, and the builder compares two encodings with
different insertion orders. Identical inputs produce identical ZIP bytes. Platform,
tool versions, test results and local modifications may affect those inputs.

Release signing in CI is opt-in. To enable it, protect the version tags and the GitHub
environment `software-audit-release`, and review the tag, workflow and signer code before
allowing the environment to expose its secret. Configure `CHARGY_AUDIT_SIGNING_KEY` as an
Ed25519 PKCS#8 PEM environment secret and `CHARGY_AUDIT_SIGNER_SHA256` as the lowercase
SHA-256 hex digest of the DER SPKI environment variable. Distribute the trusted public key
independently. The release key is separate from Git commit signing keys. Tests and previews
never need it: they sign with keys generated for the run, which prove no origin.

A push of `v<package version>` starts the software audit workflow. A clean tagged build
using `npm ci` produces an unsigned candidate. A separate job without npm dependencies
takes over the candidate in the environment `software-audit-release`:

- Without `CHARGY_AUDIT_SIGNER_SHA256` signing is not configured. The job checks the
  revision and the transferred digest, reports a notice and uploads the candidate as the
  workflow artifact `unsigned-software-audit-<tag>`. It carries no signature and proves
  no origin.
- With `CHARGY_AUDIT_SIGNER_SHA256` the job checks the transferred digest and identity,
  signs, verifies and uploads the complete `signed-software-audit-<tag>` workflow artifact.
  A missing or mismatched key fails the job; it never falls back to an unsigned upload.

Manual dispatch generates only a preview. Retain the uploaded artifact with the release
before CI artifact expiry.

For an offline signing host, run `npm run audit:candidate` on the clean tagged builder.
Transfer the candidate under `artifacts/audit-candidate/` and approve its SHA-256 by a
separate channel. On the signer set `CHARGY_AUDIT_KEY_FILE` to an external private key
path and set the expected SPKI digest as above. Run the following from the reviewed checkout.

```sh
node scripts/sign-software-audit.mjs "$COMMIT" "$VERSION" "$ZIP_SHA256"
```

The detached v1 signature covers the UTF-8 bytes of compact JSON in the exact field order
`context, mode, revision, version, algorithm, signerSpkiSha256, bytes, sha256, sha512`.
The context is `ChargyCore.TS/software-audit/v1`. The file adds the base64 Ed25519
`signature` as the last field, uses two-space indentation and ends with LF. The first
ZIP member is an uncompressed `manifest.json`. Use the verifier's default release mode
for the final delivery.
