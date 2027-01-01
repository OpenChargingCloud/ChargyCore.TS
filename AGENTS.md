# AGENTS.md — Engineering & Audit Guidelines for `ChargyCore.TS`

`@open-charging-cloud/chargy-core` (`ChargyCore.TS`) is the offline metrological and cryptographic verification kernel of the **Chargy** transparency software suite, developed for German *Eichrecht* (MessEG / MessEV, PTB-A 50.7, WELMEC 7.2), EU MID (2014/32/EU), AFIR, EU Cyber Resilience Act (Regulation (EU) 2024/2847), and QI-Digital / PTB Digital Calibration Certificates (DCC v3.4.0 / D-SI v2.3.0).

Because published SHA-512 build digests, JSON Schemas, and traceability artifacts form part of regulatory audit dossiers, every change in this repository must uphold strict architectural, metrological, and reproducibility invariants.

## Start here

- Check `git status -sb`, `git diff` and `git diff --cached` before editing. Preserve existing work, including untracked schemas and fixtures. Record the base commit and distinguish the working tree from a published package.
- Use **Node.js 24.11.0 or later**. The build tool tsup 9 supports Node 24 from 24.11.0 and Node 26 or later. CI tests the exact minimum on Linux, current Node 24 on Windows and Node 26 on Linux. Use a current patched release for routine work.
- For a clean checkout, run `npm ci` and `npx playwright install chromium`. On Linux CI use `npx playwright install --with-deps chromium`. Check for a local provider under test before replacing an existing installation. Use an isolated checkout for comparisons.
- Run `npm run audit:impact -- src/VerificationReport.ts` with the paths you intend to change. Check direct and downstream requirements and manually review unmapped files. Start with a regression case for the observed behavior.
- Keep `README.md` an overview of what Chargy Core is, what it can do and its ecosystem. API details belong in [Usage.md](documentation/Usage.md), build and release steps in [Development.md](documentation/Development.md), format details in [`documentation/`](documentation/README.md) and release notes in `CHANGELOG.md`.
- Use [the audit guide](documentation/AUDIT.md), [traceability matrix](documentation/Traceability.md) and [report profiles](documentation/VerificationReport.md) to locate the relevant tests and wire contracts.

---

## 1. Ecosystem & Strict UI Separation (WELMEC 7.2 / PTB-A 50.7)

The Chargy stack is deliberately split across dedicated repositories to keep the metrologically relevant kernel minimal and auditable:

1. **`ChargyCore.TS` (`@open-charging-cloud/chargy-core` — this repo):**
   - Format adapters (`OCMF`, `EDL40` / `ISA-EDL40`, `PCDF`, `BSM`, `EMH`, `Alfen`, `Mennekes`, `ChargePoint`, `GDFCrypt01`, `SAFE_XML`, `PTBContainer`, `chargeIT`, `OCPI`, `XMLContainer`, PDF/A-3 attachment extraction, QR decoding).
   - Classical, post-quantum (`ML-DSA`, `HashML-DSA`, `SLH-DSA`, RFC 9909 `HashSLH-DSA`), and RFC 10073 hybrid composite signature verification (`@noble/curves`, `@noble/hashes`, `@noble/post-quantum`, `@vanaheimr/cose`, `@vanaheimr/dcc`, strict `src/ASN1.ts`).
   - CTR-EV vehicle receipts, clock alignment, dual-CTR custody merge, GUM energy-balance uncertainty budgets, and offline PTB DCC v3.4.0 XML & binary `mCBOR-DCC` (`COSE_Sign` Tag `98` / Tag `55799`) verification.
   - Deterministic `VerificationReport` (`v1`–`v7`), `VerificationDecisionLog` (`v1`–`v3`), `.vep` (`VerificationEvidencePackage`), endorsements, RFC 3161 / COSE time-round quorums, and `.vepl` (`LongTermVerification`).
   - Pure, DOM-free, language-neutral detail models (`IMeasurementDetailModel`, `IEVSessionDetailSummary`, `IDCCSessionDetailSummary`).
2. **`ChargyGUI.TS` (`@open-charging-cloud/chargy-gui`):**
   - **All** HTML/DOM rendering, CSS, visual components, badges, card/section/button/column titles, interactive workflows, and human-oriented prose formatting.
3. **Platform Applications (`ChargyWebApp`, `ChargyDesktopApp`, `ChargyMobileApp`):**
   - Browser, Electron, and Mobile host shells around `ChargyGUI.TS` and `ChargyCore.TS`.
4. **`ChargyCore.NET`, `ChargyCore.RS` & `ChargyConformanceTests`:**
   - Independent .NET and Rust implementations and cross-runtime conformance vectors (used e.g. by the replay/endorsement verification service). Keep wire formats, schemas, and report semantics synchronized across `.TS`, `.NET` and `.RS`.

### UI Boundary Rules for `ChargyCore.TS`
- **Zero HTML / DOM / CSS in Core:** Never emit HTML strings, CSS classes, colors, icons, layout hints, or pre-formatted UI sentences from `src/**/*.ts`. (`DOMParser` in XML readers and `canvas` in the browser QR adapter are input adapters only.)
- **`i18n.json` Scope:** Only add **machine-switchable Core verification diagnostic / finding codes** (e.g. `Verification_*`, `DocumentSignature_*`, `LogMessageSignature_*`, `DCC_*`) with both `"de"` and `"en"` translations and zero HTML markup. Never put GUI widget labels, card headers, button captions, or view layout strings into `ChargyCore.TS/i18n.json` — those belong in `ChargyGUI.TS`.

---

## 2. Enforced Module Layering (`documentation/software-boundaries.json`)

`scripts/software-boundaries.mjs` (run by `npm run audit:check` and `npm run audit:verify`) parses the transpiled runtime import graph of every file under `src/` and enforces an acyclic 15-layer architecture:

Read each layer's `allows` as the list of layers it may import at runtime. The graph branches. For example, `preservation` can use primitives without importing the report generator. Review the emitted edges in `artifacts/module-graph.json` after `npm run audit:verify`. Files in `definitions` must emit no executable code.

When adding or modifying any file in `src/`:
1. Register new `src/*.ts` files in the appropriate layer of `documentation/software-boundaries.json`.
2. Import only from layers listed in that layer's `"allows"` array and external packages listed in its `"packages"` whitelist.
3. Never reference `fetch`, `WebSocket`, `XMLHttpRequest`, `EventSource`, or `sendBeacon` outside `src/Network.ts`.
4. Never use `require`, `eval`, or `Function` (`createRequire` is permitted solely in `src/qrcode/node.ts`).

---

## 3. Security, Trust & Metrological Invariants

1. **Offline & Zero-TOFU by Default:**
   - Core performs **no outbound network calls** by default (`resolveURLs = false`).
   - Mathematical signature validity (`signature: "valid"`) and key authorization (`keyTrust`, `IDCCTrustPolicy`, `IEvidencePackageTrust`, `IEndorsementTrust`) are strictly separate dimensions. Never trust a public key or calibration certificate merely because it is embedded in an input record.
   - **Never trust pre-populated results in input JSON:** Always discard imported `verificationResult`, `evVerificationResult`, `dimensions`, `keyEvidence`, or unsigned loss/uncertainty claims and publish only freshly computed verification results.
   - Preserve original signed bytes and source provenance. Scope key ID generation, issuers, detached keys and inclusion proofs to the originating document or container. Test a single import, both merge orders, colliding IDs and a missing key next to a valid donor. Use `tests/ImportIsolation.tests.ts` as a starting point.
   - Keep DCC identity binding, schema validity, signature integrity, signer authorization and the basis of displayed values separate. A declared reference alone cannot supply trusted uncertainty. Exercise missing laboratory trust, mismatched meters and authenticated calibration in `tests/DCCVerification.tests.ts`.
2. **Exact Metrology — Zero IEEE-754 Floating-Point Math:**
   - Use `decimal.js` (`Decimal` with high-precision clones where intermediate divisions occur) and `@vanaheimr/metrological-cbor` (`MetrologicalValue`, CBOR Tag `44252`) for all energy, power, voltage, current, time, resistance, and uncertainty calculations.
   - Evaluate GUM guard-band inequalities (`(T - |Δ|)² ⋛ k²·V`) in exact rational arithmetic (`Fraction` over `BigInt` in `src/MeasurementUncertainty.ts`) **before** taking square roots or rounding for display.
   - Compare and subtract energies in **Joules (`J`)**. Finite `kWh` decimal representations must stay exact; repeating decimals (whenever `ΔJ mod 9 ≠ 0`, e.g. `1 J = 1/3,600,000 kWh`) round to 34 significant digits (`Decimal.ROUND_HALF_EVEN`).
3. **Immutable Versioned Schemas (`schemas/*.schema.json`):**
   - Published schemas (`verification-report-v1`..`v7`, `verification-evidence-package-v1`..`v2`, `long-term-verification-v1`..`v4`, `verification-decision-log-v1`..`v3`, `application-identity-v1`, `evidence-endorsement-v1`, `audit-matrix-v1`) are **frozen contracts**. The only change made to published versions so far is a further name in `software.name` for an independent implementation (`verificationImplementations`: `ChargyCore.NET`, `ChargyCore.RS`), each time after an explicit decision of the user.
   - Never alter or weaken a published schema version. Add new report/archive fields via a new versioned `@context` and schema file, and ensure earlier versions remain byte-identical when new options (such as `energyBalance` or `dccTrust`) are not supplied.
   - Test fresh report selection separately from replay. Replay must preserve the archived context, policy, input bytes and timestamp presence. Check the runtime parser and the JSON Schema against valid and inconsistent examples. Round-trip canonical JSON, Metrological CBOR and COSE. Update decision-log pointers, VEP replay and the packed consumer when affected.
4. **Adversarial Input Hardening & Timezone Discipline:**
   - Enforce bounded archive extraction and payload limits (`src/ResourceLimits.ts`), reject XML DTDs / external entities (`XXE`), reject duplicate JSON keys after Unicode escape decoding (`parseJSONWithoutDuplicateKeys`), and reject non-minimal or trailing ASN.1 DER bytes (`src/ASN1.ts`).
   - Vitest runs with `TZ=UTC` (`vitest.config.ts`). Always parse and compare explicit timezone offsets from the signed record; never rely on the host system's local timezone.

---

## 4. TypeScript, ESLint & Dual-Runtime Packaging Rules

- **Strict Compiler Settings (`tsconfig.json`, `tsconfig.build.json`):**
  - `strict: true`, `isolatedDeclarations: true`, `exactOptionalPropertyTypes: true`, `noUncheckedIndexedAccess: true`, `noPropertyAccessFromIndexSignature: true`, `verbatimModuleSyntax: true`, `skipLibCheck: false`.
  - Under `isolatedDeclarations: true`, every exported function, constant, and class method must carry explicit parameter and return type annotations.
  - Under `exactOptionalPropertyTypes: true`, omit optional properties via conditional spread (`...(value !== undefined ? { prop: value } : {})`) rather than assigning `undefined`, unless the property type explicitly includes `| undefined`.
- **Zero-Warning Strict ESLint (`eslint.config.js`, `npm run lint`):**
  - `tseslint.configs.strictTypeChecked` with `--max-warnings=0`.
  - **Prohibited:** `any`, non-null assertions (`!`), `eslint-disable` comments, floating promises, implicit boolean coercions (`strict-boolean-expressions`), `Array.prototype.sort()` without an explicit comparator, and value imports used only as types (`consistent-type-imports`).
- **Ambient-Free Packed Consumer & Browser Compatibility:**
  - `npm run test:browser` (`scripts/test-packed-consumer.mjs`) packs the real `.tgz` tarball, installs it into an isolated consumer directory, compiles `tests/browser/consumer.mts` with `moduleResolution: "NodeNext"`, **`types: []` (no `@types/node`)**, and `skipLibCheck: false`, executes it in Node, and runs `tests/browser/browser-entry.test.js` in headless Playwright Chromium.
  - Never expose `Buffer` or `node:*` types in public signatures exported from `src/index.ts` (use `Uint8Array` / `ArrayBuffer`), and never import `node:*` modules in `tests/browser/consumer.mts`.
  - Keep Node vs. Browser runtime adapters isolated behind `#pdfjs-runtime` and `#qrcode-runtime` (checked by `npm run test:bundle`).

---

## 5. Audit Matrix, Executable Invariants & Coverage Thresholds

Every code or test change must keep the live traceability system consistent:

1. **Requirement & Threat Mapping (`documentation/audit-matrix.json`):**
   - Validated against `schemas/audit-matrix-v1.schema.json` and cross-checked against real Vitest execution results by `scripts/audit-matrix.mjs`.
   - Every `src/**/*.ts` implementation file (except `definitions`) and every `tests/**/*.test(s).ts` Node suite must be mapped to at least one `CHARGY-*` requirement.
   - Test `cases` in `documentation/audit-matrix.json` must match the **exact** Vitest `test`/`it` title string (not a `describe` block name, and never a skipped or duplicate title).
   - `fixtures` paths in `documentation/audit-matrix.json` must match `^tests/fixtures/([A-Za-z0-9_-]+/)*[a-zA-Z0-9_-]+\.[a-zA-Z0-9]+$` (**single file extension dot** — e.g. `station-meter-dcc.xml`, never `station-meter.dcc.xml`).
2. **Executable Property Invariants (`CHARGY-INV-*`):**
   - Registered in `documentation/invariants.json` (`seed`, `predicate`, `runs`, fixed regression `examples`), implemented in `tests/Invariants.tests.ts` via `invariant(...)` (`tests/propertyHarness.ts`) using independent integer/`BigInt` oracles where possible, and mapped 1:1 in `documentation/audit-matrix.json`.
   - Run a single invariant during development with `CHARGY_INVARIANT=CHARGY-INV-013 npm run test:properties`.
3. **Regenerating Traceability Docs:**
   - Whenever `documentation/audit-matrix.json`, `documentation/invariants.json`, or `documentation/software-boundaries.json` changes, run:
     ```bash
     npm run audit:generate
     ```
     to regenerate `documentation/Traceability.md` and `documentation/Traceability.de.md`.
4. **Branch-Coverage Gates (`vitest.config.ts`):**
   - `npm run audit:verify` enforces the per-file branch thresholds in `vitest.config.ts`. Add branch-covering unit tests alongside new verification branches. Inspect `coverage/coverage-summary.json` for the changed modules, including those without a threshold.
   - Count requirement links separately from distinct passing tests. Check `artifacts/audit-evidence.json` for the exact file and title. A replay or a reduced property run cannot replace the default profile in release evidence.

---

## 6. Line Endings, Reproducible Builds & Dependency Constraints

- **LF (`\n`) Line Endings Only:**
  - Every tracked file on disk **must** use Unix `LF` (`\n`) line endings — never `CRLF` (`\r\n`).
  - `tsup` embeds original source text into `dist/{node,browser}/index.js.map` (`sourcesContent`). A working-tree file with `CRLF` produces different source maps than a clean Git tag checkout; `npm run verify:reproducible` explicitly inspects `git ls-files --eol` and refuses dirty line endings.
- **Synchronized Published File Manifests:**
  - Whenever adding a new published schema or documentation file, register it in **both**:
    1. `package.json` (`"files"` and, for JSON Schemas, `"exports"`), and
    2. `scripts/verify-reproducible-build.mjs` (`staticFiles`).
- **Intentional Dependency Pins:**
  - Keep `@noble/curves` and `@noble/hashes` at the exact versions required by `@noble/post-quantum` (`2.5.2` and `2.5.1` for `0.8.2`). Verify a single installed copy with `npm ls @noble/curves @noble/hashes @noble/post-quantum --all`.
  - Keep the development compiler on TypeScript 6.0.x while `typescript-eslint` requires `<6.1`. Recheck its peer range and the TypeScript compiler API used in `scripts/software-boundaries.mjs` before a major upgrade.
  - For dependency updates, compare `npm outdated`, `npm audit` and `npm audit --omit=dev` before and after. Review lockfile changes, optional platform binaries and overrides. Verify the clean installation with `npm ci --engine-strict` on the minimum Node version.
  - When changing the Node minimum, synchronize `package.json`, the lockfile, CI, nightly and software-audit workflows, README, [Development.md](documentation/Development.md), architecture notes and both audit guides. Keep historical release entries intact.

---

## 7. Verification Commands & Workflow

Run targeted checks while iterating, and run the full verification pipeline before completing a feature or preparing a release:

```bash
# Fast iteration checks
npm run typecheck                 # tsc --noEmit (strict + isolatedDeclarations)
npm run lint                      # eslint . --max-warnings=0
npm run test:node                 # Vitest Node suite (TZ=UTC)
npm run test:properties           # Seeded fast-check property invariants (CHARGY-INV-*)

# Regenerate bilingual traceability tables after matrix / boundary / invariant edits
npm run audit:generate

# Full release-grade verification gate (CI parity)
npm run typecheck
npm run lint
npm run audit:verify              # Matrix + boundaries + v8 branch coverage + test-outcome links
npm run build
npm run test:bundle               # Node vs. Browser bundle isolation checks
npm run test:browser              # Packed .tgz + ambient-free NodeNext tsc + Playwright Chromium
npm run sbom && npm run sbom:validate
npm run verify:reproducible       # Two clean builds + byte-for-byte tarball & SHA-256/512 manifests
```

### Git & Release Etiquette
- Do **not** commit, tag, or push unless explicitly instructed by the user.
- Before a requested push, verify the OpenPGP signature against the intended signing fingerprint with `git verify-commit --raw HEAD`. Stop on missing signatures or a mismatched key. Exclude local signing helpers, credentials and build output from the commit.
- When asked to push, synchronize all three configured remotes (`origin` on GitHub, `git1`, and `git2`).
- Treat commit signing, software audit signing and report signing as separate trust decisions. Follow [SoftwareAudit.md](documentation/SoftwareAudit.md) for candidates and previews. Check the source inventory for new files and compare the tarball members with `artifacts/build-manifest.json` before claiming completeness. Retain the signature and the independently provisioned signer fingerprint for a signed release.
- For a security fix, follow the order in [SECURITY.md](SECURITY.md#how-a-fix-is-released): no public commit, branch, changelog entry or fixture that reveals the problem before the fixed versions are published. Ask the user before creating or publishing an advisory.
- Maintain [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) structure in `CHANGELOG.md` (listing breaking changes first while `< 1.0.0`) and update the release status section in `README.md` when preparing a new npm release.
