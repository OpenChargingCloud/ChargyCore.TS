# Developing Chargy Core

How to build, test and release `@open-charging-cloud/chargy-core`, and why it
has separate builds for browsers and Node.js. The rules for changes are in
[AGENTS.md](../AGENTS.md), and [CONTRIBUTING.md](../CONTRIBUTING.md) explains how to
submit them.

## Build and test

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

## Audit checks

The [verification matrix and threat model](Traceability.md)
([Deutsch](Traceability.de.md)) link each selected requirement
to its implementation, test cases and residual risks. Run `npm run audit:verify`
from a source checkout to check the links against actual test outcomes.

Run `npm run test:properties` to exercise the [executable invariants](invariants.json).
The [replay guide](SoftwareAudit.md#property-tests) explains fixed examples,
seeded generation and how to reproduce a minimized counterexample.

The [software audit guide](SoftwareAudit.md) describes the enforced
module boundaries and offline release signature check. Run `npm run audit:package`
to build a local preview with source, test results, SBOMs and the npm tarball.

## Runtime architecture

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

## Publishing

Choose a new version, as published versions are immutable, and use it for
`<version>` below. Update package.json, package-lock.json and the release notes,
then validate the source and inspect the package before approving a release:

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

After release approval, finalize the release status in the [README](../README.md#release-status)
and the [changelog](../CHANGELOG.md) with the actual version and date, rebuild and check the final archive. Commit the
reviewed release files, then tag and push that exact commit to each configured
remote:

```bash
git tag -s v<version> -m "v<version>"
git push origin master v<version>
git push git1 master v<version>
git push git2 master v<version>
```

Publish the inspected archive only after that separate approval:

```bash
npm login
npm whoami
npm publish ./open-charging-cloud-chargy-core-<version>.tgz --access public
```

Applications can then update to the new version (or consume
`@open-charging-cloud/chargy-gui` for shared HTML presentation and WWCP POI panels),
refresh their lockfile and verify a clean install. The proof verifier loads
the optional `@open-charging-cloud/wwcp-poi` on demand.

A security fix follows [its own order](../SECURITY.md#how-a-fix-is-released).
