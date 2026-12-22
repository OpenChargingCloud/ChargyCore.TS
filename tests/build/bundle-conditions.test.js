import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { describe, expect, test } from "vitest";

const projectRoot = fileURLToPath(new URL("../..", import.meta.url));

function readDistFile(path) {
  return readFileSync(join(projectRoot, path), "utf8");
}

describe("conditional build artifacts", () => {

  test("DCC, COSE and ChargyCore share the CBOR codec and error class across import and require", () => {
    execFileSync(process.execPath, ["--input-type=module", "-e", `
      import assert from "node:assert/strict";
      import { readFileSync } from "node:fs";
      import { createRequire } from "node:module";
      import { cbor, CborError } from "@vanaheimr/metrological-cbor";
      import * as cose from "@vanaheimr/cose";
      import { DigitalCalibrationCertificate } from "@vanaheimr/dcc";
      import { DCCKey } from "@vanaheimr/dcc/crypto";
      const require = createRequire(import.meta.url);
      assert.equal(require("@vanaheimr/dcc").DigitalCalibrationCertificate, DigitalCalibrationCertificate);
      assert.equal(require("@vanaheimr/dcc/crypto").DCCKey, DCCKey);
      const fromDcc = createRequire(require.resolve("@vanaheimr/dcc"));
      assert.equal(fromDcc("@vanaheimr/metrological-cbor").CborError, CborError);
      assert.equal(require("@vanaheimr/cose").CoseSign1, cose.CoseSign1);
      assert.equal(require("@vanaheimr/metrological-cbor").CborError, CborError);
      // DCC may resolve its own COSE copy. Exchange encoded data across that boundary.
      const fixture = name => readFileSync("tests/fixtures/VerificationReport/" + name);
      const signed = fixture("ptb.cose");
      const tampered = Buffer.from(signed);
      tampered[tampered.length - 1] ^= 1;
      for (const api of [cose, require("@vanaheimr/cose"), fromDcc("@vanaheimr/cose")]) {
        assert.equal(api.cbor, cbor);
        const key = api.CoseKey.parse(fixture("signer-public.cose"));
        const envelope = api.CoseSign1.parse(signed);
        assert.equal(envelope.verify(key).verified, true);
        assert.deepEqual(Buffer.from(envelope.toBytes()), signed);
        assert.equal(api.CoseSign1.parse(tampered).verify(key).verified, false);
        // A CBOR break outside an indefinite-length item must preserve its typed cause.
        assert.throws(() => api.CoseSign1.parse(Uint8Array.of(0xff)),
          error => error instanceof api.CoseError && error.cause instanceof CborError);
      }
    `], { cwd: projectRoot });
  });

  test("imports Core without the optional POI provider and reports its absence on demand", () => {
    execFileSync(process.execPath, ["--input-type=module", "-e", `
      import { registerHooks } from "node:module";
      import assert from "node:assert/strict";
      let requested = false;
      registerHooks({ resolve(id, context, next) {
        if (id === "@open-charging-cloud/wwcp-poi") {
          requested = true;
          throw new Error("Optional dependency omitted");
        }
        return next(id, context);
      } });
      const core = await import("./dist/node/index.js");
      const verifier = core.createWWCPPOIEvidenceVerifier({ trustAnchor: "test", trustedIdentityKeyIds: ["test"] });
      assert.equal(requested, false);
      const result = await verifier.verify({ context: core.wwcpStationProofContext, json: "{}" }, { association: "current-snapshot" });
      assert.equal(requested, true);
      assert.deepEqual(result, { status: "unsupported", reason: "provider-unavailable" });
    `], { cwd: projectRoot });
  });

  test("browser build contains only the browser PDF.js import path", () => {
    const browserBundle = readDistFile("dist/browser/index.js");

    expect(browserBundle).toContain("pdfjs-dist");
    expect(browserBundle).toContain("pdfjs-dist/build/pdf.worker.mjs");
    expect(browserBundle).not.toContain("pdfjs-dist/legacy/build/pdf.mjs");
    expect(browserBundle).not.toContain("pdfjs-dist/legacy/build/pdf.worker.mjs");
  });

  test("node build contains only the legacy PDF.js import path", () => {
    const nodeBundle = readDistFile("dist/node/index.js");

    expect(nodeBundle).toContain("pdfjs-dist/legacy/build/pdf.mjs");
    expect(nodeBundle).toContain("pdfjs-dist/legacy/build/pdf.worker.mjs");
    expect(nodeBundle).not.toContain("pdfjs-dist/build/pdf.worker.mjs");
  });

  test("neither bundle uses dynamic code evaluation or bundles legacy elliptic/asn1.js/moment", () => {
    const browserBundle = readDistFile("dist/browser/index.js");
    const nodeBundle    = readDistFile("dist/node/index.js");

    for (const bundle of [ browserBundle, nodeBundle ]) {
      expect(bundle).not.toContain("new Function");
      expect(bundle).not.toContain("from \"elliptic\"");
      expect(bundle).not.toContain("from 'elliptic'");
      expect(bundle).not.toContain("from \"asn1.js\"");
      expect(bundle).not.toContain("from 'asn1.js'");
      expect(bundle).not.toContain("from \"moment\"");
      expect(bundle).not.toContain("from 'moment'");
    }
  });

  test("node build is completely free of HTML/DOM presentation sinks", () => {
    const nodeBundle = readDistFile("dist/node/index.js");

    expect(nodeBundle).not.toContain("innerHTML");
    expect(nodeBundle).not.toContain("document.createElement");
    expect(nodeBundle).not.toContain("requestFullscreen");
  });

  test("browser build does not reference Node-only QR image dependencies", () => {
    const browserBundle = readDistFile("dist/browser/index.js");

    expect(browserBundle).not.toContain("node:module");
    expect(browserBundle).not.toContain("@napi-rs/canvas");
    expect(browserBundle).not.toContain("\"pngjs\"");
    expect(browserBundle).not.toContain("\"jpeg-js\"");
  });

  test("built artifacts contain no CRLF line endings or host-specific Windows paths", () => {
    for (const rel of [
      "dist/node/index.js",
      "dist/node/index.js.map",
      "dist/browser/index.js",
      "dist/browser/index.js.map",
      "dist/index.d.ts"
    ]) {
      const content = readDistFile(rel);
      expect(content.includes("\r\n"), `${rel} must use LF line endings`).toBe(false);
      expect(/[A-Z]:\\\\/.test(content), `${rel} must not contain Windows drive paths`).toBe(false);
      expect(content.includes("src\\\\"), `${rel} must not contain backslash source paths`).toBe(false);
    }
  });

  test("cross-OS build comparator passes identical Linux/Windows/macOS manifests and rejects mismatches", () => {
    const artifactsRoot = join(projectRoot, "artifacts");
    mkdirSync(artifactsRoot, { recursive: true });
    const tmpDir = mkdtempSync(join(artifactsRoot, "cross-os-test-"));
    try {
      const comparator = join(projectRoot, "scripts", "compare-cross-os-builds.mjs");
      const baseManifest = {
        package: "@open-charging-cloud/chargy-core",
        version: "0.19.2",
        nodeVersion: "v24.11.0",
        reproducible: true,
        fileCount: 2,
        files: {
          "dist/node/index.js": { bytes: 100, sha256: "aa".repeat(32), sha512: "bb".repeat(64) },
          "dist/index.d.ts":    { bytes: 50,  sha256: "cc".repeat(32), sha512: "dd".repeat(64) }
        },
        tarball: {
          filename: "pkg.tgz",
          relativePath: "artifacts/pkg.tgz",
          tgz:         { bytes: 80,  sha256: "ee".repeat(32), sha512: "ff".repeat(64), integrity: "sha512-x" },
          unpackedTar: { bytes: 512, sha256: "11".repeat(32), sha512: "22".repeat(64), integrity: "sha512-y" }
        }
      };

      const linuxPath   = join(tmpDir, "linux.json");
      const windowsPath = join(tmpDir, "windows.json");
      const macosPath   = join(tmpDir, "macos.json");
      const badPath     = join(tmpDir, "bad.json");
      const outDir      = join(tmpDir, "report");

      writeFileSync(linuxPath,   JSON.stringify({ ...baseManifest, platform: "linux",  arch: "x64"   }));
      writeFileSync(windowsPath, JSON.stringify({ ...baseManifest, platform: "win32",  arch: "x64"   }));
      writeFileSync(macosPath,   JSON.stringify({ ...baseManifest, platform: "darwin", arch: "arm64" }));
      writeFileSync(badPath,     JSON.stringify({
        ...baseManifest,
        platform: "win32",
        arch: "x64",
        tarball: {
          ...baseManifest.tarball,
          tgz: { ...baseManifest.tarball.tgz, sha512: "00".repeat(64) }
        }
      }));

      const isolatedEnv = { ...process.env, GITHUB_STEP_SUMMARY: "" };
      const okOut = execFileSync(process.execPath, [comparator, linuxPath, windowsPath, macosPath, "--out-dir", outDir], { encoding: "utf8", env: isolatedEnv });
      expect(okOut).toContain("PASSED across 3 platforms");
      const report = JSON.parse(readFileSync(join(outDir, "cross-os-reproducibility-report.json"), "utf8"));
      expect(report.status).toBe("PASSED");
      expect(report.publishedFilesMatch).toBe(true);
      expect(report.unpackedTarMatch).toBe(true);
      expect(report.compressedTgzMatch).toBe(true);

      let failed = false;
      try {
        execFileSync(process.execPath, [comparator, linuxPath, badPath], { stdio: "pipe", env: isolatedEnv });
      } catch {
        failed = true;
      }
      expect(failed).toBe(true);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test("SBOM generator produces valid deterministic CycloneDX 1.6 and SPDX 2.3 documents including optional pngjs", () => {
    const artifactsRoot = join(projectRoot, "artifacts");
    mkdirSync(artifactsRoot, { recursive: true });
    const tmpDir = mkdtempSync(join(artifactsRoot, "sbom-test-"));
    try {
      const sbomScript = join(projectRoot, "scripts", "generate-sbom.mjs");
      const outA = join(tmpDir, "run-a");
      const outB = join(tmpDir, "run-b");
      const env = { ...process.env, SOURCE_DATE_EPOCH: "1764796800" };

      execFileSync(process.execPath, [sbomScript, "--out-dir", outA], { encoding: "utf8", env });
      execFileSync(process.execPath, [sbomScript, "--out-dir", outB], { encoding: "utf8", env });

      const cdxRawA  = readFileSync(join(outA, "sbom.cdx.json"),  "utf8");
      const cdxRawB  = readFileSync(join(outB, "sbom.cdx.json"),  "utf8");
      const spdxRawA = readFileSync(join(outA, "sbom.spdx.json"), "utf8");
      const spdxRawB = readFileSync(join(outB, "sbom.spdx.json"), "utf8");

      // Deterministic under SOURCE_DATE_EPOCH
      expect(cdxRawA).toBe(cdxRawB);
      expect(spdxRawA).toBe(spdxRawB);

      const cdx  = JSON.parse(cdxRawA);
      const spdx = JSON.parse(spdxRawA);

      // CycloneDX 1.6 structural & enum validation
      expect(cdx.bomFormat).toBe("CycloneDX");
      expect(cdx.specVersion).toBe("1.6");
      expect(cdx.serialNumber).toMatch(/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
      expect(cdx.metadata.timestamp).toBe("2025-12-03T21:20:00.000Z");

      const validCdxAlgs = new Set(["SHA-256", "SHA-384", "SHA-512"]);
      const cdxRefs = new Set([cdx.metadata.component["bom-ref"]]);
      for (const comp of cdx.components) {
        expect(comp.type).toBe("library");
        expect(typeof comp["bom-ref"]).toBe("string");
        expect(["required", "optional"]).toContain(comp.scope);
        cdxRefs.add(comp["bom-ref"]);
        for (const h of comp.hashes ?? []) {
          expect(validCdxAlgs.has(h.alg), `Invalid CycloneDX hash alg: ${h.alg}`).toBe(true);
          expect(h.content).toMatch(/^[0-9a-f]+$/);
        }
      }
      for (const depEntry of cdx.dependencies) {
        expect(cdxRefs.has(depEntry.ref), `Unknown CycloneDX dep ref: ${depEntry.ref}`).toBe(true);
        for (const target of depEntry.dependsOn ?? []) {
          expect(cdxRefs.has(target), `Unknown CycloneDX dependsOn target: ${target}`).toBe(true);
        }
      }

      // Optional runtime dependency `pngjs` must be present AND linked from root in CycloneDX
      const cdxPngjs = cdx.components.find(c => c.name === "pngjs");
      expect(cdxPngjs, "pngjs must be included in CycloneDX components").toBeDefined();
      expect(cdxPngjs.scope).toBe("optional");
      const cdxRootDeps = cdx.dependencies.find(d => d.ref === cdx.metadata.component["bom-ref"]);
      expect(cdxRootDeps.dependsOn).toContain(cdxPngjs["bom-ref"]);
      const poi = cdx.components.find(c => c.name === "@open-charging-cloud/wwcp-poi");
      expect(poi?.scope).toBe("optional");
      expect(cdxRootDeps.dependsOn).toContain(poi["bom-ref"]);

      // SPDX 2.3 structural & enum validation
      expect(spdx.spdxVersion).toBe("SPDX-2.3");
      expect(spdx.dataLicense).toBe("CC0-1.0");
      expect(spdx.SPDXID).toBe("SPDXRef-DOCUMENT");
      expect(spdx.creationInfo.created).toBe("2025-12-03T21:20:00.000Z");

      const validSpdxAlgs = new Set(["SHA256", "SHA384", "SHA512"]);
      const spdxIds = new Set(["SPDXRef-DOCUMENT"]);
      for (const p of spdx.packages) {
        expect(p.SPDXID).toMatch(/^SPDXRef-[A-Za-z0-9.-]+$/);
        spdxIds.add(p.SPDXID);
        for (const c of p.checksums ?? []) {
          expect(validSpdxAlgs.has(c.algorithm), `Invalid SPDX 2.3 checksum algorithm: ${c.algorithm}`).toBe(true);
          expect(c.checksumValue).toMatch(/^[0-9a-f]+$/);
        }
      }
      for (const rel of spdx.relationships) {
        expect(spdxIds.has(rel.spdxElementId), `Unknown SPDX element: ${rel.spdxElementId}`).toBe(true);
        expect(spdxIds.has(rel.relatedSpdxElement), `Unknown related SPDX element: ${rel.relatedSpdxElement}`).toBe(true);
      }

      // Optional runtime dependency `pngjs` must be present AND linked to root as OPTIONAL_DEPENDENCY_OF in SPDX
      const spdxRoot  = spdx.packages[0];
      const spdxPoi = spdx.packages.find(p => p.name === "@open-charging-cloud/wwcp-poi");
      expect(spdx.relationships).toContainEqual({
        spdxElementId: spdxPoi.SPDXID,
        relationshipType: "OPTIONAL_DEPENDENCY_OF",
        relatedSpdxElement: spdxRoot.SPDXID
      });
      const spdxPngjs = spdx.packages.find(p => p.name === "pngjs");
      expect(spdxPngjs, "pngjs must be included in SPDX packages").toBeDefined();
      expect(spdx.relationships).toContainEqual({
        spdxElementId:      spdxPngjs.SPDXID,
        relationshipType:   "OPTIONAL_DEPENDENCY_OF",
        relatedSpdxElement: spdxRoot.SPDXID
      });
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

});
