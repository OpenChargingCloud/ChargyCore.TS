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
        nodeVersion: "v22.18.0",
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

});
