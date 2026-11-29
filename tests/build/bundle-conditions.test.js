import { readFileSync } from "node:fs";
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

});
