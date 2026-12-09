import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "vitest";

const script = fileURLToPath(new URL("../../scripts/summarize-npm-audit.mjs", import.meta.url));
const clean = {
    auditReportVersion: 2,
    vulnerabilities: {},
    metadata: { vulnerabilities: { total: 0, critical: 0, high: 0, moderate: 0, low: 0, info: 0 } }
};

function summary(report, status) {
    const cwd = mkdtempSync(join(tmpdir(), "chargy-audit-"));
    try {
        writeFileSync(join(cwd, "audit-prod.json"), report);
        writeFileSync(join(cwd, "audit-all.json"), JSON.stringify(clean));
        return spawnSync(process.execPath, [script, status, "0"], { cwd, encoding: "utf8" });
    } finally {
        rmSync(cwd, { recursive: true, force: true });
    }
}

test("reports findings even when npm exits with 1", () => {
    const report = structuredClone(clean);
    report.metadata.vulnerabilities.total = report.metadata.vulnerabilities.high = 1;
    report.vulnerabilities.example = { name: "example", severity: "high", fixAvailable: false };
    const result = summary(JSON.stringify(report), "1");
    expect(result.status).toBe(0);
    expect(result.stdout).toContain("| `example` | high | **no** |");
    expect(result.stdout).toContain("Nothing reported.");
});

test.each([
    [JSON.stringify({ message: "getaddrinfo ENOTFOUND registry.npmjs.org", error: {} }), "1", "ENOTFOUND"],
    ["{", "1", "JSON"],
    [JSON.stringify({ ...clean, metadata: {} }), "0", "Incomplete"],
    [JSON.stringify({ ...clean, auditReportVersion: 3 }), "0", "unsupported"],
    [JSON.stringify(clean), "1", "did not complete"]
])("distinguishes an unavailable audit from a successful second audit (%s)", (report, status, reason) => {
    const result = summary(report, status);
    const [prod, all] = result.stdout.split("### Including build-time dependencies");
    expect(result.status).toBe(1);
    expect(prod).toContain("Audit unavailable");
    expect(prod).toContain(reason);
    expect(prod).not.toContain("critical 0");
    expect(all).toContain("Nothing reported.");
});
