import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { checkMatrix, checkResults, impact, render } from "../../scripts/audit-matrix.mjs";

const source = () => JSON.parse(readFileSync(new URL("../../documentation/audit-matrix.json", import.meta.url), "utf8"));

test("the published audit matrix is closed and all controls have evidence", () => {
    checkMatrix(source());
    for (const change of [
        m => m.requirements[0].tests = [],
        m => m.requirements[0].implementation = ["../outside.ts"],
        m => m.requirements[0].implementation = ["src/MissingModule.ts"],
        m => m.requirements[0].tests[0].cases = [],
        m => m.requirements[0].threats = ["T-99"],
        m => m.requirements[0].id = m.requirements[1].id,
        m => m.requirements[0].unsupported = true,
        m => m.threats[0].boundary = "UNKNOWN",
        m => m.threats.push({ ...m.threats[0], id: "T-99" }),
        m => delete m.threats[0].residual.de
    ]) {
        const matrix = source();
        change(matrix);
        expect(() => checkMatrix(matrix)).toThrow();
    }
});

test("exact test identity, uniqueness and successful execution are required", () => {
    const matrix = source();
    const testResults = new Map();
    for (const row of matrix.requirements) {
        for (const {file, cases} of row.tests) {
            if (!testResults.has(file)) testResults.set(file, new Set());
            for (const name of cases) testResults.get(file).add(name);
        }
    }
    const report = {success: true, testResults: [...testResults].map(([name, cases]) =>
        ({name, assertionResults: [...cases].map(title => ({title, status: "passed"}))}))};
    expect(checkResults(matrix, report).length).toBeGreaterThan(0);
    for (const change of [
        r => r.success = false,
        r => r.testResults.shift(),
        r => r.testResults.push(r.testResults[0]),
        r => r.testResults[0].assertionResults[0].status = "pending",
        r => r.testResults[0].assertionResults[0].status = "failed",
        r => r.testResults[0].assertionResults[0].title += " renamed",
        r => r.testResults[0].assertionResults.push(r.testResults[0].assertionResults[0])
    ]) {
        const changed = structuredClone(report);
        change(changed);
        expect(() => checkResults(matrix, changed)).toThrow();
    }
});

test("impact lists shared controls, fixtures and unmapped changes without assuming safety", () => {
    const matrix = source();
    const result = impact(matrix, ["src/EMHCrypt01.ts", "tests/fixtures/format-audit/gdf.json", "other"]);
    expect(result.affected.map(row => row.id)).toEqual(expect.arrayContaining(["CHARGY-GDF-001", "CHARGY-XML-001", "CHARGY-EMH-001"]));
    expect(result.unmapped).toEqual(["other"]);
    for (const [lang, suffix] of [["en",""], ["de",".de"]]) {
        const file = new URL("../../documentation/Traceability" + suffix + ".md", import.meta.url);
        expect(render(matrix, lang)).toBe(readFileSync(file, "utf8"));
    }
});
