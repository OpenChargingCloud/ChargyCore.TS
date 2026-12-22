import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { classifySelection, checkMatrix, checkResults, evaluateResults, impact, render } from "../../scripts/audit-matrix.mjs";

const source = () => JSON.parse(readFileSync(new URL("../../documentation/audit-matrix.json", import.meta.url), "utf8"));
const profile = JSON.parse(readFileSync(new URL("../../documentation/invariants.json", import.meta.url), "utf8"));
const version = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")).devDependencies["fast-check"];

function passed(title) {
    const p = profile.properties[title];
    return {title, status: "passed", ...(p ? {meta: {invariant: {id: title, seed: profile.seed, runs: p.runs,
        regressions: p.examples.length, version, replay: false, skips: 0}}} : {})};
}

test("test selection counts shared evidence once and lists unlinked outcomes per suite deterministically", () => {
    const file = "tests/A.tests.ts";
    const tests = [{file, cases: ["linked"]}];
    const matrix = {requirements: [{id: "first", tests}, {id: "second", tests}]};
    const report = {success: true, testResults: [
        {name: "tests/B.tests.ts", assertionResults: [passed("linked")]},
        {name: file, assertionResults: [passed("other"), passed("linked"), {title: "absent", status: "skipped"}]}
    ]};
    const result = evaluateResults(matrix, report);
    expect(result.evidence).toHaveLength(2);
    expect(result.selection).toEqual({total: 4, linked: 1, suites: [
        {file, total: 3, linked: 1, unmapped: [{title: "absent", status: "skipped"}, passed("other")]},
        {file: "tests/B.tests.ts", total: 1, linked: 0, unmapped: [passed("linked")]}
    ]});
    report.testResults.reverse();
    report.testResults[0].assertionResults.reverse();
    expect(evaluateResults(matrix, report)).toEqual(result);
    expect(() => evaluateResults(matrix, {...report, numTotalTests: 5})).toThrow(/Incomplete/);
});

test("invariant evidence rejects orphan mappings, short runs, replays and unrecorded generator changes", () => {
    const matrix = source();
    const id = "CHARGY-INV-001";
    const row = matrix.requirements.find(r => r.id === id);
    for (const change of [
        p => delete p.properties[id], p => p.properties[id].runs = 0, p => p.properties[id].examples = [],
        p => p.properties.extra = p.properties[id], p => p.seed = 1.5
    ]) {
        const copy = structuredClone(profile);
        change(copy);
        expect(() => checkMatrix(matrix, copy)).toThrow();
    }
    const check = item => checkResults({requirements: [row]}, {success: true,
        testResults: [{name: row.tests[0].file, assertionResults: [item]}]});
    expect(check(passed(id))[0].invariant).toEqual(passed(id).meta.invariant);
    for (const edit of [{seed: -1}, {runs: 1}, {regressions: 0}, {replay: true}, {skips: 1}, {version: "0"}]) {
        const item = passed(id);
        Object.assign(item.meta.invariant, edit);
        expect(() => check(item)).toThrow(/non-standard/);
    }
    expect(() => check({title: id, status: "passed"})).toThrow();
    expect(impact(matrix, ["tests/propertyHarness.ts"]).affected).toHaveLength(Object.keys(profile.properties).length);
});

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
        ({name, assertionResults: [...cases].map(passed)}))};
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

test("requires explicit, current reasons for every unlinked technical test", () => {
    const selection = { suites: [{file: "tests/A.tests.ts", unmapped: [passed("helper")]}] };
    const entry = {file: "tests/A.tests.ts", title: "helper", reason: "Display formatting only"};
    expect(() => classifySelection(selection, [])).toThrow(/helper/);
    expect(() => classifySelection(selection, [entry, entry])).toThrow(/duplicate/i);
    expect(() => classifySelection({suites: []}, [entry])).toThrow(/stale/i);
    expect(() => classifySelection(selection, [{...entry, reason: " "}])).toThrow(/reason/i);
    expect(classifySelection(selection, [entry]).suites[0].unmapped[0].reason).toBe(entry.reason);
});
