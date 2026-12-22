import { expect, test } from "vitest";
import { readFileSync } from "node:fs";
import { checkBoundaries, sourceTree } from "../../scripts/software-boundaries.mjs";

const read = file => JSON.parse(readFileSync(new URL("../../documentation/" + file + ".json", import.meta.url), "utf8"));
const matrix = read("audit-matrix");
const rules = read("software-boundaries");
const sources = sourceTree();

test("every source belongs to one audited layer and each Node suite has a requirement", () => {
    const report = checkBoundaries(rules, matrix, sources);
    expect(report.modules.length).toBe(sources.size);
    expect(report.modules.find(m => m.file === "src/TimeRounds.ts").imports).not.toContain("src/chargy.ts");
    expect(() => checkBoundaries(rules, matrix, new Map(sources).set("src/Unreviewed.ts", ""))).toThrow(/Unreviewed/);
    const changed = structuredClone(matrix);
    for (const row of changed.requirements) row.implementation = row.implementation.filter(file => file !== "src/ASN1.ts");
    expect(() => checkBoundaries(rules, changed, sources)).toThrow(/ASN1/);
    expect(() => checkBoundaries(rules, matrix, sources, ["tests/Unmapped.tests.ts"])).toThrow(/Unmapped/);
});

test("the Chargy facade delegates parsing and never supplies a shared index to format adapters", () => {
    const { modules } = checkBoundaries(rules, matrix, sources);
    const facade = modules.find(m => m.file === "src/chargy.ts");
    expect(facade.external).toEqual([]);
    const adapters = [...rules.formats.files, ...rules.media.files, ...rules.network.files];
    expect(facade.imports.filter(file => adapters.includes(file))).toEqual([]);
    for (const module of modules.filter(m => m.layer === "importer" && m !== facade))
        expect(module.imports, module.file).not.toContain(facade.file);
    for (const file of ["src/FormatDetection.ts", "src/ArchiveExtraction.ts", "src/LiveLinkImport.ts"]) {
        const { imports } = modules.find(m => m.file === file);
        for (const dependency of ["src/RecordIndex.ts", "src/RecordVerification.ts", "src/CTRMerge.ts"])
            expect(imports, file).not.toContain(dependency);
    }
});

test("emitted imports enforce dependency direction, cycles and network separation", () => {
    const change = code => checkBoundaries(rules, matrix, new Map(sources).set("src/ASN1.ts", code));
    for (const code of [
        'export * from "./chargy"', 'import "./chargy"', 'void import("./index")',
        'import "./missing"', 'import "node:fs"', 'void import(name)', 'require("child_process")',
        'void fetch(url)', 'globalThis.fetch(url)', 'globalThis["fetch"](url)', 'new WebSocket(url)'
    ]) expect(() => change(code), code).toThrow();
    expect(() => change('import type { Chargy } from "./chargy"')).not.toThrow();
    const cycle = new Map(sources).set("src/ASN1.ts", 'import "./SignatureCrypto"')
        .set("src/SignatureCrypto.ts", 'import "./ASN1"');
    expect(() => checkBoundaries(rules, matrix, cycle)).toThrow(/cycle/i);
});
