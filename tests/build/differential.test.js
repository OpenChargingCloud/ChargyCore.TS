import { expect, test } from "vitest";
import {
    createVerificationDecisionLog, encodeVerificationReportToMcbor, serializeVerificationDecisionLog,
    serializeVerificationReport
} from "@open-charging-cloud/chargy-core";
import { checkBaseline, compareCase, digest, validateCorpus, pairResults } from "../../scripts/differential.mjs";
import { reportVectors, exportVectors } from "../../scripts/report-vectors.mjs";
import { evaluateVector } from "../browser/report-parity.js";

const vector = reportVectors().find(item => item.id === "legacy-limit");
const expected = await evaluateVector(vector, "node");
const corpus = exportVectors([{vector, expected}]);
const [entry] = corpus.vectors;

// Synthetic comparator controls, never used as independent evidence.
function peer(change = () => {}, target = entry) {
    const report = JSON.parse(target.expected.reportJson);
    report.software = {name: "ChargyCore.NET", version: "0.1.0"};
    change(report);
    return {
        id: target.id,
        reportJson: serializeVerificationReport(report),
        decisionLogJson: serializeVerificationDecisionLog(createVerificationDecisionLog(report)),
        mcborHex: Buffer.from(encodeVerificationReportToMcbor(report)).toString("hex")
    };
}

test("differential checks separate implementation identity from findings and bind each producer's own bytes", () => {
    const other = peer();
    const result = compareCase(entry, other);
    expect(result.status).toBe("matched");
    expect(result.sha256.report).not.toBe(entry.sha256.report);
    expect(result.software.name).toBe("ChargyCore.NET");
    for (const field of ["decisionLogJson", "mcborHex", "reportJson"]) {
        expect(() => compareCase(entry, {...other, [field]: expected[field]})).toThrow();
    }
    expect(() => compareCase(entry, {...other, mcborHex: other.mcborHex + "f"})).toThrow();
});

test("differential checks report changed findings even with consistent hashes and encoding", () => {
    const changed = peer(report => { report.sessions[0].dimensions.totalEnergyPlausibility = "plausible"; });
    const result = compareCase(entry, changed);
    expect(result.status).toBe("different");
    expect(result.reportDifferences).toContain("/sessions/0/dimensions/totalEnergyPlausibility");
    expect(result.decisionDifferences.length).toBeGreaterThan(0);
    expect(result.changes.report[0]).toEqual({
        path: "/sessions/0/dimensions/totalEnergyPlausibility", ts: {value: "implausible"}, dotnet: {value: "plausible"}
    });
});

test("the regression baseline binds both sides of each difference and rejects a disappearing or truncated finding", () => {
    const changed = peer(report => { report.sessions[0].dimensions.totalEnergyPlausibility = "plausible"; });
    const item = compareCase(entry, changed);
    const baseline = {cases: [{
        id: item.id, version: 1, status: "different", changesSha256: digest(JSON.stringify(item.changes))
    }]};
    checkBaseline([item], baseline);
    for (const other of [compareCase(entry, peer()), {...item, truncated: true}, {...item, status: "error"}])
        expect(() => checkBaseline([other], baseline)).toThrow();
    item.changes.report[0].dotnet.value = "not-evaluated";
    expect(() => checkBaseline([item], baseline)).toThrow();
});

test("v7 compares a native report with its own inventory and refuses the TS components under the .NET name", async () => {
    const vector = reportVectors().find(v => v.id === "v7-billing");
    const expected = await evaluateVector(vector, "node");
    const [entry] = exportVectors([{vector, expected}]).vectors;
    const path = "ChargyCore.NET/ChargyCore/Audit/VerificationReport.cs";
    // Keys in canonical order, so that JSON.stringify yields the bytes behind the digest.
    const inventory = {
        bySession: JSON.parse(expected.reportJson).sessions.map(() => [path]),
        dependencies: [{integrity: "sha512-" + "A".repeat(86) + "==", purl: "pkg:nuget/Newtonsoft.Json@13.0.4"}],
        modules: [{path, sha256: digest("source")}],
        packageLockSha256: digest("packages.lock.json"),
        sourceTreeSha256: digest("sources")
    };
    const components = {...inventory, sha256: digest(JSON.stringify(inventory))};
    const native = (change = () => {}) => peer(report => { report.software.components = components; change(report); }, entry);

    const result = compareCase(entry, native());
    expect(result.status).toBe("matched");
    expect(result.software).toEqual({name: "ChargyCore.NET", version: "0.1.0", components});
    expect(result.referenceSoftware.name).toBe("@open-charging-cloud/chargy-core");

    const changed = compareCase(entry, native(report => { report.sessions[0].costEvidence[0].valueSha256 = "0".repeat(64); }));
    expect(changed.status).toBe("different");
    expect(changed.reportDifferences).toEqual(["/sessions/0/costEvidence/0/valueSha256"]);

    const renamed = JSON.parse(expected.reportJson);
    renamed.software.name = "ChargyCore.NET";
    expect(() => compareCase(entry, {...native(), reportJson: JSON.stringify(renamed)})).toThrow("Invalid Chargy verification report");
    // Findings without a producer are no report.
    const {software, ...findings} = JSON.parse(expected.reportJson);
    expect(software.components).toBeDefined();
    expect(() => compareCase(entry, {id: entry.id, findings})).toThrow();
});

test("differential corpus rejects stale policies, modified hashes and incomplete, duplicate or unexpected results", () => {
    validateCorpus(corpus, [vector]);
    const bad = structuredClone(corpus);
    bad.vectors[0].options.createdAt = null;
    expect(() => validateCorpus(bad, [vector])).toThrow();
    const tampered = structuredClone(corpus);
    tampered.vectors[0].sha256.mcbor = "0".repeat(64);
    expect(() => validateCorpus(tampered, [vector])).toThrow();
    const other = peer();
    for (const outputs of [[], [other, other], [{...other, id: "extra"}]])
        expect(() => pairResults([entry], outputs)).toThrow();
    expect(() => compareCase(entry, {id: entry.id, unsupported: 1})).toThrow();
    expect(compareCase({...entry, reportVersion: 7}, {id: entry.id, unsupported: 7}).status).toBe("unsupported");
});
