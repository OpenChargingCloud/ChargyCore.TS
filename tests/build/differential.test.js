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
function peer(change = () => {}) {
    const report = JSON.parse(expected.reportJson);
    report.software = {name: "ChargyCore.NET", version: "0.1.0"};
    change(report);
    return {
        id: entry.id,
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

test("v7 compares independently computed fields without attributing TS components to a native producer", async () => {
    const vector = reportVectors().find(v => v.id === "v7-billing");
    const expected = await evaluateVector(vector, "node");
    const [entry] = exportVectors([{vector, expected}]).vectors;
    const fields = JSON.parse(entry.expected.reportJson);
    const result = () => compareCase(entry, {id: vector.id, findings: fields}, true);
    expect(result).toThrow();
    delete fields.software;
    expect(result().status).toBe("findings-matched");
    expect(() => compareCase(entry, {id: vector.id, findings: fields})).toThrow();
    fields.sessions[0].costEvidence[0].valueSha256 = "0".repeat(64);
    expect(result().status).toBe("different");
    expect(result().reportDifferences).toEqual(["/sessions/0/costEvidence/0/valueSha256"]);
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
