import { expect, test } from "vitest";
import { createHash } from "node:crypto";
import { exportVectors, reportVectors } from "../../scripts/report-vectors.mjs";
import { compareOutputs, evaluateVector, verifyEnvelope } from "../browser/report-parity.js";

const expected = {
    reportJson: '{"sessions":[{"a/b~":false,"count":1}]}',
    mcborHex: "0102ff",
    decisionLogJson: '{"decisions":[{"result":"valid"}]}'
};

test("the portable vectors bind the supplied bytes and decision log without exporting test signatures", async () => {
    const vectors = reportVectors();
    expect(new Set(vectors.map(vector => vector.id)).size).toBe(vectors.length);
    expect(new Set(vectors.map(vector => vector.reportVersion))).toEqual(new Set([1, 2, 3, 4, 6, 7]));
    const vector = vectors.find(item => item.id === "legacy-limit");
    const result = await evaluateVector(vector, "node");
    const [entry] = exportVectors([{vector, expected: result}]).vectors;
    const sha = bytes => createHash("sha256").update(bytes).digest("hex");
    const report = JSON.parse(entry.expected.reportJson);
    const log = JSON.parse(entry.expected.decisionLogJson);
    expect(report.inputs[0].sha256).toBe(sha(Buffer.from(entry.inputs[0].hex, "hex")));
    expect(entry.sha256).toEqual({
        report: log.reportSha256,
        mcbor: sha(Buffer.from(result.mcborHex, "hex")),
        decisionLog: sha(result.decisionLogJson)
    });
    expect(log.reportSha256).toBe(sha(result.reportJson));
    expect(log.decisions).toContainEqual(expect.objectContaining({ruleId: "Energy.ImportLimit", result: "implausible"}));
    expect(entry.expected).not.toHaveProperty("coseHex");
});

test("parity diagnoses the first escaped JSON Pointer and distinguishes missing from null", () => {
    const compare = reportJson => compareOutputs("meter", expected, {...expected, reportJson});
    expect(() => compare('{"sessions":[{"a/b~":true,"count":2}]}'))
        .toThrow(/meter.*reportJson.*\/sessions\/0\/a~1b~0.*expected false.*actual true/);
    expect(() => compare('{"sessions":[{"a/b~":false,"count":1,"extra":null}]}'))
        .toThrow(/\/sessions\/0\/extra.*expected <missing>.*actual null/);
    expect(() => compareOutputs("meter", expected, {...expected, decisionLogJson: '{"decisions":[]}'}))
        .toThrow(/decisionLogJson.*\/decisions\/0.*actual <missing>/);
});

test("parity rejects encoding-only changes, truncated mCBOR and different binary bytes", () => {
    compareOutputs("test", expected, {...expected, coseHex: "different"});
    for (const [field, value, offset] of [
        ["reportJson", " " + expected.reportJson, 0],
        ["decisionLogJson", expected.decisionLogJson + "\n", expected.decisionLogJson.length],
        ["mcborHex", "0102", 2], ["mcborHex", "0100ff", 1]
    ]) {
        expect(() => compareOutputs("test", expected, {...expected, [field]: value}))
            .toThrow(new RegExp(field + ".*byte " + offset + ".*expected .*actual "));
    }
});

test("COSE checks the peer key, signature and exact report independently of byte parity", async () => {
    const vector = {
        id: "empty", inputs: [], options: {}, reportVersion: 1, checks: {}
    };
    const result = await evaluateVector(vector, "node");
    verifyEnvelope("empty", result.coseHex, "node", result.reportJson);
    expect(() => verifyEnvelope("empty", result.coseHex, "chromium", result.reportJson)).toThrow(/COSE/);
    expect(() => verifyEnvelope("empty", result.coseHex.slice(0, -2), "node", result.reportJson)).toThrow(/COSE/);
    expect(() => verifyEnvelope("empty", result.coseHex, "node", "{}")).toThrow(/COSE/);
    await expect(evaluateVector({...vector, checks: {"/sessions/0": "absent"}}, "node")).rejects.toThrow(/\/sessions\/0/);
});
