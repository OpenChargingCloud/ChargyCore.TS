import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
    encodeVerificationReportToMcbor, parseVerificationReport, serializeVerificationReport,
    verificationReportDifferences, verifyVerificationDecisionLog
} from "@open-charging-cloud/chargy-core";
import { reportVectors } from "./report-vectors.mjs";

export const digest = bytes => createHash("sha256").update(bytes).digest("hex");

// Keep regression checking distinct from conformance. Even resolved gaps require review.
export function checkBaseline(cases, baseline) {
    const observed = cases.map(item => {
        assert(!item.truncated, "Incomplete difference list for " + item.id);
        assert(["matched", "different", "unsupported"].includes(item.status), "Peer failure for " + item.id);
        return {
            id: item.id, version: item.reportVersion, status: item.status,
            ...(item.status === "different" ? {changesSha256: digest(JSON.stringify(item.changes))} : {})
        };
    });
    assert.deepEqual(observed, baseline.cases, "Review the changed cross-implementation findings");
}

function delta(left, right, paths) {
    function read(value, path) {
        for (const token of path.split("/").slice(1)) {
            const key = token.replaceAll("~1", "/").replaceAll("~0", "~");
            if (value == null || !Object.hasOwn(value, key)) return {missing: true};
            value = value[key];
        }
        return {value};
    }
    return paths.map(path => ({path, ts: read(left, path), dotnet: read(right, path)}));
}

function inspect(output, producer) {
    const {reportJson, mcborHex, decisionLogJson} = output;
    const report = parseVerificationReport(reportJson);
    assert.equal(report.software.name, producer, "Wrong report producer");
    assert(serializeVerificationReport(report) === reportJson, "Noncanonical report");
    const bytes = Buffer.from(encodeVerificationReportToMcbor(report));
    assert(bytes.toString("hex") === mcborHex, "mCBOR does not encode this report");
    assert(verifyVerificationDecisionLog(decisionLogJson, report), "Invalid decision log or report binding");
    return {
        report, log: JSON.parse(decisionLogJson),
        sha256: {report: digest(reportJson), mcbor: digest(bytes), decisionLog: digest(decisionLogJson)}
    };
}

export function validateCorpus(corpus, vectors = reportVectors()) {
    assert.equal(corpus.format, "ChargyCore.TS/report-parity/v1");
    assert(vectors.length > 0 && new Set(vectors.map(v => v.id)).size === vectors.length);
    assert.equal(corpus.vectors.length, vectors.length);
    for (const [index, {expected, sha256, ...vector}] of corpus.vectors.entries()) {
        assert.deepEqual(vector, vectors[index], "Stale vector at index " + index);
        const checked = inspect(expected, "@open-charging-cloud/chargy-core");
        assert.deepEqual(checked.sha256, sha256, vector.id);
        assert.deepEqual(checked.report.inputs, vector.inputs.map(({name, hex}) => ({
            name, mediaType: null, bytes: hex.length / 2, sha256: digest(Buffer.from(hex, "hex"))
        })));
    }
}

export function pairResults(entries, outputs) {
    const byId = new Map(outputs.map(item => [item.id, item]));
    assert.equal(byId.size, outputs.length, "Duplicate peer result");
    assert.equal(outputs.length, entries.length, "Missing or extra peer result");
    return entries.map(item => {
        assert(byId.has(item.id), "Missing peer result for " + item.id);
        return [item, byId.get(item.id)];
    });
}

export function compareCase(entry, output, portable = false) {
    const {id, reportVersion} = entry;
    assert.equal(output.id, id);
    if (portable && reportVersion === 7) {
        assert.deepEqual(Object.keys(output).sort((a, b) => a.localeCompare(b)), ["findings", "id"]);
        const fields = output.findings;
        assert(fields && typeof fields === "object" && !Array.isArray(fields) && !Object.hasOwn(fields, "software"));
        const reference = inspect(entry.expected, "@open-charging-cloud/chargy-core");
        const {software, ...expected} = reference.report;
        const {differences, truncated} = verificationReportDifferences(expected, fields);
        return {
            id, reportVersion, status: differences.length ? "different" : "findings-matched",
            referenceSoftware: software, referenceSha256: reference.sha256, reportDifferences: differences,
            changes: {report: delta(expected, fields, differences)}, truncated
        };
    }
    if (output.unsupported !== undefined) {
        assert([6, 7].includes(reportVersion) && output.unsupported === reportVersion);
        assert.deepEqual(output, {id, unsupported: reportVersion});
        return {id, reportVersion, status: "unsupported"};
    }
    assert(!Object.hasOwn(output, "error"), output.error);
    const reference = inspect(entry.expected, "@open-charging-cloud/chargy-core");
    const actual = inspect(output, "ChargyCore.NET");
    // Discard only the separately checked producer identity and its dependent digest.
    const {software, ...report} = actual.report;
    const {software: referenceSoftware, ...expected} = reference.report;
    const {reportSha256, ...log} = actual.log;
    const {reportSha256: expectedDigest, ...expectedLog} = reference.log;
    assert.equal(reportSha256, actual.sha256.report);
    assert.equal(expectedDigest, reference.sha256.report);
    const reports = verificationReportDifferences(expected, report);
    const logs = verificationReportDifferences(expectedLog, log);
    return {
        id, reportVersion, status: reports.differences.length || logs.differences.length ? "different" : "matched",
        referenceSoftware, software, referenceSha256: reference.sha256, sha256: actual.sha256,
        reportDifferences: reports.differences, decisionDifferences: logs.differences,
        changes: {
            report: delta(expected, report, reports.differences),
            decisions: delta(expectedLog, log, logs.differences)
        },
        truncated: reports.truncated || logs.truncated
    };
}
