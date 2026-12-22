import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { DOMParser } from "@oozcitak/dom";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import { createVerificationEvidencePackage, evidencePolicySha256 } from "@open-charging-cloud/chargy-core";
import { evaluateVector, compareOutputs } from "../tests/browser/report-parity.js";
import { checkBaseline, compareCase, digest, pairResults, validateCorpus } from "./differential.mjs";

const regression = process.argv[2] === "--baseline";
const findings = process.argv[2] === "--findings";
assert(process.argv.length === (regression || findings ? 3 : 2), "Use --baseline, --findings or no arguments");
const output = "artifacts/report-differential.json";
rmSync(output, {force: true});
const source = readFileSync("artifacts/report-parity.json");
globalThis.DOMParser = DOMParser;
const corpus = JSON.parse(source);
validateCorpus(corpus);
const vectors = corpus.vectors.map(({id, reportVersion, inputs, options}) => ({id, reportVersion, inputs, options}));
for (const vector of corpus.vectors)
    compareOutputs(vector.id, vector.expected, await evaluateVector(vector, "node"));

// An additional signed archive travels separately, after the independent report computations.
// Public fixture keys only. Neither trust nor policy comes from the archive.
const legacy = corpus.vectors.find(v => v.id === "legacy-limit");
const {createdAt, ...policy} = legacy.options;
const key = n => CoseKey.fromPrivateScalar(CoseCurves.P384, new Uint8Array(48).fill(n), {algorithm: CoseAlgorithms.ES384});
const manifestKey = key(5), reportKey = key(8);
const archive = await createVerificationEvidencePackage(
    legacy.inputs.map(({name, hex}) => ({name, data: Buffer.from(hex, "hex")})),
    {
        verification: {...policy, createdAt: new Date(createdAt)}, signing: {manifestKey, reportKey},
        application: {application: {name: "Chargy differential fixture", version: "1.0.0"}, runtime: {kind: "node"}}
    }
);
const replay = {
    archive: Buffer.from(archive).toString("base64"), policy: evidencePolicySha256(policy),
    reportSha256: legacy.sha256.report,
    manifestKey: Buffer.from(manifestKey.publicKey().toBytes()).toString("hex"),
    reportKey: Buffer.from(reportKey.publicKey().toBytes()).toString("hex")
};

const root = resolve(process.env.CHARGY_NET_ROOT ?? "artifacts/dotnet-src");
const portable = existsSync(resolve(root, "ChargyCore.NET/ChargyCore/Audit/CalibrationReport.cs"));
if (findings) assert(portable, "The findings check requires the updated .NET adapter");
const build = resolve(portable ? "artifacts/peer-calibration" : "artifacts/peer");
execFileSync("dotnet", ["build", "tests/differential/ReportPeer.csproj", "-c", "Release", "--artifacts-path", build,
    "--disable-build-servers", "-m:1", "-p:ChargyCoreNETDir=" + resolve(root, "ChargyCore.NET"),
    "-p:MetrologicalCBORProject=" + resolve(root, "MetrologicalCBOR.NET/MetrologicalCBOR/MetrologicalCBOR.csproj")
], {stdio: "inherit"});
const peer = resolve(build, "bin/ReportPeer/release");
function invoke(input, ...args) {
    return JSON.parse(execFileSync("dotnet", [resolve(peer, "ReportPeer.dll"), ...args], {
        input: JSON.stringify(input), maxBuffer: 16 * 1024 * 1024, stdio: ["pipe", "pipe", "inherit"]
    }));
}
const response = invoke({vectors, replay});
const reports = corpus.vectors.filter(v => portable || v.reportVersion <= 4).map(v => v.expected);
assert.equal(invoke({reports}, "--read"), reports.length);
const cases = pairResults(corpus.vectors, response.results).map(([entry, actual]) => {
    try { return compareCase(entry, actual, portable); }
    catch (error) { return {id: entry.id, status: "error", reason: error.message}; }
});
assert.equal(response.replay.original, replay.reportSha256);
assert.equal(response.replay.actual, cases.find(v => v.id === legacy.id).sha256?.report);
assert(response.replay.PolicyMatches && response.replay.FindingsMatch && !response.replay.ReportMatches);
const evidence = {
    format: "ChargyCore.TS/report-differential/" + (portable ? "v2" : "v1"), corpusSha256: digest(source),
    ...(portable ? {findingsMatch: cases.every(c => c.status === "matched" || c.status === "findings-matched")} : {}),
    assemblySha256: digest(readFileSync(resolve(peer, "cloud.charging.open.chargy.dll"))),
    wireChecks: reports.length, cases, replay: {...response.replay, id: legacy.id, policySha256: replay.policy},
    conformant: cases.every(c => c.status === "matched")
};
writeFileSync(output, JSON.stringify(evidence, null, 2) + "\n");
for (const item of cases) console.log(item.id, item.status, item.reason ?? item.reportDifferences?.slice(0, 3) ?? "");
console.log("Signed VEP replay and negative trust controls passed.", output);
if (regression) {
    checkBaseline(cases, JSON.parse(readFileSync("tests/differential/baseline.json")));
    console.log("Regression baseline unchanged. Full conformance:", evidence.conformant);
} else if (!(findings ? evidence.findingsMatch : evidence.conformant)) process.exitCode = 1;
