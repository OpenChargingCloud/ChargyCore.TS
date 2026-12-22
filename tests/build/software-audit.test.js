import { generateKeyPairSync } from "node:crypto";
import { expect, test } from "vitest";
import { unzipSync } from "fflate";
import { packAudit, checkBuild, checkRelease, normalizeResults, snapshotSources } from "../../scripts/software-audit.mjs";
import { signAudit, verifyAudit } from "../../scripts/verify-software-audit.mjs";

const identity = { revision: "a".repeat(40), version: "0.1.0", mode: "preview" };
const files = new Map([["source/README.md", Buffer.from("abc")], ["evidence/result.json", Buffer.from("{}")]]);
const pair = generateKeyPairSync("ed25519");

test("preview includes declared schemas, suites and vectors byte for byte, excluding unrelated local files", () => {
    const schema = "schemas/future-v7.schema.json";
    const suite = "tests/Future.tests.ts";
    const vector = "tests/fixtures/Future/new.json";
    const tracked = ["package.json", "documentation/audit-matrix.json"];
    const peer = ["tests/differential/Program.cs", "tests/differential/ReportPeer.csproj",
        "tests/differential/baseline.json", "scripts/differential.mjs", "scripts/test-differential.mjs",
        "tests/build/differential.test.js"];
    const extras = [schema, suite, vector, ...peer, "tests/differential/other.cs", "tests/fixtures/Future/unrelated.json",
        "secret.pem", "sign-local.mjs"];
    const pkg = {files: ["dist", schema], exports: {"./future.schema.json": "./" + schema}};
    const row = {implementation: [], tests: [{file: suite}], fixtures: [vector]};
    const bytes = Buffer.from([0, 1, 255]);
    const read = path => path === tracked[0] ? Buffer.from(JSON.stringify(pkg))
        : path === tracked[1] ? Buffer.from(JSON.stringify({requirements: [row]})) : bytes;
    const snapshot = (paths, mode = "preview") => snapshotSources(mode, tracked, paths, read);
    const sources = snapshot(extras);
    expect(sources.size).toBe(5 + peer.length);
    const zip = unzipSync(packAudit(identity, sources));
    for (const file of peer) expect(Buffer.from(zip["source/" + file])).toEqual(bytes);
    for (const required of [schema, suite, vector]) {
        expect(Buffer.from(zip["source/" + required])).toEqual(bytes);
        expect(() => snapshot(extras.filter(path => path !== required))).toThrow(required);
    }
    expect(() => snapshot(extras, "release")).toThrow(schema);
    pkg.files = ["dist"];
    expect(() => snapshot(extras.slice(1))).toThrow(schema);
    for (const unsafe of ["../local.json", "tests/fixtures/private.key", "tests/fixtures/key.pem", "secret.json"]) {
        row.fixtures = [unsafe];
        expect(() => snapshot([...extras, unsafe])).toThrow(unsafe);
    }
    row.fixtures = [vector];
    expect(() => snapshotSources("preview", tracked, extras, path => path === vector
        ? Buffer.from("-----BEGIN PRIVATE KEY-----") : read(path))).toThrow(vector);
});

test("a release needs a clean version tag, locked provider and matching manifest", () => {
    const id = { ...identity, mode: "release", modified: false, provider: "0.8.0", locked: "0.8.0" };
    checkRelease(id, id.revision);
    const zip = packAudit(id, files);
    expect(verifyAudit(zip, signAudit(zip, id, pair.privateKey), pair.publicKey, id)).toBe(true);
    expect(() => checkRelease(id, "b".repeat(40))).toThrow();
    for (const invalid of [{...id, modified: true}, {...id, provider: "0.7.0"}, identity]) {
        expect(() => checkRelease(invalid, id.revision)).toThrow();
        expect(() => signAudit(packAudit(invalid, files), id, pair.privateKey)).toThrow();
    }
});

test("test evidence preserves skips and strips machine paths and clock readings", () => {
    const report = {success: true, numPassedTests: 1, numTotalTests: 2, testResults: [{
        name: "D:/scratch/temp123/tests/browser/sample.ts", assertionResults: [
            {fullName: "B", duration: 123, status: "skipped"}, {fullName: "A", duration: 12, status: "passed"}
        ]
    }]};
    expect(normalizeResults(report)).toEqual({passed: 1, skipped: 1, tests: [
        {file: "tests/browser/sample.ts", fullName: "A", status: "passed"},
        {file: "tests/browser/sample.ts", fullName: "B", status: "skipped"}
    ]});
    expect(() => normalizeResults({...report, numTotalTests: 3})).toThrow();
});

test("audit ZIP is deterministic, signed over all bytes and bound to an external key and revision", () => {
    const zip = packAudit(identity, files);
    expect(packAudit(identity, new Map([...files].reverse()))).toEqual(zip);
    const manifest = JSON.parse(Buffer.from(unzipSync(zip)["manifest.json"]).toString());
    expect(manifest.files["source/README.md"].sha256).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    const envelope = signAudit(zip, identity, pair.privateKey);
    const check = (bytes, sig, pin = pair.publicKey, expected = identity) => verifyAudit(bytes, sig, pin, expected);
    expect(check(zip, envelope)).toBe(true);
    expect(check(zip, envelope, generateKeyPairSync("ed25519").publicKey)).toBe(false);
    expect(check(zip, envelope, pair.publicKey, { ...identity, mode: "release" })).toBe(false);
    expect(check(zip, envelope, pair.publicKey, { ...identity, revision: "b".repeat(40) })).toBe(false);
    expect(check(zip, { ...envelope, mode: "release" })).toBe(false);
    expect(check(zip.subarray(0, -1), envelope)).toBe(false);
    const tampered = zip.slice();
    tampered[40] ^= 1;
    expect(check(tampered, envelope)).toBe(false);
    expect(check(zip, { ...envelope, signature: envelope.signature + "!" })).toBe(false);
});

test("unsafe paths, stale product digests and failed or absent tests fail closed", () => {
    for (const path of ["../out", "source/../x", "manifest.json", "source/a\\b", "source/readme.md"])
        expect(() => packAudit(identity, new Map(files).set(path, Buffer.from("x")))).toThrow();
    expect(() => checkBuild({ reproducible: false }, identity.version)).toThrow();
    expect(() => checkBuild({ reproducible: true, version: "0.2.0" }, identity.version)).toThrow();
    expect(() => normalizeResults({ success: true, testResults: [] })).toThrow();
    expect(() => normalizeResults({ success: false })).toThrow();
});
