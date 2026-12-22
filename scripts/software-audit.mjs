// Assemble a software release dossier. Never reuse the results of a previous run.
import { execFileSync } from "node:child_process";
import { createHash, generateKeyPairSync } from "node:crypto";
import { lstatSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";
import { zipSync } from "fflate";
import { writeSignature } from "./sign-software-audit.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const json = value => Buffer.from(JSON.stringify(value, null, 2) + "\n");
const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const git = (...args) => execFileSync("git", args, {cwd: root, encoding: "utf8"}).trimEnd();

function safe(path) {
    if (!/^[a-zA-Z0-9@._/-]+$/.test(path) ||
        path.split("/").some(part => !part || part.endsWith(".") || part.toLowerCase() === ".git"))
        throw new Error("Unsafe audit path " + path);
    return path;
}

function read(path) {
    const parts = safe(path).split("/");
    let file = root;
    for (const part of parts) {
        file = resolve(file, part);
        if (lstatSync(file).isSymbolicLink()) throw new Error("Linked audit path " + path);
    }
    if (!lstatSync(file).isFile()) throw new Error("Expected regular file " + path);
    return readFileSync(file);
}

function hashes(bytes) {
    const hash = algorithm => createHash(algorithm).update(bytes).digest("hex");
    return {bytes: bytes.length, sha256: hash("sha256"), sha512: hash("sha512")};
}

export function packAudit(identity, files) {
    const inventory = Object.create(null);
    const entries = Object.create(null);
    const names = new Set(["manifest.json"]);
    for (const path of [...files.keys()].sort()) {
        const name = safe(path).toLowerCase();
        if (names.has(name)) throw new Error("Duplicate audit path " + path);
        names.add(name);
        entries[path] = files.get(path);
        inventory[path] = hashes(entries[path]);
    }
    const manifest = json({format: "ChargyCore.TS/software-audit/v1", ...identity, files: inventory});
    // ZIP stores a local DOS date. Do not convert a fixed UTC instant to local time.
    return zipSync({"manifest.json": manifest, ...entries}, {level: 0, mtime: new Date(1980, 0, 2)});
}

function relativeName(name, folder) {
    const normalized = "/" + name.replaceAll("\\", "/");
    const start = normalized.lastIndexOf("/" + folder + "/");
    if (start < 0) throw new Error("Unexpected evidence path " + name);
    return safe(normalized.slice(start + 1));
}

export function normalizeResults(report) {
    if (report.success !== true || report.numFailedTests || report.numFailedTestSuites)
        throw new Error("Unsuccessful test run");
    const tests = [];
    let passed = 0;
    for (const suite of report.testResults) {
        const file = relativeName(suite.name, "tests");
        if (suite.status === "failed" || !suite.assertionResults.length) throw new Error("Invalid suite " + file);
        for (const {fullName, status} of suite.assertionResults) {
            if (!fullName || !["passed", "pending", "skipped", "todo"].includes(status))
                throw new Error("Invalid test result " + file);
            if (status === "passed") passed++;
            tests.push({file, fullName, status});
        }
    }
    if (!passed || tests.length !== report.numTotalTests || passed !== report.numPassedTests)
        throw new Error("Incomplete test evidence");
    tests.sort((a, b) => compare(a.file, b.file) || compare(a.fullName, b.fullName));
    return {passed, skipped: tests.length - passed, tests};
}

export function checkBuild(manifest, version) {
    const filename = "open-charging-cloud-chargy-core-" + version + ".tgz";
    if (manifest.reproducible !== true || manifest.version !== version ||
        manifest.package !== "@open-charging-cloud/chargy-core" || !manifest.fileCount ||
        Object.keys(manifest.files).length !== manifest.fileCount ||
        manifest.tarball.relativePath !== "artifacts/" + filename || manifest.tarball.filename !== filename)
        throw new Error("Missing or stale reproducible build");
    function check(path, data, expected) {
        if (Object.entries(hashes(data)).some(([key, value]) => value !== expected[key]))
            throw new Error("Build digest mismatch " + path);
    }
    for (const [path, expected] of Object.entries(manifest.files)) check(path, read(path), expected);
    const bytes = read(manifest.tarball.relativePath);
    check(filename, bytes, manifest.tarball.tgz);
    check(filename, gunzipSync(bytes), manifest.tarball.unpackedTar);
    return bytes;
}

// A manifest reference is a completeness requirement, never permission to read arbitrary local files.
export function snapshotSources(mode, tracked, extras, readSource) {
    const files = new Map(tracked.map(path => ["source/" + safe(path), readSource(path)]));
    const available = new Set(mode === "preview" ? extras : []);
    function include(path, allowed) {
        const key = "source/" + safe(path);
        if (files.has(key)) return;
        if (!available.has(path) || !allowed.test(path)) throw new Error("Missing or disallowed audit source " + path);
        const bytes = readSource(path);
        if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(bytes.toString("utf8")))
            throw new Error("Private key in preview source " + path);
        files.set(key, bytes);
    }
    const pkg = JSON.parse(files.get("source/package.json"));
    const matrix = JSON.parse(files.get("source/documentation/audit-matrix.json"));
    const published = /^(?:schemas\/[\w-]+\.schema\.json|documentation\/[\w.-]+\.(?:md|json))$/;
    for (const path of pkg.files)
        if (path !== "dist") include(path, published);
    for (const target of Object.values(pkg.exports))
        if (typeof target === "string" && target.startsWith("./schemas/")) include(target.slice(2), published);
    const implementation = /^src\/(?:[\w-]+\/)*[\w-]+\.ts$/;
    for (const row of matrix.requirements) {
        for (const path of row.implementation) include(path, implementation);
        for (const {file} of row.tests) include(file, /^tests\/(?:[\w-]+\/)*[\w-]+\.tests?\.ts$/);
        for (const path of row.fixtures ?? [])
            include(path, /^tests\/fixtures\/(?:[\w-]+\/)*[\w-]+\.(?:json|xml|chargy|ocmf|alfen|txt|csv|bin|cbor|vep|vepl|pdf|png|jpg|svg|zip)$/);
    }
    const layers = files.get("source/documentation/software-boundaries.json");
    if (layers)
        for (const layer of Object.values(JSON.parse(layers)))
            for (const path of layer.files) include(path, implementation);
    const helpers = /^(?:tests\/(?:propertyHarness|meterTrustFixture)\.ts|tests\/build\/software-(?:audit|boundaries)\.test\.js|scripts\/(?:(?:sign-|verify-)?software-audit|software-boundaries)\.mjs|\.github\/workflows\/software-audit\.yml)$/;
    const classification = /^(?:documentation\/test-exclusions\.json|scripts\/component-inventory\.(?:mjs|d\.mts))$/;
    const parity = /^(?:tests\/browser\/report-parity(?:\.test)?\.js|tests\/build\/report-parity\.test\.js|scripts\/report-vectors\.mjs)$/;
    const differential = /^(?:tests\/differential\/(?:Program\.cs|ReportPeer\.csproj|baseline\.json)|tests\/build\/differential\.test\.js|scripts\/(?:test-)?differential\.mjs)$/;
    for (const path of available) {
        if (helpers.test(path)) include(path, helpers);
        if (classification.test(path)) include(path, classification);
        if (parity.test(path)) include(path, parity);
        if (differential.test(path)) include(path, differential);
    }
    return files;
}

function snapshot(mode) {
    const tracked = git("ls-files", "-z", "--cached").split("\0").filter(Boolean);
    const extras = mode === "preview" ? git("ls-files", "-z", "--others", "--exclude-standard").split("\0") : [];
    return snapshotSources(mode, tracked, extras, read);
}

export function checkRelease({modified, revision, version, provider, locked}, tagRevision) {
    if (modified || !revision || revision !== tagRevision || !version || !provider || provider !== locked)
        throw new Error("Release requires a clean version tag and the locked WWCP-POI provider");
}

function identity(mode) {
    const pkg = JSON.parse(read("package.json"));
    const id = {
        mode, version: pkg.version, revision: git("rev-parse", "HEAD"),
        modified: Boolean(git("status", "--porcelain")),
        provider: JSON.parse(read("node_modules/@open-charging-cloud/wwcp-poi/package.json")).version,
        locked: JSON.parse(read("package-lock.json")).packages["node_modules/@open-charging-cloud/wwcp-poi"].version
    };
    if (mode === "release") checkRelease(id, git("rev-parse", "--verify", "refs/tags/v" + id.version + "^{commit}"));
    return id;
}

function assemble(mode) {
    const id = identity(mode);
    const files = snapshot(mode);
    const reports = ["audit-tests", "audit-bundle", "audit-browser"];
    const evidence = ["audit-evidence.json", "report-parity.json", "module-graph.json", "build-manifest.json", "sbom.cdx.json", "sbom.spdx.json",
        "SHA256SUMS.txt", "SHA512SUMS.txt", "TARBALL-SHA256SUMS.txt", "TARBALL-SHA512SUMS.txt"];
    for (const path of [...evidence, ...reports.map(name => name + ".json")])
        rmSync(resolve(root, "artifacts", path), {force: true});
    rmSync(resolve(root, "coverage/coverage-summary.json"), {force: true});
    const env = {...process.env, SOURCE_DATE_EPOCH: git("log", "-1", "--format=%ct")};
    const run = (name, ...args) => execFileSync(process.execPath, [env.npm_execpath, "run", name, ...args],
        {cwd: root, env, stdio: "inherit"});
    run("typecheck");
    run("lint");
    run("verify:reproducible");
    run("audit:verify");
    for (const target of ["bundle", "browser"])
        run("test:" + target, "--", "--reporter=default", "--reporter=json", "--outputFile.json=artifacts/audit-" + target + ".json");
    run("sbom");
    run("sbom:validate");

    const after = snapshot(mode);
    if (JSON.stringify(identity(mode)) !== JSON.stringify(id) || files.size !== after.size ||
        [...files].some(([file, bytes]) => !after.has(file) || !bytes.equals(after.get(file))))
        throw new Error("Source changed during audit");
    for (const path of evidence) files.set("evidence/" + path, read("artifacts/" + path));
    const links = JSON.parse(files.get("evidence/audit-evidence.json"));
    if (links.revision !== id.revision || links.modified !== id.modified || !links.evidence.length)
        throw new Error("Stale requirement evidence");
    const manifest = JSON.parse(files.get("evidence/build-manifest.json"));
    files.set("evidence/" + manifest.tarball.filename, checkBuild(manifest, id.version));
    for (const [path, expected] of Object.entries(manifest.files)) {
        if (path.startsWith("dist/")) continue;
        const source = files.get("source/" + path);
        if (!source || hashes(source).sha256 !== expected.sha256) throw new Error("Unmatched package source " + path);
    }
    for (const report of reports) {
        const result = normalizeResults(JSON.parse(read("artifacts/" + report + ".json")));
        for (const {file} of result.tests)
            if (!files.has("source/" + file)) throw new Error("Missing test source " + file);
        files.set("evidence/" + report + ".json", json(result));
        console.log(report, result.passed, "passed,", result.skipped, "skipped");
    }
    const coverage = JSON.parse(read("coverage/coverage-summary.json"));
    const summary = Object.entries(coverage).map(([file, counts]) => [file === "total" ? file : relativeName(file, "src"), counts]);
    files.set("evidence/coverage-summary.json", json(Object.fromEntries(summary.sort(([a], [b]) => compare(a, b)))));
    const zip = packAudit(id, files);
    if (!Buffer.from(zip).equals(packAudit(id, new Map([...files].reverse())))) throw new Error("Non-deterministic ZIP");
    const directory = resolve(root, "artifacts", mode === "release" ? "audit-candidate" : "software-audit");
    mkdirSync(directory, {recursive: true});
    const path = resolve(directory, "chargy-core-" + safe(id.version) + "-" + id.revision.slice(0, 12) + "-" + mode + ".zip");
    writeFileSync(path, zip);
    console.log("Created", path, hashes(zip).sha256);
    if (mode === "preview")
        writeSignature(path, id, generateKeyPairSync("ed25519").privateKey);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    const option = process.argv[2];
    if (!["--preview", "--candidate"].includes(option) || !process.env.npm_execpath)
        throw new Error("Run npm run audit:package or npm run audit:candidate");
    assemble(option === "--preview" ? "preview" : "release");
}
