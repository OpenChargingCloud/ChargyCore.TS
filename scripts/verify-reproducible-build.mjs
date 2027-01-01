import { componentInventory } from "./component-inventory.mjs";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";

const rootDir       = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const artifactsDir  = path.join(rootDir, "artifacts");
const checksumsOnly = process.argv.includes("--checksums-only");
const pkg           = JSON.parse(readFileSync(path.join(rootDir, "package.json"), "utf8"));

function runNpm(args, options = {}) {
    const npmExecPath = process.env.npm_execpath;
    if (typeof npmExecPath === "string" && npmExecPath.length > 0) {
        return execFileSync(process.execPath, [npmExecPath, ...args], {
            cwd:   rootDir,
            stdio: "inherit",
            ...options
        });
    }

    if (process.platform === "win32") {
        const quoted = args.map(arg => (/[\s"&|<>^()]/.test(arg) ? `"${arg.replace(/"/g, '\\"')}"` : arg)).join(" ");
        return execFileSync("cmd.exe", ["/d", "/s", "/c", `npm ${quoted}`], {
            cwd:   rootDir,
            stdio: "inherit",
            ...options
        });
    }

    return execFileSync("npm", args, {
        cwd:   rootDir,
        stdio: "inherit",
        ...options
    });
}

function runBuild() {
    runNpm(["run", "build"]);
}

function collectFiles(dir, out = []) {
    if (!existsSync(dir)) return out;
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
            collectFiles(full, out);
        } else {
            out.push(full);
        }
    }
    return out;
}

function hashBytes(bytes) {
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    const sha512 = createHash("sha512").update(bytes).digest("hex");
    const integrity = `sha512-${Buffer.from(sha512, "hex").toString("base64")}`;
    return { bytes: bytes.byteLength, sha256, sha512, integrity };
}

function hashDistAndPublishedFiles() {
    const distFiles = collectFiles(path.join(rootDir, "dist"));
    const staticFiles = [
        "package.json",
        "i18n.json",
        "validationRules.json",
        "LICENSE",
        "SECURITY.md",
        "README.md",
        "CHANGELOG.md",
        "documentation/README.md",
        "documentation/Usage.md",
        "documentation/Development.md",
        "documentation/AUDIT.md",
        "documentation/AUDIT.de.md",
        "documentation/Traceability.md",
        "documentation/Traceability.de.md",
        "documentation/audit-matrix.json",
        "documentation/software-boundaries.json",
        "documentation/invariants.json",
        "documentation/SoftwareAudit.md",
        "schemas/audit-matrix-v1.schema.json",
        "documentation/VerificationReport.md",
        "documentation/VerificationEvidencePackage.md",
        "documentation/LongTermVerification.md",
        "documentation/EvidenceEndorsements.md",
        "schemas/long-term-verification-v1.schema.json",
        "schemas/long-term-verification-v2.schema.json",
        "schemas/long-term-verification-v3.schema.json",
        "schemas/long-term-verification-v4.schema.json",
        "schemas/verification-evidence-package-v1.schema.json",
        "schemas/verification-evidence-package-v2.schema.json",
        "schemas/application-identity-v1.schema.json",
        "schemas/evidence-endorsement-v1.schema.json",
        "schemas/verification-decision-log-v1.schema.json",
        "schemas/verification-decision-log-v2.schema.json",
        "schemas/verification-decision-log-v3.schema.json",
        "schemas/verification-report-v1.schema.json",
        "schemas/verification-report-v2.schema.json",
        "schemas/verification-report-v3.schema.json",
        "schemas/verification-report-v4.schema.json",
        "schemas/verification-report-v5.schema.json",
        "schemas/verification-report-v6.schema.json",
        "schemas/verification-report-v7.schema.json",
        "documentation/CTR_EV_JCS.md"
    ].map(name => path.join(rootDir, name));

    const allFiles = [...distFiles, ...staticFiles]
        .map(full => ({
            full,
            rel: path.relative(rootDir, full).replace(/\\/g, "/")
        }))
        .sort((a, b) => a.rel.localeCompare(b.rel));

    const results = new Map();
    for (const file of allFiles) {
        const bytes  = readFileSync(file.full);
        const sha256 = createHash("sha256").update(bytes).digest("hex");
        const sha512 = createHash("sha512").update(bytes).digest("hex");
        results.set(file.rel, { bytes: bytes.byteLength, sha256, sha512 });
    }
    return results;
}

function packAndHashTarball(keepPath, hashes) {
    mkdirSync(artifactsDir, { recursive: true });
    const tempDir  = mkdtempSync(path.join(artifactsDir, "repro-pack-"));
    const cacheDir = path.join(tempDir, "npm-cache");
    try {
        const stdout = runNpm(
            ["pack", "--ignore-scripts", "--json", "--silent", "--cache", cacheDir, "--pack-destination", tempDir],
            { stdio: ["ignore", "pipe", "pipe"], encoding: "utf8" }
        );
        // npm 11 returns an array. npm 12 keys the result by package name.
        const packages = Object.values(JSON.parse(stdout));
        const [packed] = packages;
        if (packages.length !== 1 || packed?.name !== pkg.name || packed.version !== pkg.version ||
            typeof packed.filename !== "string" || path.basename(packed.filename) !== packed.filename ||
            !packed.filename.endsWith(".tgz") || !Array.isArray(packed.files))
            throw new Error("Unexpected npm pack result for " + pkg.name);
        const remaining = new Set(hashes.keys());
        for (const file of packed.files) {
            if (!remaining.delete(file.path)) throw new Error("Unexpected or duplicate npm pack entry " + file.path);
            if (hashes.get(file.path).bytes !== file.size) throw new Error("npm pack size mismatch for " + file.path);
        }
        if (remaining.size) throw new Error("Missing npm pack entries " + [...remaining].join(", "));
        const { filename } = packed;
        const tarballPath = path.join(tempDir, filename);
        const tgzBytes    = readFileSync(tarballPath);
        const tarBytes    = gunzipSync(tgzBytes);

        if (keepPath) {
            copyFileSync(tarballPath, path.join(artifactsDir, filename));
        }

        return {
            filename,
            relativePath: `artifacts/${filename}`,
            tgz:          hashBytes(tgzBytes),
            unpackedTar:  hashBytes(tarBytes)
        };
    } finally {
        rmSync(tempDir, { recursive: true, force: true });
    }
}

/**
 * Refuses a working tree whose files differ from what a checkout of the commit gives.
 *
 * Both passes below build in this working tree, so they agree with each other even when
 * the tree does not match the commit. That happened: three files had CRLF line endings on
 * disk while the repository holds them as LF, `git status` stayed clean because Git
 * normalises on comparison, and the source maps of 0.24.0 to 0.25.0 embedded the CRLF
 * sources. A build from a clean checkout of the tag then differed from the published one.
 * Outside a Git working tree (e.g. an exported source tree) there is nothing to compare.
 */
function requireCheckoutLineEndings() {
    let listing;
    try {
        listing = execFileSync("git", ["ls-files", "--eol", "-z"], { cwd: rootDir, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
    } catch {
        console.log("Not a Git working tree: line endings are not compared with a checkout.");
        return;
    }
    const differing = [];
    for (const entry of listing.split("\0").filter(Boolean)) {
        const tab = entry.indexOf("\t");
        const [index, worktree] = entry.slice(0, tab).trim().split(/\s+/);
        if (index === "i/lf" && (worktree === "w/crlf" || worktree === "w/mixed")) {
            differing.push(entry.slice(tab + 1));
        }
    }
    if (differing.length > 0) {
        console.error(`Reproducible build REFUSED: ${differing.length} file(s) have other line endings on disk than in the repository:`);
        for (const file of differing) {
            console.error(`  - ${file}`);
        }
        console.error("Check them out again (delete them, then `git checkout -- <file>`), so the build matches a clean checkout.");
        process.exit(1);
    }
}

requireCheckoutLineEndings();

let finalHashes;
let finalTarball;

if (checksumsOnly) {
    if (!existsSync(path.join(rootDir, "dist", "node", "index.js"))) {
        runBuild();
    }
    finalHashes  = hashDistAndPublishedFiles();
    finalTarball = packAndHashTarball(true, finalHashes);
} else {
    console.log("Reproducible build verification — Pass 1/2...");
    runBuild();
    const pass1        = hashDistAndPublishedFiles();
    const pass1Tarball = packAndHashTarball(false, pass1);

    console.log("Reproducible build verification — Pass 2/2...");
    runBuild();
    const pass2        = hashDistAndPublishedFiles();
    const pass2Tarball = packAndHashTarball(true, pass2);

    const mismatches = [];
    const allKeys = new Set([...pass1.keys(), ...pass2.keys()]);
    for (const rel of [...allKeys].sort()) {
        const a = pass1.get(rel);
        const b = pass2.get(rel);
        if (!a || !b || a.sha512 !== b.sha512) {
            mismatches.push({
                file:  rel,
                pass1: a?.sha512 ?? "<missing>",
                pass2: b?.sha512 ?? "<missing>"
            });
        }
    }

    if (pass1Tarball.unpackedTar.sha512 !== pass2Tarball.unpackedTar.sha512) {
        mismatches.push({
            file:  `${pass2Tarball.filename} (uncompressed .tar)`,
            pass1: pass1Tarball.unpackedTar.sha512,
            pass2: pass2Tarball.unpackedTar.sha512
        });
    }

    if (pass1Tarball.tgz.sha512 !== pass2Tarball.tgz.sha512) {
        mismatches.push({
            file:  `${pass2Tarball.filename} (compressed .tgz)`,
            pass1: pass1Tarball.tgz.sha512,
            pass2: pass2Tarball.tgz.sha512
        });
    }

    if (mismatches.length > 0) {
        console.error(`Reproducible build FAILED: ${mismatches.length} artifact(s) differed between Pass 1 and Pass 2:`);
        for (const item of mismatches) {
            console.error(`  - ${item.file}`);
            console.error(`      pass 1: ${item.pass1}`);
            console.error(`      pass 2: ${item.pass2}`);
        }
        process.exit(1);
    }

    finalHashes  = pass2;
    finalTarball = pass2Tarball;
    console.log(
        `Reproducible build PASSED: all ${finalHashes.size} published files and tarball ${finalTarball.filename} ` +
        `matched byte-for-byte across both clean builds.`
    );
}

mkdirSync(artifactsDir, { recursive: true });

const sha256Lines = [];
const sha512Lines = [];
const manifestFiles = {};

for (const [rel, info] of finalHashes.entries()) {
    sha256Lines.push(`${info.sha256}  ${rel}`);
    sha512Lines.push(`${info.sha512}  ${rel}`);
    manifestFiles[rel] = info;
}

const sha256Path        = path.join(artifactsDir, "SHA256SUMS.txt");
const sha512Path        = path.join(artifactsDir, "SHA512SUMS.txt");
const tarballSha256Path = path.join(artifactsDir, "TARBALL-SHA256SUMS.txt");
const tarballSha512Path = path.join(artifactsDir, "TARBALL-SHA512SUMS.txt");
const manifestPath      = path.join(artifactsDir, "build-manifest.json");

writeFileSync(sha256Path, sha256Lines.join("\n") + "\n", "utf8");
writeFileSync(sha512Path, sha512Lines.join("\n") + "\n", "utf8");
writeFileSync(tarballSha256Path, `${finalTarball.tgz.sha256}  ${finalTarball.relativePath}\n`, "utf8");
writeFileSync(tarballSha512Path, `${finalTarball.tgz.sha512}  ${finalTarball.relativePath}\n`, "utf8");
writeFileSync(manifestPath, JSON.stringify({
    package:      pkg.name,
    version:      pkg.version,
    platform:     process.platform,
    arch:         process.arch,
    nodeVersion:  process.version,
    reproducible: !checksumsOnly,
    verificationComponents: componentInventory(),
    fileCount:    finalHashes.size,
    files:        manifestFiles,
    tarball:      finalTarball
}, null, 2) + "\n", "utf8");

console.log(`Wrote checksum manifests (${finalHashes.size} files + tarball):`);
console.log(`  - ${path.relative(rootDir, sha256Path)}`);
console.log(`  - ${path.relative(rootDir, sha512Path)}`);
console.log(`  - ${path.relative(rootDir, tarballSha256Path)}`);
console.log(`  - ${path.relative(rootDir, tarballSha512Path)}`);
console.log(`  - ${path.relative(rootDir, manifestPath)}`);
console.log(`  - ${finalTarball.relativePath} (sha256=${finalTarball.tgz.sha256})`);
