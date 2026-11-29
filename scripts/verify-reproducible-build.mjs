import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir       = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const artifactsDir  = path.join(rootDir, "artifacts");
const checksumsOnly = process.argv.includes("--checksums-only");
const pkg           = JSON.parse(readFileSync(path.join(rootDir, "package.json"), "utf8"));

function runBuild() {
    const npmExecPath = process.env.npm_execpath;
    if (typeof npmExecPath === "string" && npmExecPath.length > 0) {
        execFileSync(process.execPath, [npmExecPath, "run", "build"], {
            cwd:   rootDir,
            stdio: "inherit"
        });
        return;
    }

    if (process.platform === "win32") {
        execFileSync("cmd.exe", ["/d", "/s", "/c", "npm run build"], {
            cwd:   rootDir,
            stdio: "inherit"
        });
        return;
    }

    execFileSync("npm", ["run", "build"], {
        cwd:   rootDir,
        stdio: "inherit"
    });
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

function hashDistAndPublishedFiles() {
    const distFiles = collectFiles(path.join(rootDir, "dist"));
    const staticFiles = [
        "package.json",
        "i18n.json",
        "validationRules.json",
        "LICENSE",
        "SECURITY.md"
    ].map(name => path.join(rootDir, name)).filter(existsSync);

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

let finalHashes;

if (checksumsOnly) {
    if (!existsSync(path.join(rootDir, "dist", "node", "index.js"))) {
        runBuild();
    }
    finalHashes = hashDistAndPublishedFiles();
} else {
    console.log("Reproducible build verification — Pass 1/2...");
    runBuild();
    const pass1 = hashDistAndPublishedFiles();

    console.log("Reproducible build verification — Pass 2/2...");
    runBuild();
    const pass2 = hashDistAndPublishedFiles();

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

    if (mismatches.length > 0) {
        console.error(`Reproducible build FAILED: ${mismatches.length} file(s) differed between Pass 1 and Pass 2:`);
        for (const item of mismatches) {
            console.error(`  - ${item.file}`);
            console.error(`      pass 1: ${item.pass1}`);
            console.error(`      pass 2: ${item.pass2}`);
        }
        process.exit(1);
    }

    finalHashes = pass2;
    console.log(`Reproducible build PASSED: all ${finalHashes.size} files matched byte-for-byte across both clean builds.`);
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

const sha256Path   = path.join(artifactsDir, "SHA256SUMS.txt");
const sha512Path   = path.join(artifactsDir, "SHA512SUMS.txt");
const manifestPath = path.join(artifactsDir, "build-manifest.json");

writeFileSync(sha256Path, sha256Lines.join("\n") + "\n", "utf8");
writeFileSync(sha512Path, sha512Lines.join("\n") + "\n", "utf8");
writeFileSync(manifestPath, JSON.stringify({
    package:      pkg.name,
    version:      pkg.version,
    nodeVersion:  process.version,
    reproducible: !checksumsOnly,
    fileCount:    finalHashes.size,
    files:        manifestFiles
}, null, 2) + "\n", "utf8");

console.log(`Wrote checksum manifests (${finalHashes.size} files):`);
console.log(`  - ${path.relative(rootDir, sha256Path)}`);
console.log(`  - ${path.relative(rootDir, sha512Path)}`);
console.log(`  - ${path.relative(rootDir, manifestPath)}`);
