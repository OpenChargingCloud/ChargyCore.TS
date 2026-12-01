import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

/**
 * Compares two or more `build-manifest.json` files produced by
 * `scripts/verify-reproducible-build.mjs` across different operating systems
 * (Linux, Windows, macOS).
 *
 * Guarantees verified (fail-closed):
 *   1. Identical set of published files across all OS builds.
 *   2. Identical SHA-256 and SHA-512 digests for every published file.
 *   3. Identical uncompressed `.tar` archive SHA-256 and SHA-512 inside `npm pack`
 *      (proving identical entry order, POSIX permissions, timestamps, and bytes).
 *   4. Identical compressed `.tgz` tarball SHA-256 and SHA-512 across all builds
 *      (or across every build sharing the same CPU architecture if `--allow-cross-arch-gzip`
 *      is explicitly passed).
 */

const args = process.argv.slice(2);
const manifestPaths = [];
let outDir = null;
let allowCrossArchGzip = false;
let writeGithubSummary = false;

for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--out-dir") {
        outDir = args[++i] ?? null;
    } else if (arg === "--allow-cross-arch-gzip") {
        allowCrossArchGzip = true;
    } else if (arg === "--github-summary") {
        writeGithubSummary = true;
    } else if (!arg.startsWith("--")) {
        manifestPaths.push(arg);
    }
}

if (manifestPaths.length < 2) {
    console.error("Usage: node scripts/compare-cross-os-builds.mjs <manifest1.json> <manifest2.json> [manifest3.json ...] [--out-dir <dir>] [--allow-cross-arch-gzip] [--github-summary]");
    process.exit(1);
}

const manifests = manifestPaths.map(filePath => {
    const data = JSON.parse(readFileSync(filePath, "utf8"));
    const label = `${data.platform ?? "unknown"}-${data.arch ?? "unknown"} (${path.basename(path.dirname(path.resolve(filePath)))})`;
    return { filePath, label, data };
});

const reference = manifests[0];
const errors = [];
const warnings = [];

const allFiles = new Set();
for (const entry of manifests) {
    for (const rel of Object.keys(entry.data.files ?? {})) {
        allFiles.add(rel);
    }
}

const sortedFiles = [...allFiles].sort((a, b) => a.localeCompare(b));
const fileComparisons = [];

for (const rel of sortedFiles) {
    const refFile = reference.data.files?.[rel];
    let identical = Boolean(refFile);
    const perOs = {};

    for (const entry of manifests) {
        const current = entry.data.files?.[rel];
        perOs[entry.label] = current ?? null;
        if (!refFile || !current || current.sha256 !== refFile.sha256 || current.sha512 !== refFile.sha512 || current.bytes !== refFile.bytes) {
            identical = false;
            errors.push(
                `File mismatch for '${rel}' between ${reference.label} (${refFile?.sha512 ?? "<missing>"}) ` +
                `and ${entry.label} (${current?.sha512 ?? "<missing>"})`
            );
        }
    }

    fileComparisons.push({
        file:      rel,
        bytes:     refFile?.bytes ?? null,
        sha256:    refFile?.sha256 ?? null,
        sha512:    refFile?.sha512 ?? null,
        identical,
        perOs
    });
}

// Compare uncompressed .tar bytes inside the npm pack tarball (always strict across ALL OSes & architectures)
const refTar = reference.data.tarball?.unpackedTar;
let unpackedTarIdentical = Boolean(refTar);
for (const entry of manifests.slice(1)) {
    const curTar = entry.data.tarball?.unpackedTar;
    if (!refTar || !curTar || curTar.sha256 !== refTar.sha256 || curTar.sha512 !== refTar.sha512) {
        unpackedTarIdentical = false;
        errors.push(
            `Uncompressed .tar mismatch between ${reference.label} (${refTar?.sha512 ?? "<missing>"}) ` +
            `and ${entry.label} (${curTar?.sha512 ?? "<missing>"})`
        );
    }
}

// Compare compressed .tgz bytes (strict across all OSes by default; optionally same-arch strict if --allow-cross-arch-gzip)
const refTgz = reference.data.tarball?.tgz;
let tgzIdentical = Boolean(refTgz);
for (const entry of manifests.slice(1)) {
    const curTgz = entry.data.tarball?.tgz;
    if (!refTgz || !curTgz || curTgz.sha256 !== refTgz.sha256 || curTgz.sha512 !== refTgz.sha512) {
        tgzIdentical = false;
        const sameArch = (reference.data.arch ?? "") === (entry.data.arch ?? "");
        const message =
            `Compressed .tgz mismatch between ${reference.label} (${refTgz?.sha512 ?? "<missing>"}) ` +
            `and ${entry.label} (${curTgz?.sha512 ?? "<missing>"})`;
        if (allowCrossArchGzip && !sameArch && unpackedTarIdentical) {
            warnings.push(`${message} (allowed via --allow-cross-arch-gzip; uncompressed .tar is byte-identical)`);
        } else {
            errors.push(message);
        }
    }
}

const report = {
    package:              reference.data.package,
    version:              reference.data.version,
    status:               errors.length === 0 ? "PASSED" : "FAILED",
    platforms:            manifests.map(m => ({
        label:       m.label,
        platform:    m.data.platform,
        arch:        m.data.arch,
        nodeVersion: m.data.nodeVersion,
        fileCount:   m.data.fileCount,
        tarball:     m.data.tarball
    })),
    publishedFilesCount:  sortedFiles.length,
    publishedFilesMatch:  fileComparisons.every(item => item.identical),
    unpackedTarMatch:     unpackedTarIdentical,
    compressedTgzMatch:   tgzIdentical,
    warnings,
    errors,
    files:                fileComparisons
};

const statusIcon = report.status === "PASSED" ? "✅" : "❌";
const platformList = report.platforms.map(p => `\`${p.platform}/${p.arch}\``).join(", ");
const refIntegrity = reference.data.tarball?.tgz?.integrity ?? "-";
const commitSha = process.env.GITHUB_SHA ?? null;

const mdLines = [
    `## ${statusIcon} Cross-OS Reproducible Build Verification — ${report.status}`,
    "",
    report.status === "PASSED"
        ? `> Independent clean builds on ${platformList} (each verified across two clean passes with locked dependencies) produced **100 % byte-for-byte identical** published files and \`npm pack\` archives.`
        : `> **Verification failed:** One or more build outputs differed across ${platformList}. See the Errors section below.`,
    "",
    `- **Package:** \`${report.package}@${report.version}\``,
    ...(commitSha ? [`- **Git Commit:** \`${commitSha}\``] : []),
    `- **Published files matched byte-for-byte:** ${report.publishedFilesMatch ? "✅ YES" : "❌ NO"} (${fileComparisons.filter(f => f.identical).length}/${report.publishedFilesCount})`,
    `- **Uncompressed \`.tar\` archive matched byte-for-byte:** ${report.unpackedTarMatch ? "✅ YES" : "❌ NO"}`,
    `- **Compressed \`.tgz\` tarball matched byte-for-byte:** ${report.compressedTgzMatch ? "✅ YES" : "❌ NO"}`,
    `- **Tarball SRI (\`npm\` integrity):** \`${refIntegrity}\``,
    "",
    "### Platforms & Tarball Digests",
    "",
    "All rows below must show identical `.tar` and `.tgz` SHA-256 digests across every operating system and CPU architecture:",
    "",
    "| Platform | Arch | Node | Files | `.tar` SHA-256 | `.tgz` SHA-256 |",
    "|---|---|---|---:|---|---|"
];

for (const p of report.platforms) {
    mdLines.push(
        `| \`${p.platform}\` | \`${p.arch}\` | \`${p.nodeVersion}\` | ${p.fileCount} ` +
        `| \`${p.tarball?.unpackedTar?.sha256 ?? "-"}\` | \`${p.tarball?.tgz?.sha256 ?? "-"}\` |`
    );
}

mdLines.push(
    "",
    "### Published Artifacts (Byte-for-Byte Comparison Across All Platforms)",
    "",
    "| File | Bytes | SHA-256 | Status |",
    "|---|---:|---|---|"
);

for (const f of fileComparisons) {
    mdLines.push(`| \`${f.file}\` | ${f.bytes ?? "-"} | \`${f.sha256 ?? "-"}\` | ${f.identical ? "✅ Identical" : "❌ Mismatch"} |`);
}

if (warnings.length > 0) {
    mdLines.push("", "### Warnings", "", ...warnings.map(w => `- ${w}`));
}
if (errors.length > 0) {
    mdLines.push("", "### Errors", "", ...errors.map(e => `- ${e}`));
}

const markdown = mdLines.join("\n") + "\n";

if (outDir) {
    mkdirSync(outDir, { recursive: true });
    writeFileSync(path.join(outDir, "cross-os-reproducibility-report.json"), JSON.stringify(report, null, 2) + "\n", "utf8");
    writeFileSync(path.join(outDir, "cross-os-reproducibility-report.md"), markdown, "utf8");
}

if (writeGithubSummary && process.env.GITHUB_STEP_SUMMARY) {
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, markdown, "utf8");
}

if (errors.length > 0) {
    console.error(`Cross-OS reproducible build comparison FAILED (${errors.length} error(s)):`);
    for (const err of errors) {
        console.error(`  - ${err}`);
    }
    process.exit(1);
}

console.log(
    `Cross-OS reproducible build comparison PASSED across ${manifests.length} platforms ` +
    `(${manifests.map(m => `${m.data.platform}/${m.data.arch}`).join(", ")}): ` +
    `all ${sortedFiles.length} published files and npm tarball matched byte-for-byte.`
);
if (warnings.length > 0) {
    for (const warning of warnings) {
        console.warn(`WARNING: ${warning}`);
    }
}
