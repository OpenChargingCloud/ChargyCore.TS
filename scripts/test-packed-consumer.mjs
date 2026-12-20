import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const artifacts = path.join(root, "artifacts");
mkdirSync(artifacts, { recursive: true });
const consumer = mkdtempSync(path.join(artifacts, "packed-consumer-"));

try {
    const { name } = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8"));
    // npm 10 (bundled with Node 22) still runs the "prepare" script during
    // pack despite --ignore-scripts, and the build output of that script ends
    // up on stdout. So the archive is found in the fresh consumer directory
    // instead of being read from what npm prints.
    const packArgs = [
        "pack", "--ignore-scripts", "--silent",
        "--pack-destination", consumer,
        "--cache", path.join(consumer, ".npm-cache")
    ];
    if (process.env.npm_execpath) {
        execFileSync(process.execPath, [process.env.npm_execpath, ...packArgs], {
            cwd: root, stdio: ["ignore", "ignore", "inherit"]
        });
    } else {
        const npmBin = process.platform === "win32" ? "npm.cmd" : "npm";
        execFileSync(npmBin, packArgs, {
            cwd: root, stdio: ["ignore", "ignore", "inherit"], shell: process.platform === "win32"
        });
    }
    const archives = readdirSync(consumer).filter(file => file.endsWith(".tgz"));
    if (archives.length !== 1)
        throw new Error(`Expected exactly one packed archive in ${consumer}, found: ${archives.join(", ") || "none"}`);
    const filename = archives[0];

    // Only the published package is installed here. Its dependencies and the
    // test tooling are resolved from the enclosing, lockfile-based npm ci.
    const installed = path.join(consumer, "node_modules", name);
    mkdirSync(installed, { recursive: true });
    // Everything is passed to tar relative to the consumer directory and with
    // forward slashes: GNU tar (the one Git for Windows puts ahead of the system
    // bsdtar) reads an absolute Windows path such as "D:\..." as a remote
    // "host:path" and tries to resolve the drive letter as a host name.
    const relative = (to) => path.relative(consumer, to).split(path.sep).join("/");
    execFileSync("tar", ["-xf", relative(path.join(consumer, filename)),
                          "--strip-components=1", "-C", relative(installed)], { cwd: consumer });
    writeFileSync(path.join(consumer, "package.json"), JSON.stringify({ private: true, type: "module" }));

    for (const file of [
        "tests/browser/browser-entry.test.js",
        "tests/browser/consumer.mts",
        "tests/fixtures/CTR-EV/signed-reading.json",
        "tests/fixtures/CTR-EV/full-session-ctr-ev.json",
        "tests/fixtures/DCC/dc-overbilling-60kwh/session.json",
        "tests/fixtures/DCC/dc-overbilling-60kwh/station-meter-dcc.xml",
        "tests/fixtures/DCC/dc-overbilling-60kwh/ev-inlet-meter-dcc.xml",
        "tests/fixtures/DCC/dc-overbilling-60kwh/dcc-trust-policy.json",
        "tests/fixtures/chargeIT/chargeIT-Testdata-02.chargy",
        "tests/fixtures/POISession/historical-session.chargy",
        "tests/fixtures/POISession/composite/MLDSA65-ECDSA-P384-SHA512.chargy",
        "tests/fixtures/POISession/composite/policy.json",
        "tests/fixtures/VerificationReport/historical.key-policy.json",
        "tests/fixtures/VerificationReport/poi-trust.json",
        "tests/fixtures/ALFEN/ALFEN-Testdata-03_SAFEXMLContainer.xml",
        "tests/fixtures/ALFEN/ALFEN-Testdata-03_SAFEXMLContainer_asQRCode.png",
        "tests/fixtures/ALFEN/ALFEN-Testdata-03_SAFEXMLContainer_asQRCode.svg",
        "tests/fixtures/time/alfen.vep",
        "tests/fixtures/time/response.tsr",
        "tests/fixtures/time/tsa.der",
        "tests/fixtures/format-audit/edl.xml",
        "tests/fixtures/OCMF/OCMF-Testdata-01.ocmf",
        "tests/fixtures/OCMF/OCMF-Testdata-01_publicKey.txt",
        "tests/fixtures/SAFE/SAFE-Testdata-02_withXMLNamespace.pdf"
    ]) {
        const target = path.join(consumer, file);
        mkdirSync(path.dirname(target), { recursive: true });
        copyFileSync(path.join(root, file), target);
    }

    writeFileSync(path.join(consumer, "tsconfig.json"), JSON.stringify({
        compilerOptions: { module: "NodeNext", target: "ES2022", strict: true, skipLibCheck: false },
        files: ["tests/browser/consumer.mts"]
    }));
    execFileSync(process.execPath, [path.join(root, "node_modules/typescript/bin/tsc")], {
        cwd: consumer, stdio: "inherit"
    });
    execFileSync(process.execPath, ["tests/browser/consumer.mjs"], { cwd: consumer, stdio: "inherit" });

    execFileSync(process.execPath, [
        path.join(root, "node_modules/vitest/vitest.mjs"), "run", "--config", "vitest.browser.config.ts",
        "--browser", ...process.argv.slice(2)
    ], {
        cwd: root, stdio: "inherit",
        env: { ...process.env, CHARGY_CONSUMER_DIR: path.relative(root, consumer).split(path.sep).join("/") }
    });
} finally {
    rmSync(consumer, { recursive: true, force: true });
}
