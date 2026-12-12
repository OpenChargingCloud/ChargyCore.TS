// Release signer deliberately imports only Node built-ins and the standalone verifier.
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { signAudit, verifyAudit } from "./verify-software-audit.mjs";

export function writeSignature(path, identity, privateKey, expectedDigest, expectedSigner) {
    const bytes = readFileSync(path);
    const publicKey = createPublicKey(privateKey);
    if (identity.mode === "release") {
        const sha256 = value => createHash("sha256").update(value).digest("hex");
        if (sha256(bytes) !== expectedDigest ||
            sha256(publicKey.export({type: "spki", format: "der"})) !== expectedSigner)
            throw new Error("Unexpected release archive or signing key");
    }
    const envelope = signAudit(bytes, identity, privateKey);
    const output = identity.mode === "preview" ? dirname(path) : resolve("artifacts/software-audit");
    mkdirSync(output, {recursive: true});
    const zip = resolve(output, basename(path));
    if (zip !== path) writeFileSync(zip, bytes);
    writeFileSync(zip + ".sig.json", JSON.stringify(envelope, null, 2) + "\n");
    writeFileSync(zip + ".public.pem", publicKey.export({type: "spki", format: "pem"}));
    copyFileSync(new URL("./verify-software-audit.mjs", import.meta.url), resolve(output, "verify-software-audit.mjs"));
    if (!verifyAudit(readFileSync(zip), JSON.parse(readFileSync(zip + ".sig.json")), publicKey, identity))
        throw new Error("Audit verification after signing failed");
    console.log("Verified", identity.mode, zip, envelope.signerSpkiSha256);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    const [revision, version, digest] = process.argv.slice(2);
    if (!/^[0-9a-f]{40}$/.test(revision) || !/^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/.test(version) ||
        !/^[0-9a-f]{64}$/.test(digest) || !process.env.CHARGY_AUDIT_SIGNER_SHA256)
        throw new Error("Expected approved COMMIT VERSION ZIP_SHA256 and CHARGY_AUDIT_SIGNER_SHA256");
    const path = resolve("artifacts/audit-candidate/chargy-core-" + version + "-" + revision.slice(0, 12) + "-release.zip");
    const pem = process.env.CHARGY_AUDIT_SIGNING_KEY || readFileSync(process.env.CHARGY_AUDIT_KEY_FILE);
    writeSignature(path, {mode: "release", revision, version}, createPrivateKey(pem), digest, process.env.CHARGY_AUDIT_SIGNER_SHA256);
}
