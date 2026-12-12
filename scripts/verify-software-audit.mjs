// Standalone verifier. Use a trusted copy and an independently provisioned public key.
// No package imports and no execution or extraction of the archive under review.
import { createHash, createPublicKey, sign, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const context = "ChargyCore.TS/software-audit/v1";

// The v1 packer puts an uncompressed manifest first. Only inspect the identity
// of a digest-approved candidate or a verified archive, never extract entries.
function matchesManifest(zip, {mode, revision, version}) {
    const bytes = Buffer.from(zip.buffer, zip.byteOffset, zip.byteLength);
    if (bytes.length < 43 || bytes.readUInt32LE(0) !== 0x04034b50 || bytes.readUInt16LE(8) !== 0 ||
        bytes.readUInt16LE(26) !== 13 || bytes.toString("utf8", 30, 43) !== "manifest.json") return false;
    const start = 43 + bytes.readUInt16LE(28);
    const size = bytes.readUInt32LE(18);
    if (size > 4 * 1024 * 1024 || start + size > bytes.length) return false;
    try {
        const id = JSON.parse(bytes.toString("utf8", start, start + size));
        return id.format === context && id.mode === mode && id.revision === revision && id.version === version &&
            (mode !== "release" || (id.modified === false && !!id.provider && id.provider === id.locked));
    } catch { return false; }
}

function statement(zip, {mode, revision, version}, key) {
    if (!["release", "preview"].includes(mode) || !/^[a-f0-9]{40}$/.test(revision) ||
        typeof version !== "string" || !/^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/.test(version) ||
        key.type !== "public" || key.asymmetricKeyType !== "ed25519") throw new Error("Invalid audit identity or key");
    return {
        context, mode, revision, version, algorithm: "Ed25519",
        signerSpkiSha256: createHash("sha256").update(key.export({type: "spki", format: "der"})).digest("hex"),
        bytes: zip.length,
        sha256: createHash("sha256").update(zip).digest("hex"),
        sha512: createHash("sha512").update(zip).digest("hex")
    };
}

export function signAudit(zip, identity, privateKey) {
    if (!matchesManifest(zip, identity)) throw new Error("Unexpected archive identity");
    const payload = statement(zip, identity, createPublicKey(privateKey));
    return { ...payload, signature: sign(null, Buffer.from(JSON.stringify(payload)), privateKey).toString("base64") };
}

export function verifyAudit(zip, envelope, publicKey, expected) {
    const payload = statement(zip, expected, publicKey);
    const signature = envelope?.signature;
    if (typeof signature !== "string" || Object.keys(envelope).length !== Object.keys(payload).length + 1 ||
        Object.keys(payload).some(k => envelope[k] !== payload[k])) return false;
    const raw = Buffer.from(signature, "base64");
    return raw.length === 64 && raw.toString("base64") === signature &&
        verify(null, Buffer.from(JSON.stringify(payload)), publicKey, raw) && matchesManifest(zip, expected);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    const [path, pin, revision, version, mode = "release"] = process.argv.slice(2);
    if (!version || process.argv.length > 7)
        throw new Error("Usage: node verify-software-audit.mjs ARCHIVE.zip TRUSTED_PUBLIC.pem COMMIT VERSION [preview|release]");
    const json = readFileSync(path + ".sig.json", "utf8");
    const envelope = JSON.parse(json);
    if (JSON.stringify(envelope, null, 2) + "\n" !== json ||
        !verifyAudit(readFileSync(path), envelope, createPublicKey(readFileSync(pin)), { revision, version, mode }))
        throw new Error("Software audit signature, archive, revision or release identity mismatch");
    console.log("Verified", mode, revision, version, envelope.signerSpkiSha256);
}
