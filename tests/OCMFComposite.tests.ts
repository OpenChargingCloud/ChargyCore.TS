/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.TS>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */


import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { compositePublicKeyFor, compositeSign } from "@vanaheimr/cose";
import { Chargy, OCMF, IsAChargeTransparencyRecord, VerificationResult, createVerificationReport,
    getOCMFSignatureDisplay, ocmfCompositeAlgorithms, type IMeterKeyBinding, type OCMFSignatureAlgorithm
} from "@open-charging-cloud/chargy-core";
import { profileKey } from "../src/OCMFKeyProfiles";
import meta from "./fixtures/POISession/provenance.json";

const sample = JSON.parse(readFileSync(new URL("./fixtures/POISession/completed-session-with-evse-proof.chargy", import.meta.url), "utf8")) as {
    ocmfBegin: string; ocmfEnd: string; publicKey: string
};
const begin = sample.ocmfBegin.split("|")[1] ?? "";
const end = sample.ocmfEnd.split("|")[1] ?? "";

interface Signer {
    key: Buffer;
    signPayload: (payload: string) => Buffer;
}

// Sign independently of the verification path. Node/OpenSSL handles the
// classical signatures and the prehash, Noble handles ML-DSA.
function signer(sa: OCMFSignatureAlgorithm): Signer {
    const pq = sa.includes("87") ? ml_dsa87 : sa.includes("65") ? ml_dsa65 : ml_dsa44;
    const pair = pq.keygen();
    if (sa.startsWith("ML-DSA-")) return {
        key: Buffer.from(pair.publicKey),
        signPayload: text => Buffer.from(pq.sign(Buffer.from(text), pair.secretKey))
    };
    const ec = sa.includes("ECDSA");
    const ed448 = sa.includes("Ed448");
    const legacy = { "ECDSA-secp192k1-SHA256": "secp192k1", "ECDSA-secp192r1-SHA256": "prime192v1", "ECDSA-secp256k1-SHA256": "secp256k1", "ECDSA-secp256r1-SHA256": "prime256v1" }[sa as string];
    const keys = ec ? generateKeyPairSync("ec", { namedCurve: legacy ?? (sa.includes("521") ? "secp521r1" : "secp384r1") }) :
        ed448 ? generateKeyPairSync("ed448") : generateKeyPairSync("ed25519");
    const spki = keys.publicKey.export({ type: "spki", format: "der" });
    const traditional = (message: Buffer): Buffer => sign(ec ? (legacy !== undefined ? "sha256" : sa.includes("521") ? "sha512" : "sha384") : null, message, keys.privateKey);
    if (!sa.startsWith("MLDSA")) return { key: spki, signPayload: text => traditional(Buffer.from(text)) };
    const label = Buffer.from("COMPSIG-" + sa);
    return {
        key: Buffer.concat([pair.publicKey, spki.subarray(ec ? -97 : ed448 ? -57 : -32)]),
        signPayload(text): Buffer {
            const digest = (ed448 ? createHash("shake256", { outputLength: 64 }) : createHash("sha512")).update(text).digest();
            const representative = Buffer.concat([Buffer.from("CompositeAlgorithmSignatures2025"), label, Buffer.of(0), digest]);
            return Buffer.concat([pq.sign(representative, pair.secretKey, { context: label }), traditional(representative)]);
        }
    };
}

function wire(payload: string, sa: OCMFSignatureAlgorithm, signature: Buffer, format: "hex" | "base64" = "hex"): string {
    return "OCMF|" + payload + "|" + JSON.stringify({ SA: sa, SE: format, SD: signature.toString(format) });
}

async function verify(text: string, key: Buffer): Promise<VerificationResult | undefined> {
    const result = await new OCMF(new Chargy({}, ["en"])).TryToParseOCMFDocument(text, key.toString("hex"), "hex");
    return IsAChargeTransparencyRecord(result) ? result.chargingSessions?.[0]?.measurements?.[0]?.values[0]?.result?.status : undefined;
}

describe("Composite OCMF verification", () => {
    test.each(ocmfCompositeAlgorithms)("%s requires both components over the original payload", async sa => {
        const { key, signPayload } = signer(sa);
        const sig = signPayload(begin);
        expect(await verify(wire(begin, sa, sig), key)).toBe(VerificationResult.ValidSignature);
        expect(await verify(wire(begin, sa, sig, "base64"), key)).toBe(VerificationResult.ValidSignature);
        expect(await verify(wire(begin, sa, sig).replace('"SE":"hex"', '"SE":"invalid"'), key)).not.toBe(VerificationResult.ValidSignature);
        expect(getOCMFSignatureDisplay({ SA: sa, SD: sig.toString("hex"), SE: "hex" }).valueLabel).toBe("raw");
        for (const pos of [0, sig.length - 1]) {
            const changed = Buffer.from(sig);
            changed[pos] = (changed[pos] ?? 0) ^ 1;
            expect(await verify(wire(begin, sa, changed), key)).not.toBe(VerificationResult.ValidSignature);
        }
        expect(await verify(wire(begin.replace("1000", "1001"), sa, sig), key)).not.toBe(VerificationResult.ValidSignature);
        expect(await verify(wire(begin, sa, sig.subarray(0, -1)), key)).not.toBe(VerificationResult.ValidSignature);
        expect(await verify(wire(begin, sa, sig), key.subarray(1))).not.toBe(VerificationResult.ValidSignature);
    });

    test("verifies the separate COSE library's MLDSA44-Ed25519 implementation", async () => {
        const sa = "MLDSA44-Ed25519-SHA512";
        const seed = new Uint8Array(64).fill(17);
        const key = Buffer.from(compositePublicKeyFor(sa, seed));
        const signature = Buffer.from(compositeSign(sa, Buffer.from(begin), seed));
        expect(await verify(wire(begin, sa, signature), key)).toBe(VerificationResult.ValidSignature);
        expect(await verify(wire(begin, "EdDSA-Ed25519", signature.subarray(-64)), key.subarray(-32))).not.toBe(VerificationResult.ValidSignature);
    });

    test.each(["ECDSA-secp192k1-SHA256", "ECDSA-secp192r1-SHA256", "ECDSA-secp256k1-SHA256", "ECDSA-secp256r1-SHA256", "ECDSA-secp384r1-SHA384", "ECDSA-secp521r1-SHA512", "EdDSA-Ed25519", "EdDSA-Ed448", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
        ...ocmfCompositeAlgorithms] as const)("checks %s through PTB, the meter binding and a report", async sa => {
        const { key, signPayload } = signer(sa);
        const algorithm = sa.replace(/^(ECDSA-secp\d+[kr]1)-SHA\d+$/, "$1");
        const authorized = profileKey(key.toString("hex"), ["hex"], algorithm);
        if (!authorized) throw new Error("Missing test profile");
        const spki = Buffer.from(authorized.spki, "hex");
        const id = createHash("sha256").update(spki).digest("hex");
        const container = { ...sample, publicKey: spki.toString("base64"),
            ocmfBegin: wire(begin, sa, signPayload(begin)), ocmfEnd: wire(end, sa, signPayload(end)) };
        const at = Date.parse(meta.generatedAt);
        const binding: IMeterKeyBinding = {
            evseId: meta.evseId, chargingStationId: "station", meterId: "meter", meterSerialNumber: meta.meterSerial,
            key: { id, idScheme: "sha256-spki", canonicalId: id, algorithm, encodings: ["SubjectPublicKeyInfo", "DER", "hex"], value: authorized.spki },
            evidence: { association: "historical-attestation", verifiedAt: at, validUntil: at + 1,
                measurementTimes: [Date.parse(meta.begin), Date.parse(meta.end)], roamingNetworkId: "test",
                roamingNetworkOperatorId: "test", commitId: "test", revision: 1, treeRoot: "test", keyStatementDigest: "test" }
        };
        const report = await createVerificationReport([{ name: "test.chargy", data: Buffer.from(JSON.stringify(container)) }],
            { meterKeyTrust: { association: "historical-attestation", evaluatedAt: at, bindings: [binding] } });
        const session = report.sessions[0];
        expect(session?.dimensions).toMatchObject({ signature: "valid", keyTrust: "verified" });
        expect(session?.dimensions.keyEvidence?.documents[0]?.sources[0]?.spkiSha256).toBe(id);
        expect(session?.measurements[0]?.readings[0]?.ocmf?.signatureAlgorithm).toBe(sa);
    });

    test.each([192, 256] as const)("does not confuse the meter keys of the two %i bit curves", size => {
        const [k1, r1] = (["k1", "r1"] as const).map(kind => signer(`ECDSA-secp${size}${kind}-SHA256`).key.toString("hex"));
        if (k1 === undefined || r1 === undefined) throw new Error("Missing test keys");
        const [koblitz, random] = [`ECDSA-secp${String(size)}k1`, `ECDSA-secp${String(size)}r1`];
        expect(profileKey(k1, ["hex"], koblitz)).toMatchObject({ spki: k1, verificationHex: k1, sa: koblitz + "-SHA256" });
        expect(profileKey(k1, ["hex"], random)).toBeUndefined();
        expect(profileKey(r1, ["hex"], koblitz)).toBeUndefined();
        // A bare point does not name its curve.
        expect(profileKey(r1.slice(-(size / 2 + 2)), ["hex"], random)).toBeUndefined();
    });
});
