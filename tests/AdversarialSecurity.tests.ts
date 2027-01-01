import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { describe, expect, test, vi } from "vitest";
import { DOMParser } from "@oozcitak/dom";
import { hexToBytes } from "@noble/hashes/utils.js";
import { CoseKey } from "@vanaheimr/cose";
import {
    Alfen,
    Chargy,
    decodeDERECDSASignature,
    decodeDERSubjectPublicKeyInfo,
    decodeMcborToEVObject,
    encodeEVObjectToMcbor,
    generateSignatureKeyPair,
    getSignatureSuite,
    IsAChargeTransparencyRecord,
    MAX_DECOMPRESSED_BYTES,
    OCMF,
    parseJSONWithoutDuplicateKeys,
    PCDF,
    SessionVerificationResult,
    VerificationResult,
    verifyEVObjectCose
} from "@open-charging-cloud/chargy-core";
import { checkXMLLimits } from "../src/ResourceLimits";
import coreI18n from "../i18n.json";
import { createTestChargy } from "./chargyTestRuntime";

vi.stubGlobal("DOMParser", DOMParser);
vi.stubGlobal("window", { navigator: { language: "en-US" } });

// 357-byte valid BZIP2 stream that decompresses to 51 MiB of NUL bytes (> MAX_DECOMPRESSED_BYTES).
const BZIP2_51_MIB_BOMB_BASE64 =
    "QlpoMTFBWSZTWX6yQ8QADQTAAMAAAAggACCkCDSoKjEqCo5igrJMprL9ZIeIABoJgAGAAAAQQABBSBBpUFRiVBUcxQVkmU1l+skPEAA0EwADAAAAIIAAgpAg0qCoxKgqOYoKyTKay/WSHiAAaCYABgAAAEEAAQUgQaVBUYlQVHMUFZJlNZfrJDxAANBMAAwAAACCAAIKQINKgqMSoKjmKCskymsv1kh4gAGgmAAYAAABBAAEFIEGlQVGJUFRzFBWSZTWX6yQ8QADQTAAMAAAAggACCkCDSoKjEqCo5igrJMprL9ZIeIABoJgAGAAAAQQABBSBBpUFRiVBUcxQVkmU1l+skPEAA0EwADAAAAIIAAgpAg0qCoxKgqOYoKyTKay/WSHiAAaCYABgAAAEEAAQUgQaVBUYlQVHMUFZJlNZYYYPJAATCNAAwAAAAIAIIAAwzAUppoQUbCIKPF3JFOFCQRK+TDw";

// Valid 54-byte BZIP2 stream decoding to "hello-bzip2-test".
const BZIP2_SMALL_VALID_BASE64 =
    "QlpoMTFBWSZTWWM8iigAAAMZgAACEAASZMwQIAAiAAyEDQNDH2LCHQgeyfF3JFOFCQYzyKKA";

function makeChargy(): Chargy {
    return createTestChargy(Chargy, {
        i18n:        coreI18n,
        uiLanguages: ["en", "de"]
    });
}

function fixtureText(relativePath: string): string {
    return readFileSync(new URL(`./fixtures/${relativePath}`, import.meta.url), "utf8");
}

function createMulberry32(seed: number): () => number {
    let state = seed >>> 0;
    return () => {
        state = (state + 0x6d2b79f5) >>> 0;
        let t = Math.imul(state ^ (state >>> 15), 1 | state);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

function buildMinimalZipWithHeader(entryName: string, compression: number, compressedSize: number, uncompressedSize: number, payload: Uint8Array): Uint8Array {
    const nameBytes = new TextEncoder().encode(entryName);
    const localLen  = 30 + nameBytes.length + payload.length;
    const cdLen     = 46 + nameBytes.length;
    const totalLen  = localLen + cdLen + 22;
    const out       = new Uint8Array(totalLen);
    const view      = new DataView(out.buffer);

    // Local file header
    view.setUint32(0, 0x04034b50, true);
    view.setUint16(4, 20, true);
    view.setUint16(8, compression, true);
    view.setUint32(18, compressedSize, true);
    view.setUint32(22, uncompressedSize, true);
    view.setUint16(26, nameBytes.length, true);
    out.set(nameBytes, 30);
    out.set(payload, 30 + nameBytes.length);

    // Central directory header
    const cdOff = localLen;
    view.setUint32(cdOff, 0x02014b50, true);
    view.setUint16(cdOff + 4, 20, true);
    view.setUint16(cdOff + 6, 20, true);
    view.setUint16(cdOff + 10, compression, true);
    view.setUint32(cdOff + 20, compressedSize, true);
    view.setUint32(cdOff + 24, uncompressedSize, true);
    view.setUint16(cdOff + 28, nameBytes.length, true);
    view.setUint32(cdOff + 42, 0, true);
    out.set(nameBytes, cdOff + 46);

    // End of central directory
    const eocdOff = cdOff + cdLen;
    view.setUint32(eocdOff, 0x06054b50, true);
    view.setUint16(eocdOff + 8, 1, true);
    view.setUint16(eocdOff + 10, 1, true);
    view.setUint32(eocdOff + 12, cdLen, true);
    view.setUint32(eocdOff + 16, cdOff, true);

    return out;
}

describe("Adversarial security & parser hardening (EU CRA / PTB)", () => {

    describe("Archive decompression limits (BZIP2 streaming bomb & STORED ZIP header lies)", () => {

        test("aborts a 51 MiB BZIP2 bomb during streaming decompression without OOM", async () => {
            const chargy   = makeChargy();
            const bombData = new Uint8Array(Buffer.from(BZIP2_51_MIB_BOMB_BASE64, "base64"));
            expect(bombData.byteLength).toBeLessThan(512);

            const result = await chargy.DetectAndConvertContentFormat([{
                name: "bomb.tar.bz2",
                type: "application/x-bzip2",
                data: bombData
            }]);

            expect(IsAChargeTransparencyRecord(result)).toBe(false);
        });

        test("decodes a valid small BZIP2 stream cleanly and fails closed on non-CTR payload", async () => {
            const chargy    = makeChargy();
            const smallData = new Uint8Array(Buffer.from(BZIP2_SMALL_VALID_BASE64, "base64"));

            const result = await chargy.DetectAndConvertContentFormat([{
                name: "sample.txt.bz2",
                type: "application/x-bzip2",
                data: smallData
            }]);

            expect(IsAChargeTransparencyRecord(result)).toBe(false);
        });

        test("rejects STORED ZIP entries that lie about uncompressedSize=0 while exceeding MAX_DECOMPRESSED_BYTES", async () => {
            const chargy   = makeChargy();
            const liedZip  = buildMinimalZipWithHeader(
                "../../evil.xml",
                0,
                MAX_DECOMPRESSED_BYTES + 1024,
                0,
                new Uint8Array(16)
            );

            const result = await chargy.DetectAndConvertContentFormat([{
                name: "lied.zip",
                type: "application/zip",
                data: liedZip
            }]);

            expect(IsAChargeTransparencyRecord(result)).toBe(false);
        });

    });

    describe("Duplicate JSON key rejection (parser-differential defense)", () => {

        test("parseJSONWithoutDuplicateKeys rejects plain, nested, and Unicode-escaped duplicate keys", () => {
            expect(parseJSONWithoutDuplicateKeys('{"a":1,"b":{"a":2},"c":["x","x"],"d":"k\\":,{}v"}')).toEqual({
                a: 1,
                b: { a: 2 },
                c: ["x", "x"],
                d: 'k":,{}v'
            });

            expect(() => parseJSONWithoutDuplicateKeys('{"RV":1,"RV":999}')).toThrow(/Duplicate JSON property key: RV/);
            expect(() => parseJSONWithoutDuplicateKeys('{"RD":[{"RV":1,"RV":999}]}')).toThrow(/Duplicate JSON property key: RV/);
            expect(() => parseJSONWithoutDuplicateKeys('{"RV":1,"\\u0052V":999}')).toThrow(/Duplicate JSON property key: RV/);
            expect(() => parseJSONWithoutDuplicateKeys('{"__proto__":1,"__proto__":2}')).toThrow(/Duplicate JSON property key: __proto__/);
        });

        test("rejects cryptographically valid signed OCMF payloads containing duplicate RV keys (plain & Unicode-escaped)", async () => {
            const chargy  = makeChargy();
            const suite   = getSignatureSuite("Ed25519");
            const keyPair = generateSignatureKeyPair("Ed25519");
            const pubHex  = Buffer.from(keyPair.publicKey ?? new Uint8Array(0)).toString("hex");

            const duplicatePayloads = [
                '{"FV":"1.0","GI":"TEST","GS":"M1","GV":"1.0","PG":"T1","MV":"ACME","MM":"M","MS":"123","MF":"1.0","IS":true,"IT":"NONE","ID":"","RD":[{"TM":"2026-01-01T10:00:00,000+0000 S","TX":"B","RV":1.0,"RV":999.0,"RI":"1-b:1.8.0","RU":"kWh","ST":"G"}]}',
                '{"FV":"1.0","GI":"TEST","GS":"M1","GV":"1.0","PG":"T1","MV":"ACME","MM":"M","MS":"123","MF":"1.0","IS":true,"IT":"NONE","ID":"","RD":[{"TM":"2026-01-01T10:00:00,000+0000 S","TX":"B","RV":1.0,"\\u0052V":999.0,"RI":"1-b:1.8.0","RU":"kWh","ST":"G"}]}'
            ];

            for (const rawPayload of duplicatePayloads)
            {
                const sigHex   = Buffer.from(suite.sign(new TextEncoder().encode(rawPayload), keyPair.privateKey)).toString("hex");
                const ocmfText = `OCMF|${rawPayload}|{"SA":"EdDSA-Ed25519","SD":"${sigHex}"}`;
                const result   = await new OCMF(chargy).TryToParseOCMFDocument(ocmfText, pubHex, "hex");
                expect(IsAChargeTransparencyRecord(result)).toBe(false);
            }

            // Also reject duplicate key in OCMF signature JSON block
            const cleanPayload = '{"FV":"1.0","GI":"TEST","GS":"M1","GV":"1.0","PG":"T1","MV":"ACME","MM":"M","MS":"123","MF":"1.0","IS":true,"IT":"NONE","ID":"","RD":[{"TM":"2026-01-01T10:00:00,000+0000 S","TX":"B","RV":1.0,"RI":"1-b:1.8.0","RU":"kWh","ST":"G"}]}';
            const cleanSigHex  = Buffer.from(suite.sign(new TextEncoder().encode(cleanPayload), keyPair.privateKey)).toString("hex");
            const dupSigOCMF   = `OCMF|${cleanPayload}|{"SA":"EdDSA-Ed25519","SD":"00","SD":"${cleanSigHex}"}`;
            const dupSigRes    = await new OCMF(chargy).TryToParseOCMFDocument(dupSigOCMF, pubHex, "hex");
            expect(IsAChargeTransparencyRecord(dupSigRes)).toBe(false);
        });

    });

    describe("Prototype pollution & hostile container resilience", () => {

        test("never pollutes Object.prototype across JSON entrypoints", async () => {
            const chargy = makeChargy();
            const hostilePayloads = [
                '{"__proto__":{"chargyPolluted":true},"constructor":{"prototype":{"chargyPolluted":true}}}',
                '{"@context":"https://open.charging.cloud/contexts/CTR+json","@id":"p","__proto__":{"chargyPolluted":true},"chargingSessions":[{"@id":"s","__proto__":{"chargyPolluted":true}}]}',
                '{"formatVersion":"1.0","__proto__":{"chargyPolluted":true},"chargeboxIdentifier":"X","publicKey":"AA==","ocmfBegin":"x","ocmfEnd":"y"}',
                '{"company_name":"CP","display_unit":3600,"minMaxAdj":[],"subtotal":0,"totalAmount":0,"additional_info":{"__proto__":{"chargyPolluted":true}}}',
                'OCMF|{"__proto__":{"chargyPolluted":true},"FV":"1.0"}|{"__proto__":{"chargyPolluted":true},"SD":"00"}'
            ];

            for (const payload of hostilePayloads)
            {
                await chargy.DetectAndConvertContentFormat([{
                    name: "hostile.json",
                    type: "application/json",
                    data: new TextEncoder().encode(payload)
                }]);
                expect(Object.prototype.hasOwnProperty.call(Object.prototype, "chargyPolluted")).toBe(false);
                expect(({} as Record<string, unknown>)["chargyPolluted"]).toBeUndefined();
            }
        });

        test("fails closed on truncated/corrupted ZIP, TAR, PDF, QR PNG, XML, and NUL-byte inputs", async () => {
            const chargy = makeChargy();

            // Craft a malformed TAR with huge/invalid octal size and path traversal
            const badTar = new Uint8Array(1024);
            badTar.set(new TextEncoder().encode("../../etc/passwd"), 0);
            badTar.set(new TextEncoder().encode("77777777777\0"), 124);
            badTar[156] = "0".charCodeAt(0);

            const hostileFiles: Array<{ name: string; type: string; data: Uint8Array }> = [
                { name: "trunc.zip",     type: "application/zip",     data: new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00]) },
                { name: "traversal.zip", type: "application/zip",     data: buildMinimalZipWithHeader("../../evil.txt", 0, 4, 4, new TextEncoder().encode("nope")) },
                { name: "corrupt.tar",   type: "application/x-tar",   data: badTar },
                { name: "trunc.pdf",     type: "application/pdf",     data: new TextEncoder().encode("%PDF-1.7\n1 0 obj\n<<") },
                { name: "corrupt.png",   type: "image/png",           data: new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]) },
                { name: "corrupt.svg",   type: "image/svg+xml",       data: new TextEncoder().encode("<svg><unclosed") },
                { name: "deep.xml",      type: "application/xml",     data: new TextEncoder().encode("<values>" + "<a/>".repeat(200) + "\0</values>") },
                { name: "nul.json",      type: "application/json",    data: new Uint8Array([0x7b, 0x00, 0x7d]) }
            ];

            for (const file of hostileFiles)
            {
                const result = await chargy.DetectAndConvertContentFormat([file]);
                if (IsAChargeTransparencyRecord(result))
                {
                    for (const session of result.chargingSessions ?? [])
                        expect(session.verificationResult?.status).not.toBe(SessionVerificationResult.ValidSignature);
                }
            }
        });

    });

    describe("Deterministic seeded fuzzing (ASN.1 DER, OCMF, Alfen, PCDF)", () => {

        test("500 seeded random & mutated DER inputs never crash ASN.1 decoders with unexpected errors", () => {
            const rand = createMulberry32(0xc4a26101);
            const validSPKI = Buffer.from(
                "3059301306072a8648ce3d020106082a8648ce3d03010703420004" + "11".repeat(64),
                "hex"
            );
            const validSig = Buffer.from("3006020101020101", "hex");

            for (let i = 0; i < 500; i++)
            {
                const useMutation = i % 2 === 0;
                const len = useMutation ? validSPKI.length : Math.floor(rand() * 140);
                const bytes = new Uint8Array(len);
                if (useMutation)
                {
                    bytes.set(validSPKI);
                    const flips = 1 + Math.floor(rand() * 4);
                    for (let f = 0; f < flips; f++)
                    {
                        const pos = Math.floor(rand() * bytes.length);
                        bytes[pos] = (bytes[pos] ?? 0) ^ (1 + Math.floor(rand() * 255));
                    }
                }
                else
                {
                    for (let b = 0; b < len; b++)
                        bytes[b] = Math.floor(rand() * 256);
                }

                try
                {
                    const spki = decodeDERSubjectPublicKeyInfo(bytes);
                    expect(spki.publicKey.length).toBeGreaterThan(0);
                }
                catch (err)
                {
                    expect(err).toBeInstanceOf(Error);
                }

                const sigBytes = new Uint8Array(validSig);
                const sigPos = Math.floor(rand() * sigBytes.length);
                sigBytes[sigPos] = (sigBytes[sigPos] ?? 0) ^ (1 + Math.floor(rand() * 255));
                try
                {
                    const sig = decodeDERECDSASignature(sigBytes);
                    expect(sig.rHex.length).toBeGreaterThan(0);
                    expect(sig.sHex.length).toBeGreaterThan(0);
                }
                catch (err)
                {
                    expect(err).toBeInstanceOf(Error);
                }
            }
        });

        test("seeded mutations of valid OCMF, Alfen, and PCDF fixtures never verify as ValidSignature", async () => {
            const rand   = createMulberry32(0xc4a26102);
            const chargy = makeChargy();

            const ocmfBase  = fixtureText("OCMF/OCMF-Testdata-01.ocmf").trim();
            const ocmfKey   = fixtureText("OCMF/OCMF-Testdata-01_publicKey.txt").trim();
            const alfenBase = fixtureText("ALFEN/signed-negative-scale.alfen").trim();
            const pcdfBase  = fixtureText("PCDF/pcdf-valid-session-01.pcdf").trim();

            const mutateChar = (input: string, minIdx: number, maxIdx: number): string => {
                const pos  = minIdx + Math.floor(rand() * Math.max(1, maxIdx - minIdx));
                const orig = input.charCodeAt(pos);
                const repl = orig === 0x30 ? "1" : "0";
                return input.slice(0, pos) + repl + input.slice(pos + 1);
            };

            const ocmfParser  = new OCMF(chargy);
            const alfenParser = new Alfen(chargy);
            const pcdfParser  = new PCDF(chargy);

            const ocmfPipe1 = ocmfBase.indexOf("|") + 1;
            const ocmfPipe2 = ocmfBase.lastIndexOf("|");

            for (let i = 0; i < 60; i++)
            {
                // Mutate OCMF signed payload
                const badOCMF = mutateChar(ocmfBase, ocmfPipe1 + 2, ocmfPipe2 - 2);
                const ocmfRes = await ocmfParser.TryToParseOCMFDocument(badOCMF, ocmfKey, "hex");
                if (IsAChargeTransparencyRecord(ocmfRes))
                {
                    for (const s of ocmfRes.chargingSessions ?? [])
                        for (const m of s.measurements ?? [])
                            for (const v of m.values)
                                expect(v.result?.status).not.toBe(VerificationResult.ValidSignature);
                }

                // Mutate Alfen base32 dataset/signature
                const badAlfen = mutateChar(alfenBase, 10, alfenBase.length - 4);
                const alfenRes = alfenParser.TryToParseALFENFormat(badAlfen, {});
                if (IsAChargeTransparencyRecord(alfenRes))
                {
                    const verified = await chargy.DetectAndConvertContentFormat([{
                        name: "mutated.alfen",
                        type: "text/plain",
                        data: new TextEncoder().encode(badAlfen)
                    }]);
                    if (IsAChargeTransparencyRecord(verified))
                        expect(verified.chargingSessions?.[0]?.verificationResult?.status).not.toBe(SessionVerificationResult.ValidSignature);
                }

                // Mutate PCDF signed fields (before "(SG:")
                const sgIdx   = pcdfBase.indexOf("(SG:");
                const badPCDF = mutateChar(pcdfBase, 10, sgIdx - 2);
                const pcdfRes = await pcdfParser.TryToParsePCDFDocument(badPCDF);
                if (IsAChargeTransparencyRecord(pcdfRes))
                {
                    for (const s of pcdfRes.chargingSessions ?? [])
                        for (const m of s.measurements)
                            for (const v of m.values)
                                expect(v.result?.status).not.toBe(VerificationResult.ValidSignature);
                }
            }
        });

        test("150 seeded mutations of frozen CTR-EV COSE_Sign1 & mCBOR never crash or falsely verify, and prototype-pollution keys do not pollute Object.prototype", () => {
            const rand = createMulberry32(0xc4a26103);
            const goldenCose = new Uint8Array(
                readFileSync(new URL("./fixtures/CTR-EV/confirmation-countersigned.cose", import.meta.url))
            );
            const keys = JSON.parse(fixtureText("CTR-EV/confirmation-countersigned.keys.json")) as {
                evPublicKeyCborHex:      string;
                stationPublicKeyCborHex: string;
            };
            const evPubKey = CoseKey.parse(hexToBytes(keys.evPublicKeyCborHex));
            const stPubKey = CoseKey.parse(hexToBytes(keys.stationPublicKeyCborHex));

            // Baseline golden fixture verifies cleanly
            expect(verifyEVObjectCose(goldenCose, evPubKey, stPubKey).verified).toBe(true);

            for (let i = 0; i < 150; i++)
            {
                const mutated = new Uint8Array(goldenCose);
                const mode = i % 3;
                if (mode === 0)
                {
                    // Flip 1..3 random bytes across headers/payload/signature
                    const flips = 1 + Math.floor(rand() * 3);
                    for (let f = 0; f < flips; f++)
                    {
                        const pos = Math.floor(rand() * mutated.length);
                        mutated[pos] = (mutated[pos] ?? 0) ^ (1 + Math.floor(rand() * 255));
                    }
                }
                else if (mode === 1)
                {
                    // Truncated prefix
                    const cut = Math.floor(rand() * (mutated.length - 1));
                    const res = verifyEVObjectCose(mutated.subarray(0, cut), evPubKey, stPubKey);
                    expect(res.verified).toBe(false);
                    continue;
                }
                else
                {
                    // Pure random CBOR/COSE bytes
                    const len = Math.floor(rand() * 120);
                    const noise = new Uint8Array(len);
                    for (let b = 0; b < len; b++) noise[b] = Math.floor(rand() * 256);
                    const res = verifyEVObjectCose(noise, evPubKey, stPubKey);
                    expect(res.verified).toBe(false);
                    try
                    {
                        decodeMcborToEVObject(noise);
                    }
                    catch (err)
                    {
                        expect(err).toBeInstanceOf(Error);
                    }
                    continue;
                }

                // Mutated COSE_Sign1 MUST never throw and MUST never verify with both primary & countersignature valid
                const res = verifyEVObjectCose(mutated, evPubKey, stPubKey);
                expect(res.verified && res.countersignatureVerified === true).toBe(false);
            }

            // Prototype-pollution keys in CTR-EV comparisonSummary must not pollute Object.prototype
            const hostile = JSON.parse('{"timestamp":"2026-12-03T12:00:00Z","value":"1.000 kWh","comparisonSummary":{"__proto__":"0.100 kWh"}}') as unknown;
            const encoded = encodeEVObjectToMcbor(hostile);
            decodeMcborToEVObject(encoded);
            expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
            expect(Object.prototype).not.toHaveProperty("polluted");
        });

    });


    describe("XML and compressed files of an import", () => {

        const importText = async (name: string, data: Uint8Array): Promise<string> => {
            const result = await makeChargy().DetectAndConvertContentFormat([{ name, data }]);
            return IsAChargeTransparencyRecord(result)
                ? result.chargingSessions?.[0]?.verificationResult?.status ?? "no session"
                : "no record";
        };
        const importXML = async (text: string): Promise<string> => importText("a.xml", new TextEncoder().encode(text));
        const safe = fixtureText("SAFE/SAFE-Testdata-02_withXMLNamespace.xml");

        test("nested elements end neither the import nor the process", async () => {
            expect(safe).toContain("<values");
            const verdict = await importXML(safe);
            expect(verdict).not.toBe("no record");
            for (const depth of [100, 1_000]) {
                const nested = "<a b='/>'>".repeat(depth) + "</a>".repeat(depth);
                expect(await importXML(nested)).toBe("no record");
                expect(await importXML("<!-- </a> --><?x </a> ?>" + nested)).toBe("no record");
                expect(await importXML("<a>".repeat(depth))).toBe("no record");
                // Beside readable values they change nothing, or the file is refused.
                expect([verdict, "no record"]).toContain(await importXML(safe.replace("</values>", nested + "</values>")));
            }
        });

        test("comments, processing instructions, CDATA and a document type beside the values change nothing", async () => {
            const verdict = await importXML(safe);
            const body    = safe.slice(safe.indexOf("<values"));
            const beside  = "<!-- <a> \" ' --><?x <a> ' ?><![CDATA[<a \"]]><b c='>' d=\"&lt;/b>\"/><e f = '1' ></e >";
            for (const prolog of ["<?xml version='1.0' encoding=\"UTF-8\" ?>", "", "<!DOCTYPE values>",
                                  "<!DOCTYPE values SYSTEM 'a.dtd' [<!-- ]> --><?x ]> ?><!ENTITY e \"]>\">] >"])
                expect(await importXML(prolog + body.replace("</values>", beside + "</values>"))).toBe(verdict);
        });

        const nested     = (depth: number): string => "<a>".repeat(depth) + "</a>".repeat(depth);
        const attributes = (count: number): string => "<a " + Array.from({ length: count }, (_, i) => `x${i.toString()}="1"`).join(" ") + "/>";

        test("100 levels and 128 attributes of an XML file are read, one more is refused", () => {
            expect(() => { checkXMLLimits(nested(100)); }).not.toThrow();
            expect(() => { checkXMLLimits(nested(101)); }).toThrow(/nesting depth/u);
            expect(() => { checkXMLLimits(attributes(128)); }).not.toThrow();
            expect(() => { checkXMLLimits(attributes(129)); }).toThrow(/attribute count/u);
        });

        test("no markup hides the levels of an XML file", () => {
            for (const part of ["<!-- </a> -->", "<?x </a> ?>", "<![CDATA[</a>]]>", "<b c='>' />"])
                expect(() => { checkXMLLimits(("<a>" + part).repeat(101) + "</a>".repeat(101)); }, part).toThrow(/nesting depth/u);
            // None of these is well-formed, and two readers could understand them differently.
            for (const part of ["<b c='</a>'/>", '<?xml version="?><!--"?>', '<!DOCTYPE a">', '<!DOCTYPE a [<!ENTITY e "]><!--">]>', '<?xml\u00a0a="?>',
                                '<a\u00a0b=">', "<!--", "<![CDATA[", "<a b='", "<?x", "<!DOCTYPE a [", "<!x>", "</>"])
                expect(() => { checkXMLLimits(part + nested(101)); }, part).toThrow();
        });

        test("large hostile XML files are refused within seconds", async () => {
            for (const text of [nested(100_000), "<a>".repeat(1_000_000), attributes(100_000), "<a" + " ".repeat(1_000_000),
                                "<!DOCTYPE" + " ".repeat(200_000), "<a " + "x".repeat(1_000_000), "<!--".repeat(250_000),
                                "<a b='" + "<".repeat(1_000_000), "<!DOCTYPE a [" + "'".repeat(1_000_001), "<".repeat(1_000_000)]) {
                const start = performance.now();
                expect(await importXML(text)).toBe("no record");
                expect(performance.now() - start, text.slice(0, 20)).toBeLessThan(5_000);
            }
        });

        test("entities are neither expanded nor fetched", async () => {
            const start  = safe.indexOf("<values");
            const signed = /<signedData[^>]*>([^<]+)</.exec(safe)?.[1] ?? "";
            expect(start).toBeGreaterThanOrEqual(0);
            expect(signed).not.toBe("");
            const document = (declarations: string, content: string): string =>
                `<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE values [${declarations}]>` + safe.slice(start).replace(signed, content);
            const levels = Array.from({ length: 12 }, (_, i) => `<!ENTITY e${(i + 1).toString()} "${`&e${i.toString()};`.repeat(10)}">`).join("");
            const before = performance.now();
            for (const text of [
                document(`<!ENTITY e "${signed}">`, "&e;"),
                document(`<!ENTITY e0 "lol">${levels}`, "&e12;"),
                document('<!ENTITY e SYSTEM "file:///etc/passwd">', "&e;"),
                document('<!ENTITY e SYSTEM "http://127.0.0.1:9/e">', "&e;")
            ]) expect(await importXML(text)).not.toBe(SessionVerificationResult.ValidSignature);
            expect(performance.now() - before).toBeLessThan(20_000);
        });

        // Only a valid header checksum makes a decompressed file a TAR.
        test.each([0, 1, 512, 5000])("a compressed record with %i further characters is not read as TAR", async padding => {
            const text   = fixtureText("chargeIT/chargeIT-Testdata-02.chargy").trim();
            const padded = new TextEncoder().encode(text + " ".repeat(padding));
            expect(padded.length).toBeGreaterThan(512);
            expect(await importText("session.json.gz", new Uint8Array(gzipSync(padded)))).toBe(SessionVerificationResult.ValidSignature);
        });

        test("damaged archives beside a valid record cost only themselves", async () => {
            const good  = { name: "good.chargy", data: new TextEncoder().encode(fixtureText("chargeIT/chargeIT-Testdata-02.chargy")) };
            const whole = new Uint8Array(gzipSync(good.data));
            for (const [name, data] of [
                ["damaged.gz",  Uint8Array.of(0x1f, 0x8b, 0x08, 0x00, 0x17, 0x42)],
                ["damaged.bz2", Uint8Array.of(0x42, 0x5a, 0x68, 0x39, 0x17, 0x42)],
                ["cut.gz",      whole.subarray(0, whole.length >> 1)],
                ["text.zip",    new TextEncoder().encode("This is not an archive!")],
                ["empty.tar",   new Uint8Array(1024)]
            ] as const) {
                expect(await importText(name, data), name).toBe("no record");
                const result = await makeChargy().DetectAndConvertContentFormat([{ name, data }, good]);
                if (!IsAChargeTransparencyRecord(result)) throw new Error(`${name} cost the valid record`);
                expect(result.chargingSessions?.map(session => session.verificationResult?.status), name).toEqual([SessionVerificationResult.ValidSignature]);
            }
        });
    });

});
