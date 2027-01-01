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

import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import Ajv from "ajv";
import { describe, expect, test } from "vitest";
import { CoseAlgorithms, CoseCurves, CoseHeaders, CoseKey, CoseSign1 } from "@vanaheimr/cose";
import { cbor, encode, jsonToMcbor, type JsonValue } from "@vanaheimr/metrological-cbor";
import {
    createVerificationReport, decodeVerificationReportMcbor, encodeVerificationReportToMcbor,
    parseVerificationReport, reproduceVerificationReport, serializeVerificationReport,
    createVerificationDecisionLog, serializeVerificationDecisionLog, verifyVerificationDecisionLog,
    signVerificationReportCose, verificationReportSchema, verifyVerificationReportCose,
    createVerificationEvidencePackage, reproduceEvidencePackage, evidencePolicySha256, createWWCPPOIEvidenceVerifier,
    verifyReportComponents, verificationReportSchemaV7, verificationReportContextV7, verificationDecisionLogContextV3,
    type IDocumentPublicKey, type IMeterKeyTrustPolicy, type IVerificationInventory, type IVerificationReportOptions,
    SessionVerificationResult, WarningLevel
} from "@open-charging-cloud/chargy-core";
import poiTrust from "./fixtures/VerificationReport/poi-trust.json";
import historical from "./fixtures/VerificationReport/historical.key-policy.json";
import { canonicalJSONBytes } from "../src/interfaces/CryptoUtils";
import packageInfo from "../package.json";
import packageLock from "../package-lock.json";
import schema from "../schemas/verification-report-v1.schema.json";

const name = "completed-session-with-evse-proof.chargy";
function fixture(path: string): Buffer {
    return readFileSync(new URL("./fixtures/" + path, import.meta.url));
}
function input(): { name: string; data: Buffer } {
    return { name, data: fixture("POISession/" + name) };
}
function sha256(bytes: Uint8Array | string): string {
    return createHash("sha256").update(bytes).digest("hex");
}
function testKey(): CoseKey {
    return CoseKey.fromPrivateScalar(CoseCurves.P256, new Uint8Array(32).fill(3), { algorithm: CoseAlgorithms.ES256 });
}

describe("Offline verification reports", () => {
    test("preserves report and decision bytes across input views and isolates the report instant", async () => {
        const filename = "chargeIT-Testdata-02.chargy";
        const original = fixture("chargeIT/" + filename);
        const padded = Buffer.concat([Buffer.of(1), original, Buffer.of(2)]);
        const verification = {
            validationRules: {chargingSession: {totalEnergy: {
                rule: [">=", "648.4", "Wh"] as [">=", string, string], level: WarningLevel.low
            }}}
        };
        const options = {...verification, createdAt: new Date(1793492181000)};
        const files = [{name: filename, data: Uint8Array.from(original).buffer}];
        const node = await createVerificationReport([{name: filename, data: padded.subarray(1, -1)}], options);
        const portable = await createVerificationReport(files, options);
        const undated = await createVerificationReport(files, verification);
        const log = serializeVerificationDecisionLog(createVerificationDecisionLog(node));
        expect(node.sessions[0]?.dimensions).toMatchObject({signature: "valid", totalEnergyPlausibility: "implausible"});
        expect(serializeVerificationReport(portable)).toBe(serializeVerificationReport(node));
        expect(encodeVerificationReportToMcbor(portable)).toEqual(encodeVerificationReportToMcbor(node));
        expect(serializeVerificationDecisionLog(createVerificationDecisionLog(portable))).toBe(log);
        expect(undated).toEqual({...node, createdAt: null});
        expect(verifyVerificationDecisionLog(log, undated)).toBe(false);
    });

    test("snapshots the exact input view, policy and verified readings before caller mutation", async () => {
        const original = input();
        const data = Buffer.concat([Buffer.of(1), original.data, Buffer.of(2)]).subarray(1, -1);
        const limit = { operator: ">", threshold: "10", unit: "kWh", level: WarningLevel.low } as const;
        const rule: [">", string, string] = [">", "10", "kWh"];
        const createdAt = new Date("2026-11-02T10:00:00Z");
        const pending = createVerificationReport([{ name: "D:\\private\\" + name, data }], {
            createdAt, validationRules: { chargingSession: { totalEnergy: { rule, level: limit.level } } }
        });
        data.fill(0);
        rule[1] = "1500";
        createdAt.setFullYear(2025);
        const report = await pending;
        expect(report.inputs).toEqual([{ name, mediaType: null, bytes: original.data.length, sha256: sha256(original.data) }]);
        expect(report.createdAt).toBe("2026-11-02T10:00:00.000Z");
        expect(report.policy.totalEnergy).toEqual(limit);
        expect(report.recordWarningCount).toBe(1);
        expect(report.sessions[0]).toMatchObject({
            status: SessionVerificationResult.InplausibleMeasurement,
            dimensions: { signature: "valid", keyTrust: "not-evaluated", totalEnergyPlausibility: "implausible" }
        });
        const measurement = report.sessions[0]?.measurements[0];
        expect(measurement?.energyDelta).toBe("39600000 J");
        const source = JSON.parse(original.data.toString()) as { ocmfBegin: string; ocmfEnd: string; publicKey: string };
        expect(measurement?.readings.map(r => r.ocmf?.documentSha256)).toEqual([sha256(source.ocmfBegin), sha256(source.ocmfEnd)]);
        expect(measurement?.readings[0]?.ocmf).toMatchObject({
            payloadSha256: "d19a88d74b7c9a87635dec91595270d67678fdba1ed1d05dd0caaa93ca544212",
            signatureAlgorithm: "ECDSA-secp256r1-SHA256",
            ecPointSha256: sha256(Buffer.from(source.publicKey, "base64").subarray(-65))
        });
        expect(Object.isFrozen(measurement?.readings[0])).toBe(true);
        expect(await reproduceVerificationReport(report, [original])).toBe(false);
        rule[1] = "10";
        expect(await reproduceVerificationReport(report, [original], {
            validationRules: { chargingSession: { totalEnergy: { rule, level: limit.level } } }
        })).toBe(true);
        expect(serializeVerificationReport(report)).not.toMatch(/PRIVATE|D:|OCMF[|]|contractId|certificate|publicKeys/);
    });

    test("distinguishes identical verification results over byte-different sources and different trust inputs", async () => {
        const file = input();
        const report = await createVerificationReport([file]);
        const additionalLF = { name, data: Buffer.concat([file.data, Buffer.of(10)]) };
        expect((await createVerificationReport([additionalLF])).sessions).toEqual(report.sessions);
        expect(await reproduceVerificationReport(report, [additionalLF])).toBe(false);
        expect(await reproduceVerificationReport(report, [file], { evPublicKeys: [] })).toBe(false);
        const ev = await createVerificationReport([{ name: "ev.json", data: fixture("CTR-EV/full-session-ctr-ev.json") }]);
        expect(ev.sessions[0]?.dimensions.ev).toBe("warning");
        expect(ev.sessions[0]?.evFindingCodes.length).toBeGreaterThan(0);
        expect(decodeVerificationReportMcbor(encodeVerificationReportToMcbor(ev))).toEqual(ev);
    });

    test("keeps repeated signed starts distinct from a complete charging transaction", async () => {
        const filename = "ptb-ocmf-testdata-01.json";
        const report = await createVerificationReport([{ name: filename, data: fixture("PTBContainer/" + filename) }]);
        const session = report.sessions[0];
        expect(session?.dimensions).toMatchObject({
            signature: "valid", completeness: "incomplete", timestampOrder: "non-increasing"
        });
        const readings = session?.measurements[0]?.readings;
        expect(readings?.[0]?.ocmf?.signatureAlgorithm).toBe("ECDSA-secp256r1-SHA256");
        expect(readings?.[1]?.ocmf).toEqual(readings?.[0]?.ocmf);
        const altered = parseVerificationReport(serializeVerificationReport(report).replace('"incomplete"', '"complete"'));
        expect(await reproduceVerificationReport(altered, [{ name: filename, data: fixture("PTBContainer/" + filename) }])).toBe(false);
    });

    test("preserves failures, mixed imports and absent data without fabricating a session", async () => {
        const invalid = { name: "bad.json", data: new TextEncoder().encode("{invalid}") };
        expect((await createVerificationReport([])).importStatus).toBe(SessionVerificationResult.NoChargeTransparencyRecordsFound);
        const failed = await createVerificationReport([invalid]);
        expect(failed.importStatus).toBe(SessionVerificationResult.InvalidSessionFormat);
        expect(failed.sessions).toEqual([]);
        expect((await createVerificationReport([input(), invalid])).invalidDataSetCount).toBe(1);
        await expect(createVerificationReport([{ name, path: "ignored" }])).rejects.toThrow(/bytes/);
        const url = await createVerificationReport([{ name: "url", data: Buffer.from("https://example.org/") }]);
        expect(url.importStatus).toBe("unsupported");
    });

    test("does not accept cached signatures, infer energy for voltage or confuse IDs with quantities", async () => {
        const ctr = {
            "@context": "https://open.charging.cloud/contexts/CTR+json", "@id": "1 Wh",
            chargingSessions: [{ "@id": "7 kWh", verificationResult: { status: "ValidSignature" },
                measurements: ["1.8.0", "2.8.0", "32.7.0"].map(obis => ({
                    energyMeterId: "1 J", name: obis, obis, scale: -3, unit: obis === "32.7.0" ? "V" : "Wh",
                    values: ["99999999999999999999.1234", "99999999999999999999.1235"].map(value =>
                        ({ value, result: { status: "ValidSignature" } }))
                })) }]
        };
        const data = new TextEncoder().encode(JSON.stringify(ctr)).buffer;
        const report = await createVerificationReport([{ name: "7 kWh", data }], { validationRules: {} });
        expect(report.policy.totalEnergy).toBeNull();
        expect(report.sessions[0]?.dimensions.signature).toBe("not-evaluated");
        expect(report.sessions[0]?.measurements.map(m => [m.direction, m.energyDelta])).toEqual([
            ["charge", "0.00036 J"], ["discharge", "0.00036 J"], [null, null]
        ]);
        expect(decodeVerificationReportMcbor(encodeVerificationReportToMcbor(report))).toEqual(report);
    });
});

describe("Verification report v1 interoperability", () => {
    const json = fixture("VerificationReport/ptb.json").toString();
    const mcbor = fixture("VerificationReport/ptb.mcbor");
    const cose = fixture("VerificationReport/ptb.cose");
    const signer = CoseKey.parse(fixture("VerificationReport/signer-public.cose"));

    test("validates the frozen schema and report, including software version on live reports", async () => {
        expect(schema).toEqual(verificationReportSchema);
        const validate = new Ajv().compile(schema);
        const frozen = parseVerificationReport(json);
        const live = await createVerificationReport([input()]);
        expect(validate(frozen)).toBe(true);
        expect(validate(live)).toBe(true);
        expect(live.software.version).toBe(packageInfo.version);
        expect(live).toEqual({ ...frozen, software: live.software });
        expect(serializeVerificationReport(frozen)).toBe(json);
        expect(encodeVerificationReportToMcbor(frozen)).toEqual(new Uint8Array(mcbor));
        expect(decodeVerificationReportMcbor(mcbor)).toEqual(frozen);
        expect(mcbor.toString("hex").match(/d9acdc/g)).toHaveLength(3);
        expect(validate({ ...frozen, trusted: true })).toBe(false);
        expect(() => signVerificationReportCose(frozen, testKey())).toThrow(/fresh/);
    });

    test("verifies the P-384 COSE fixture independently with OpenSSL using the signed byte string", () => {
        expect(sha256(cose)).toBe("9fb1c29973fde3849920fc73a7b1b2538652c63cfdd0639261c16e4acaa5beda");
        expect(signer.isPrivate).toBe(false);
        const envelope = CoseSign1.parse(cose);
        // COSE 0.17 hands out a copied Uint8Array, not a view of the Buffer.
        expect(envelope.payload).toEqual(new Uint8Array(mcbor));
        const sigStructure = encode(cbor.array([
            cbor.text("Signature1"), cbor.bytes(envelope.protectedHeaderBytes), cbor.bytes(new Uint8Array()), cbor.bytes(mcbor)
        ]));
        const point = Buffer.from(signer.publicKeyBytes());
        const key = createPublicKey({ format: "jwk", key: {
            kty: "EC", crv: "P-384", x: point.subarray(1, 49).toString("base64url"), y: point.subarray(49).toString("base64url")
        } });
        expect(verify("sha384", sigStructure, { key, dsaEncoding: "ieee-p1363" }, envelope.signature)).toBe(true);
        expect(verifyVerificationReportCose(cose, signer)).toEqual({
            verified: true, algorithm: "ES384", report: parseVerificationReport(json)
        });
    });

    test("rejects ambiguous JSON, inconsistent policy, invalid dates and missing quantity tags", () => {
        const report = parseVerificationReport(json);
        for (const change of [
            { "@context": "unknown" }, { extra: true }, { policySha256: "0".repeat(64) },
            { createdAt: "2026-02-30T00:00:00.000Z" }, { importStatus: "unsupported" },
            { recordWarningCount: -1 }, { recordId: "\uD800" }
        ]) expect(() => parseVerificationReport(JSON.stringify({ ...report, ...change }))).toThrow();
        expect(() => parseVerificationReport('{"createdAt":null,' + json.slice(1))).toThrow();
        expect(() => parseVerificationReport(json.replace('"valid":2', '"valid":1'))).toThrow(/counts/);
        expect(() => parseVerificationReport(json.replace('"valid":2', '"valid":1').replace('"invalid":0', '"invalid":1'))).toThrow(/counts/);
        expect(() => parseVerificationReport(json.replace('"status":"ValidSignature"', '"status":"InvalidSignature"'))).toThrow(/OCMF/);
        const plain = jsonToMcbor(report as unknown as JsonValue);
        expect(() => decodeVerificationReportMcbor(plain)).toThrow(/quantity tag/);
        expect(() => decodeVerificationReportMcbor(cose)).toThrow();
    });

    test("signs a report about invalid meter data and rejects wrong keys, changed bytes and detached envelopes", async () => {
        const corrupted = input().data.toString().replace(/\\"RV\\":1000/, '\\"RV\\":1001');
        const report = await createVerificationReport([{ name, data: Buffer.from(corrupted) }]);
        expect(report.sessions[0]?.dimensions.signature).toBe("invalid");
        const key = testKey();
        const unspecified = CoseKey.fromPrivateScalar(CoseCurves.P256, new Uint8Array(32).fill(3));
        expect(() => signVerificationReportCose(report, unspecified)).toThrow(/algorithm/);
        const signed = signVerificationReportCose(report, key);
        const other = CoseKey.fromPrivateScalar(CoseCurves.P256, new Uint8Array(32).fill(4), { algorithm: CoseAlgorithms.ES256 });
        expect(verifyVerificationReportCose(signed, other.publicKey()).verified).toBe(false);
        expect(verifyVerificationReportCose(signed, unspecified.publicKey()).verified).toBe(false);
        const checked = verifyVerificationReportCose(signed, key.publicKey());
        expect(checked.verified).toBe(true);
        if (!checked.verified) throw new Error("Missing verified report");
        expect(checked.report.sessions[0]?.dimensions.signature).toBe("invalid");
        expect(verifyVerificationReportCose(signed, signer).verified).toBe(false);
        const envelope = CoseSign1.parse(signed);
        const dirty = Buffer.from(signed);
        dirty[dirty.length - 1] = (dirty.at(-1) ?? 0) ^ 1;
        const unprotected = CoseHeaders.create(null, Uint8Array.of(42));
        const malformed = [
            new Uint8Array(), mcbor, dirty,
            new CoseSign1(envelope.protectedHeaderBytes, null, null, envelope.signature).toBytes(),
            new CoseSign1(envelope.protectedHeaderBytes, null, mcbor, envelope.signature).toBytes(),
            new CoseSign1(envelope.protectedHeaderBytes, unprotected, envelope.payload, envelope.signature).toBytes(),
            new CoseSign1(envelope.protectedHeaderBytes, null, envelope.payload, envelope.signature, false).toBytes(),
            CoseSign1.sign(mcbor, key).toBytes(),
            CoseSign1.signWithHeaders(jsonToMcbor({ bogus: true }), key, envelope.protectedHeader).toBytes()
        ];
        for (const bytes of malformed) {
            const result = verifyVerificationReportCose(bytes, key.publicKey());
            expect(result.verified).toBe(false);
            expect(result).not.toHaveProperty("report");
        }
    });

    test("omits explicit undefined properties in evPublicKeys when computing policySha256", async () => {
        const baseKey = {
            algorithm: "ECDSA-secp256r1",
            encodings: ["raw", "hex"],
            value:     "04" + "11".repeat(64),
            keyUsage:  ["signEVMeasurements"]
        };
        const withUndefined = {
            ...baseKey,
            id:              undefined,
            subject:         undefined,
            source:          undefined,
            certificateRole: undefined
        } as unknown as IDocumentPublicKey;

        const cleanReport = await createVerificationReport([input()], { evPublicKeys: [baseKey] });
        const undefReport = await createVerificationReport([input()], { evPublicKeys: [withUndefined] });

        expect(undefReport.policy.evPublicKeysSha256).toBe(cleanReport.policy.evPublicKeysSha256);
        expect(undefReport.policySha256).toBe(cleanReport.policySha256);
    });
});

declare const __CHARGY_COMPONENTS__: IVerificationInventory;

describe("Audit profile v7", () => {
    const options = { reportVersion: 7 } as const;

    test("binds outer costs without promoting them to signed readings in v7", async () => {
        const readings = fixture("ALFEN/signed-negative-scale.alfen").toString("utf8").trim().split(/\r?\n/);
        const price = (total: number): ReturnType<typeof input> => ({
            name: "session.chargy", data: Buffer.from(JSON.stringify({
                placeInfo: {evseId: "DE*BDO*74778874*1", geoLocation: {lat: 48, lon: 10},
                    address: {street: "Test", zipCode: "12345", town: "Test"}},
                signedMeterValues: readings.map(payload => ({"@context": "ALFEN", payload})),
                chargingTariffs: [{"@id": "T1"}], chargingPeriods: [{tariffId: "T1"}],
                totalCosts: {currency: "EUR", total}, costEvidence: {verification: "valid"}
            }))
        });
        const files = [price(1), price(900)];
        const report = await createVerificationReport(files, options);
        const [first, second] = report.sessions;
        expect(first?.dimensions.signature).toBe("valid");
        expect(second?.dimensions).toEqual(first?.dimensions);
        expect(first?.costEvidence?.map(item => item.field)).toEqual(["chargingTariffs", "chargingPeriods", "totalCosts"]);
        expect(first?.costEvidence?.[2]).toMatchObject({source: "alfen-container", meterSignature: "not-covered",
            verification: "not-evaluated", sourceSha256: report.inputs[0]?.sha256});
        expect(second?.costEvidence?.[2]?.valueSha256).not.toBe(first?.costEvidence?.[2]?.valueSha256);
        expect(createVerificationDecisionLog(report).decisions.filter(d => d.ruleId === "Billing.Evidence")).toHaveLength(6);
        const changed = serializeVerificationReport(report).replace('"meterSignature":"not-covered"', '"meterSignature":"not-evaluated"');
        expect(() => parseVerificationReport(changed)).toThrow();
        expect((await createVerificationReport(files)).sessions[0]).not.toHaveProperty("costEvidence");
    });

    test.each([
        ["001/001-01.ocmf", "573107047b4c8b742625938b5c8d1375e060f3c1282a4f4fb7843ba605f1a1e0"],
        ["001/001-02.ocmf", "1e494345fa12e01e735152ea967d4a45ae26dbece4abd761047719c915da59a2"],
        ["002/002-01.ocmf", "e961e4d65acaeb0a2df0a4ba7665f1a6988694e7f063b1bc420787bf2f658bac"],
        ["003/003-01.ocmf", "fddd39db73141c91db8a65d31ce16192f0f758f0f62db88360a512d68f2858b5"]
    ])("states a stable digest for the tariff that the tariff text of %s describes", async (name, digest) => {
        const report = await createVerificationReport([{ name: "a.ocmf", data: fixture("OCMF/BET_TariffTextExtension/" + name) }], options);
        expect(report.sessions[0]?.costEvidence?.map(item => [item.field, item.valueSha256])).toEqual([["chargingTariffs", digest]]);
    });

    test("names every file that decides and lets no record name its verifiers", async () => {
        const named = async (...files: Parameters<typeof createVerificationReport>[0]): Promise<(prefix: string) => string[]> => {
            const paths = (await createVerificationReport(files, options)).software.components?.bySession[0] ?? [];
            return prefix => paths.filter(path => path.startsWith("src/" + prefix));
        };
        const ocmf = await named({ name: "a.ocmf", data: fixture("OCMF/OCMF-Testdata-01.ocmf") });
        expect(ocmf("OCMF")).toEqual((await named(input()))("OCMF"));
        expect(ocmf("OCMF")).toContain("src/OCMF.ts");
        expect(ocmf("PCDF")).toEqual([]);

        const folder  = "DCC/dc-overbilling-60kwh/";
        const session = JSON.parse(fixture(folder + "session.json").toString("utf8")) as { chargingSessions: Record<string, unknown>[] };
        Object.assign(session.chargingSessions[0] ?? {}, { verifiedBy: ["src/PCDF.ts"] });
        const certified = await named({ name: "session.json", data: Buffer.from(JSON.stringify(session)) },
            ...["station-meter-dcc.xml", "ev-inlet-meter-dcc.xml"].map(name => ({ name, data: fixture(folder + name) })));
        expect(certified("DCC")).toEqual(["src/DCCCalibration.ts", "src/DCCDocuments.ts", "src/DCCSessionVerification.ts", "src/DCCVerification.ts"]);
        expect(certified("PCDF")).toEqual([]);
    });

    test("matches verifier source hashes and rejects inconsistent v7 inventories", async () => {
        const report = await createVerificationReport([input()], options);
        const components = report.software.components;
        const inventory = __CHARGY_COMPONENTS__;
        expect(verifyReportComponents(report, inventory)).toBe(true);
        expect(verifyReportComponents(report, {...inventory, sources: inventory.sources.slice(1)})).toBe(false);
        expect(verifyReportComponents(await createVerificationReport([input()]), inventory)).toBe(false);
        await expect(createVerificationReport([input()], {reportVersion: 8} as unknown as IVerificationReportOptions)).rejects.toThrow(/profile/);
        expect(components?.packageLockSha256).toBe(sha256(readFileSync(new URL("../package-lock.json", import.meta.url))));
        expect(components?.modules).toContainEqual({path: "src/OCMF.ts", sha256: sha256(readFileSync(new URL("../src/OCMF.ts", import.meta.url)))});
        expect(components?.modules.map(m => m.path)).not.toContain("src/Alfen.ts");
        const alfen = {name: "signed.alfen", data: fixture("ALFEN/signed-negative-scale.alfen")};
        const combined = await createVerificationReport([alfen, input()], options);
        const paths = combined.software.components?.bySession;
        expect(paths?.[0]).toContain("src/Alfen.ts");
        expect(paths?.[0]).not.toContain("src/OCMF.ts");
        expect(paths?.[1]).toEqual(components?.bySession[0]);
        const broken = {...combined, software: {...combined.software, components: {...combined.software.components, bySession: []}}};
        expect(() => parseVerificationReport(JSON.stringify(broken))).toThrow(/component/i);
        // Transitive copies used by DCC or WWCP-POI cannot stand in for the direct dependencies.
        for (const name of ["cose", "dcc", "metrological-cbor"] as const) {
            const direct = packageLock.packages[`node_modules/@vanaheimr/${name}`];
            expect(components?.dependencies).toContainEqual({
                purl: `pkg:npm/%40vanaheimr/${name}@${direct.version}`,
                integrity: direct.integrity
            });
        }
        const changed = serializeVerificationReport(report).replace(components?.packageLockSha256 ?? "", "0".repeat(64));
        expect(() => parseVerificationReport(changed)).toThrow(/component/i);
        expect((await createVerificationReport([], options)).software.components?.modules).toEqual([]);
    });

    test("accepts C# sources and NuGet packages only from ChargyCore.NET in v7", async () => {
        const report = await createVerificationReport([input()], options);
        const own = report.software.components;
        if (!own) throw new Error("Missing components");
        const contents = (text: string): string => sha256(text);
        const sources = [
            { path: "COSE.NET/COSE/COSESign1.cs", sha256: contents("a") },
            { path: "ChargyCore.NET/ChargyCore/Audit/VerificationReport.cs", sha256: contents("b") },
            { path: "ChargyCore.NET/ChargyCore/Formats/OCMF/OCMF.Types.cs", sha256: contents("c") }
        ];
        const dependencies = [
            { purl: "pkg:nuget/BouncyCastle.Cryptography@2.7.0", integrity: "sha512-" + "A".repeat(86) + "==" },
            { purl: "pkg:nuget/Newtonsoft.Json@13.0.4", integrity: "sha512-" + "B".repeat(86) + "==" }
        ];
        const build = { sourceTreeSha256: sha256(JSON.stringify(sources)), packageLockSha256: contents("packages.lock.json"), dependencies };
        const write = (name: string, paths: readonly string[], packages: readonly { purl: string; integrity: string }[]): string => {
            const inventory = {
                ...build, dependencies: packages, bySession: [paths],
                modules: paths.map(path => ({ path, sha256: sources.find(s => s.path === path)?.sha256 ?? contents(path) }))
            };
            const components = { ...inventory, sha256: sha256(canonicalJSONBytes(inventory)) };
            return JSON.stringify({ ...report, software: { name, version: "0.1.0", components } });
        };
        const net = "ChargyCore.NET", core = "@open-charging-cloud/chargy-core";
        const paths = sources.map(s => s.path);
        const validate = new Ajv().compile(verificationReportSchemaV7);

        const accepted = parseVerificationReport(write(net, paths, dependencies));
        expect(validate(accepted)).toBe(true);
        expect(verifyReportComponents(accepted, { ...build, sources })).toBe(true);
        expect(verifyReportComponents(accepted, __CHARGY_COMPONENTS__)).toBe(false);
        expect(decodeVerificationReportMcbor(encodeVerificationReportToMcbor(accepted))).toEqual(accepted);
        expect(verifyVerificationDecisionLog(serializeVerificationDecisionLog(createVerificationDecisionLog(accepted)), accepted)).toBe(true);
        expect(await reproduceVerificationReport(accepted, [input()], {})).toBe(false);

        // Digests are consistent in every case, so only the profile of the named implementation decides.
        const ownPaths = own.bySession[0] ?? [];
        expect(() => parseVerificationReport(write(core, ownPaths, own.dependencies))).not.toThrow();
        for (const refused of [
            write(core, paths, dependencies), write(core, paths, own.dependencies), write(core, ownPaths, dependencies),
            write(net, ownPaths, own.dependencies), write(net, ownPaths, dependencies), write(net, paths, own.dependencies),
            ...["Report.cs", "/a/Report.cs", "../a/Report.cs", "a/../Report.cs", "a//Report.cs", "a\\Report.cs", "C:/a/Report.cs",
                "a/.cs", "a/Report.csproj", "a/Report.cs\n"].map(path => write(net, [path], dependencies)),
            ...["pkg:nuget/Newtonsoft.Json", "pkg:nuget/a/b@1.0.0", "pkg:nuget/Newtonsoft.Json@1.0.0?x=y"].map(purl =>
                write(net, paths, [{ purl, integrity: "sha512-" + "A".repeat(86) + "==" }]))
        ]) {
            expect(() => parseVerificationReport(refused)).toThrow("Invalid Chargy verification report");
            expect(validate(JSON.parse(refused))).toBe(false);
        }
    });

    test("accepts Rust sources and crates only from ChargyCore.RS in v7", async () => {
        // Written by ChargyCore.RS 0.1.0 from the same bytes.
        const bytes = fixture("VerificationReport/chargycore-rs-v7.json");
        const report = parseVerificationReport(bytes.toString("utf8"));
        const components = report.software.components;
        if (!components) throw new Error("Missing components");
        expect(report.software).toMatchObject({ name: "ChargyCore.RS", version: "0.1.0" });
        expect(serializeVerificationReport(report)).toBe(bytes.toString("utf8"));
        expect(decodeVerificationReportMcbor(encodeVerificationReportToMcbor(report))).toEqual(report);
        const validate = new Ajv().compile(verificationReportSchemaV7);
        expect(validate(report)).toBe(true);
        const replay = await createVerificationReport([{ ...input(), name: "record.chargy" }], options);
        expect({ ...report, software: replay.software }).toEqual({ ...replay, createdAt: report.createdAt });
        expect(verifyReportComponents(report, __CHARGY_COMPONENTS__)).toBe(false);

        const write = (name: string, path: string, purl: string, integrity: string): string => {
            const inventory = {
                sourceTreeSha256: components.sourceTreeSha256, packageLockSha256: components.packageLockSha256,
                dependencies: [{ purl, integrity }], modules: [{ path, sha256: sha256(path) }], bySession: [[path]]
            };
            return JSON.stringify({ ...report, software: { name, version: "0.1.0",
                components: { ...inventory, sha256: sha256(canonicalJSONBytes(inventory)) } } });
        };
        const rust = "ChargyCore.RS", source = "src/formats/ocmf/mod.rs", crate = "pkg:cargo/p256@0.13.2";
        const checksum = "sha256-" + "A".repeat(43) + "=", commit = "git-" + "0".repeat(40);
        for (const integrity of [checksum, commit])
            expect(() => parseVerificationReport(write(rust, source, crate, integrity))).not.toThrow();
        const sha512 = "sha512-" + "A".repeat(86) + "==";
        for (const refused of [
            write("@open-charging-cloud/chargy-core", source, crate, checksum), write("ChargyCore.NET", source, crate, checksum),
            write(rust, "src/OCMF.ts", crate, checksum), write(rust, "ChargyCore.NET/ChargyCore/OCMF.cs", crate, checksum),
            write(rust, source, "pkg:npm/cbor@1.0.0", checksum), write(rust, source, "pkg:nuget/BouncyCastle@1.0.0", checksum),
            write(rust, source, crate, sha512), write(rust, source, crate, "git-" + "0".repeat(39)),
            ...["mod.rs", "/src/mod.rs", "src/../mod.rs", "src//mod.rs", "src/.rs", "src/mod.rs\n"].map(path => write(rust, path, crate, checksum))
        ]) {
            expect(() => parseVerificationReport(refused)).toThrow("Invalid Chargy verification report");
            expect(validate(JSON.parse(refused))).toBe(false);
        }
    });

    test("binds trust inputs and replays v7 with an independently approved VEP policy", async () => {
        const verification = { ...options, meterKeyTrust: {association: "historical-attestation", evaluatedAt: 1793492181000,
            verifiers: [createWWCPPOIEvidenceVerifier({...poiTrust, historical: {requirePublication: true}})]} } as const;
        const files = [{name: "historical.chargy", data: fixture("POISession/historical-session.chargy")}];
        const pin = evidencePolicySha256(verification);
        const report = await createVerificationReport(files, verification);
        expect(report.policy.trust?.configurationSha256).toBe(pin);
        expect(report.policy.trust?.anchors).toContainEqual({kind: "wwcp-root", sha256: sha256(JSON.stringify(poiTrust.trustAnchor))});
        expect(serializeVerificationReport(report)).not.toContain(poiTrust.trustAnchor);
        const bytes = await createVerificationEvidencePackage(files, {verification});
        const trust = {allowUnsigned: true};
        const replay = await reproduceEvidencePackage(bytes, {trust, approvedPolicySha256: pin});
        expect(replay.reproduced).toBe(true);
        expect(replay.actualReport).toEqual(report);
        await expect(reproduceEvidencePackage(bytes, {trust, approvedPolicySha256: "0".repeat(64)})).rejects.toThrow();
        expect(await reproduceVerificationReport(report, files, {})).toBe(false);
    });

    test("identifies historical meter assignments and rejects opaque trust providers", async () => {
        const meterKeyTrust = historical as IMeterKeyTrustPolicy;
        const report = await createVerificationReport([input()], {...options, meterKeyTrust});
        expect(report.policy.trust?.anchors[0]?.kind).toBe("meter-key");
        const changed = {...meterKeyTrust, evaluatedAt: meterKeyTrust.evaluatedAt + 1};
        expect(await reproduceVerificationReport(report, [input()], {meterKeyTrust: changed})).toBe(false);
        const opaque: IVerificationReportOptions = {...options, meterKeyTrust: {
            association: "current-snapshot", evaluatedAt: 1, verifiers: [{
                supportedContexts: [], policySha256: "0".repeat(64), verify(): never { throw new Error("not called"); }
            }]
        }};
        await expect(createVerificationReport([input()], opaque)).rejects.toThrow(/serializable/);
    });

    test("validates v7 and decision log v3 and round trips mCBOR and COSE", async () => {
        const report = await createVerificationReport([input()], options);
        expect(report["@context"]).toBe(verificationReportContextV7);
        const ajv = new Ajv();
        const schema7: unknown = JSON.parse(readFileSync(new URL("../schemas/verification-report-v7.schema.json", import.meta.url), "utf8"));
        expect(verificationReportSchemaV7).toEqual(schema7);
        const validate = ajv.compile(verificationReportSchemaV7);
        expect(validate(report)).toBe(true);
        expect(validate({...report, software: {name: report.software.name, version: report.software.version}})).toBe(false);
        const log = createVerificationDecisionLog(report);
        expect(log["@context"]).toBe(verificationDecisionLogContextV3);
        expect(ajv.compile(JSON.parse(readFileSync(new URL("../schemas/verification-decision-log-v3.schema.json", import.meta.url), "utf8")) as object)(log)).toBe(true);
        expect(verifyVerificationDecisionLog(serializeVerificationDecisionLog(log), report)).toBe(true);
        expect(decodeVerificationReportMcbor(encodeVerificationReportToMcbor(report))).toEqual(report);
        const key = testKey();
        expect(verifyVerificationReportCose(signVerificationReportCose(report, key), key.publicKey()).verified).toBe(true);
        expect(await reproduceVerificationReport(report, [input()])).toBe(true);
        const legacy = await createVerificationReport([input()]);
        expect(await reproduceVerificationReport(legacy, [input()], options)).toBe(true);
    });
});
