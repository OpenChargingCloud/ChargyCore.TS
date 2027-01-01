import { readFileSync }        from "node:fs";
import { gzipSync }            from "node:zlib";
import { describe, expect, test } from "vitest";
import Decimal                 from "decimal.js";
import { p256 }                from "@noble/curves/nist.js";

import {
    AlfenCrypt01,
    BSMCrypt01,
    Chargy,
    EMHCrypt01,
    GDFCrypt01,
    IsAChargeTransparencyRecord,
    MAX_ARCHIVE_ENTRIES,
    MAX_ARCHIVE_NESTING_DEPTH,
    MAX_DECOMPRESSED_BYTES,
    MennekesCrypt01,
    OCMF,
    OCMFv1_x,
    SessionVerificationResult,
    VerificationResult,
    verifyDocumentSignatures,
    type ACrypt,
    type IChargingSession,
    type ICryptoResult,
    type IMeasurement,
    type IMeasurementValue,
    type JSONObject
} from "@open-charging-cloud/chargy-core";
import { createTestChargy } from "./chargyTestRuntime";


function createP256SPKI(uncompressedPoint: Uint8Array,
                        curveOIDBytes: Uint8Array = Uint8Array.from([ 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 ])): string {

    const ecPubKeyOID = Uint8Array.from([ 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 ]);
    const algIdBody   = new Uint8Array(ecPubKeyOID.length + curveOIDBytes.length);
    algIdBody.set(ecPubKeyOID, 0);
    algIdBody.set(curveOIDBytes, ecPubKeyOID.length);

    const algId = Uint8Array.from([ 0x30, algIdBody.length, ...algIdBody ]);
    const bitStr = Uint8Array.from([ 0x03, uncompressedPoint.length + 1, 0x00, ...uncompressedPoint ]);
    const spki = Uint8Array.from([ 0x30, algId.length + bitStr.length, ...algId, ...bitStr ]);

    return Buffer.from(spki).toString("hex");

}


function signOCMFPayloadP256(rawPayload: string, secretKey: Uint8Array): string {

    const sigBytes = p256.sign(new TextEncoder().encode(rawPayload), secretKey, {
        prehash: true,
        format:  "der"
    });
    const sigHex = Buffer.from(sigBytes).toString("hex").toUpperCase();

    return `OCMF|${rawPayload}|{"SA":"ECDSA-secp256r1-SHA256","SD":"${sigHex}"}`;

}


function buildZipWithDeclaredEntryCount(entryCount: number): Uint8Array {

    // Minimal ZIP EOCD (22 bytes) with arbitrary entry count and valid signature.
    const eocd = new Uint8Array(22);
    const view = new DataView(eocd.buffer);
    view.setUint32(0, 0x06054b50, true);
    view.setUint16(8, entryCount, true);
    view.setUint16(10, entryCount, true);
    view.setUint32(12, 0, true);
    view.setUint32(16, 0, true);
    view.setUint16(20, 0, true);
    return eocd;

}


describe("Priority 1 Security & Audit Hardening", () => {

    describe("DOM-free core separation (WELMEC 7.2 / PTB-A 50.7)", () => {

        test("CheckMeterPublicKeySignatureResult returns structured data without HTML markup", async () => {

            const chargy = createTestChargy(Chargy);
            const result = await chargy.CheckMeterPublicKeySignatureResult(
                { "@id": "CS-1" },
                { "@id": "EVSE-1" },
                { "@id": "M-1" },
                { algorithm: "secp256r1", value: "04" + "00".repeat(64) },
                { signer: "<img src=x onerror=alert(1)>", publicKey: "invalid", signature: "invalid" }
            );

            expect(result).toEqual({
                valid:  false,
                signer: "<img src=x onerror=alert(1)>"
            });

        });

        // The signed text was built and signed by hand, its members are in a fixed order.
        test("the signature of an operator covers the meter key and the place of the meter", async () => {

            const chargy    = createTestChargy(Chargy);
            const station   = { "@id": "DE*GEF*S1", softwareVersion: "1.0", address: { city: "Jena" }, description: { de: "Säule" },
                                geoLocation: { lat: 50, lng: 11 }, other: 1 };
            const evse      = { "@id": "DE*GEF*E1", sockets: [{ type: "2" }] };
            const meter     = { "@id": "0901454D48", vendor: "EMH", model: "eHZ", firmware: { version: "2.1", x: 1 }, signatureFormat: "f" };
            const key       = { algorithm: "secp192r1", format: "DER", value: "04AB" };
            const signature = { signer: "GraphDefined", timestamp: "2019-03-20T00:00:00Z", algorithm: "secp256r1", format: "DER",
                publicKey: "041e18532fd4754c02f3041d9c75ceb33b83ffd81ac7ce4fe882ccb1c98bc5896ea46c311c4e2ff40dd96a3653e6e45445d32dfe486eced75c7a90c6a18881c0a3",
                signature: "3045022100a1bf94ef130470df2fbc2c0529171f6e8cc630bc4923a22ac6fa07e5c6da700f02201bb945caaf56ebc9dc6b2ac75ef2413df2f69e2713d3ad67637d21f726ae31d4" };
            const check = async (change: { station?: object; evse?: object; meter?: object; key?: object; signature?: unknown } = {}): Promise<unknown> =>
                chargy.CheckMeterPublicKeySignatureResult({ ...station, ...change.station } as never, { ...evse, ...change.evse },
                                                          { ...meter, ...change.meter } as never, { ...key, ...change.key },
                                                          "signature" in change ? change.signature : signature);

            expect(await check()).toEqual({ valid: true, signer: "GraphDefined" });
            expect(await check({ station: { other: 2 } })).toEqual({ valid: true, signer: "GraphDefined" });
            for (const change of [{ key: { value: "04AC" } }, { meter: { "@id": "1" } }, { meter: { firmware: { version: "2.2" } } },
                                  { evse: { "@id": "DE*GEF*E2" } }, { station: { address: { city: "Gera" } } },
                                  { signature: { ...signature, timestamp: "2019-03-21T00:00:00Z" } }])
                expect(await check(change), JSON.stringify(change)).toEqual({ valid: false, signer: "GraphDefined" });
            expect(await check({ signature: "x" })).toMatchObject({ valid: false });
            expect(await check({ signature: null })).toBeNull();

        });

        test("OCMFv1_x.BuildMeasurementDetails returns a pure DOM-free model", async () => {

            const chargy   = createTestChargy(Chargy);
            const keyPair  = p256.keygen();
            const spkiHex  = createP256SPKI(p256.getPublicKey(keyPair.secretKey, false));
            const rawData  = JSON.stringify({
                FV: "1.0",
                GI: "TestVendor",
                GS: "GS-DOM-1",
                GV: "1.0",
                PG: "T1",
                MS: "METER-DOM-1",
                IS: true,
                IL: "TRUSTED",
                IT: "ISO14443",
                ID: "ABCD1234",
                RD: [
                    { TM: "2026-01-01T10:00:00,000+0100 S", TX: "B", RV: 1.5, RI: "1-b:1.8.0", RU: "kWh", ST: "G" }
                ]
            });
            const ocmfLine = signOCMFPayloadP256(rawData, keyPair.secretKey);
            const parsed   = await new OCMF(chargy).TryToParseOCMFDocument(ocmfLine, spkiHex, "hex");

            expect(IsAChargeTransparencyRecord(parsed)).toBe(true);
            if (!IsAChargeTransparencyRecord(parsed))
                return;

            const session     = parsed.chargingSessions?.[0];
            const measurement = session?.measurements?.[0];
            const value       = measurement?.values[0];
            expect(session).toBeDefined();
            expect(measurement).toBeDefined();
            expect(value).toBeDefined();
            if (session == null || measurement == null || value == null)
                return;

            measurement.chargingSession = session;
            value.measurement           = measurement;

            const verifier: ACrypt = new OCMFv1_x(chargy);
            const details          = await verifier.BuildMeasurementDetails(value);
            expect(details).not.toBeInstanceOf(Error);
            if (details instanceof Error)
                return;

            expect(details.intro.methodName).toBe("OCMFCrypt01");
            expect(details.plainText.kind).toBe("ocmf");
            expect(details.signatureCheck?.valid).toBe(true);

        });

    });


    describe("VerifyChargingSession fail-closed multi-measurement aggregation", () => {

        test("OCMFv1_x does not overwrite an earlier invalid measurement with a later valid one", async () => {

            const chargy  = createTestChargy(Chargy);
            const verifier = new OCMFv1_x(chargy);

            const invalidMeasurement: IMeasurement = {
                energyMeterId: "M1",
                name:          "ENERGY_TOTAL",
                obis:          "1-0:1.8.0",
                unit:          "kWh",
                scale:         0,
                values: [
                    { timestamp: "2026-01-01T10:00:00Z", value: new Decimal(1), result: { status: VerificationResult.InvalidSignature } },
                    { timestamp: "2026-01-01T11:00:00Z", value: new Decimal(2), result: { status: VerificationResult.ValidSignature } }
                ]
            };

            const validMeasurement: IMeasurement = {
                energyMeterId: "M1",
                name:          "ENERGY_TOTAL",
                obis:          "1-0:1.8.0",
                unit:          "kWh",
                scale:         0,
                values: [
                    { timestamp: "2026-01-01T10:00:00Z", value: new Decimal(1), result: { status: VerificationResult.ValidSignature } },
                    { timestamp: "2026-01-01T11:00:00Z", value: new Decimal(2), result: { status: VerificationResult.ValidSignature } }
                ]
            };

            const session: IChargingSession = {
                "@id":        "S-1",
                "@context":   "https://open.charging.cloud/contexts/SessionSignatureFormats/OCMFv1.0+json",
                measurements: [ invalidMeasurement, validMeasurement ]
            };

            const result = await verifier.VerifyChargingSession(session);
            expect(result.status).toBe(SessionVerificationResult.InvalidSignature);

        });

        test("Alfen, BSM, EMH, GDF and Mennekes preserve failure when a second measurement succeeds", async () => {

            const chargy = createTestChargy(Chargy);

            const verifiers: ACrypt[] = [
                new AlfenCrypt01(chargy),
                new BSMCrypt01(chargy),
                new EMHCrypt01(chargy),
                new GDFCrypt01(chargy),
                new MennekesCrypt01(chargy)
            ];

            for (const verifier of verifiers)
            {
                const tooShortMeasurement: IMeasurement = {
                    energyMeterId: "M1",
                    name:          "ENERGY_TOTAL",
                    obis:          "1-0:1.8.0",
                    unit:          "Wh",
                    scale:         0,
                    values: [
                        { timestamp: "2026-01-01T10:00:00Z", value: new Decimal(1) }
                    ]
                };

                const secondMeasurement: IMeasurement = {
                    energyMeterId: "M1",
                    name:          "ENERGY_TOTAL",
                    obis:          "1-0:1.8.0",
                    unit:          "Wh",
                    scale:         0,
                    values: [
                        { timestamp: "2026-01-01T10:00:00Z", value: new Decimal(1) },
                        { timestamp: "2026-01-01T11:00:00Z", value: new Decimal(2) }
                    ]
                };

                // Stub VerifyMeasurement so the second measurement validates cleanly;
                // the earlier failure must still win.
                const verifyStub = async (measurementValue: IMeasurementValue): Promise<ICryptoResult> => {
                    const res: ICryptoResult = { status: VerificationResult.ValidSignature };
                    measurementValue.result = res;
                    return Promise.resolve(res);
                };
                verifier.VerifyMeasurement = verifyStub;

                const session: IChargingSession = {
                    "@id":        "S-multi",
                    "@context":   "test",
                    measurements: [ tooShortMeasurement, secondMeasurement ]
                };

                const result = await verifier.VerifyChargingSession(session);
                expect(result.status).toBe(SessionVerificationResult.AtLeastTwoMeasurementsRequired);
            }

        });

    });


    describe("OCMF parser & SPKI validation hardening", () => {

        test("parses and verifies OCMF payloads containing braces and escaped quotes inside JSON strings", async () => {

            const keyPair     = p256.keygen();
            const pubPoint    = p256.getPublicKey(keyPair.secretKey, false);
            const spkiHex     = createP256SPKI(pubPoint);
            const rawPayload  = JSON.stringify({
                FV: "1.1",
                GI: `Vendor {A} "quoted" } | B`,
                GS: "GS-1",
                GV: "1.0",
                PG: "T1",
                MS: "METER-BRACE-1",
                IS: true,
                IL: "TRUSTED",
                IT: "ISO14443",
                ID: "ABCD1234",
                TT: "Tariff {special} } text",
                RD: [
                    { TM: "2026-01-01T10:00:00,000+0100 S", TX: "B", RV: 1.0, RI: "1-b:1.8.0", RU: "kWh", ST: "G" },
                    { TM: "2026-01-01T10:30:00,000+0100 S", TX: "E", RV: 11.5, RI: "1-b:1.8.0", RU: "kWh", ST: "G" }
                ]
            });

            const signedOCMF = signOCMFPayloadP256(rawPayload, keyPair.secretKey);
            const result     = await new OCMF(createTestChargy(Chargy)).TryToParseOCMFDocument(signedOCMF, spkiHex, "hex");

            expect(IsAChargeTransparencyRecord(result)).toBe(true);
            if (!IsAChargeTransparencyRecord(result))
                throw new Error("Expected a verified OCMF CTR");

            const values = result.chargingSessions?.[0]?.measurements?.[0]?.values ?? [];
            expect(values).toHaveLength(2);
            expect(values.every(v => v.result?.status === VerificationResult.ValidSignature)).toBe(true);

        });

        test("rejects unsupported OCMF algorithms as UnknownSignatureFormat rather than InvalidPublicKey", async () => {

            const keyPair    = p256.keygen();
            const spkiHex    = createP256SPKI(p256.getPublicKey(keyPair.secretKey, false));
            const rawPayload = JSON.stringify({
                FV: "1.0",
                GI: "TestVendor",
                GS: "GS-BP-1",
                GV: "1.0",
                PG: "T1",
                MS: "METER-BP-1",
                IS: true,
                IL: "TRUSTED",
                IT: "ISO14443",
                ID: "ABCD1234",
                RD: [
                    { TM: "2026-01-01T10:00:00,000+0100 S", TX: "B", RV: 1.0, RI: "1-b:1.8.0", RU: "kWh", ST: "G" },
                    { TM: "2026-01-01T10:30:00,000+0100 S", TX: "E", RV: 2.0, RI: "1-b:1.8.0", RU: "kWh", ST: "G" }
                ]
            });
            const sigBytes = p256.sign(new TextEncoder().encode(rawPayload), keyPair.secretKey, { prehash: true, format: "der" });
            const ocmfDoc  = `OCMF|${rawPayload}|{"SA":"ECDSA-brainpool256r1-SHA256","SD":"${Buffer.from(sigBytes).toString("hex").toUpperCase()}"}`;

            const result = await new OCMF(createTestChargy(Chargy)).TryToParseOCMFDocument(ocmfDoc, spkiHex, "hex");

            expect(IsAChargeTransparencyRecord(result)).toBe(true);
            if (!IsAChargeTransparencyRecord(result))
                throw new Error("Expected CTR carrying failed validation status");

            const valueResult = result.chargingSessions?.[0]?.measurements?.[0]?.values[0]?.result;
            expect(valueResult?.status).toBe(VerificationResult.UnknownSignatureFormat);
            expect((valueResult?.errors ?? []).map(e => e.code)).toContain("Verification_UnknownSignatureFormat");

        });

        test("rejects SPKI public keys whose curve OID does not match the OCMF signature algorithm", async () => {

            const keyPair    = p256.keygen();
            const pubPoint   = p256.getPublicKey(keyPair.secretKey, false);
            // secp256k1 OID (1.3.132.0.10) paired with an ECDSA-secp256r1-SHA256 signature.
            const wrongOID   = Uint8Array.from([ 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a ]);
            const wrongSPKI  = createP256SPKI(pubPoint, wrongOID);
            const rawPayload = JSON.stringify({
                FV: "1.0",
                GI: "TestVendor",
                GS: "GS-OID-1",
                GV: "1.0",
                PG: "T1",
                MS: "METER-OID-1",
                IS: true,
                IL: "TRUSTED",
                IT: "ISO14443",
                ID: "ABCD1234",
                RD: [
                    { TM: "2026-01-01T10:00:00,000+0100 S", TX: "B", RV: 1.0, RI: "1-b:1.8.0", RU: "kWh", ST: "G" },
                    { TM: "2026-01-01T10:30:00,000+0100 S", TX: "E", RV: 2.0, RI: "1-b:1.8.0", RU: "kWh", ST: "G" }
                ]
            });

            const signedOCMF = signOCMFPayloadP256(rawPayload, keyPair.secretKey);
            const result     = await new OCMF(createTestChargy(Chargy)).TryToParseOCMFDocument(signedOCMF, wrongSPKI, "hex");

            expect(IsAChargeTransparencyRecord(result)).toBe(true);
            if (!IsAChargeTransparencyRecord(result))
                throw new Error("Expected CTR carrying InvalidPublicKey status");

            const valueResult = result.chargingSessions?.[0]?.measurements?.[0]?.values[0]?.result;
            expect(valueResult?.status).toBe(VerificationResult.InvalidPublicKey);
            expect((valueResult?.errors ?? []).map(e => e.code)).toContain("Verification_PublicKeyDecodingFailed");

        });

    });


    describe("Archive extraction resource limits", () => {

        test("stops extracting nested archives beyond MAX_ARCHIVE_NESTING_DEPTH", async () => {

            let payload: Uint8Array = new TextEncoder().encode("OCMF|{}|{}");
            for (let depth = 0; depth < MAX_ARCHIVE_NESTING_DEPTH + 2; depth++)
                payload = new Uint8Array(gzipSync(payload));

            const result = await createTestChargy(Chargy).DetectAndConvertContentFormat([{
                name: "nested.gz.gz.gz.gz.gz.gz.gz",
                type: "application/gzip",
                data: payload
            }]);

            expect(IsAChargeTransparencyRecord(result)).toBe(false);

        });

        test("aborts gzip streams exceeding MAX_DECOMPRESSED_BYTES", async () => {

            const oversized  = new Uint8Array(MAX_DECOMPRESSED_BYTES + 1024 * 1024);
            const compressed = new Uint8Array(gzipSync(oversized));

            const result = await createTestChargy(Chargy).DetectAndConvertContentFormat([{
                name: "bomb.gz",
                type: "application/gzip",
                data: compressed
            }]);

            expect(IsAChargeTransparencyRecord(result)).toBe(false);

        });

        test("rejects ZIP archives declaring more than MAX_ARCHIVE_ENTRIES entries", async () => {

            const badZip = buildZipWithDeclaredEntryCount(MAX_ARCHIVE_ENTRIES + 1);
            const result = await createTestChargy(Chargy).DetectAndConvertContentFormat([{
                name: "many-entries.zip",
                type: "application/zip",
                data: badZip
            }]);

            expect(IsAChargeTransparencyRecord(result)).toBe(false);

        });

    });


    describe("DocumentSignatures immutability & excludedProperties visibility", () => {

        test("does not mutate caller excludedProperties and reports effective excludedProperties", () => {

            const fixture = JSON.parse(
                readFileSync(new URL("fixtures/ChargeTransparencyLive/ChargeTransparencyLiveLink_1.json", import.meta.url), "utf8")
            ) as JSONObject;

            const signatures = fixture["signatures"] as Array<JSONObject>;
            const firstSig   = signatures[0];
            if (firstSig === undefined)
                throw new Error("Expected at least one signature in fixture");

            const callerExcluded: string[] = [];
            const modifiedDoc: JSONObject = {
                ...fixture,
                signatures: [
                    {
                        ...firstSig,
                        signedData: {
                            ...(firstSig["signedData"] as JSONObject),
                            excludedProperties: callerExcluded
                        }
                    }
                ]
            };

            const result = verifyDocumentSignatures(modifiedDoc);

            // Caller's input array must remain untouched.
            expect(callerExcluded).toEqual([]);
            // Effective excluded properties are reported explicitly on the verification result.
            expect(result.signatures[0]?.excludedProperties).toEqual([ "signatures" ]);
            expect(result.signatures[0]?.status).toBe("validSignature");

        });

    });

});
