/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

import {
    EVMcborValidationError,
    isCTREVMetrologicalPath,
    parseMetrologicalMeasurement
} from '../src/EVMetrologicalCBOR';
import { describe, expect, it } from 'vitest';
import {
    CoseAlgorithms,
    CoseCurves,
    CoseHeaders,
    CoseKey,
    CoseSign1,
    HeaderLabel
} from '@vanaheimr/cose';
import {
    cbor,
    decode as decodeCbor,
    encode as encodeCbor,
    encodeMetrologicalValue,
    hexToBytes,
    METROLOGICAL_VALUE_TAG,
    parseMetrologicalValue,
    type CborValue
} from '@vanaheimr/metrological-cbor';
import {
    countersignEVObjectCose,
    decodeMcborToEVObject,
    encodeEVObjectToMcbor,
    getSignatureSuite,
    signEVObjectCose,
    verifyEVObjectCose,
    type IClockComparisonValue,
    type IEVConfirmation,
    type IEVMeasurementValue,
    type IScheduledReadingRequest
} from '../src/index';


/** Helper to look up a nested value in a decoded CBOR AST by path. */
function getCborAtPath(root: CborValue, path: ReadonlyArray<string | number>): CborValue {
    let current: CborValue | undefined = root;
    for (const seg of path) {
        if (current === undefined)
            throw new Error(`Missing CBOR node at path ${path.join("/")}`);
        if (typeof seg === "number") {
            if (!cbor.isArray(current))
                throw new Error(`Expected CBOR array at path ${path.join("/")}`);
            current = current.items[seg];
        } else {
            if (!cbor.isMap(current))
                throw new Error(`Expected CBOR map at path ${path.join("/")}`);
            const entry = current.entries.find(([k]) => cbor.isText(k) && k.value === seg);
            current = entry?.[1];
        }
    }
    if (current === undefined)
        throw new Error(`Missing CBOR node at path ${path.join("/")}`);
    return current;
}


describe("CTR-EV Metrological CBOR (Tag 44252) and COSE_Sign1 + RFC 9338 Countersignature", () => {

    it("preserves uncertainty and coverage factor while converting the nominal energy", () => {
        const parsed = parseMetrologicalMeasurement("(68.420 ±0.310) kWh, k=2");
        expect(parsed?.energyJoules?.toString()).toBe("246312000");
        expect(parsed?.metrologicalValue.uncertainty).toMatchObject({
            magnitude: { mantissa: 310n, exponent: -3 },
            coverageFactor: { value: 2n }
        });
    });

    it("round-trips CTR-EV objects losslessly between Metrological Text JSON and CBOR Tag 44252", () => {

        const sample: IClockComparisonValue = {
            timestamp:              "2026-12-01T21:44:58.420Z",
            offset:                 "(120 ±25) ms",
            phase:                  "sessionStart",
            trigger:                "B",
            paginationId:           "CLK-SC-1",
            evSystemUptime:         "187872.340 s",
            peerSystemUptime:       "1488991.540 s",
            roundTripDelay:         "50 ms",
            measurementUncertainty: "25 ms",
            withinTolerance:        true
        };

        const mcborBytes = encodeEVObjectToMcbor(sample);
        const decoded    = decodeMcborToEVObject(mcborBytes);

        expect(decoded).toEqual(sample);
        // Byte-identical re-encoding (deterministic CBOR + Tag 44252)
        expect(encodeEVObjectToMcbor(decoded)).toEqual(mcborBytes);

        // Fully metrological EV measurement value: `value` and `uptime` become Tag 44252,
        // while `signatures[].value` remains a plain UTF-8 base64 string!
        const evReading: IEVMeasurementValue = {
            timestamp:    "2026-12-01T21:45:02.110Z",
            value:        "(48210.000 ±0.190) kWh, k=2",
            uptime:       "918204 s",
            statusMeter:  "OK",
            paginationId: "EV1",
            trigger:      "B",
            signatures: [
                {
                    keyId:     "urn:key:ev:1",
                    algorithm: "ECDSA-secp521r1-SHA512",
                    encodings: [ "Ecdsa-Sig-Value", "DER", "base64" ],
                    value:     "MIGIAkIB..."
                }
            ]
        };
        const readingMcbor = encodeEVObjectToMcbor(evReading);
        const readingDecoded = decodeMcborToEVObject(readingMcbor) as IEVMeasurementValue;
        expect(readingDecoded).toEqual(evReading);
        expect(readingDecoded.value).toBe("(48210.000 ±0.190) kWh, k=2");
        expect(readingDecoded.uptime).toBe("918204 s");
        expect(readingDecoded.signatures?.[0]?.value).toBe("MIGIAkIB...");

    });

    it("signs an EV confirmation as mCBOR + COSE_Sign1 (P-521 ES512), countersigns with RFC 9338 (P-256 ES256), and rejects tampering", () => {

        const evRawPair      = getSignatureSuite("ECDSA-P521").generateKeyPair();
        const stationRawPair = getSignatureSuite("ECDSA-P256").generateKeyPair();

        const evKey = CoseKey.fromPrivateScalar(CoseCurves.P521, evRawPair.privateKey, {
            algorithm: CoseAlgorithms.ES512
        });
        const stationKey = CoseKey.fromPrivateScalar(CoseCurves.P256, stationRawPair.privateKey, {
            algorithm: CoseAlgorithms.ES256
        });

        const confirmation: IEVConfirmation = {
            "@id":             "urn:ev-confirm:cose:1",
            sequenceNumber:    1,
            timestamp:         "2026-12-01T22:00:00.380Z",
            electricVehicleId: "urn:ev:pseudonym:7f9c2a1e",
            protocol:          "ISO15118-20",
            decision:          "rejected",
            errorCode:         "METERING_DEVIATION_EXCEEDED",
            description: {
                en: "Station meter reading exceeds vehicle measurement by 3.85 kWh.",
                de: "Stationszähler überschreitet Fahrzeugmessung um 3,85 kWh."
            },
            stationReadingRef: {
                energyMeterId:  "urn:meter:240008S",
                paginationId:   "T3",
                timestamp:      "2026-12-01T22:00:00.005Z",
                reading:        "(1307.620 ±0.350) kWh, k=2",
                rawPayloadHash: "sha256:e5c1f4"
            },
            evReadingRef: {
                energyMeterId: "urn:ev-meter:7f9c2a1e:dc-inlet",
                paginationId:  "EV3",
                timestamp:     "2026-12-01T22:00:00.012Z",
                reading:       "(48279.662 ±0.193) kWh, k=2"
            },
            comparisonSummary: {
                stationDelta: "38.700 kWh",
                evDelta:      "34.850 kWh",
                expectedLoss: "0.110 kWh",
                residual:     "3.740 kWh"
            }
        };

        // 1. EV signs as mCBOR + COSE_Sign1 (Tag 18)
        const evSignedBytes = signEVObjectCose(confirmation, evKey);

        // 2. Charging station countersigns with RFC 9338 CounterSignatureV2 (label 11)
        const countersignedBytes = countersignEVObjectCose(evSignedBytes, stationKey);

        // 3. Verify both signatures and lossless mCBOR payload
        const verified = verifyEVObjectCose<IEVConfirmation>(
            countersignedBytes,
            evKey.publicKey(),
            stationKey.publicKey()
        );

        expect(verified.verified).toBe(true);
        expect(verified.algorithm).toBe("ES512");
        expect(verified.countersignatureCount).toBe(1);
        expect(verified.countersignatureVerified).toBe(true);
        expect(verified.payload).toEqual(confirmation);
        expect(verified.payload?.stationReadingRef.reading).toBe("(1307.620 ±0.350) kWh, k=2");

        // 4. Tampering with a single byte breaks verification cleanly without throwing
        const tampered = new Uint8Array(countersignedBytes);
        const lastIndex = tampered.length - 1;
        tampered[lastIndex] = (tampered[lastIndex] ?? 0) ^ 0x01;

        const failed = verifyEVObjectCose<IEVConfirmation>(
            tampered,
            evKey.publicKey(),
            stationKey.publicKey()
        );
        expect(failed.verified).toBe(false);
        expect(failed.primaryVerified).toBe(false);

    });

    it("encodes exact CBOR Tag 44252 at schema paths while preserving free text, IDs, keys, signatures, and ISO 8601 uptime", () => {

        const doc = {
            name: "50 ms",
            energyMeters: [
                {
                    "@id": "urn:meter:ev:1",
                    measuringPoint: "inlet",
                    estimatedRelativeUncertainty: "0.4 %"
                }
            ],
            sampleMerkleRoot: {
                hashAlgorithm: "SHA-256",
                leafCount: 16,
                sampleInterval: "1000 ms",
                root: "abcdef"
            },
            values: [
                {
                    timestamp: "2026-12-01T21:45:02.110Z",
                    value: "(48210.000 ±0.190) kWh, k=2",
                    uptime: "918204 s",
                    contextTelemetry: {
                        voltage: "400.2 V",
                        current: "125.0 A",
                        socPercent: "54.5 %",
                        batteryTemperature: "301.15 K"
                    },
                    errors: [
                        { code: "ERR", value: "10 s", description: "12.5 kWh" }
                    ]
                }
            ],
            clockSample: {
                timestamp: "2026-12-01T21:45:02.110Z",
                offset: "120 ms",
                phase: "periodic",
                evSystemUptime: "P2DT4H11M12.340S",
                peerSystemUptime: "1488991.540 s"
            },
            scheduledRequest: {
                "@id": "urn:req:1",
                issuedAt: "2026-12-01T21:44:00Z",
                issuerRole: "chargingStation",
                targetRole: "electricVehicle",
                reason: "TariffChange",
                targetTimestamp: "2026-12-01T22:00:00Z",
                clockReference: "utc",
                maxTimeDeviation: "1000 ms",
                recurrence: {
                    interval: "15 min",
                    alignToClockBoundary: true
                },
                description: {
                    en: "10.5 kWh",
                    de: "50 ms"
                }
            } satisfies IScheduledReadingRequest,
            comparisonSummary: {
                customMetric: "0.250 kWh"
            },
            publicKeys: [
                { id: "urn:key:1", value: "500 ms" }
            ]
        };

        const encoded = encodeEVObjectToMcbor(doc);
        const ast     = decodeCbor(encoded);

        // Must be CBOR Tag 44252
        expect(cbor.isTagged(getCborAtPath(ast, ["energyMeters", 0, "estimatedRelativeUncertainty"]), METROLOGICAL_VALUE_TAG)).toBe(true);
        expect(cbor.isTagged(getCborAtPath(ast, ["sampleMerkleRoot", "sampleInterval"]), METROLOGICAL_VALUE_TAG)).toBe(true);
        expect(cbor.isTagged(getCborAtPath(ast, ["values", 0, "value"]), METROLOGICAL_VALUE_TAG)).toBe(true);
        expect(cbor.isTagged(getCborAtPath(ast, ["values", 0, "uptime"]), METROLOGICAL_VALUE_TAG)).toBe(true);
        expect(cbor.isTagged(getCborAtPath(ast, ["values", 0, "contextTelemetry", "voltage"]), METROLOGICAL_VALUE_TAG)).toBe(true);
        expect(cbor.isTagged(getCborAtPath(ast, ["values", 0, "contextTelemetry", "socPercent"]), METROLOGICAL_VALUE_TAG)).toBe(true);
        expect(cbor.isTagged(getCborAtPath(ast, ["clockSample", "offset"]), METROLOGICAL_VALUE_TAG)).toBe(true);
        expect(cbor.isTagged(getCborAtPath(ast, ["clockSample", "peerSystemUptime"]), METROLOGICAL_VALUE_TAG)).toBe(true);
        expect(cbor.isTagged(getCborAtPath(ast, ["scheduledRequest", "maxTimeDeviation"]), METROLOGICAL_VALUE_TAG)).toBe(true);
        expect(cbor.isTagged(getCborAtPath(ast, ["scheduledRequest", "recurrence", "interval"]), METROLOGICAL_VALUE_TAG)).toBe(true);
        expect(cbor.isTagged(getCborAtPath(ast, ["comparisonSummary", "customMetric"]), METROLOGICAL_VALUE_TAG)).toBe(true);

        // Must remain plain CBOR UTF-8 text (NOT Tag 44252)
        expect(cbor.isText(getCborAtPath(ast, ["name"]))).toBe(true);
        expect(cbor.isText(getCborAtPath(ast, ["clockSample", "evSystemUptime"]))).toBe(true);
        expect(cbor.isText(getCborAtPath(ast, ["scheduledRequest", "description", "en"]))).toBe(true);
        expect(cbor.isText(getCborAtPath(ast, ["scheduledRequest", "description", "de"]))).toBe(true);
        expect(cbor.isText(getCborAtPath(ast, ["values", 0, "errors", 0, "value"]))).toBe(true);
        expect(cbor.isText(getCborAtPath(ast, ["publicKeys", 0, "value"]))).toBe(true);

        // Schema-path helper sanity check
        expect(isCTREVMetrologicalPath(["recurrence", "interval"])).toBe(true);
        expect(isCTREVMetrologicalPath(["charge", "interval"])).toBe(false);
        expect(isCTREVMetrologicalPath(["description", "value"])).toBe(false);
        expect(isCTREVMetrologicalPath(["comparisonSummary", "stationDelta"])).toBe(true);

        // Lossless round-trip
        expect(decodeMcborToEVObject(encoded)).toEqual(doc);

    });

    it("rejects invalid mandatory metrological fields with their concrete JSON Pointer path on encode", () => {

        const badReading = {
            values: [
                {
                    timestamp: "2026-12-01T21:45:02.110Z",
                    value:     "not-a-physical-quantity"
                }
            ]
        };

        let thrown: unknown;
        try {
            encodeEVObjectToMcbor(badReading);
        } catch (err) {
            thrown = err;
        }
        expect(thrown).toBeInstanceOf(EVMcborValidationError);
        const valErr = thrown as EVMcborValidationError;
        expect(valErr.issues.some(i => i.path === "/values/0/value")).toBe(true);

        // Non-string mandatory metrological field
        let numericErr: unknown;
        try {
            encodeEVObjectToMcbor({ offset: 120 });
        } catch (err) {
            numericErr = err;
        }
        expect(numericErr).toBeInstanceOf(EVMcborValidationError);
        expect((numericErr as EVMcborValidationError).issues[0]?.path).toBe("/offset");

    });

    it("enforces explicit JCS signature round-trip contract when converting JCS-signed JSON to mCBOR", () => {

        // Non-canonical metrological text ("0010.0  kWh") that mCBOR normalizes to "10.0 kWh"
        const jcsSignedNonCanonical = {
            timestamp: "2026-12-01T21:45:02.110Z",
            value:     "0010.0  kWh",
            signatures: [
                {
                    keyId:     "urn:key:ev:1",
                    algorithm: "ECDSA-secp256r1-SHA256",
                    encodings: ["Ecdsa-Sig-Value", "DER", "base64"],
                    value:     "MEUCIQ..."
                }
            ]
        };

        // Default "strict" policy MUST fail closed rather than silently breaking JCS signatures
        expect(() => encodeEVObjectToMcbor(jcsSignedNonCanonical)).toThrow(EVMcborValidationError);

        // "stripSignatures" removes JCS signatures cleanly for COSE re-signing
        const strippedBytes   = encodeEVObjectToMcbor(jcsSignedNonCanonical, { jcsSignaturePolicy: "stripSignatures" });
        const strippedDecoded = decodeMcborToEVObject(strippedBytes) as Record<string, unknown>;
        expect(strippedDecoded["signatures"]).toBeUndefined();
        expect(strippedDecoded["value"]).toBe("10.0 kWh");

        // "allowRewrite" explicitly opts in to encoding despite lexical change
        const rewrittenBytes = encodeEVObjectToMcbor(jcsSignedNonCanonical, { jcsSignaturePolicy: "allowRewrite" });
        const rewrittenDecoded = decodeMcborToEVObject(rewrittenBytes) as Record<string, unknown>;
        expect(rewrittenDecoded["value"]).toBe("10.0 kWh");
        expect(Array.isArray(rewrittenDecoded["signatures"])).toBe(true);

    });

    it("verifies independent low-level CBOR Tag 44252, COSE_Sign1, and RFC 9338 countersignature byte vectors and rejects plain-text mandatory fields", () => {

        // Build an independent CBOR Tag 44252 payload WITHOUT using encodeEVObjectToMcbor
        const mvBytes = encodeMetrologicalValue(parseMetrologicalValue("12.345 kWh"));
        const mvNode  = decodeCbor(mvBytes);
        expect(cbor.isTagged(mvNode, METROLOGICAL_VALUE_TAG)).toBe(true);

        const rawValidPayload = encodeCbor(cbor.map([
            [cbor.text("timestamp"), cbor.text("2026-12-03T12:00:00Z")],
            [cbor.text("value"),     mvNode]
        ]));

        // Fixed deterministic keys (32-byte P-256 scalars)
        const evKey = CoseKey.fromPrivateScalar(
            CoseCurves.P256,
            hexToBytes("0000000000000000000000000000000000000000000000000000000000000001"),
            { algorithm: CoseAlgorithms.ES256 }
        );
        const stationKey = CoseKey.fromPrivateScalar(
            CoseCurves.P256,
            hexToBytes("0000000000000000000000000000000000000000000000000000000000000002"),
            { algorithm: CoseAlgorithms.ES256 }
        );
        const wrongStationKey = CoseKey.fromPrivateScalar(
            CoseCurves.P256,
            hexToBytes("0000000000000000000000000000000000000000000000000000000000000003"),
            { algorithm: CoseAlgorithms.ES256 }
        );

        // Sign independently with CoseSign1 + two countersignatures (one wrong, one right)
        const independentCose = CoseSign1
            .sign(rawValidPayload, evKey)
            .addCountersignature(wrongStationKey)
            .addCountersignature(stationKey)
            .toBytes();

        const verified = verifyEVObjectCose<{ timestamp: string; value: string }>(
            independentCose,
            evKey.publicKey(),
            stationKey.publicKey()
        );
        expect(verified.verified).toBe(true);
        expect(verified.primaryVerified).toBe(true);
        expect(verified.payload).toEqual({
            timestamp: "2026-12-03T12:00:00Z",
            value:     "12.345 kWh"
        });
        expect(verified.countersignatureCount).toBe(2);
        expect(verified.countersignatureVerified).toBe(true);
        expect(verified.countersignatures).toHaveLength(2);
        expect(verified.countersignatures[0]?.verified).toBe(false);
        expect(verified.countersignatures[1]?.verified).toBe(true);

        // Counter-test: same structure, but `value` encoded as plain UTF-8 text instead of Tag 44252
        const plainTextPayload = encodeCbor(cbor.map([
            [cbor.text("timestamp"), cbor.text("2026-12-03T12:00:00Z")],
            [cbor.text("value"),     cbor.text("12.345 kWh")]
        ]));

        expect(() => decodeMcborToEVObject(plainTextPayload)).toThrow(EVMcborValidationError);

        const signedPlainText = CoseSign1.sign(plainTextPayload, evKey).toBytes();
        const plainTextResult = verifyEVObjectCose(signedPlainText, evKey.publicKey());
        expect(plainTextResult.primaryVerified).toBe(true);
        expect(plainTextResult.verified).toBe(false);
        expect(plainTextResult.failureReason).toContain('"/value"');
        expect(plainTextResult.failureReason).toContain("44252");

    });

    it("supports detached COSE payloads through the same mCBOR decoder and strict Tag 44252 validation", () => {

        const evKey = CoseKey.fromPrivateScalar(
            CoseCurves.P256,
            hexToBytes("0000000000000000000000000000000000000000000000000000000000000011"),
            { algorithm: CoseAlgorithms.ES256 }
        );
        const stationKey = CoseKey.fromPrivateScalar(
            CoseCurves.P256,
            hexToBytes("0000000000000000000000000000000000000000000000000000000000000012"),
            { algorithm: CoseAlgorithms.ES256 }
        );

        const reading: IEVMeasurementValue = {
            timestamp: "2026-12-03T12:10:00Z",
            value:     "25.000 kWh",
            uptime:    "1200 s"
        };
        const detachedPayload = encodeEVObjectToMcbor(reading);
        const detachedCose    = signEVObjectCose(reading, evKey, { detachPayload: true });
        const countersigned   = countersignEVObjectCose(detachedCose, stationKey, { detachedPayload });

        // Verifying WITH detachedPayload succeeds and decodes payload
        const ok = verifyEVObjectCose<IEVMeasurementValue>(
            countersigned,
            evKey.publicKey(),
            stationKey.publicKey(),
            { detachedPayload }
        );
        expect(ok.verified).toBe(true);
        expect(ok.primaryVerified).toBe(true);
        expect(ok.countersignatureVerified).toBe(true);
        expect(ok.payload).toEqual(reading);

        // Verifying WITHOUT detachedPayload fails cleanly
        const missing = verifyEVObjectCose<IEVMeasurementValue>(
            countersigned,
            evKey.publicKey(),
            stationKey.publicKey()
        );
        expect(missing.verified).toBe(false);

        // Detached payload with plain-text reading (no Tag 44252) fails schema validation even if signed
        const badDetached = encodeCbor(cbor.map([
            [cbor.text("timestamp"), cbor.text("2026-12-03T12:10:00Z")],
            [cbor.text("value"),     cbor.text("25.000 kWh")]
        ]));
        const badDetachedCose = CoseSign1.sign(badDetached, evKey, { detachPayload: true }).toBytes();
        const badResult = verifyEVObjectCose(badDetachedCose, evKey.publicKey(), undefined, { detachedPayload: badDetached });
        expect(badResult.primaryVerified).toBe(true);
        expect(badResult.verified).toBe(false);
        expect(badResult.failureReason).toContain("44252");

    });

    it("handles malformed COSE envelopes and malformed countersignature headers (label 11) without throwing", () => {

        const evKey = CoseKey.fromPrivateScalar(
            CoseCurves.P256,
            hexToBytes("0000000000000000000000000000000000000000000000000000000000000021"),
            { algorithm: CoseAlgorithms.ES256 }
        );

        // 1. Totally invalid CBOR bytes
        const garbage = verifyEVObjectCose(new Uint8Array([0xff, 0x00, 0x01]), evKey.publicKey());
        expect(garbage.verified).toBe(false);
        expect(garbage.primaryVerified).toBe(false);
        expect(garbage.failureReason).toBeDefined();

        // 2. Valid COSE_Sign1 with malformed label 11 (countersignature) in unprotected header
        const payload = encodeEVObjectToMcbor({
            timestamp: "2026-12-03T12:20:00Z",
            value:     "1.500 kWh"
        });
        const signed = CoseSign1.sign(payload, evKey);
        const badUnprotected = new CoseHeaders([
            [cbor.int(HeaderLabel.counterSignatureV2), cbor.int(42)]
        ]);
        const malformedCsCose = new CoseSign1(
            signed.protectedHeaderBytes,
            badUnprotected,
            signed.payload,
            signed.signature,
            true
        ).toBytes();

        const result = verifyEVObjectCose(malformedCsCose, evKey.publicKey());
        expect(result.verified).toBe(false);
        expect(result.primaryVerified).toBe(true);
        expect(result.failureReason).toContain("countersignature");

    });

});
