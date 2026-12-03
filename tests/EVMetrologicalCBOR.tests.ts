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

import { parseMetrologicalMeasurement } from '../src/EVMetrologicalCBOR';
import { describe, expect, it } from 'vitest';
import {
    CoseAlgorithms,
    CoseCurves,
    CoseKey
} from '@vanaheimr/cose';
import {
    countersignEVObjectCose,
    decodeMcborToEVObject,
    encodeEVObjectToMcbor,
    getSignatureSuite,
    signEVObjectCose,
    verifyEVObjectCose,
    type IClockComparisonValue,
    type IEVConfirmation,
    type IEVMeasurementValue
} from '../src/index';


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

    });

});
