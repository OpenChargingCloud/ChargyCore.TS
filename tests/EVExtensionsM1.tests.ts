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

import { describe, expect, it } from 'vitest';
import {
    alignEVTimestampToPeer,
    bytesToBase64,
    bytesToHex,
    canonicalJSONBytes,
    CloneCTR,
    computeCanonicalObjectHash,
    computeStationToMeterOffset,
    CTREVExtensionContext,
    getSignatureSuite,
    interpolateClockOffset,
    parseMetrologicalDurationToMs,
    verifyClockComparisonSeries,
    verifyEVMeasurementSeries,
    verifySessionEVData,
    type IChargeTransparencyRecord,
    type IChargingSession,
    type IClockComparisonSeries,
    type IClockComparisonValue,
    type IDocumentSignature,
    type IEVMeasurement,
    type IEVMeasurementValue,
    type JSONObject
} from '../src/index';


function signObjectJCS(
    obj:                JSONObject,
    keyId:              string,
    algorithm:          "ECDSA-secp256r1-SHA256" | "ECDSA-secp521r1-SHA512" | "EdDSA-Ed448",
    privateKey:         Uint8Array,
    excludedProperties: Array<string>,
    signerRole:         string,
    certificateRole?:   string
): IDocumentSignature {

    const suiteName = algorithm === "ECDSA-secp256r1-SHA256"
                          ? "ECDSA-P256"
                          : algorithm === "ECDSA-secp521r1-SHA512"
                              ? "ECDSA-P521"
                              : "Ed448";
    const suite = getSignatureSuite(suiteName);

    const payload = Object.fromEntries(
        Object.entries(obj).filter(([ key ]) => !excludedProperties.includes(key))
    );
    const canonicalBytes = canonicalJSONBytes(payload);
    const sigBytes = suite.sign(canonicalBytes, privateKey);

    return {
        keyId,
        signerRole,
        ...(certificateRole !== undefined ? { certificateRole } : {}),
        algorithm,
        signedData: {
            excludedProperties,
            encodings: [ "JSON", "JCS", "UTF-8" ]
        },
        encodings: algorithm === "EdDSA-Ed448"
                       ? [ "raw", "base64" ]
                       : [ "Ecdsa-Sig-Value", "DER", "base64" ],
        value: bytesToBase64(sigBytes)
    };

}

function requirePublicKey(publicKey: Uint8Array | undefined): Uint8Array {

    if (publicKey === undefined)
        throw new Error("Expected generated key pair to include a public key.");

    return publicKey;

}

function buildKeyEntry(
    id:              string,
    subject:         string,
    algorithm:       "ECDSA-secp256r1" | "ECDSA-secp521r1" | "EdDSA-Ed448",
    rawPublicKey:    Uint8Array | undefined,
    certificateRole: string,
    keyUsage:        Array<string>
): Record<string, unknown> {

    return {
        "@id":            id,
        "@context":       "https://open.charging.cloud/contexts/PublicKeyInfo+json",
        subject,
        certificateRole,
        keyUsage,
        algorithm,
        encodings:        [ "raw", "hex" ],
        value:            bytesToHex(requirePublicKey(rawPublicKey)).toUpperCase()
    };

}


describe("CTR-EV Milestone 1: EV measurements, clock-offset time series, and JCS signatures", () => {

    it("verifies ISO 15118-20 ECDSA-P521 vehicle-signed EV measurements with hash chain and station countersignature", () => {

        const evKeyPair      = getSignatureSuite("ECDSA-P521").generateKeyPair();
        const stationKeyPair = getSignatureSuite("ECDSA-P256").generateKeyPair();
        const evKeyId        = "urn:key:ev:7f9c2a1e:vehicle-cert-2026";
        const stationKeyId   = "urn:key:station:DE*GEF*S12345678";

        const v1: IEVMeasurementValue = {
            timestamp:                 "2026-12-01T21:45:02.110Z",
            value:                     "(48210.000 ±0.190) kWh, k=2",
            statusMeter:               "OK",
            uptime:                    "918204 s",
            paginationId:              "EV1",
            trigger:                   "B",
            pairedStationPaginationId: "T1",
            previousValueHash:         null
        };
        v1.signatures = [
            signObjectJCS(
                v1 as unknown as JSONObject,
                evKeyId,
                "ECDSA-secp521r1-SHA512",
                evKeyPair.privateKey,
                [ "signatures", "stationCountersignatures", "result", "errors", "warnings" ],
                "vehicle",
                "iso15118-20-vehicle"
            )
        ];
        v1.stationCountersignatures = [
            signObjectJCS(
                v1 as unknown as JSONObject,
                stationKeyId,
                "ECDSA-secp256r1-SHA256",
                stationKeyPair.privateKey,
                [ "stationCountersignatures", "result", "errors", "warnings" ],
                "chargingStation"
            )
        ];

        const v1Hash = computeCanonicalObjectHash(v1 as unknown as JSONObject);

        const v2: IEVMeasurementValue = {
            timestamp:                 "2026-12-01T22:00:00.012Z",
            value:                     "(48244.812 ±0.193) kWh, k=2",
            statusMeter:               "OK",
            uptime:                    "919102 s",
            paginationId:              "EV2",
            trigger:                   "T",
            scheduledRequestId:        "urn:meter-req:4711:tariff-2200",
            pairedStationPaginationId: "T2",
            previousValueHash:         v1Hash
        };
        v2.signatures = [
            signObjectJCS(
                v2 as unknown as JSONObject,
                evKeyId,
                "ECDSA-secp521r1-SHA512",
                evKeyPair.privateKey,
                [ "signatures", "stationCountersignatures", "result", "errors", "warnings" ],
                "vehicle",
                "iso15118-20-vehicle"
            )
        ];

        const evSeries: IEVMeasurement = {
            "@context":        "https://open.charging.cloud/contexts/CTR-EV/MeasurementSeries/v1+json",
            energyMeterId:     "urn:ev-meter:7f9c2a1e:dc-inlet",
            electricVehicleId: "urn:ev:pseudonym:7f9c2a1e",
            measuringPoint:    "inlet",
            direction:         "charge",
            signConvention:    "iso15118-20",
            clockId:           "urn:clock:ev:7f9c2a1e",
            independentOfEVSE: true,
            name:              "EV_ENERGY_CHARGED",
            obis:              "1-0:1.8.0*255",
            valueType:         "counter",
            verifyChain:       true,
            values:            [ v1, v2 ]
        };

        const ctr: IChargeTransparencyRecord = {
            "@id":      "urn:ctr:test-p521",
            "@context": [ "https://open.charging.cloud/contexts/CTR+json", CTREVExtensionContext ],
            begin:      "2026-12-01T21:45:00Z",
            end:        "2026-12-01T22:30:00Z",
            certainty:  1,
            chargingStations: [
                {
                    "@id":        "urn:station:DE*GEF*S12345678",
                    publicKeys: [
                        buildKeyEntry(stationKeyId, "urn:station:DE*GEF*S12345678", "ECDSA-secp256r1", stationKeyPair.publicKey, "station", [ "countersignEV" ])
                    ] as unknown as NonNullable<IChargeTransparencyRecord["publicKeys"]>
                }
            ],
            electricVehicles: [
                {
                    "@id":        "urn:ev:pseudonym:7f9c2a1e",
                    pseudonymous: true,
                    role:         "consumerVehicle",
                    clockId:      "urn:clock:ev:7f9c2a1e",
                    energyMeters: [
                        {
                            "@id":          "urn:ev-meter:7f9c2a1e:dc-inlet",
                            measuringPoint: "inlet",
                            powerType:      "DC",
                            calibrated:     false
                        }
                    ],
                    publicKeys: [
                        buildKeyEntry(evKeyId, "urn:ev:pseudonym:7f9c2a1e", "ECDSA-secp521r1", evKeyPair.publicKey, "iso15118-20-vehicle", [ "signEVMeasurements" ])
                    ] as unknown as NonNullable<IChargeTransparencyRecord["publicKeys"]>
                }
            ],
            chargingSessions: [
                {
                    "@id":             "urn:charging-session:4711",
                    electricVehicleId: "urn:ev:pseudonym:7f9c2a1e",
                    evMeasurements:    [ evSeries ]
                }
            ]
        };

        // Ensure CloneCTR preserves trailing-zero decimal strings so JCS signatures remain valid!
        const cloned = CloneCTR(ctr);
        const clonedSeries = cloned.chargingSessions?.[0]?.evMeasurements?.[0];
        expect(clonedSeries).toBeDefined();
        if (clonedSeries === undefined)
            throw new Error("Expected cloned EV measurement series.");
        expect(clonedSeries.values[0]?.value).toBe("(48210.000 ±0.190) kWh, k=2");

        const result = verifyEVMeasurementSeries(clonedSeries, cloned);
        expect(result.status).toBe("valid");
        expect(result.meterResolved).toBe(true);
        expect(result.calibrated).toBe(false);
        expect(result.chainValid).toBe(true);
        expect(result.monotonicValid).toBe(true);
        expect(result.delta).toBe("34.812 kWh");
        expect(result.valueResults[0]?.signatureVerification.status).toBe("allValid");
        expect(result.valueResults[0]?.countersignatureVerification?.status).toBe("allValid");
        expect(result.valueResults[1]?.signatureVerification.status).toBe("allValid");

    });

    it("verifies ISO 15118-20 Ed448 and ISO 15118-2 ECDSA-P256 contract signatures", () => {

        const ed448KeyPair = getSignatureSuite("Ed448").generateKeyPair();
        const p256KeyPair  = getSignatureSuite("ECDSA-P256").generateKeyPair();

        const edValue: IEVMeasurementValue = {
            timestamp: "2026-12-01T21:45:02Z",
            value:     "10.500 kWh",
            trigger:   "B"
        };
        edValue.signatures = [
            signObjectJCS(
                edValue as unknown as JSONObject,
                "urn:key:ev:ed448",
                "EdDSA-Ed448",
                ed448KeyPair.privateKey,
                [ "signatures" ],
                "vehicle",
                "iso15118-20-vehicle"
            )
        ];

        const p256Value: IEVMeasurementValue = {
            timestamp: "2026-12-01T21:45:02Z",
            value:     "10.500 kWh",
            trigger:   "B"
        };
        p256Value.signatures = [
            signObjectJCS(
                p256Value as unknown as JSONObject,
                "urn:key:contract:iso2",
                "ECDSA-secp256r1-SHA256",
                p256KeyPair.privateKey,
                [ "signatures" ],
                "contract",
                "iso15118-2-contract"
            )
        ];

        const ctr: JSONObject = {
            electricVehicles: [
                {
                    "@id": "urn:ev:multi",
                    energyMeters: [ { "@id": "urn:ev-meter:inlet", measuringPoint: "inlet" } ],
                    publicKeys: [
                        buildKeyEntry("urn:key:ev:ed448", "urn:ev:multi", "EdDSA-Ed448", ed448KeyPair.publicKey, "iso15118-20-vehicle", [ "signEVMeasurements" ]),
                        buildKeyEntry("urn:key:contract:iso2", "urn:contract:emaid", "ECDSA-secp256r1", p256KeyPair.publicKey, "iso15118-2-contract", [ "signEVMeasurements" ])
                    ]
                }
            ]
        };

        const edResult = verifyEVMeasurementSeries({
            energyMeterId:     "urn:ev-meter:inlet",
            electricVehicleId: "urn:ev:multi",
            measuringPoint:    "inlet",
            direction:         "charge",
            independentOfEVSE: true,
            name:              "EV_ENERGY_CHARGED",
            obis:              "1-0:1.8.0*255",
            valueType:         "counter",
            values:            [ edValue ]
        }, ctr);

        const p256Result = verifyEVMeasurementSeries({
            energyMeterId:     "urn:ev-meter:inlet",
            electricVehicleId: "urn:ev:multi",
            measuringPoint:    "inlet",
            direction:         "charge",
            independentOfEVSE: true,
            name:              "EV_ENERGY_CHARGED",
            obis:              "1-0:1.8.0*255",
            valueType:         "counter",
            values:            [ p256Value ]
        }, ctr);

        expect(edResult.status).toBe("valid");
        expect(p256Result.status).toBe("valid");

    });

    it("enforces ISO 15118-20 V2G sign convention, auxiliary series, non-monotonic counter rejection, and independentOfEVSE warning", () => {

        const doc: JSONObject = {
            electricVehicles: [
                {
                    "@id": "urn:ev:v2g",
                    energyMeters: [
                        { "@id": "urn:ev-meter:v2g:inlet", measuringPoint: "inlet" },
                        { "@id": "urn:ev-meter:v2g:aux",   measuringPoint: "auxiliary" }
                    ]
                }
            ]
        };

        // Bidirectional signed power: + charging, - discharging
        const powerResult = verifyEVMeasurementSeries({
            energyMeterId:     "urn:ev-meter:v2g:inlet",
            electricVehicleId: "urn:ev:v2g",
            measuringPoint:    "inlet",
            direction:         "bidirectional",
            signConvention:    "iso15118-20",
            independentOfEVSE: true,
            name:              "EV_POWER_ACTIVE",
            obis:              "1-0:1.7.0*255",
            valueType:         "gauge",
            values: [
                { timestamp: "2026-12-01T21:45:00Z", value: "11.0 kW"  },
                { timestamp: "2026-12-01T22:00:00Z", value: "-10.5 kW" }
            ]
        }, doc);
        expect(powerResult.status).toBe("unsigned");
        expect(powerResult.findings).toHaveLength(0);

        // Auxiliary energy counter (mixed Wh and kWh proves native SI prefix arithmetic!)
        const auxResult = verifyEVMeasurementSeries({
            energyMeterId:     "urn:ev-meter:v2g:aux",
            electricVehicleId: "urn:ev:v2g",
            measuringPoint:    "auxiliary",
            direction:         "auxiliary",
            independentOfEVSE: true,
            name:              "EV_ENERGY_AUXILIARY",
            obis:              "1-0:1.8.0*255",
            valueType:         "counter",
            values: [
                { timestamp: "2026-12-01T21:45:00Z", value: "0 Wh"      },
                { timestamp: "2026-12-01T22:30:00Z", value: "0.620 kWh" }
            ]
        }, doc);
        expect(auxResult.status).toBe("unsigned");
        expect(auxResult.delta).toBe("0.62 kWh");

        // Non-monotonic cumulative counter & independentOfEVSE=false
        const badCounterResult = verifyEVMeasurementSeries({
            energyMeterId:     "urn:ev-meter:v2g:inlet",
            electricVehicleId: "urn:ev:v2g",
            measuringPoint:    "inlet",
            direction:         "discharge",
            independentOfEVSE: false,
            name:              "EV_ENERGY_DISCHARGED",
            obis:              "1-0:2.8.0*255",
            valueType:         "counter",
            values: [
                { timestamp: "2026-12-01T21:45:00Z", value: "20.000 kWh" },
                { timestamp: "2026-12-01T22:00:00Z", value: "19.500 kWh" }
            ]
        }, doc);
        expect(badCounterResult.status).toBe("invalid");
        expect(badCounterResult.monotonicValid).toBe(false);
        expect(badCounterResult.findings.some(f => f.code === "EV_MEASUREMENT_NOT_INDEPENDENT")).toBe(true);
        expect(badCounterResult.valueResults[1]?.findings.some(f => f.code === "EV_COUNTER_NON_MONOTONIC")).toBe(true);

    });

    it("verifies clock-offset time series: t1..t4 arithmetic, drift, interpolation, stationToMeterOffset, and mid-session clock step detection", () => {

        expect(parseMetrologicalDurationToMs("P2DT4H11M12.340S")?.toString()).toBe("187872340");
        expect(parseMetrologicalDurationToMs("12.034 s")?.toString()).toBe("12034");
        expect(parseMetrologicalDurationToMs("(120 ±25) ms")?.toString()).toBe("120");
        expect(parseMetrologicalDurationToMs("invalid")).toBeNull();

        const evKeyPair = getSignatureSuite("ECDSA-P521").generateKeyPair();
        const evKeyId   = "urn:key:ev:clk";

        const c1: IClockComparisonValue = {
            timestamp:        "2026-12-01T21:44:58.420Z",
            offset:           "(120 ±25) ms",
            phase:            "sessionStart",
            trigger:          "B",
            paginationId:     "CLK-SC-1",
            evSystemUptime:   "187872.340 s",
            peerSystemUptime: "1488991.540 s",
            timestamps: {
                t1_evRequestSentAt:          "2026-12-01T21:44:58.100Z",
                t2_stationRequestReceivedAt: "2026-12-01T21:44:58.245Z",
                t3_stationResponseSentAt:    "2026-12-01T21:44:58.255Z",
                t4_evResponseReceivedAt:     "2026-12-01T21:44:58.160Z"
            },
            roundTripDelay:         "50 ms",
            measurementUncertainty: "25 ms",
            withinTolerance:        true,
            previousValueHash:      null
        };
        c1.signatures = [
            signObjectJCS(c1 as unknown as JSONObject, evKeyId, "ECDSA-secp521r1-SHA512", evKeyPair.privateKey, [ "signatures", "stationCountersignatures", "result" ], "vehicle")
        ];

        const c1Hash = computeCanonicalObjectHash(c1 as unknown as JSONObject);

        const c2: IClockComparisonValue = {
            timestamp:              "2026-12-01T22:28:12.100Z",
            offset:                 "(124 ±24) ms",
            phase:                  "sessionEnd",
            trigger:                "E",
            paginationId:           "CLK-SC-2",
            evSystemUptime:         "190466.020 s",
            peerSystemUptime:       "1491585.224 s",
            roundTripDelay:         "48 ms",
            measurementUncertainty: "24 ms",
            withinTolerance:        true,
            previousValueHash:      c1Hash
        };
        c2.signatures = [
            signObjectJCS(c2 as unknown as JSONObject, evKeyId, "ECDSA-secp521r1-SHA512", evKeyPair.privateKey, [ "signatures", "stationCountersignatures", "result" ], "vehicle")
        ];

        const controllerSeries: IClockComparisonSeries = {
            "@id":         "urn:clock-cmp:4711:station-controller",
            name:          "CLOCK_OFFSET_STATION_CONTROLLER",
            protocol:      "ISO15118-20",
            method:        "four-timestamp-exchange",
            tolerance:     "2000 ms",
            verifyChain:   true,
            evClock:       { clockId: "urn:clock:ev:clk", referenceSource: "GNSS+NTS", synchronized: true, estimatedUncertainty: "15 ms" },
            peerRole:      "stationController",
            peerClockId:   "urn:clock:station-controller:1",
            values:        [ c1, c2 ]
        };

        const meterSeries: IClockComparisonSeries = {
            "@id":       "urn:clock-cmp:4711:energy-meter",
            name:        "CLOCK_OFFSET_ENERGY_METER",
            protocol:    "ISO15118-20",
            method:      "iso15118-header-rtt",
            tolerance:   "2 s",
            evClock:     { clockId: "urn:clock:ev:clk", referenceSource: "GNSS+NTS", synchronized: true },
            peerRole:    "energyMeter",
            peerClockId: "urn:clock:energy-meter:1",
            values: [
                {
                    timestamp:              "2026-12-01T21:44:58.310Z",
                    offset:                 "-310 ms",
                    phase:                  "sessionStart",
                    peerTimestamp:          "2026-12-01T21:44:58Z",
                    meterSyncFlag:          "S",
                    measurementUncertainty: "1025 ms",
                    withinTolerance:        true
                }
            ]
        };

        const doc: JSONObject = {
            electricVehicles: [
                {
                    "@id": "urn:ev:clk",
                    publicKeys: [
                        buildKeyEntry(evKeyId, "urn:ev:clk", "ECDSA-secp521r1", evKeyPair.publicKey, "iso15118-20-vehicle", [ "signClockComparisons" ])
                    ]
                }
            ]
        };

        const ctrlResult = verifyClockComparisonSeries(controllerSeries, doc);
        expect(ctrlResult.status).toBe("valid");
        expect(ctrlResult.chainValid).toBe(true);
        expect(ctrlResult.initialOffset).toBe("120 ms");
        expect(ctrlResult.finalOffset).toBe("124 ms");
        expect(ctrlResult.observedDrift).toBe("4 ms");
        expect(ctrlResult.clockStepsDetected).toHaveLength(0);
        expect(ctrlResult.valueResults[0]?.computedOffset).toBe("120 ms");
        expect(ctrlResult.valueResults[0]?.computedRoundTripDelay).toBe("50 ms");

        // Midpoint interpolation: halfway between 21:44:58.420Z (120ms) and 22:28:12.100Z (124ms) => ~122ms
        const midInterp = interpolateClockOffset(controllerSeries, "2026-12-01T22:06:35.260Z");
        expect(midInterp?.interpolated).toBe(true);
        expect(midInterp?.offsetMs.toNumber()).toBeCloseTo(122, 1);

        // Timestamp alignment
        const aligned = alignEVTimestampToPeer("2026-12-01T22:06:35.260Z", controllerSeries);
        expect(aligned).toBe("2026-12-01T22:06:35.382Z");

        // Station controller vs energy meter offset: 120 - (-310) = 430 ms
        const stationToMeter = computeStationToMeterOffset(controllerSeries, meterSeries, "2026-12-01T21:44:58.420Z");
        expect(stationToMeter).toBe("430 ms");

        // Mid-session clock step detection: wall offset jumps by -1700 ms while uptimes match!
        const steppedSeries: IClockComparisonSeries = {
            ...controllerSeries,
            verifyChain: false,
            values: [
                {
                    timestamp:              "2026-12-01T21:45:00.000Z",
                    offset:                 "100 ms",
                    phase:                  "sessionStart",
                    evSystemUptime:         "3600 s",
                    peerSystemUptime:       "36000 s",
                    measurementUncertainty: "20 ms"
                },
                {
                    timestamp:              "2026-12-01T22:00:00.000Z",
                    offset:                 "-1.6 s",
                    phase:                  "tariffBoundary",
                    evSystemUptime:         "4500 s",
                    peerSystemUptime:       "36900 s",
                    measurementUncertainty: "20 ms"
                }
            ]
        };

        const steppedResult = verifyClockComparisonSeries(steppedSeries, doc);
        expect(steppedResult.status).toBe("warning");
        expect(steppedResult.clockStepsDetected).toHaveLength(1);
        expect(steppedResult.clockStepsDetected[0]?.uptimeDiscrepancy).toBe("-1700 ms");

    });

    it("detects broken previousValueHash chains and tampered EV values", () => {

        const evKeyPair = getSignatureSuite("ECDSA-P521").generateKeyPair();
        const evKeyId   = "urn:key:ev:tamper";

        const v1: IEVMeasurementValue = {
            timestamp:         "2026-12-01T21:45:00Z",
            value:             "100.000 kWh",
            previousValueHash: null
        };
        v1.signatures = [
            signObjectJCS(v1 as unknown as JSONObject, evKeyId, "ECDSA-secp521r1-SHA512", evKeyPair.privateKey, [ "signatures" ], "vehicle")
        ];

        const v2: IEVMeasurementValue = {
            timestamp:         "2026-12-01T22:00:00Z",
            value:             "110.000 kWh",
            previousValueHash: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        };
        v2.signatures = [
            signObjectJCS(v2 as unknown as JSONObject, evKeyId, "ECDSA-secp521r1-SHA512", evKeyPair.privateKey, [ "signatures" ], "vehicle")
        ];

        const doc: JSONObject = {
            electricVehicles: [
                {
                    "@id": "urn:ev:tamper",
                    energyMeters: [ { "@id": "urn:ev-meter:tamper", measuringPoint: "inlet" } ],
                    publicKeys: [
                        buildKeyEntry(evKeyId, "urn:ev:tamper", "ECDSA-secp521r1", evKeyPair.publicKey, "iso15118-20-vehicle", [ "signEVMeasurements" ])
                    ]
                }
            ]
        };

        const session: IChargingSession = {
            "@id":             "urn:session:tamper",
            electricVehicleId: "urn:ev:tamper",
            evMeasurements: [
                {
                    energyMeterId:     "urn:ev-meter:tamper",
                    electricVehicleId: "urn:ev:tamper",
                    measuringPoint:    "inlet",
                    direction:         "charge",
                    independentOfEVSE: true,
                    name:              "EV_ENERGY_CHARGED",
                    obis:              "1-0:1.8.0*255",
                    valueType:         "counter",
                    verifyChain:       true,
                    values:            [ v1, v2 ]
                }
            ]
        };

        const sessionResult = verifySessionEVData(session, doc);
        expect(sessionResult).toBeDefined();
        expect(sessionResult?.status).toBe("invalid");
        expect(sessionResult?.evMeasurementResults[0]?.chainValid).toBe(false);
        expect(sessionResult?.evMeasurementResults[0]?.valueResults[1]?.findings.some(f => f.code === "EV_CHAIN_BROKEN")).toBe(true);

        // Base session without EV data returns undefined (strict backwards compatibility)
        expect(verifySessionEVData({ "@id": "urn:session:plain" }, doc)).toBeUndefined();

    });

});
