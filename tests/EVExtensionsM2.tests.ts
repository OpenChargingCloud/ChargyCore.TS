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

import Decimal from 'decimal.js';
import { describe, expect, it } from 'vitest';
import {
    buildEVSessionDetailSummary,
    bytesToBase64,
    bytesToHex,
    canonicalJSONBytes,
    computeCanonicalObjectHash,
    createEVSignatureContext,
    CTREVExtensionContext,
    getSignatureSuite,
    reconcileDualCTRs,
    verifyControlPilotEvents,
    verifyEVConfirmations,
    verifyScheduledReadingRequests,
    verifySessionEVData,
    type IChargeTransparencyRecord,
    type IChargingSession,
    type IDocumentSignature,
    type IEVConfirmation,
    type IScheduledReadingRequest,
    type JSONObject
} from '../src/index';


function requirePublicKey(publicKey: Uint8Array | undefined): Uint8Array {
    if (publicKey === undefined)
        throw new Error("Expected generated key pair to include a public key.");
    return publicKey;
}

function signJCS(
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
    const sigBytes = suite.sign(canonicalJSONBytes(payload), privateKey);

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

function buildKey(
    id:              string,
    subject:         string,
    algorithm:       "ECDSA-secp256r1" | "ECDSA-secp521r1" | "EdDSA-Ed448",
    rawPublicKey:    Uint8Array | undefined,
    certificateRole: string,
    keyUsage:        Array<string>
): Record<string, unknown> {
    return {
        "@id":      id,
        "@context": "https://open.charging.cloud/contexts/PublicKeyInfo+json",
        subject,
        certificateRole,
        keyUsage,
        algorithm,
        encodings:  [ "raw", "hex" ],
        value:      bytesToHex(requirePublicKey(rawPublicKey)).toUpperCase()
    };
}


describe("CTR-EV Milestone 2: EV confirmations, scheduled readings, CP events, reconciliation, and dual-CTR merge", () => {

    it("verifies hash-chained EV confirmations (accepted + rejected with errorCode/I18N + countersignature) and catches broken chains or missing errorCode", () => {

        const evKeyPair      = getSignatureSuite("ECDSA-P521").generateKeyPair();
        const stationKeyPair = getSignatureSuite("ECDSA-P256").generateKeyPair();
        const evKeyId        = "urn:key:ev:m2:veh";
        const stationKeyId   = "urn:key:station:m2";

        const confirm1: IEVConfirmation = {
            "@id":                    "urn:ev-confirm:4711:1",
            sequenceNumber:           1,
            previousConfirmationHash: null,
            timestamp:                "2026-12-01T22:00:00.380Z",
            electricVehicleId:        "urn:ev:m2",
            protocol:                 "ISO15118-20",
            decision:                 "accepted",
            stationReadingRef: {
                energyMeterId:  "urn:meter:240008S",
                paginationId:   "T2",
                timestamp:      "2026-12-01T22:00:00.005Z",
                reading:        "1268.920 kWh",
                rawPayloadHash: "sha256:c0535e"
            },
            evReadingRef: {
                energyMeterId: "urn:ev-meter:m2:inlet",
                paginationId:  "EV2",
                timestamp:     "2026-12-01T22:00:00.012Z",
                reading:       "48244.812 kWh"
            }
        };
        confirm1.signatures = [
            signJCS(confirm1 as unknown as JSONObject, evKeyId, "ECDSA-secp521r1-SHA512", evKeyPair.privateKey, [ "signatures", "stationCountersignatures", "verificationResult" ], "vehicle", "iso15118-20-vehicle")
        ];
        confirm1.stationCountersignatures = [
            signJCS(confirm1 as unknown as JSONObject, stationKeyId, "ECDSA-secp256r1-SHA256", stationKeyPair.privateKey, [ "stationCountersignatures", "verificationResult" ], "chargingStation")
        ];

        const hash1 = computeCanonicalObjectHash(confirm1 as unknown as JSONObject, [ "stationCountersignatures", "verificationResult", "result", "errors", "warnings" ]);

        const confirm2: IEVConfirmation = {
            "@id":                    "urn:ev-confirm:4711:2",
            sequenceNumber:           2,
            previousConfirmationHash: hash1,
            timestamp:                "2026-12-01T22:15:00.410Z",
            electricVehicleId:        "urn:ev:m2",
            protocol:                 "ISO15118-20",
            decision:                 "rejected",
            errorCode:                "METERING_DEVIATION_EXCEEDED",
            errorUrn:                 "urn:openchargingcloud:EVConfirmationError:MeteringDeviationExceeded",
            description: {
                en: "Station meter exceeds vehicle inlet measurement beyond k=2.",
                de: "Stationszähler überschreitet Fahrzeugmessung außerhalb k=2."
            },
            stationReadingRef: {
                energyMeterId:  "urn:meter:240008S",
                paginationId:   "T3",
                timestamp:      "2026-12-01T22:15:00.004Z",
                reading:        "1307.620 kWh",
                rawPayloadHash: "sha256:e5c1f4"
            }
        };
        confirm2.signatures = [
            signJCS(confirm2 as unknown as JSONObject, evKeyId, "ECDSA-secp521r1-SHA512", evKeyPair.privateKey, [ "signatures", "stationCountersignatures", "verificationResult" ], "vehicle", "iso15118-20-vehicle")
        ];

        const session: IChargingSession = {
            "@id":             "urn:session:4711",
            electricVehicleId: "urn:ev:m2",
            measurements: [
                {
                    energyMeterId: "urn:meter:240008S",
                    name:          "ENERGY_TOTAL",
                    obis:          "1-0:1.8.0*255",
                    unit:          "kWh",
                    scale:         0,
                    alreadyScaled: true,
                    values: [
                        { timestamp: "2026-12-01T22:00:00.005Z", value: new Decimal("1268.920"), paginationId: "T2" },
                        { timestamp: "2026-12-01T22:15:00.004Z", value: new Decimal("1307.620"), paginationId: "T3" }
                    ]
                }
            ],
            evMeasurements: [
                {
                    energyMeterId:     "urn:ev-meter:m2:inlet",
                    measuringPoint:    "inlet",
                    direction:         "charge",
                    independentOfEVSE: true,
                    name:              "EV_ENERGY_CHARGED",
                    obis:              "1-0:1.8.0*255",
                    values: [
                        { timestamp: "2026-12-01T22:00:00.012Z", value: "48244.812 kWh", paginationId: "EV2" }
                    ]
                }
            ],
            evConfirmations: [ confirm1, confirm2 ]
        };

        const doc: JSONObject = {
            chargingStations: [
                {
                    "@id": "urn:station:m2",
                    publicKeys: [ buildKey(stationKeyId, "urn:station:m2", "ECDSA-secp256r1", stationKeyPair.publicKey, "station", [ "countersignEV" ]) ]
                }
            ],
            electricVehicles: [
                {
                    "@id": "urn:ev:m2",
                    energyMeters: [ { "@id": "urn:ev-meter:m2:inlet", measuringPoint: "inlet" } ],
                    publicKeys: [ buildKey(evKeyId, "urn:ev:m2", "ECDSA-secp521r1", evKeyPair.publicKey, "iso15118-20-vehicle", [ "signEVConfirmations" ]) ]
                }
            ]
        };

        const results = verifyEVConfirmations([ confirm1, confirm2 ], session, doc);
        expect(results).toHaveLength(2);
        expect(results[0]?.status).toBe("warning");
        expect(results[0]?.decision).toBe("accepted");
        expect(results[0]?.stationReadingMatched).toBe(true);
        expect(results[0]?.evReadingMatched).toBe(true);
        expect(results[0]?.chainValid).toBe(true);
        expect(results[0]?.countersignatureVerification?.status).toBe("allValid");

        expect(results[1]?.status).toBe("warning");
        expect(results[1]?.decision).toBe("rejected");
        expect(results[1]?.errorCode).toBe("METERING_DEVIATION_EXCEEDED");
        expect(results[1]?.chainValid).toBe(true);

        const boundSession = { ...session, electricVehicleId: "urn:ev:m2" };
        const boundConfirmation = { ...confirm1, stationCountersignatures: [],
            signatureContext: createEVSignatureContext("confirmation", boundSession) };
        boundConfirmation.signatures = [signJCS(boundConfirmation, evKeyId, "ECDSA-secp521r1-SHA512",
            evKeyPair.privateKey, ["signatures"], "vehicle")];
        const bound = verifyEVConfirmations([boundConfirmation], boundSession, doc, { publicKeys: [{
            id: evKeyId, subject: boundSession.electricVehicleId, certificateRole: "iso15118-20-vehicle",
            algorithm: "ECDSA-secp521r1", keyUsage: ["signEVConfirmations"], encodings: ["raw", "hex"],
            value: bytesToHex(requirePublicKey(evKeyPair.publicKey))
        }] });
        expect(bound[0]?.signatureVerification.assessments[0]?.authorization).toBe("authorized");

        // Rejected confirmation without errorCode must fail!
        const { errorCode: _omittedErrorCode, ...confirm2WithoutCode } = confirm2;
        const invalidReject: IEVConfirmation = {
            ...confirm2WithoutCode,
            "@id": "urn:ev-confirm:4711:bad"
        };
        const badResults = verifyEVConfirmations([ confirm1, invalidReject ], session, doc);
        expect(badResults[1]?.status).toBe("invalid");
        expect(badResults[1]?.findings.some(f => f.code === "EV_CONFIRMATION_MISSING_ERROR_CODE")).toBe(true);

        // Receipt-only "acknowledged" stays explicitly labeled as receipt-only
        const ackOnly: IEVConfirmation = {
            "@id":     "urn:ev-confirm:legacy",
            timestamp: "2026-12-01T22:00:00.380Z",
            decision:  "acknowledged",
            stationReadingRef: {
                energyMeterId:  "urn:meter:240008S",
                paginationId:   "T2",
                timestamp:      "2026-12-01T22:00:00.005Z",
                reading:        "1268.920 kWh",
                rawPayloadHash: "sha256:c0535e"
            }
        };
        const ackResults = verifyEVConfirmations([ ackOnly ], session, doc);
        expect(ackResults[0]?.decision).toBe("acknowledged");
        expect(ackResults[0]?.findings.some(f => f.code === "EV_CONFIRMATION_RECEIPT_ONLY")).toBe(true);

    });

    it("verifies scheduled signed meter reading requests with clock-offset alignment and missed-reading detection", () => {

        const stationKeyPair = getSignatureSuite("ECDSA-P256").generateKeyPair();
        const stationKeyId   = "urn:key:station:sched";

        const req: IScheduledReadingRequest = {
            "@id":                   "urn:meter-req:4711:tariff-2200",
            issuedAt:                "2026-12-01T21:45:05.000Z",
            issuerRole:              "chargingStation",
            targetRole:              "electricVehicle",
            reason:                  "TariffChange",
            triggerCode:             "T",
            targetTimestamp:         "2026-12-01T22:00:00.000Z",
            clockReference:          "utc",
            clockComparisonSeriesId: "urn:clock-cmp:4711:sc",
            maxTimeDeviation:        "1000 ms",
            acknowledgement: {
                status:         "Scheduled",
                acknowledgedAt: "2026-12-01T21:45:05.120Z"
            }
        };
        req.signatures = [
            signJCS(req as unknown as JSONObject, stationKeyId, "ECDSA-secp256r1-SHA256", stationKeyPair.privateKey, [ "acknowledgement", "fulfillment", "signatures" ], "chargingStation")
        ];

        // EV clock is 5000 ms behind station (+5000 ms offset), so EV timestamp 21:59:55.100Z aligns to 22:00:00.100Z (within ±1000 ms!)
        const session: IChargingSession = {
            "@id": "urn:session:sched",
            clockComparisons: [
                {
                    "@id":       "urn:clock-cmp:4711:sc",
                    name:        "CLOCK_OFFSET_STATION_CONTROLLER",
                    method:      "four-timestamp-exchange",
                    evClock:     { clockId: "urn:clock:ev:1" },
                    peerRole:    "stationController",
                    peerClockId: "urn:clock:sc:1",
                    values: [
                        {
                            timestamp:              "2026-12-01T21:45:00.000Z",
                            offset:                 "5 s",
                            phase:                  "sessionStart",
                            measurementUncertainty: "25 ms"
                        }
                    ]
                }
            ],
            measurements: [
                {
                    energyMeterId: "urn:meter:1",
                    name:          "ENERGY_TOTAL",
                    obis:          "1-0:1.8.0*255",
                    unit:          "kWh",
                    scale:         0,
                    alreadyScaled: true,
                    values: [
                        { timestamp: "2026-12-01T22:00:00.050Z", value: new Decimal("100.0"), paginationId: "T2" }
                    ]
                }
            ],
            evMeasurements: [
                {
                    energyMeterId:     "urn:ev-meter:1",
                    measuringPoint:    "inlet",
                    direction:         "charge",
                    independentOfEVSE: true,
                    name:              "EV_ENERGY_CHARGED",
                    obis:              "1-0:1.8.0*255",
                    values: [
                        { timestamp: "2026-12-01T21:59:55.100Z", value: "50.0 kWh", scheduledRequestId: "urn:meter-req:4711:tariff-2200", paginationId: "EV2" }
                    ]
                }
            ],
            scheduledReadingRequests: [ req ]
        };

        const doc: JSONObject = {
            chargingStations: [
                {
                    "@id": "urn:station:sched",
                    publicKeys: [ buildKey(stationKeyId, "urn:station:sched", "ECDSA-secp256r1", stationKeyPair.publicKey, "station", [ "scheduleReadings" ]) ]
                }
            ]
        };

        const results = verifyScheduledReadingRequests([ req ], session, doc);
        expect(results[0]?.status).toBe("warning");
        expect(results[0]?.stationFulfilled).toBe(true);
        expect(results[0]?.evFulfilled).toBe(true);
        expect(results[0]?.stationObservedDeviation).toBe("50 ms");
        expect(results[0]?.evObservedDeviation).toBe("100 ms");

        const issuingSession = { ...session, chargingStationId: "urn:station:sched" };
        const boundRequest = { ...req, signatureContext: createEVSignatureContext("scheduledReading", issuingSession) };
        boundRequest.signatures = [signJCS(boundRequest, stationKeyId, "ECDSA-secp256r1-SHA256",
            stationKeyPair.privateKey, ["signatures", "acknowledgement", "fulfillment"], "chargingStation")];
        const bound = verifyScheduledReadingRequests([boundRequest], issuingSession, doc, { publicKeys: [{
            id: stationKeyId, subject: issuingSession.chargingStationId, certificateRole: "station",
            algorithm: "ECDSA-secp256r1", keyUsage: ["scheduleReadings"], encodings: ["raw", "hex"],
            value: bytesToHex(requirePublicKey(stationKeyPair.publicKey))
        }] });
        expect(bound[0]?.status).toBe("valid");
        expect(bound[0]?.signatureVerification.assessments[0]?.coveredProperties).not.toContain("fulfillment");

        // Missed reading documented by SCHEDULED_READING_MISSED
        const missedSession: IChargingSession = {
            ...session,
            evMeasurements: [],
            legallyRelevantLogMessages: [
                {
                    timestamp: "2026-12-01T22:00:02.000Z",
                    code:      "SCHEDULED_READING_MISSED",
                    data:      { requestId: "urn:meter-req:4711:tariff-2200" }
                }
            ]
        };
        const missedResults = verifyScheduledReadingRequests([ req ], missedSession, doc);
        expect(missedResults[0]?.status).toBe("warning");
        expect(missedResults[0]?.evFulfilled).toBe(false);
        expect(missedResults[0]?.missedLogEventFound).toBe(true);

    });

    it("verifies CP_STATE_CHANGED events in legallyRelevantLogMessages with clock alignment", () => {

        const evKeyPair = getSignatureSuite("Ed448").generateKeyPair();
        const evKeyId   = "urn:key:ev:cp";

        const evPlugIn: Record<string, unknown> = {
            "@id":       "urn:event:4711:ev-cp-1",
            "@context":  "https://open.charging.cloud/contexts/legallyRelevantLogMessages/evControlPilot/1.0",
            timestamp:   "2026-12-01T21:44:45.000Z",
            code:        "CP_STATE_CHANGED",
            data: {
                issuerRole:    "electricVehicle",
                previousState: "A",
                currentState:  "B",
                milestone:     "plugIn"
            }
        };
        evPlugIn["signatures"] = [
            signJCS(evPlugIn, evKeyId, "EdDSA-Ed448", evKeyPair.privateKey, [ "signatures" ], "vehicle", "iso15118-20-vehicle")
        ];

        const stationPlugIn: Record<string, unknown> = {
            "@id":     "urn:event:4711:sc-cp-1",
            timestamp: "2026-12-01T21:44:45.250Z",
            code:      "CP_STATE_CHANGED",
            data: {
                issuerRole:    "chargingStation",
                previousState: "A",
                currentState:  "B",
                milestone:     "plugIn"
            }
        };

        const session: IChargingSession = {
            "@id": "urn:session:cp",
            clockComparisons: [
                {
                    "@id":       "urn:clock-cmp:cp",
                    name:        "CLOCK_OFFSET_STATION_CONTROLLER",
                    method:      "four-timestamp-exchange",
                    evClock:     { clockId: "urn:clock:ev:cp" },
                    peerRole:    "stationController",
                    peerClockId: "urn:clock:sc:cp",
                    values: [
                        {
                            timestamp:              "2026-12-01T21:44:40.000Z",
                            offset:                 "200 ms",
                            phase:                  "sessionStart",
                            measurementUncertainty: "20 ms"
                        }
                    ]
                }
            ],
            legallyRelevantLogMessages: [
                evPlugIn as unknown as NonNullable<IChargingSession["legallyRelevantLogMessages"]>[number],
                stationPlugIn as unknown as NonNullable<IChargingSession["legallyRelevantLogMessages"]>[number]
            ]
        };

        const doc: JSONObject = {
            electricVehicles: [
                {
                    "@id": "urn:ev:cp",
                    publicKeys: [ buildKey(evKeyId, "urn:ev:cp", "EdDSA-Ed448", evKeyPair.publicKey, "iso15118-20-vehicle", [ "signCPEvents" ]) ]
                }
            ]
        };

        const cpResult = verifyControlPilotEvents(session, doc);
        expect(cpResult).toBeDefined();
        expect(cpResult?.events).toHaveLength(2);
        expect(cpResult?.events[0]?.signatureVerification.status).toBe("allValid");
        // EV 21:44:45.000Z + 200ms = 21:44:45.200Z vs station 21:44:45.250Z => +50ms difference!
        expect(cpResult?.milestoneComparisons[0]?.milestone).toBe("plugIn");
        expect(cpResult?.milestoneComparisons[0]?.evAlignedTimestamp).toBe("2026-12-01T21:44:45.200Z");
        expect(cpResult?.milestoneComparisons[0]?.difference).toBe("50 ms");

        const boundSession = { ...session, electricVehicleId: "urn:ev:cp" };
        evPlugIn["signatureContext"] = createEVSignatureContext("controlPilot", boundSession);
        evPlugIn["signatures"] = [signJCS(evPlugIn, evKeyId, "EdDSA-Ed448", evKeyPair.privateKey, ["signatures"], "vehicle")];
        const bound = verifyControlPilotEvents(boundSession, doc, { publicKeys: [{
            id: evKeyId, subject: boundSession.electricVehicleId, certificateRole: "iso15118-20-vehicle",
            algorithm: "EdDSA-Ed448", keyUsage: ["signCPEvents"], encodings: ["raw", "hex"],
            value: bytesToHex(requirePublicKey(evKeyPair.publicKey))
        }] });
        expect(bound?.events[0]?.signatureVerification.assessments[0]?.authorization).toBe("authorized");

    });

    it.each([
        { label: "positive scale", scale: 2, delta: "0.1 kWh" },
        { label: "negative scale", scale: -1, delta: "0.0001 kWh" },
        { label: "already scaled", scale: 2, alreadyScaled: true, delta: "0.001 kWh" },
        { label: "encoded Wh", scale: 0, unitEncoded: 30, delta: "0.001 kWh" },
        { label: "power with encoded Wh", scale: 0, unit: "W", unitEncoded: 30, delta: undefined },
        { label: "legacy EDL40", scale: 2, context: "EDL40", delta: "0.001 kWh" },
        { label: "legacy PCDF", scale: 2, context: "PCDF", delta: "0.001 kWh" },
        { label: "explicit raw PCDF", scale: 2, alreadyScaled: false, context: "PCDF", delta: "0.1 kWh" },
        { label: "BSM sample scales", scale: 0, bsm: true, delta: "0.01 kWh" }
    ])("normalizes station readings in reconciliation ($label)", vector => {
        const session: IChargingSession = {
            "@id": "session",
            "@context": vector.context !== undefined ? `https://open.charging.cloud/contexts/SessionSignatureFormats/${vector.context}+json` : undefined,
            measurements: [{
                energyMeterId: "station", name: "ENERGY_TOTAL", obis: "1-0:1.8.0*255",
                unit: vector.unit ?? (vector.unitEncoded === 30 ? undefined : "Wh"), unitEncoded: vector.unitEncoded,
                scale: vector.scale, alreadyScaled: vector.alreadyScaled,
                phenomena: vector.bsm === true ? [{ value: "value", unit: "Wh", scale: 3 }] : undefined,
                values: [
                    { timestamp: "2026-12-01T10:00:00Z", value: new Decimal(10), ...(vector.bsm === true ? { RCR_SF: 0 } : {}) },
                    { timestamp: "2026-12-01T11:00:00Z", value: new Decimal(vector.bsm === true ? 2 : 11), ...(vector.bsm === true ? { RCR_SF: 1 } : {}) }
                ]
            }],
            evMeasurements: [{
                energyMeterId: "ev", name: "EV_ENERGY_CHARGED", direction: "charge", measuringPoint: "inlet",
                obis: "1-0:1.8.0*255", independentOfEVSE: true, values: []
            }]
        };
        expect(verifySessionEVData(session, {})?.reconciliationResult?.charge?.stationEnergy).toBe(vector.delta);
    });

    it("subtracts exact joules even when both displayed kWh totals round to the same value", () => {
        const timestamp = "2026-12-01T10:00:00Z";
        const base = 10n ** 40n;
        const session: IChargingSession = {
            "@id": "session",
            measurements: [{
                name: "ENERGY_TOTAL", obis: "1-0:1.8.0*255", unit: "J", scale: 0, energyMeterId: "station",
                values: [0n, base + 2n].map(n => ({ timestamp, value: new Decimal(n.toString()) }))
            }],
            evMeasurements: [{
                name: "EV_ENERGY_CHARGED", obis: "1-0:1.8.0*255", energyMeterId: "ev",
                direction: "charge", measuringPoint: "inlet", independentOfEVSE: true,
                values: [0n, base + 1n].map(n => ({ timestamp, value: `${n.toString()} J` }))
            }]
        };
        const charge = verifySessionEVData(session, {})?.reconciliationResult?.charge;
        expect(charge?.evEnergy).toBe(charge?.stationEnergy);
        expect(charge?.difference).toBe("0.0000002777777777777777777777777777777778 kWh");
    });

    it("reconciles V2G charge/discharge/auxiliary and detects omitted rejections in reconcileDualCTRs", () => {

        const evKeyPair = getSignatureSuite("ECDSA-P521").generateKeyPair();
        const evKeyId   = "urn:key:ev:dual";

        const rejectedConfirm: IEVConfirmation = {
            "@id":                    "urn:ev-confirm:dual:reject-1",
            sequenceNumber:           1,
            previousConfirmationHash: null,
            timestamp:                "2026-12-01T22:15:00.410Z",
            electricVehicleId:        "urn:ev:dual",
            protocol:                 "ISO15118-20",
            decision:                 "rejected",
            errorCode:                "METERING_DEVIATION_EXCEEDED",
            description: {
                en: "Station meter reading is 11% too high.",
                de: "Stationszähler liegt 11 % zu hoch."
            },
            stationReadingRef: {
                energyMeterId:  "urn:meter:dual",
                paginationId:   "T2",
                timestamp:      "2026-12-01T22:15:00.000Z",
                reading:        "1307.620 kWh",
                rawPayloadHash: "sha256:abc123"
            }
        };
        rejectedConfirm.signatures = [
            signJCS(rejectedConfirm as unknown as JSONObject, evKeyId, "ECDSA-secp521r1-SHA512", evKeyPair.privateKey, [ "signatures", "stationCountersignatures", "verificationResult" ], "vehicle", "iso15118-20-vehicle")
        ];

        const stationCTR: IChargeTransparencyRecord = {
            "@id":      "urn:ctr:station-invoice",
            "@context": "https://open.charging.cloud/contexts/CTR+json",
            begin:      "2026-12-01T21:45:00Z",
            end:        "2026-12-01T22:15:00Z",
            certainty:  1,
            chargingSessions: [
                {
                    "@id":    "urn:session:dual-1",
                    EVSEId:   "DE*GEF*E1*1",
                    measurements: [
                        {
                            energyMeterId: "urn:meter:dual",
                            name:          "ENERGY_TOTAL",
                            obis:          "1-0:1.8.0*255",
                            unit:          "kWh",
                            scale:         -3,
                            alreadyScaled: false,
                            values: [
                                { timestamp: "2026-12-01T21:45:00.000Z", value: new Decimal("1234000"), paginationId: "T1" },
                                { timestamp: "2026-12-01T22:15:00.000Z", value: new Decimal("1307620"), paginationId: "T2" }
                            ]
                        }
                    ]
                    // Notice: CPO omitted evConfirmations completely!
                }
            ]
        };

        const vehicleCTR: IChargeTransparencyRecord = {
            "@id":      "urn:ctr:vehicle-export",
            "@context": [ "https://open.charging.cloud/contexts/CTR+json", CTREVExtensionContext ],
            begin:      "2026-12-01T21:45:00Z",
            end:        "2026-12-01T22:15:00Z",
            certainty:  1,
            electricVehicles: [
                {
                    "@id": "urn:ev:dual",
                    energyMeters: [
                        { "@id": "urn:ev-meter:dual:inlet", measuringPoint: "inlet", calibrated: false },
                        { "@id": "urn:ev-meter:dual:aux",   measuringPoint: "auxiliary", calibrated: false }
                    ],
                    publicKeys: [
                        buildKey(evKeyId, "urn:ev:dual", "ECDSA-secp521r1", evKeyPair.publicKey, "iso15118-20-vehicle", [ "signEVConfirmations" ])
                    ] as unknown as NonNullable<IChargeTransparencyRecord["publicKeys"]>
                }
            ],
            chargingSessions: [
                {
                    "@id":             "urn:session:dual-1",
                    EVSEId:            "DE*GEF*E1*1",
                    electricVehicleId: "urn:ev:dual",
                    evMeasurements: [
                        {
                            energyMeterId:     "urn:ev-meter:dual:inlet",
                            electricVehicleId: "urn:ev:dual",
                            measuringPoint:    "inlet",
                            direction:         "charge",
                            independentOfEVSE: true,
                            name:              "EV_ENERGY_CHARGED",
                            obis:              "1-0:1.8.0*255",
                            valueType:         "counter",
                            values: [
                                { timestamp: "2026-12-01T21:45:00.000Z", value: "48210.000 kWh" },
                                { timestamp: "2026-12-01T22:15:00.000Z", value: "48276.000 kWh" }
                            ]
                        },
                        {
                            energyMeterId:     "urn:ev-meter:dual:aux",
                            electricVehicleId: "urn:ev:dual",
                            measuringPoint:    "auxiliary",
                            direction:         "auxiliary",
                            independentOfEVSE: true,
                            name:              "EV_ENERGY_AUXILIARY",
                            obis:              "1-0:1.8.0*255",
                            valueType:         "counter",
                            values: [
                                { timestamp: "2026-12-01T21:45:00.000Z", value: "0.000 kWh" },
                                { timestamp: "2026-12-01T22:15:00.000Z", value: "0.500 kWh" }
                            ]
                        }
                    ],
                    evConfirmations: [ rejectedConfirm ]
                }
            ]
        };

        const mergeResult = reconcileDualCTRs(stationCTR, vehicleCTR);
        expect(mergeResult.sessionComparisons[0]?.conflictingStationReadings).toEqual([]);
        expect(mergeResult.status).toBe("invalid");
        expect(mergeResult.sessionComparisons[0]?.omittedRejectionIds).toEqual([ "urn:ev-confirm:dual:reject-1" ]);
        expect(mergeResult.sessionComparisons[0]?.findings.some(f => f.code === "DUAL_CTR_OMITTED_REJECTION")).toBe(true);

        const mergedCTR = mergeResult.mergedCTR as IChargeTransparencyRecord;
        const mergedSession = mergedCTR.chargingSessions?.[0];
        expect(mergedSession).toBeDefined();
        if (mergedSession === undefined)
            throw new Error("Expected merged session.");

        const evVerif = verifySessionEVData(mergedSession, mergedCTR);
        expect(evVerif).toBeDefined();
        if (evVerif === undefined)
            throw new Error("Expected EV session verification result.");
        expect(evVerif.evConfirmationResults?.[0]?.stationReadingMatched).toBe(true);
        expect(evVerif.reconciliationResult?.charge?.stationEnergy).toBe("73.62 kWh");
        expect(evVerif.reconciliationResult?.charge?.evEnergy).toBe("66 kWh");
        expect(evVerif.reconciliationResult?.charge?.difference).toBe("7.62 kWh");
        expect(evVerif.reconciliationResult?.auxiliaryEnergy).toBe("0.5 kWh");

        const summary = buildEVSessionDetailSummary(evVerif);
        expect(summary.rejectedConfirmations).toBe(1);
        expect(summary.evSeriesCount).toBe(2);

    });

});
