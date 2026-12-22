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

import { createHash } from 'node:crypto';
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
    verifyEVMeasurementSeries,
    verifyEVReconciliation,
    verifyScheduledReadingRequests,
    verifySessionEVData,
    type IChargeTransparencyRecord,
    type IChargingSession,
    type IClockComparisonSeries,
    type IDocumentSignature,
    type IEVConfirmation,
    type IEVDirectionReconciliationVerification,
    type IEnergyBalancePolicy,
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
        expect(results[0]?.stationReadingMatched).toBeUndefined();
        expect(results[0]?.findings.some(f => f.code === "EV_CONFIRMATION_ORIGINAL_UNAVAILABLE")).toBe(true);
        expect(results[0]?.evReadingMatched).toBe(true);
        expect(results[0]?.chainValid).toBe(true);
        expect(results[0]?.countersignatureVerification?.status).toBe("allValid");

        expect(results[1]?.status).toBe("warning");
        expect(results[1]?.decision).toBe("rejected");
        expect(results[1]?.errorCode).toBe("METERING_DEVIATION_EXCEEDED");
        expect(results[1]?.chainValid).toBe(true);

        for (const mismatch of [{ paginationId: "EV3" }, { timestamp: "2026-12-01T22:00:00.013Z" }, { energyMeterId: "other" }]) {
            if (!confirm1.evReadingRef) throw new Error("Missing test reference");
            const [checked] = verifyEVConfirmations([{ ...confirm1, evReadingRef: { ...confirm1.evReadingRef, ...mismatch } }], session, doc);
            expect(checked?.evReadingMatched).toBe(false);
        }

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

    it.each(["original", "payload", "wrong hash", "unknown algorithm", "missing bytes", "wrong register", "wrong timestamp",
             "wrong trigger", "wrong pagination", "wrong meter", "changed projection", "duplicate"])("binds the OCMF reading to its original bytes (%s)", scenario => {
        const timestamp = "2026-12-01T22:00:00.005Z";
        const obis = "1-0:1.8.0*255";
        const payload = JSON.stringify({ MS: "meter", PG: "T2", RD: [{ TM: "2026-12-01T22:00:00,005+0000 S",
            TX: "T", RI: obis, RV: scenario === "changed projection" ? 11 : 10, RU: "Wh" }] });
        const raw = `OCMF|${payload}|{"SD":"01"}`;
        const value = { timestamp, value: new Decimal(10), paginationId: "T2", trigger: "T",
            ...(scenario === "missing bytes" ? {} : { ocmfDocument: { raw, rawPayload: payload } }) };
        const session: IChargingSession = { "@id": "session", measurements: [{ energyMeterId: "meter", obis, name: "ENERGY_TOTAL",
            unit: "Wh", scale: 0, values: scenario === "duplicate" ? [value, value] : [value] }] };
        const digest = createHash("sha256").update(scenario === "payload" ? payload : raw).digest("hex");
        const confirmation: IEVConfirmation = { "@id": "receipt", decision: "accepted", timestamp, stationReadingRef: {
            timestamp: scenario === "wrong timestamp" ? "2026-12-01T22:00:00.006Z" : timestamp,
            energyMeterId: scenario === "wrong meter" ? "other" : "meter", reading: "0.010 kWh",
            trigger: scenario === "wrong trigger" ? "E" : "T", obis: scenario === "wrong register" ? "2.8.0" : obis,
            paginationId: scenario === "wrong pagination" ? "T1" : "T2", rawPayloadFormat: scenario === "payload" ? "OCMF-PAYLOAD" : "OCMF",
            rawPayloadHash: scenario === "unknown algorithm" ? "other:" + digest : "sha256:" + (scenario === "wrong hash" ? "0".repeat(64) : digest)
        } };
        const result = verifyEVConfirmations([confirmation], session, {})[0];
        expect(result?.stationReadingMatched).toBe(["original", "payload"].includes(scenario) ? true :
            ["unknown algorithm", "missing bytes"].includes(scenario) ? undefined : false);
        if (scenario === "wrong hash") expect(result?.findings.map(f => f.code)).toContain("EV_CONFIRMATION_HASH_MISMATCH");
        if (scenario === "unknown algorithm") expect(result?.findings.map(f => f.code)).toContain("EV_CONFIRMATION_HASH_UNSUPPORTED");
    });

    it.each(["below", "boundary", "above", "wrong page", "wrong request", "wrong series", "wrong clock", "no coverage", "clock step",
             "overlap", "anonymous miss"])("resolves scheduled reading evidence (%s)", scenario => {
        const at = (ms: number): string => new Date(Date.UTC(2026, 11, 1) + ms).toISOString();
        const req: IScheduledReadingRequest = { "@id": "r", issuedAt: at(0), targetTimestamp: at(5000), reason: "TariffChange",
            clockReference: "meter", maxTimeDeviation: "100 ms", issuerRole: "chargingStation", targetRole: "electricVehicle",
            clockComparisonSeriesId: scenario === "wrong series" ? "missing" : "clocks",
            ...(scenario === "wrong page" ? { fulfillment: { status: "Fulfilled", evMeasurementPaginationId: "other" } } : {}) };
        const requests = scenario === "overlap" ? [req, { ...req, "@id": "other" }] : [req];
        const session: IChargingSession = { "@id": "session", clockComparisons: [{ "@id": "clocks", name: "offset", method: "four-timestamp-exchange",
            evClock: { clockId: "ev-clock" }, peerClockId: "meter-clock", peerRole: "energyMeter", values: [
                { timestamp: at(0), offset: "(0 ±10) ms", phase: "sessionStart", evSystemUptime: "0 s", peerSystemUptime: "0 s" },
                { timestamp: at(scenario === "no coverage" ? 4000 : 10000), offset: scenario === "clock step" ? "1 s" : "(0 ±10) ms",
                  phase: "sessionEnd", evSystemUptime: "10 s", peerSystemUptime: "10 s" }
            ] }], evMeasurements: [{ energyMeterId: "em", independentOfEVSE: true, name: "EV_ENERGY_CHARGED", direction: "charge", measuringPoint: "inlet",
                obis: "1.8.0", clockId: scenario === "wrong clock" ? "other" : "ev-clock",
                values: [{ timestamp: at(scenario === "below" ? 5089 : scenario === "above" ? 5091 : 5090), value: "1 Wh", paginationId: "v",
                           scheduledRequestId: scenario === "wrong request" ? "other" : undefined }]
            }], legallyRelevantLogMessages: [{ code: "SCHEDULED_READING_MISSED", timestamp: at(6000), data: {} }] };
        const results = verifyScheduledReadingRequests(requests, session, {});
        expect(results[0]?.evFulfilled).toBe(["below", "boundary", "anonymous miss"].includes(scenario));
        expect(results[0]?.missedLogEventFound).toBe(false);
        if (scenario === "overlap") expect(results.every(r => !r.evFulfilled && r.findings.some(f => f.code === "SCHEDULED_READING_AMBIGUOUS"))).toBe(true);
        if (["wrong series", "wrong clock", "no coverage", "clock step", "above"].includes(scenario))
            expect(results[0]?.findings.map(f => f.code)).toContain("SCHEDULED_READING_TIME_UNRESOLVED");
    });

    it.each([
        { reference: "ev", expectedEV: true, expectedStation: true, offset: "100 ms" },
        { reference: "evse", expectedEV: true, expectedStation: true, offset: "100 ms" },
        { reference: "meter", expectedEV: false, expectedStation: false, offset: "100 ms" },
        { reference: "utc", expectedEV: true, expectedStation: true, offset: "100 ms" },
        { reference: "utc", expectedEV: false, expectedStation: false, offset: "100 ms", unsynchronized: true }
    ] as const)("uses the requested $reference clock and peer identity (EV=$expectedEV)", vector => {
        const at = (ms: number): string => new Date(Date.UTC(2026, 11, 1) + ms).toISOString();
        const request: IScheduledReadingRequest = { "@id": "request", issuedAt: at(0), targetTimestamp: at(vector.reference === "evse" ? 1100 : 1000),
            clockReference: vector.reference, clockComparisonSeriesId: "link", issuerRole: "electricVehicle", targetRole: "chargingStation",
            reason: "TariffChange", maxTimeDeviation: "5 ms" };
        const session: IChargingSession = { "@id": "s", clockComparisons: [{ "@id": "link", name: "controller",
            evClock: { clockId: "ev-clock", synchronized: !("unsynchronized" in vector), estimatedUncertainty: "2 ms" },
            peerClockId: "controller-clock", peerRole: "stationController", method: "four-timestamp-exchange", values: [
                { timestamp: at(0), offset: vector.offset, measurementUncertainty: "2 ms", phase: "sessionStart" },
                { timestamp: at(2000), offset: vector.offset, measurementUncertainty: "2 ms", phase: "sessionEnd" }
            ] }], measurements: [{ name: "energy", energyMeterId: "station", obis: "1.8.0", clockId: "controller-clock", scale: 0,
                values: [{ timestamp: at(1100), value: new Decimal(1) }] }],
            evMeasurements: [{ name: "energy", energyMeterId: "ev", obis: "1.8.0", clockId: "ev-clock", direction: "charge", measuringPoint: "inlet",
                independentOfEVSE: true, values: [{ timestamp: at(1000), value: "1 Wh" }] }] };
        expect(verifyScheduledReadingRequests([request], session, {})[0]).toMatchObject({
            stationFulfilled: vector.expectedStation, evFulfilled: vector.expectedEV
        });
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
            clockReference:          "meter",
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
                    peerRole:    "energyMeter",
                    peerClockId: "urn:clock:sc:1",
                    values: [
                        {
                            timestamp:              "2026-12-01T21:59:54.000Z",
                            offset:                 "5 s",
                            phase:                  "sessionStart",
                            measurementUncertainty: "25 ms"
                        },
                        { timestamp: "2026-12-01T21:59:56.000Z", offset: "5 s", phase: "sessionEnd", measurementUncertainty: "25 ms" }
                    ]
                }
            ],
            measurements: [
                {
                    energyMeterId: "urn:meter:1",
                    clockId: "urn:clock:sc:1",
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
                    clockId: "urn:clock:ev:1",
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
                            timestamp:              "2026-12-01T21:44:45.000Z",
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
                values: [0n, base + 2n].map((n, i) => ({ timestamp: i === 0 ? timestamp : "2026-12-01T11:00:00Z", value: new Decimal(n.toString()) }))
            }],
            evMeasurements: [{
                name: "EV_ENERGY_CHARGED", obis: "1-0:1.8.0*255", energyMeterId: "ev",
                direction: "charge", measuringPoint: "inlet", independentOfEVSE: true,
                values: [0n, base + 1n].map((n, i) => ({ timestamp: i === 0 ? timestamp : "2026-12-01T11:00:00Z", value: `${n.toString()} J` }))
            }]
        };
        const charge = verifySessionEVData(session, {})?.reconciliationResult?.charge;
        expect(charge?.evEnergy).toBe(charge?.stationEnergy);
        expect(charge?.difference).toBe("0.0000002777777777777777777777777777777778 kWh");
    });

    it("keeps unsigned loss estimates out of the residual and the energy budget", () => {
        const session = (measuringPoint: "referenceMeter" | "inlet"): IChargingSession => ({
            "@id": "urn:session:losses",
            clockComparisons: [{
                "@id": "urn:clk:losses", name: "CLOCK_OFFSET_ENERGY_METER", protocol: "ISO15118-20",
                method: "four-timestamp-exchange", evClock: { clockId: "clk-ev", referenceSource: "GNSS", synchronized: true },
                peerRole: "energyMeter", peerClockId: "clk-meter",
                values: [
                    { timestamp: "2026-12-01T10:00:00.000Z", offset: "(100 ±15) ms", phase: "sessionStart" },
                    { timestamp: "2026-12-01T10:30:00.000Z", offset: "(100 ±15) ms", phase: "sessionEnd" }
                ]
            }],
            measurements: [{
                energyMeterId: "ST", clockId: "clk-meter", name: "ENERGY_TOTAL", obis: "1-b:1.8.0", unit: "kWh", scale: 0,
                values: [
                    { timestamp: "2026-12-01T10:00:00.105Z", value: new Decimal("100.000"), measurementUncertainty: "0.050 kWh" },
                    { timestamp: "2026-12-01T10:30:00.095Z", value: new Decimal("110.000"), measurementUncertainty: "0.050 kWh" }
                ]
            }],
            evMeasurements: [{
                energyMeterId: "EV", clockId: "clk-ev", measuringPoint, direction: "charge", independentOfEVSE: true,
                name: "EV_ENERGY_CHARGED", obis: "1-0:1.8.0*255", valueType: "counter",
                values: [
                    { timestamp: "2026-12-01T10:00:00.000Z", value: "(10.000 ±0.050) kWh, k=2" },
                    { timestamp: "2026-12-01T10:30:00.000Z", value: "(19.000 ±0.050) kWh, k=2" }
                ]
            }],
            evReconciliation: {
                stationEnergyMeterId: "ST", evPrimaryEnergyMeterId: "EV", clockComparisonSeriesIds: ["urn:clk:losses"],
                // A declared loss that would exactly hide the 1 kWh overbilling.
                directions: { charge: { stationEnergy: "10.000 kWh", evEnergy: "9.000 kWh",
                    estimatedCableLoss: "(1.000 ±0.050) kWh, k=2", verdict: "withinTolerance" } }
            }
        });
        const energyBalance = { tolerance: "250 Wh", coverageFactor: "2", unlistedCorrelations: "independent" as const, alignmentUncertainty: "1 Wh" };
        const check = (measuringPoint: "referenceMeter" | "inlet", policy: IEnergyBalancePolicy = energyBalance): IEVDirectionReconciliationVerification | undefined => {
            const s = session(measuringPoint);
            return verifyEVReconciliation(s, (s.evMeasurements ?? []).map(m => verifyEVMeasurementSeries(m, {})), { energyBalance: policy })?.charge;
        };

        // A reference meter needs no loss term: the residual is the plain difference.
        const reference = check("referenceMeter");
        expect(reference?.residual).toBe("1 kWh");
        expect(reference?.verdict).toBe("unknown");
        expect(reference?.metrology?.budget).toMatchObject({ residual: "3600000 J", decision: "notEvaluated", reason: "UNCERTAINTY_UNAVAILABLE" });
        expect(reference?.metrology?.budget.terms.map(t => t.id)).toEqual(["station.begin", "station.end", "vehicle.begin", "vehicle.end", "alignment"]);
        expect(reference?.metrology?.budget.terms.filter(t => t.id.startsWith("station.")))
            .toMatchObject([{ uncertainty: null, source: null }, { uncertainty: null, source: null }]);
        // The clock match within ±15 ms needs an explicit alignment term.
        expect(check("referenceMeter", { ...energyBalance, alignmentUncertainty: null })?.metrology?.budget)
            .toMatchObject({ decision: "notEvaluated", reason: "ALIGNMENT_UNCERTAINTY_UNAVAILABLE" });

        // At the inlet the cable loss is required, and the declared one is unsigned.
        const inlet = check("inlet");
        expect(inlet?.difference).toBe("1 kWh");
        expect(inlet?.residual).toBeUndefined();
        expect(inlet?.findings).toContainEqual({ code: "RECONCILIATION_UNRESOLVED", severity: "warning",
            details: "Unsigned interval estimate: estimatedCableLoss" });
        expect(inlet?.metrology?.budget).toMatchObject({ terms: [], decision: "notEvaluated", reason: "BALANCE_UNAVAILABLE" });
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
        expect(mergeResult.status).toBe("warning");
        expect(mergeResult.sessionComparisons[0]?.omittedRejectionIds).toEqual([ "urn:ev-confirm:dual:reject-1" ]);
        expect(mergeResult.sessionComparisons[0]?.findings.some(f => f.code === "DUAL_CTR_OMITTED_REJECTION_UNPROVEN")).toBe(true);

        const mergedCTR = mergeResult.mergedCTR as IChargeTransparencyRecord;
        const mergedSession = mergedCTR.chargingSessions?.[0];
        expect(mergedSession).toBeDefined();
        if (mergedSession === undefined)
            throw new Error("Expected merged session.");

        const evVerif = verifySessionEVData(mergedSession, mergedCTR);
        expect(evVerif).toBeDefined();
        if (evVerif === undefined)
            throw new Error("Expected EV session verification result.");
        expect(evVerif.evConfirmationResults?.[0]?.stationReadingMatched).toBeUndefined();
        expect(evVerif.reconciliationResult?.charge?.stationEnergy).toBe("73.62 kWh");
        expect(evVerif.reconciliationResult?.charge?.evEnergy).toBe("66 kWh");
        expect(evVerif.reconciliationResult?.charge?.difference).toBe("7.62 kWh");
        expect(evVerif.reconciliationResult?.auxiliaryEnergy).toBe("0.5 kWh");

        const summary = buildEVSessionDetailSummary(evVerif);
        expect(summary.rejectedConfirmations).toBe(1);
        expect(summary.evSeriesCount).toBe(2);

    });

    it("detects conflicting independently signed confirmations (accepted vs rejected) and preserves both originals, while merging identical confirmations with extra countersignatures", () => {

        const evKeyPair = getSignatureSuite("ECDSA-P256").generateKeyPair();
        const stKeyPair = getSignatureSuite("ECDSA-P256").generateKeyPair();
        const evKey = {
            id: "ev-p5", subject: "urn:ev:p5", certificateRole: "iso15118-20-vehicle",
            algorithm: "ECDSA-secp256r1", encodings: ["raw", "hex"],
            value: bytesToHex(requirePublicKey(evKeyPair.publicKey)), keyUsage: ["signEVConfirmations"]
        };
        const stKey = {
            id: "st-p5", subject: "urn:station:p5", certificateRole: "station",
            algorithm: "ECDSA-secp256r1", encodings: ["raw", "hex"],
            value: bytesToHex(requirePublicKey(stKeyPair.publicKey)), keyUsage: ["countersignEV"]
        };
        const sessionId = "urn:session:p5-conflict";
        const ctx = createEVSignatureContext("confirmation", { "@id": sessionId, electricVehicleId: "urn:ev:p5", chargingStationId: "urn:station:p5" });

        const acceptedConfirm: IEVConfirmation = {
            "@id": "urn:confirm:same-id",
            timestamp: "2026-12-01T22:00:00Z",
            decision: "accepted",
            signatureContext: ctx,
            stationReadingRef: { energyMeterId: "M1", timestamp: "2026-12-01T22:00:00Z", reading: "10 kWh", rawPayloadHash: "sha256:" + "00".repeat(32) }
        };
        acceptedConfirm.signatures = [signJCS(acceptedConfirm as unknown as JSONObject, "ev-p5", "ECDSA-secp256r1-SHA256", evKeyPair.privateKey, ["signatures", "stationCountersignatures", "result"], "electricVehicle", "iso15118-20-vehicle")];

        const rejectedConfirm: IEVConfirmation = {
            "@id": "urn:confirm:same-id",
            timestamp: "2026-12-01T22:00:00Z",
            decision: "rejected",
            errorCode: "ENERGY_MISMATCH",
            signatureContext: ctx,
            stationReadingRef: { energyMeterId: "M1", timestamp: "2026-12-01T22:00:00Z", reading: "10 kWh", rawPayloadHash: "sha256:" + "00".repeat(32) }
        };
        rejectedConfirm.signatures = [signJCS(rejectedConfirm as unknown as JSONObject, "ev-p5", "ECDSA-secp256r1-SHA256", evKeyPair.privateKey, ["signatures", "stationCountersignatures", "result"], "electricVehicle", "iso15118-20-vehicle")];

        const sharedConfirm: IEVConfirmation = {
            "@id": "urn:confirm:shared",
            timestamp: "2026-12-01T21:50:00Z",
            decision: "accepted",
            signatureContext: ctx,
            stationReadingRef: { energyMeterId: "M1", timestamp: "2026-12-01T21:50:00Z", reading: "5 kWh", rawPayloadHash: "sha256:" + "00".repeat(32) }
        };
        sharedConfirm.signatures = [signJCS(sharedConfirm as unknown as JSONObject, "ev-p5", "ECDSA-secp256r1-SHA256", evKeyPair.privateKey, ["signatures", "stationCountersignatures", "result"], "electricVehicle", "iso15118-20-vehicle")];
        const sharedWithCounter: IEVConfirmation = structuredClone(sharedConfirm);
        sharedWithCounter.stationCountersignatures = [
            signJCS(sharedWithCounter as unknown as JSONObject, "st-p5", "ECDSA-secp256r1-SHA256", stKeyPair.privateKey, ["stationCountersignatures", "result"], "chargingStation", "station")
        ];

        const stationCTR: IChargeTransparencyRecord = {
            "@id": "urn:ctr:st-p5", "@context": ["https://open.charging.cloud/contexts/CTR+json", CTREVExtensionContext],
            begin: "2026-12-01T21:45:00Z", end: "2026-12-01T22:15:00Z", certainty: 1,
            chargingSessions: [{
                "@id": sessionId, chargingStationId: "urn:station:p5", electricVehicleId: "urn:ev:p5",
                evConfirmations: [acceptedConfirm, sharedConfirm]
            }]
        };
        const vehicleCTR: IChargeTransparencyRecord = {
            "@id": "urn:ctr:ev-p5", "@context": ["https://open.charging.cloud/contexts/CTR+json", CTREVExtensionContext],
            begin: "2026-12-01T21:45:00Z", end: "2026-12-01T22:15:00Z", certainty: 1,
            chargingSessions: [{
                "@id": sessionId, chargingStationId: "urn:station:p5", electricVehicleId: "urn:ev:p5",
                evConfirmations: [rejectedConfirm, sharedWithCounter]
            }]
        };

        stationCTR["signatures"] = [signJCS(stationCTR, stKey.id, "ECDSA-secp256r1-SHA256",
            stKeyPair.privateKey, ["signatures"], "chargingStation")];
        vehicleCTR["signatures"] = [signJCS(vehicleCTR, evKey.id, "ECDSA-secp256r1-SHA256",
            evKeyPair.privateKey, ["signatures"], "electricVehicle")];

        const res = reconcileDualCTRs(stationCTR, vehicleCTR, { publicKeys: [evKey, stKey] });
        expect(res.originals?.station.document.status).toBe("allValid");
        expect(res.originals?.vehicle.document.status).toBe("allValid");
        expect(res.originals?.station.sessions[0]?.verification?.evConfirmationResults?.[0]?.signatureVerification.status).toBe("allValid");
        expect(res.originals?.vehicle.sessions[0]?.verification?.evConfirmationResults?.[0]?.signatureVerification.status).toBe("allValid");
        expect(res.mergedCTR).not.toHaveProperty("signatures");
        expect(stationCTR["signatures"]).toHaveLength(1);
        expect(res.status).toBe("invalid");
        const comp = res.sessionComparisons[0];
        expect(comp?.status).toBe("invalid");
        expect(comp?.findings.some(f => f.code === "DUAL_CTR_CONFIRMATION_CONFLICT")).toBe(true);
        expect(comp?.confirmationConflicts).toHaveLength(1);
        expect(comp?.confirmationConflicts?.[0]?.confirmationId).toBe("urn:confirm:same-id");
        expect(comp?.confirmationConflicts?.[0]?.station[0]?.decision).toBe("accepted");
        expect(comp?.confirmationConflicts?.[0]?.vehicle[0]?.decision).toBe("rejected");

        const mergedShared = (res.mergedCTR as IChargeTransparencyRecord).chargingSessions?.[0]?.evConfirmations?.find(c => c["@id"] === "urn:confirm:shared");
        expect(mergedShared?.stationCountersignatures).toHaveLength(1);

        const signedStation: IChargeTransparencyRecord = { ...stationCTR, chargingSessions: [{ "@id": sessionId, chargingStationId: stKey.subject, electricVehicleId: evKey.subject }] };
        signedStation["signatures"] = [signJCS(signedStation, stKey.id, "ECDSA-secp256r1-SHA256",
            stKeyPair.privateKey, ["signatures"], "chargingStation")];
        const omittedResult = reconcileDualCTRs(signedStation, vehicleCTR, { publicKeys: [evKey, stKey] });
        expect(omittedResult.originals?.station.document.status).toBe("allValid");
        expect(omittedResult.sessionComparisons[0]?.findings).toContainEqual(expect.objectContaining({
            code: "DUAL_CTR_OMITTED_REJECTION", severity: "error"
        }));
        expect(omittedResult.status).toBe("invalid");

    });

    it("reports ambiguous EVSE session matching and propagates unsigned-only Dual-CTR status", () => {

        const ambiguousStation: IChargeTransparencyRecord = {
            "@id": "urn:ctr:ambig-st", "@context": "https://open.charging.cloud/contexts/CTR+json",
            begin: "2026-12-01T10:00:00Z", end: "2026-12-01T11:00:00Z", certainty: 1,
            chargingSessions: [
                { "@id": "s-a", EVSEId: "DE*TEST*E1", begin: "2026-12-01T10:00:00Z", end: "2026-12-01T10:40:00Z" },
                { "@id": "s-b", EVSEId: "DE*TEST*E1", begin: "2026-12-01T10:20:00Z", end: "2026-12-01T11:00:00Z" }
            ]
        };
        const vehicleWithOverlap: IChargeTransparencyRecord = {
            "@id": "urn:ctr:ambig-ev", "@context": ["https://open.charging.cloud/contexts/CTR+json", CTREVExtensionContext],
            begin: "2026-12-01T10:00:00Z", end: "2026-12-01T11:00:00Z", certainty: 1,
            chargingSessions: [
                { "@id": "ev-only-id", EVSEId: "DE*TEST*E1", begin: "2026-12-01T10:15:00Z", end: "2026-12-01T10:45:00Z" }
            ]
        };
        const ambigRes = reconcileDualCTRs(ambiguousStation, vehicleWithOverlap);
        expect(ambigRes.status).toBe("warning");
        expect(ambigRes.sessionComparisons[0]?.matchedInBoth).toBe(false);
        expect(ambigRes.sessionComparisons[0]?.findings.some(f => f.code === "DUAL_CTR_SESSION_AMBIGUOUS")).toBe(true);

        const unsignedStation: IChargeTransparencyRecord = {
            "@id": "urn:ctr:uns-st", "@context": "https://open.charging.cloud/contexts/CTR+json",
            begin: "2026-12-01T10:00:00Z", end: "2026-12-01T11:00:00Z", certainty: 1,
            chargingSessions: [{ "@id": "s-uns", EVSEId: "DE*TEST*E1" }]
        };
        const unsignedVehicle: IChargeTransparencyRecord = {
            "@id": "urn:ctr:uns-ev", "@context": ["https://open.charging.cloud/contexts/CTR+json", CTREVExtensionContext],
            begin: "2026-12-01T10:00:00Z", end: "2026-12-01T11:00:00Z", certainty: 1,
            chargingSessions: [{ "@id": "s-uns", EVSEId: "DE*TEST*E1" }]
        };
        const unsRes = reconcileDualCTRs(unsignedStation, unsignedVehicle);
        expect(unsRes.status).toBe("unsigned");
        expect(unsRes.sessionComparisons[0]?.status).toBe("unsigned");

        const differentEVSE = { ...unsignedVehicle, chargingSessions: [{ "@id": "s-uns", EVSEId: "DE*TEST*E2" }] };
        const conflict = reconcileDualCTRs(unsignedStation, differentEVSE);
        expect(conflict.sessionComparisons[0]).toMatchObject({ matchedInBoth: false, status: "invalid" });
        expect(conflict.status).toBe("invalid");

        const tampered = { ...unsignedVehicle, signatures: [{ keyId: "missing", value: "invalid" }] };
        const invalid = reconcileDualCTRs(unsignedStation, tampered);
        expect(invalid.originals?.vehicle.document.status).toBe("noneValid");
        expect(invalid.sessionComparisons[0]?.status).toBe("invalid");
        expect(invalid.status).toBe("invalid");

    });

    it("reconciles BMS charge + auxiliary + V2G discharge with clock uncertainty, disambiguates two meters per direction, and flags falsely declared withinTolerance", () => {

        const clockSeries: IClockComparisonSeries = {
            "@id": "urn:clk:p5",
            name: "CLOCK_OFFSET_ENERGY_METER",
            protocol: "ISO15118-20",
            method: "four-timestamp-exchange",
            evClock: { clockId: "clk-ev", referenceSource: "GNSS", synchronized: true },
            peerRole: "energyMeter",
            peerClockId: "clk-meter",
            values: [
                { timestamp: "2026-12-01T10:00:00.000Z", offset: "(100 ±15) ms", phase: "sessionStart" },
                { timestamp: "2026-12-01T10:30:00.000Z", offset: "(100 ±15) ms", phase: "sessionEnd" }
            ]
        };

        const session: IChargingSession = {
            "@id": "urn:session:p5-balance",
            clockComparisons: [clockSeries],
            measurements: [
                {
                    energyMeterId: "ST-CHARGE-1", clockId: "clk-meter", name: "ENERGY_TOTAL", obis: "1-b:1.8.0", unit: "kWh", scale: 0,
                    values: [
                        { timestamp: "2026-12-01T10:00:00.105Z", value: new Decimal("100.000"), measurementUncertainty: "0.050 kWh" },
                        { timestamp: "2026-12-01T10:30:00.095Z", value: new Decimal("110.000"), measurementUncertainty: "0.050 kWh" }
                    ]
                },
                {
                    energyMeterId: "ST-CHARGE-2", clockId: "clk-meter", name: "ENERGY_TOTAL", obis: "1-b:1.8.0", unit: "kWh", scale: 0,
                    values: [
                        { timestamp: "2026-12-01T10:00:00.105Z", value: new Decimal("0.000"), measurementUncertainty: "0.050 kWh" },
                        { timestamp: "2026-12-01T10:30:00.095Z", value: new Decimal("1.000"), measurementUncertainty: "0.050 kWh" }
                    ]
                },
                {
                    // The explicit export OBIS takes precedence over a generic legacy name.
                    energyMeterId: "ST-CHARGE-1", clockId: "clk-meter", name: "ENERGY_TOTAL", obis: "1-b:2.8.0", unit: "kWh", scale: 0,
                    values: [
                        { timestamp: "2026-12-01T10:00:00.105Z", value: new Decimal("50.000"), measurementUncertainty: "0.050 kWh" },
                        { timestamp: "2026-12-01T10:30:00.095Z", value: new Decimal("54.500"), measurementUncertainty: "0.050 kWh" }
                    ]
                }
            ],
            evMeasurements: [
                {
                    energyMeterId: "EV-BMS-1", clockId: "clk-ev", measuringPoint: "bms", direction: "charge",
                    independentOfEVSE: true, name: "EV_ENERGY_CHARGED", obis: "1-0:1.8.0*255", valueType: "counter",
                    values: [
                        { timestamp: "2026-12-01T10:00:00.000Z", value: "(10.000 ±0.050) kWh, k=2" },
                        { timestamp: "2026-12-01T10:30:00.000Z", value: "(19.000 ±0.050) kWh, k=2" }
                    ]
                },
                {
                    energyMeterId: "EV-BMS-2", clockId: "clk-ev", measuringPoint: "bms", direction: "charge",
                    independentOfEVSE: true, name: "EV_ENERGY_CHARGED", obis: "1-0:1.8.0*255", valueType: "counter",
                    values: [
                        { timestamp: "2026-12-01T10:00:00.000Z", value: "(0.000 ±0.050) kWh, k=2" },
                        { timestamp: "2026-12-01T10:30:00.000Z", value: "(1.000 ±0.050) kWh, k=2" }
                    ]
                },
                {
                    energyMeterId: "EV-AUX-1", clockId: "clk-ev", measuringPoint: "auxiliary", direction: "auxiliary",
                    independentOfEVSE: true, name: "EV_ENERGY_AUXILIARY", obis: "1-0:1.8.0*255", valueType: "counter",
                    values: [
                        { timestamp: "2026-12-01T10:00:00.000Z", value: "(0.000 ±0.020) kWh, k=2" },
                        { timestamp: "2026-12-01T10:30:00.000Z", value: "(0.500 ±0.020) kWh, k=2" }
                    ]
                },
                {
                    energyMeterId: "EV-BMS-1", clockId: "clk-ev", measuringPoint: "inlet", direction: "discharge",
                    independentOfEVSE: true, name: "EV_ENERGY_DISCHARGED", obis: "1-0:2.8.0*255", valueType: "counter",
                    values: [
                        { timestamp: "2026-12-01T10:00:00.000Z", value: "(20.000 ±0.050) kWh, k=2" },
                        { timestamp: "2026-12-01T10:30:00.000Z", value: "(25.000 ±0.050) kWh, k=2" }
                    ]
                }
            ],
            evReconciliation: {
                stationEnergyMeterId: "ST-CHARGE-1",
                evPrimaryEnergyMeterId: "EV-BMS-1",
                evAuxiliaryEnergyMeterId: "EV-AUX-1",
                clockComparisonSeriesIds: ["urn:clk:p5"],
                directions: {
                    // Charge: 10.0 - 9.0 - 0.5 (aux) - 0.2 (cable) - 0.3 (obc) = 0.0 kWh
                    charge: {
                        stationEnergy:      "10.000 kWh",
                        evEnergy:           "9.000 kWh",
                        estimatedCableLoss: "(0.200 ±0.050) kWh, k=2",
                        estimatedObcLoss:   "(0.300 ±0.050) kWh, k=2",
                        verdict:            "withinTolerance"
                    },
                    // Discharge: (5.0 - 4.5) - 0.05 (cable) = 0.45 kWh, declared withinTolerance
                    discharge: {
                        stationEnergy:      "4.500 kWh",
                        evEnergy:           "5.000 kWh",
                        estimatedCableLoss: "(0.050 ±0.050) kWh, k=2",
                        verdict:            "withinTolerance"
                    }
                }
            }
        };

        const evResults = (session.evMeasurements ?? []).map(s => verifyEVMeasurementSeries(s, {}));
        const rec = verifyEVReconciliation(session, evResults);
        expect(rec).toBeDefined();
        // The station uncertainty is unsigned, so no endpoint bound and no verdict exist.
        expect(rec?.charge?.verdict).toBe("unknown");
        expect(rec?.charge?.uncertaintyBound).toBeUndefined();
        expect(rec?.charge?.findings.some(f => f.code === "RECONCILIATION_STATION_UNCERTAINTY_UNSIGNED")).toBe(true);
        // The declared cable and OBC losses are unsigned, so the BMS balance keeps them open.
        expect(rec?.charge?.difference).toBe("1 kWh");
        expect(rec?.charge?.residual).toBeUndefined();
        expect(rec?.charge?.evAuxiliaryEnergy).toBe("0.5 kWh");
        expect(rec?.charge?.findings.map(f => f.details)).toEqual(expect.arrayContaining([
            "Unsigned interval estimate: estimatedCableLoss", "Unsigned interval estimate: estimatedObcLoss"]));
        expect(rec?.discharge?.findings.map(f => f.details)).toContain("Unsigned interval estimate: estimatedCableLoss");
        const balances = verifyEVReconciliation(session, evResults, { energyBalance: {
            tolerance: "250 Wh", coverageFactor: "1", unlistedCorrelations: "independent", alignmentUncertainty: "1 Wh"
        } });
        for (const direction of ["charge", "discharge"] as const)
            expect(balances?.[direction]?.metrology?.budget).toMatchObject({ terms: [], residual: null, decision: "notEvaluated", reason: "BALANCE_UNAVAILABLE" });

        expect(rec?.discharge?.verdict).toBe("unknown");
        expect(rec?.discharge?.declaredVerdict).toBe("withinTolerance");
        expect(rec?.discharge?.status).toBe("warning");
        expect(rec?.discharge?.findings.some(f => f.code === "RECONCILIATION_VERDICT_MISMATCH" && f.severity === "warning")).toBe(true);

        const inconsistentClock = { ...clockSeries, values: clockSeries.values.map(sample => ({
            ...sample, peerTimestamp: sample.timestamp
        })) };
        const invalidClockSession = { ...session, clockComparisons: [inconsistentClock] };
        const invalidBalance = verifyEVReconciliation(invalidClockSession, evResults);
        expect(invalidBalance?.charge?.verdict).toBe("unknown");
        expect(invalidBalance?.charge?.status).toBe("invalid");
        expect(invalidBalance?.charge?.residual).toBeUndefined();
        expect(verifySessionEVData(invalidClockSession, {})?.reconciliationResult?.charge?.verdict).toBe("unknown");

        // Without evReconciliation disambiguation, two charge meters on both sides must be reported as unresolved
        const ambigSession: IChargingSession = { ...session, evReconciliation: undefined };
        const ambigRec = verifyEVReconciliation(ambigSession, evResults);
        expect(ambigRec?.charge?.verdict).toBe("unknown");
        expect(ambigRec?.charge?.findings.some(f => f.code === "RECONCILIATION_UNRESOLVED")).toBe(true);

    });

});
