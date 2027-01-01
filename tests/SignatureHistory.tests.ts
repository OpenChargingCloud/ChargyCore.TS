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

import "./testHelper";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import Ajv from "ajv";
import { expect, test } from "vitest";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import { createVerificationEvidencePackage, createEvidenceTimeRequest, appendEvidenceTimestamp,
    signEvidenceTimeRequest, longTermKeyId, verifyLongTermEvidence, signLongTermReport, verifyLongTermReport,
    createWWCPPOIEvidenceVerifier, type IVerificationReportOptions, type IHistoricalBinding,
    type ILongTermPolicy, type ILongTermVerificationReportV2 } from "@open-charging-cloud/chargy-core";
import vector from "./fixtures/format-audit/gdf.json";
import ev from "./fixtures/CTR-EV/full-session-ctr-ev.json";
import local from "./fixtures/VerificationReport/poi-trust.json";
import composite from "./fixtures/POISession/composite/policy.json";

function must<T>(value: T | null | undefined): T {
    if (value == null) throw new Error("Missing test fixture data");
    return value;
}
const key = (n: number): CoseKey => CoseKey.fromPrivateScalar(CoseCurves.P384, new Uint8Array(48).fill(n), { algorithm: CoseAlgorithms.ES384 });
const producer = key(3), clock = key(4);
const from = Date.UTC(2000, 0), proof = Date.UTC(2027, 0), now = Date.UTC(2040, 0);
const pins = [...must(ev.electricVehicles[0]).publicKeys, ...must(ev.chargingStations[0]).publicKeys].map(k => ({ ...k, id: k["@id"] }));
const evKeys = pins.map(k => createHash("sha256").update(Buffer.from(k.value, "hex")).digest("hex"));
const base = { evaluatedAt: now, timeAuthorities: [clock.publicKey()], trust: { trustedManifestSigner: producer.publicKey() } };
function policy(ids: string[] = [], revoked?: string, at = from): ILongTermPolicy {
    return { id: "history", version: 1,
        algorithms: ["ES384", "SHA-384", "ECDSA-secp256r1-SHA256", "ECDSA-secp192r1-SHA256", "Ed25519"].map(algorithm => ({
            algorithm, validFrom: from, deprecatedFrom: null, forbiddenFrom: algorithm.startsWith("ECDSA") ? proof + 1 : null
        })),
        keys: [...new Set([longTermKeyId(producer), longTermKeyId(clock), ...ids])].map(keyId => ({
            keyId, validFrom: from, validUntil: now + 1, revokedFrom: revoked === keyId ? at : null, checkedThrough: now
        })) };
}
async function archive(path: string, verification: IVerificationReportOptions = {}, timestamp = proof): Promise<Uint8Array> {
    const data = readFileSync(new URL("fixtures/" + path, import.meta.url));
    return archiveFiles([{ name: path, data }], verification, timestamp);
}
async function archiveFiles(files: {name: string; data: Uint8Array}[], verification: IVerificationReportOptions = {}, timestamp = proof): Promise<Uint8Array> {
    const vep = await createVerificationEvidencePackage(files, { signing: { manifestKey: producer }, verification });
    return appendEvidenceTimestamp(vep, signEvidenceTimeRequest(createEvidenceTimeRequest(vep), timestamp, clock));
}
const verification = { evPublicKeys: pins };
const ctr = await archive("CTR-EV/full-session-ctr-ev.json", verification);
const bindings: IHistoricalBinding[] = pins.flatMap((pin, i) =>
    ["measurement", "confirmation", "clockComparison", "scheduledReading"].map(profile => ({
        profile, role: i === 0 ? "electricVehicle" as const : profile === "scheduledReading" ? "chargingStation" as const : "stationCountersignature" as const,
        subject: pin.subject, keyId: must(evKeys[i]), validFrom: from, validUntil: now
    })));
const opts = { ...base, verification, policy: policy(evKeys), history: { bindings } };

test("historical EV receipts and countersignatures use pinned roles, original bytes and independent key histories", async () => {
    const report = await verifyLongTermEvidence(ctr, opts);
    expect(report.reproduced).toBe(true);
    for (const profile of ["measurement", "confirmation", "clockComparison", "scheduledReading"]) {
        const row = report.signatures.find(s => s.profile === profile && s.role !== "stationCountersignature");
        expect(row).toMatchObject({ historicalStatus: "supported", atEvaluation: { algorithm: "forbidden" } });
        expect(row?.payloadSha256).toMatch(/^[a-f0-9]{64}$/u);
    }
    const counter = report.signatures.find(s => s.role === "stationCountersignature");
    expect(counter).toMatchObject({ historicalStatus: "supported", keyId: evKeys[1] });
    const revoked = await verifyLongTermEvidence(ctr, { ...opts, policy: policy(evKeys, evKeys[0]) });
    expect(revoked.signatures.find(s => s.role === "stationCountersignature")).toMatchObject({
        historicalStatus: "rejected", reason: "primary-rejected"
    });
    const signed = signLongTermReport(report, producer);
    expect(verifyLongTermReport(signed, report, producer.publicKey())).toBe(true);
    expect(verifyLongTermReport(signed, revoked, producer.publicKey())).toBe(false);
    const schema = JSON.parse(readFileSync(new URL("../schemas/long-term-verification-v2.schema.json", import.meta.url), "utf8")) as object;
    expect(new Ajv().validate(schema, report)).toBe(true);
});

test("EV history rejects ambiguous windows and never authorizes an embedded key alone", async () => {
    const noPins = await verifyLongTermEvidence(ctr, { ...opts, verification: {} });
    expect(noPins.signatures.some(s => s.historicalStatus === "supported")).toBe(false);
    const missing = await verifyLongTermEvidence(ctr, { ...opts, history: { bindings: [] } });
    expect(missing.signatures.some(s => s.historicalStatus === "supported")).toBe(false);
    await expect(verifyLongTermEvidence(ctr, { ...opts, history: { bindings: [...bindings, must(bindings[0])] } })).rejects.toThrow();
    const late = await verifyLongTermEvidence(ctr, { ...opts, policy: policy(evKeys, evKeys[0], proof + 1) });
    expect(late.signatures.find(s => s.role === "electricVehicle")).toMatchObject({
        historicalStatus: "supported", atEvaluation: { key: "revoked" }
    });
});

test("legacy meter authorization requires a scoped binding in addition to the mathematical signature", async () => {
    const bytes = await archive("ALFEN/signed-negative-scale.alfen");
    const report = await verifyLongTermEvidence(bytes, { ...base, policy: policy(), history: { bindings: [] } });
    expect(report.signatures).toHaveLength(2);
    const first = must(report.signatures[0]);
    expect(first).toMatchObject({ profile: "Alfen", historicalStatus: "unproven", role: "meter" });
    const id = must(first.keyId);
    const binding: IHistoricalBinding = { profile: first.profile, role: "meter", subject: must(first.subject),
        keyId: id, validFrom: from, validUntil: now };
    const accepted = await verifyLongTermEvidence(bytes, { ...base, policy: policy([id]), history: { bindings: [binding] } });
    expect(accepted.signatures.map(s => s.historicalStatus)).toEqual(["supported", "supported"]);
    expect(accepted.unassessedReadings).toBe(0);
    const wrong = await verifyLongTermEvidence(bytes, { ...base, policy: policy([id]), history: { bindings: [{ ...binding, subject: "wrong" }] } });
    expect(wrong.signatures[0]?.historicalStatus).toBe("unproven");
});

test("WWCP checkpoint quorum is rechecked with historical key and algorithm cutoffs", async () => {
    const meterKeyTrust = { association: "historical-attestation" as const, evaluatedAt: Date.parse("2026-11-01T00:16:21Z"),
        verifiers: [createWWCPPOIEvidenceVerifier({ ...local, historical: { requirePublication: true } })] };
    const bytes = await archive("POISession/historical-session.chargy", { meterKeyTrust });
    const options = { ...base, verification: { meterKeyTrust }, history: { bindings: [] } };
    const unproven = await verifyLongTermEvidence(bytes, { ...options, policy: policy() });
    expect(unproven.publications[0]?.historicalStatus).toBe("unproven");
    const ids = unproven.publications.flatMap(p => p.candidates.map(c => c.keyId));
    for (const m of unproven.measurements) ids.push(must(m.keyId));
    const trusted = await verifyLongTermEvidence(bytes, { ...options, policy: policy(ids) });
    expect(trusted.publications[0]).toMatchObject({ historicalStatus: "supported", witnessedBy: [] });
    const expired = await verifyLongTermEvidence(bytes, { ...options, policy: policy(ids, ids[0]) });
    expect(trusted.measurements.map(m => m.historicalStatus)).toContain("supported");
    expect(expired.measurements.map(m => m.historicalStatus)).toContain("rejected");
    expect(expired.publications[0]?.historicalStatus).toBe("rejected");
});

test("a required WWCP witness cannot be replaced by a checkpoint operator", async () => {
    const meterKeyTrust = { association: "historical-attestation" as const, evaluatedAt: Date.parse("2026-11-01T00:16:21Z"),
        verifiers: [createWWCPPOIEvidenceVerifier(composite)] };
    const bytes = await archive("POISession/composite/MLDSA65-ECDSA-P384-SHA512.chargy", { meterKeyTrust });
    const options = { ...base, verification: { meterKeyTrust }, history: { bindings: [] } };
    const report = await verifyLongTermEvidence(bytes, { ...options, policy: policy() });
    const candidates = report.publications.flatMap(p => p.candidates);
    const witness = candidates.find(s => s.role === "witness");
    expect(witness).toBeDefined();
    const ids = candidates.map(s => s.keyId);
    const ok = await verifyLongTermEvidence(bytes, { ...options, policy: policy(ids) });
    expect(ok.publications[0]?.witnessedBy).toContain("CHARGY-DEMO-WITNESS");
    const revoked = await verifyLongTermEvidence(bytes, { ...options, policy: policy(ids, witness?.keyId) });
    expect(revoked.publications[0]?.historicalStatus).toBe("rejected");
});

test("GDF history binds independently hashed payloads and ignores imported verification fields", async () => {
    const values = vector.readings.map(({timestamp, value, r, s}) => ({ timestamp, value, signatures: [{ r, s }], prevSignature: "",
        result: { status: 5, keyId: "forged" } }));
    const data = (): Buffer => Buffer.from(JSON.stringify({
        "@id": "test", "@context": "https://open.charging.cloud/contexts/CTR+json",
        begin: values[0]?.timestamp, end: values[1]?.timestamp,
        chargingStations: [{ "@id": "station", energyMeters: [{ "@id": "METER12345", publicKeys: [{ algorithm: "secp256r1", value: vector.publicKey }] }] }],
        chargingSessions: [{ "@id": "s", "@context": "https://open.charging.cloud/contexts/SessionSignatureFormats/GDFCrypt01+json",
            authorizationStart: { "@id": "ab12", timestamp: "2023-11-14T22:13:20+00:00" },
            measurements: [{ name: "ENERGY_TOTAL", energyMeterId: "METER12345", obis: "0100010800ff",
                unit: "Wh", unitEncoded: 30, scale: -1, values }] }]
    }));
    const keyId = createHash("sha256").update(Buffer.from(vector.publicKey, "hex")).digest("hex");
    const options = { ...base, policy: policy([keyId]), history: { bindings: [{ profile: "GDFCrypt01", role: "meter" as const,
        subject: "METER12345", keyId, validFrom: from, validUntil: proof }] } };
    const replay = async (): Promise<ILongTermVerificationReportV2> => verifyLongTermEvidence(await archiveFiles([{ name: "gdf.json", data: data() }]), options);
    const valid = await replay();
    expect(valid.signatures.map(s => s.payloadSha256)).toEqual(vector.readings.map(r => r.sha256));
    expect(valid.signatures[0]).toMatchObject({ historicalStatus: "supported", keyId });
    must(values[0]).value = "0";
    const altered = await replay();
    expect(altered.signatures.some(s => s.path.endsWith("/values/0"))).toBe(false);
    expect(altered.unassessedReadings).toBeGreaterThan(0);
});

test("vendor replay distinguishes individual readings from a signed ChargePoint session", async () => {
    for (const [file, profile] of [
        ["format-audit/edl.xml", "EMHCrypt01"],
        ["chargeIT/chargeIT-Testdata-02.chargy", "EMHCrypt01"],
        ["chargeIT/bsm/bsm-ws36a-good.json", "BSMCrypt01"],
        ["Mennekes/test1.xml", "Mennekes"],
        ["EDL40plus/edl40plus-sml-within-safe-xml-container-01.xml", "EDL_40_P"],
        ["PCDF/pcdf-valid-session-01.pcdf", "PCDF"],
        ["ChargePoint/Testdata-2020-02/0024b1000002e300_2_123017065_withPublicKey.zip", "ChargePoint"]
    ] as const) {
        const report = await verifyLongTermEvidence(await archive(file), { ...base, policy: policy(), history: { bindings: [] } });
        expect.soft(report.signatures[0], file).toMatchObject({ profile, role: profile === "ChargePoint" ? "stationSession" : "meter",
            historicalStatus: "unproven", reason: "incomplete-history" });
        expect.soft(report.signatures[0]?.keyId, file).toMatch(/^[a-f0-9]{64}$/u);
    }
});

test("event time, exclusive authorization end and archive chronology are evaluated separately", async () => {
    const early = await archive("CTR-EV/full-session-ctr-ev.json", verification, Date.UTC(2020, 0));
    const conflict = await verifyLongTermEvidence(early, opts);
    expect(conflict.signatures[0]?.historicalStatus).toBe("chronologyConflict");
    const at = must(conflict.signatures[0]?.atEvent).at;
    const boundary = await verifyLongTermEvidence(ctr, { ...opts, history: { bindings: bindings.map(b => ({ ...b, validUntil: at })) } });
    expect(boundary.signatures[0]).toMatchObject({ historicalStatus: "unproven", reason: "missing-binding" });
    await expect(verifyLongTermEvidence(ctr, { ...opts, history: { bindings: [{ ...must(bindings[0]), keyId: "" }] } })).rejects.toThrow();
});

test("a modified ChargePoint wrapper cannot choose the validity window of a signed session", async () => {
    const raw = readFileSync(new URL("fixtures/ChargePoint/Testdata-2020-02/0024b1000002e300_2.chargy", import.meta.url), "utf8");
    const doc = JSON.parse(raw) as { chargingSessions: { end: string }[] };
    const replay = async (): Promise<ILongTermVerificationReportV2> =>
        verifyLongTermEvidence(await archiveFiles([{ name: "cp.chargy", data: Buffer.from(JSON.stringify(doc)) }]),
            { ...base, policy: policy(), history: { bindings: [] } });
    expect((await replay()).signatures[0]?.atEvent?.at).toBe(1581772802000);
    for (const end of ["2020-02-15T13:20:01Z", "2020-02-30T00:00:00Z", "2020-02-15T13:20:02"]) {
        must(doc.chargingSessions[0]).end = end;
        expect((await replay()).signatures[0]).toMatchObject({ atEvent: null, reason: "missing-time", historicalStatus: "unproven" });
    }
});

test("EV history distinguishes failed signatures, unknown keys, missing proofs and stale key status", async () => {
    const raw = JSON.stringify(ev);
    const replay = async (json: string): Promise<ILongTermVerificationReportV2> => verifyLongTermEvidence(
        await archiveFiles([{ name: "ev.json", data: Buffer.from(json) }], verification), opts);
    const altered = await replay(raw.replace("48000.000", "48001.000"));
    expect(altered.signatures.some(s => s.reason === "signature-failed")).toBe(true);
    const unknown = await replay(raw.replace('"keyId":"urn:key:ev:fixture:1"', '"keyId":"unavailable"'));
    expect(unknown.signatures.find(s => s.signature === "unknownPublicKey")?.historicalStatus).toBe("unproven");
    const bare = await createVerificationEvidencePackage([{ name: "ev.json", data: Buffer.from(raw) }],
        { signing: { manifestKey: producer }, verification });
    expect((await verifyLongTermEvidence(bare, opts)).signatures[0]?.reason).toBe("missing-proof");
    const stale = await verifyLongTermEvidence(ctr, { ...opts, policy: { ...opts.policy,
        keys: opts.policy.keys.map(k => k.keyId === evKeys[0] ? { ...k, checkedThrough: proof - 1 } : k) } });
    expect(stale.signatures.find(s => s.role === "electricVehicle")).toMatchObject({
        historicalStatus: "unproven", atProof: { key: "stale" }
    });
    expect(stale.signatures.find(s => s.role === "stationCountersignature")?.reason).toBe("primary-unproven");
    const invalid = { ...opts.history, ignored: true };
    await expect(verifyLongTermEvidence(ctr, { ...opts, history: invalid })).rejects.toThrow("Missing historical bindings");
});

// Such messages are reported under another path than the one they have in the record.
test("the history contains the signatures of the control pilot events", async () => {
    const vehicle = JSON.parse(readFileSync(new URL("fixtures/CTR-EV/dual-ctr-vehicle.json", import.meta.url), "utf8")) as {
        chargingSessions: { evConfirmations: { signatures: unknown }[]; legallyRelevantLogMessages: unknown }[] };
    const session = must(vehicle.chargingSessions[0]);
    const { signatures } = must(session.evConfirmations[0]);
    session.legallyRelevantLogMessages = [
        { code: "OTHER" }, { code: "CP_STATE_CHANGED", data: { issuerRole: "electricVehicle" }, signatures }];
    const bytes  = await archiveFiles([{ name: "vehicle.json", data: Buffer.from(JSON.stringify(vehicle)) }]);
    const report = await verifyLongTermEvidence(bytes, { ...base, policy: policy(), history: { bindings: [] } });
    const row = report.signatures.find(signature => signature.path === "/controlPilotResult/events/0/signatures/0");
    expect(row).toMatchObject({ role: "electricVehicle" });
    expect(row?.signature).not.toBe("validSignature");
    expect(report.signatures.some(signature => signature.path.startsWith("/controlPilotResult/events/1"))).toBe(false);
});
