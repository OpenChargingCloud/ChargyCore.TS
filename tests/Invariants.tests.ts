import { createHash } from "node:crypto";
import { p256 } from "@noble/curves/nist.js";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import { Decimal } from "decimal.js";
import * as fc from "fast-check";
import { expect } from "vitest";
import {
    Chargy, IsAChargeTransparencyRecord, calculateEnergyBalance, canonicalJSONBytes, createVerificationReport,
    decodeDERECDSASignature, decodeVerificationReportMcbor, encodeVerificationReportToMcbor, parseJSONWithoutDuplicateKeys,
    parseVerificationReport, reproduceVerificationReport, serializeVerificationReport, signVerificationReportCose,
    stationDeltaEnergy, verifyVerificationReportCose,
    type IEVSignaturesResult, type ISessionVerificationDimensions, type IEnergyBalanceTerm, type IMeterKeyTrustPolicy, type IMeasurement
} from "@open-charging-cloud/chargy-core";
import fixture from "./fixtures/CTR-EV/signed-reading.json";
import { binding, data, end, name, policy, raw, spkiSha256, start } from "./meterTrustFixture";
import { invariant } from "./propertyHarness";

const encoding = fc.constantFrom("explicit", "base64", "hex");
const receipt = {value: fc.integer({min: 0, max: 99999999}), scalar: fc.integer({min: 1, max: 65535}), encoding};
type Receipt = {value: number; scalar: number; encoding: string};

// Deterministic test-only P-256 scalars. Sign independently of the verification API.
// Two issuers intentionally reuse their vehicle, meter and explicit key identifiers.
function signed(id: string, input: Receipt, invalid = false): typeof fixture {
    const ctr = structuredClone(fixture);
    const session = ctr.chargingSessions[0];
    const key = ctr.electricVehicles[0]?.publicKeys[0];
    const reading = session?.evMeasurements[0]?.values[0];
    const signature = reading?.signatures[0];
    if (!session || !reading || !signature || !key) throw new Error("Missing EV fixture");
    ctr["@id"] = session["@id"] = id;
    const secret = Buffer.from(input.scalar.toString(16).padStart(64, "0"), "hex");
    const publicKey = Buffer.from(p256.getPublicKey(secret, false));
    key.value = publicKey.toString("hex");
    if (input.encoding === "hex" || input.encoding === "base64") {
        Object.assign(ctr, {keyIdGeneration: ["raw", "SHA-256", input.encoding]});
        Reflect.deleteProperty(key, "@id");
        signature.keyId = createHash("sha256").update(publicKey).digest(input.encoding);
    }
    reading.value = String(input.value) + " Wh";
    const bytes = canonicalJSONBytes({timestamp: reading.timestamp, value: reading.value});
    signature.value = Buffer.from(p256.sign(bytes, secret, {prehash: true, format: "der"})).toString("base64");
    if (invalid) reading.value = String((input.value + 1)) + " Wh";
    return ctr;
}

function files(...records: typeof fixture[]): {name: string; data: Buffer}[] {
    return records.map(ctr => ({name: ctr["@id"] + ".json", data: Buffer.from(JSON.stringify(ctr))}));
}

async function verdicts(...records: typeof fixture[]): Promise<Map<string, IEVSignaturesResult>> {
    const ctr = await new Chargy({}, ["en"]).DetectAndConvertContentFormat(files(...records));
    if (!IsAChargeTransparencyRecord(ctr) || ctr.chargingSessions?.length !== records.length)
        throw new Error("Lost session");
    return new Map(ctr.chargingSessions.map(session => {
        const result = session.evVerificationResult?.evMeasurementResults[0]?.valueResults[0]?.signatureVerification;
        if (!result) throw new Error("Missing receipt verification");
        return [session["@id"], result];
    }));
}

invariant("CHARGY-INV-001", fc.record(receipt), async input => {
    expect((await verdicts(signed("a", input))).get("a")?.status).toBe("allValid");
    expect((await verdicts(signed("a", input, true))).get("a")?.status).toBe("noneValid");
});

invariant("CHARGY-INV-002", fc.record({claim: fc.constantFrom("verified", "current-only", "revoked"), nonce: fc.nat()}),
    async ({claim, nonce}) => {
        const payload = { ...raw, keyTrust: claim, verificationResult: {dimensions: {keyTrust: claim}},
            keyEvidence: {status: claim, revision: nonce}, meterKeyTrust: policy(binding()) };
        const report = await createVerificationReport([{name, data: Buffer.from(JSON.stringify(payload))}]);
        expect(report.sessions[0]?.dimensions).toMatchObject({signature: "valid", keyTrust: "not-evaluated"});
        expect(report.sessions[0]?.dimensions).not.toHaveProperty("keyEvidence");
    });

invariant("CHARGY-INV-003", fc.record({a: encoding, b: encoding, value: receipt.value, tampered: fc.boolean()}),
    async ({a, b, value, tampered}) => {
        const left = signed("a", {value, scalar: 1, encoding: a});
        const right = signed("b", {value, scalar: 2, encoding: b}, tampered);
        const first = await verdicts(left);
        const second = await verdicts(right);
        expect(first.get("a")?.status).toBe("allValid");
        expect(second.get("b")?.status).toBe(tampered ? "noneValid" : "allValid");
        const expected = new Map([...first, ...second]);
        for (const pair of [[left, right], [right, left]]) expect(await verdicts(...pair)).toEqual(expected);
    });

invariant("CHARGY-INV-004", fc.record(receipt), async input => {
    const missing = signed("a", input);
    missing.electricVehicles = [];
    const donor = signed("b", input);
    const result = await verdicts(donor, missing);
    expect(result.get("b")?.status).toBe("allValid");
    expect(result.get("a")?.signatures[0]?.status).toBe("unknownPublicKey");
    expect(result.get("a")).toEqual((await verdicts(missing)).get("a"));
});

async function trusted(meterKeyTrust: IMeterKeyTrustPolicy): Promise<ISessionVerificationDimensions> {
    const report = await createVerificationReport([{name, data}], {meterKeyTrust});
    const dimensions = report.sessions[0]?.dimensions;
    if (dimensions?.signature !== "valid") throw new Error("Expected valid meter signatures");
    return dimensions;
}

invariant("CHARGY-INV-005", fc.integer({min: start - end - 1000, max: 1000}), async offset => {
    const effectiveAt = end + offset;
    const result = await trusted({...policy(binding()), revocations: [{spkiSha256, effectiveAt}]});
    expect(result.keyEvidence?.documents.map(d => d.status)).toEqual(
        [start, end].map(t => t >= effectiveAt ? "revoked" : "verified"));
    expect(result.keyTrust).toBe(end >= effectiveAt ? "revoked" : "verified");
});

// Independent integer oracle. Multiplication and subtraction never use Decimal's
// configured arithmetic precision. Decimal only renders the resulting exponent.
const factors = {Wh: [3600, 0], WATT_HOUR: [3600, 0], kWh: [3600000, 0], MWh: [3600000000, 0],
    mWh: [36, -1], J: [1, 0], kJ: [1000, 0], MJ: [1000000, 0], mJ: [1, -3]} as const;
invariant("CHARGY-INV-006", fc.record({
    unit: fc.constantFrom(...Object.keys(factors) as (keyof typeof factors)[]),
    start: fc.bigInt({min: 0n, max: 10n ** 70n}).map(n => n.toString()),
    delta: fc.integer({min: -1000000, max: 1000000}), scale: fc.integer({min: -18, max: 18}), scaled: fc.boolean()
}), input => {
    const [factor, power] = factors[input.unit];
    const expected = new Decimal(String(BigInt(input.delta) * BigInt(factor)) + "e" +
        String(power + (input.scaled ? 0 : input.scale))).toFixed();
    const meter: IMeasurement = {
        energyMeterId: "test", name: "ENERGY_TOTAL", obis: "1-0:1.8.0", unit: input.unit,
        unitEncoded: input.unit.endsWith("J") ? 25 : 30, scale: input.scale, alreadyScaled: input.scaled,
        values: [BigInt(input.start), BigInt(input.start) + BigInt(input.delta)].map((n, i) =>
            ({timestamp: "2026-01-01T00:00:0" + String(i) + "Z", value: new Decimal(n.toString())}))
    };
    const original = JSON.stringify(meter);
    expect(stationDeltaEnergy({"@id": "test"}, meter).joules?.toFixed()).toBe(expected);
    const equivalent = {...meter, scale: 0, unit: "J", unitEncoded: 22, alreadyScaled: false,
        values: meter.values.map((sample, index) => ({...sample, value: new Decimal(index ? expected : "0")}))};
    expect(stationDeltaEnergy({"@id": "test"}, equivalent).joules?.toFixed()).toBe(expected);
    expect(JSON.stringify(meter)).toBe(original);
});

invariant("CHARGY-INV-007", fc.record({
    delta: fc.integer({min: -500, max: 500}), u: fc.integer({min: 1, max: 100}), v: fc.integer({min: 1, max: 100}),
    rho: fc.integer({min: -2, max: 2}), tolerance: fc.integer({min: 1, max: 600})
}), ({delta, u, v, rho, tolerance}) => {
    // rho is encoded in half units. All oracle operations stay within exact integers.
    const variance = u * u + v * v - rho * u * v;
    const margin = tolerance - Math.abs(delta);
    const decision = margin >= 0 && margin * margin >= 4 * variance ? "conforming" :
        margin < 0 && margin * margin > 4 * variance ? "nonConforming" : "indeterminate";
    const terms: IEnergyBalanceTerm[] = [
        {id: "a", sign: "-", energy: "1000 J", uncertainty: String(u) + " J"},
        {id: "b", sign: "+", energy: String((1000 + delta)) + " J", uncertainty: String(v) + " J"}
    ];
    for (const order of [terms, [...terms].reverse()]) {
        const budget = calculateEnergyBalance(order, {coverageFactor: "2", tolerance: String(tolerance) + " J",
            unlistedCorrelations: "unknown", correlations: [{a: "a", b: "b", rho: String(rho / 2)}]});
        expect(budget).toMatchObject({decision, varianceJoulesSquared: String(variance)});
    }
});

invariant("CHARGY-INV-008", fc.record({count: fc.integer({min: 1, max: 4}), quorum: fc.integer({min: 1, max: 5}),
    partial: fc.boolean()}), async ({count, quorum, partial}) => {
    const bindings = Array.from({length: count}, (_, i) =>
        binding(i === 0 && partial ? [start] : [start, end], "RNO-" + String(i)));
    const result = await trusted({...policy(...bindings), minimumOperators: quorum});
    const hasQuorum = count - Number(partial) >= quorum;
    expect(result.keyTrust === "verified").toBe(hasQuorum);
    expect(result.keyEvidence?.documents.map(d => d.status === "verified")).toEqual([count >= quorum, hasQuorum]);
});

const signer = CoseKey.fromPrivateScalar(CoseCurves.P256, new Uint8Array(32).fill(7), {algorithm: CoseAlgorithms.ES256});
invariant("CHARGY-INV-009", fc.record({...receipt, invalid: fc.boolean()}), async input => {
    const original = files(signed("source", input, input.invalid));
    const report = await createVerificationReport(original);
    expect(report.sessions).toHaveLength(1);
    const json = serializeVerificationReport(report);
    const mcbor = encodeVerificationReportToMcbor(report);
    expect(parseVerificationReport(json)).toEqual(report);
    expect(decodeVerificationReportMcbor(mcbor)).toEqual(report);
    expect(verifyVerificationReportCose(signVerificationReportCose(report, signer), signer.publicKey()))
        .toMatchObject({verified: true, report});
    expect(await reproduceVerificationReport(report, original)).toBe(true);
    const altered = original.map(file => ({...file, data: Buffer.concat([file.data, Buffer.from("\n")])}));
    expect(await reproduceVerificationReport(report, altered)).toBe(false);
});

invariant("CHARGY-INV-010", fc.record({
    key: fc.stringMatching(/^[a-zA-Z_][a-zA-Z_0-9]{0,20}$/), depth: fc.integer({min: 0, max: 6})
}), ({key, depth}) => {
    const escaped = "\\u" + key.charCodeAt(0).toString(16).padStart(4, "0") + key.slice(1);
    const wrap = (body: string): string => "[".repeat(depth) + "{" + body + "}" + "]".repeat(depth);
    const valid = wrap('"' + escaped + '":1');
    expect(parseJSONWithoutDuplicateKeys(valid)).toEqual(JSON.parse(valid));
    expect(() => parseJSONWithoutDuplicateKeys(wrap('"' + key + '":0,"' + escaped + '":1'))).toThrow(SyntaxError);
});

let envelope: Uint8Array | undefined;
invariant("CHARGY-INV-011", fc.record({bit: fc.integer({min: 0, max: 511}), cut: fc.nat()}), async ({bit, cut}) => {
    if (!envelope) {
        envelope = signVerificationReportCose(await createVerificationReport(files(fixture)), signer);
        expect(verifyVerificationReportCose(envelope, signer.publicKey()).verified).toBe(true);
    }
    const altered = Uint8Array.from(envelope);
    const index = altered.length - 1 - Math.floor(bit / 8);
    altered[index] = (altered[index] ?? 0) ^ (1 << (bit % 8));
    expect(verifyVerificationReportCose(altered, signer.publicKey()).verified).toBe(false);
    expect(verifyVerificationReportCose(envelope.subarray(0, cut % envelope.length), signer.publicKey()).verified).toBe(false);
});

invariant("CHARGY-INV-012", fc.record({
    r: fc.integer({min: 1, max: 127}), s: fc.integer({min: 1, max: 127}),
    suffix: fc.array(fc.integer({min: 0, max: 255}), {minLength: 1, maxLength: 128}), cut: fc.nat()
}), ({r, s, suffix, cut}) => {
    const valid = Uint8Array.of(0x30, 6, 2, 1, r, 2, 1, s);
    expect(decodeDERECDSASignature(valid)).toMatchObject({r: BigInt(r), s: BigInt(s)});
    expect(() => decodeDERECDSASignature(Uint8Array.of(...valid, ...suffix))).toThrow(/trailing data/);
    expect(() => decodeDERECDSASignature(valid.subarray(0, cut % valid.length))).toThrow();
    expect(() => decodeDERECDSASignature(Uint8Array.of(0x30, 7, 2, 2, 0, r, 2, 1, s))).toThrow();
});
