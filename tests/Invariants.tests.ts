import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { p256 } from "@noble/curves/nist.js";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import { Decimal } from "decimal.js";
import * as fc from "fast-check";
import { expect } from "vitest";
import {
    Chargy, IsAChargeTransparencyRecord, buildDCCSessionDetailSummary, calculateEnergyBalance, canonicalJSONBytes,
    collectDocumentPublicKeys, createVerificationEvidencePackage, createVerificationReport,
    decodeDERECDSASignature, decodeVerificationEvidencePackage, decodeVerificationReportMcbor,
    encodeVerificationReportToMcbor, evaluateDCCEnergyBalance, evidencePolicySha256, parseJSONWithoutDuplicateKeys,
    parseMetrologicalEnergyToJoules, parseVerificationReport, reproduceEvidencePackage, reproduceVerificationReport,
    serializeVerificationReport, signVerificationReportCose, stationDeltaEnergy, verificationReportContextV6,
    verifyVerificationReportCose,
    type IDCCTrustPolicy, type IDCCVerificationResult, type IEnergyBalancePolicy,
    type IEnergyBalanceTerm, type IEVSignaturesResult, type IFileInfo, type IMeasurement, type IMeterKeyTrustPolicy,
    type ISessionVerificationDimensions
} from "@open-charging-cloud/chargy-core";
import fixture from "./fixtures/CTR-EV/signed-reading.json";
import v2gSessionFixture from "./fixtures/DCC/v2g-asymmetric-bias/session.json";
import v2gTrustFixture from "./fixtures/DCC/v2g-asymmetric-bias/dcc-trust-policy.json";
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

function synthDCC(id: string, bps: number, trusted: boolean): IDCCVerificationResult {
    const pct = new Decimal(bps).div(100).toFixed() + " %";
    const cal = { relativePercent: pct, coverageFactor: "2" };
    return {
        status: trusted ? "verified" : "untrusted-signer",
        trusted,
        binding: "undeclared",
        schema: "valid",
        signature: "intact",
        signer: trusted ? "trusted" : "unknown",
        contentBasis: trusted ? "authenticated" : "unauthenticated",
        sha256: "a".repeat(64),
        certificateId: id,
        schemaVersion: "3.4.0-rc.4",
        laboratoryName: "PTB",
        laboratoryCode: "PTB-2.34",
        beginPerformanceDate: "2026-01-01",
        endPerformanceDate: "2026-01-02",
        validUntilDate: "2028-01-02",
        signatureAlgorithms: ["p256"],
        isHybridProtected: false,
        isQuantumResistant: false,
        matchedItemIdentifications: [id],
        matchedModel: "M1",
        matchedFirmwareVersions: ["1.0"],
        calibratedRanges: [],
        rangeViolations: [],
        uncertaintyConsistent: trusted,
        chargeCalibration: cal,
        dischargeCalibration: cal,
        findings: trusted ? [] : [{ code: "DCC_UNTRUSTED_SIGNER", severity: "warning", details: "Untrusted signer" }]
    };
}

function bigintGuardDecision(residualJ: bigint, toleranceJ: bigint, varianceJ2: bigint): "conforming" | "nonConforming" | "indeterminate" {
    const absDelta = residualJ < 0n ? -residualJ : residualJ;
    const margin = toleranceJ - absDelta;
    const m2 = margin * margin;
    return margin >= 0n && m2 >= 4n * varianceJ2 ? "conforming"
         : margin < 0n && m2 > 4n * varianceJ2 ? "nonConforming"
         : "indeterminate";
}

invariant("CHARGY-INV-013", fc.record({
    direction: fc.constantFrom("charge" as const, "discharge" as const),
    stUnits: fc.integer({min: 1, max: 500}),
    evUnits: fc.integer({min: 1, max: 500}),
    pCal: fc.integer({min: 1, max: 150}),
    pExtra: fc.integer({min: 0, max: 150}),
    qCal: fc.integer({min: 1, max: 150}),
    qExtra: fc.integer({min: 0, max: 150}),
    toleranceJ: fc.integer({min: 1, max: 2000000}),
    tamperStation: fc.boolean(),
    tamperVehicle: fc.boolean()
}), input => {
    // 1 unit = 20,000 J => expanded U(k=2) = 2 * units * bps J, standard u(k=1) = units * bps J (exact integers).
    const stJ = 20000n * BigInt(input.stUnits);
    const evJ = 20000n * BigInt(input.evUnits);
    const residualJ = input.direction === "charge" ? stJ - evJ : evJ - stJ;
    const pCls = input.pCal + input.pExtra;
    const qCls = input.qCal + input.qExtra;
    const uCal = BigInt(input.stUnits) * BigInt(input.pCal);
    const vCal = BigInt(input.evUnits) * BigInt(input.qCal);
    const uCls = BigInt(input.stUnits) * BigInt(pCls);
    const vCls = BigInt(input.evUnits) * BigInt(qCls);
    const varCal = uCal * uCal + vCal * vCal;
    const varCls = uCls * uCls + vCls * vCls;
    const tolJ = BigInt(input.toleranceJ);
    const balancePolicy: IEnergyBalancePolicy = {
        tolerance: String(input.toleranceJ) + " J",
        coverageFactor: "2",
        unlistedCorrelations: "independent"
    };

    const calResult = evaluateDCCEnergyBalance({
        direction: input.direction,
        stationDeltaJoules: new Decimal(stJ.toString()),
        vehicleDeltaJoules: new Decimal(evJ.toString()),
        policy: balancePolicy,
        stationDCC: synthDCC("ST-1", input.pCal, true),
        vehicleDCC: synthDCC("EV-1", input.qCal, true)
    });
    const clsResult = evaluateDCCEnergyBalance({
        direction: input.direction,
        stationDeltaJoules: new Decimal(stJ.toString()),
        vehicleDeltaJoules: new Decimal(evJ.toString()),
        policy: balancePolicy,
        stationDCC: synthDCC("ST-1", pCls, true),
        vehicleDCC: synthDCC("EV-1", qCls, true)
    });

    expect(varCal <= varCls).toBe(true);
    expect(calResult.budget.residual).toBe(residualJ.toString() + " J");
    expect(calResult.budget.varianceJoulesSquared).toBe(varCal.toString());
    expect(clsResult.budget.varianceJoulesSquared).toBe(varCls.toString());
    expect(calResult.budget.decision).toBe(bigintGuardDecision(residualJ, tolJ, varCal));
    expect(clsResult.budget.decision).toBe(bigintGuardDecision(residualJ, tolJ, varCls));

    // Guard-band monotonicity: tighter verified DCC uncertainties never reverse a coarser conforming or nonConforming verdict.
    if (clsResult.budget.decision === "conforming" || clsResult.budget.decision === "nonConforming")
        expect(calResult.budget.decision).toBe(clsResult.budget.decision);

    // DOM-free summary preserves exact Joule residual through kWh Metrological Text projection.
    const summary = buildDCCSessionDetailSummary({
        status: "verified",
        declaredMeters: [],
        stationMeters: { "ST-1": synthDCC("ST-1", input.pCal, true) },
        evMeters: { "EV-1": synthDCC("EV-1", input.qCal, true) },
        ...(input.direction === "charge" ? { chargeBalance: calResult } : { dischargeBalance: calResult }),
        findings: calResult.findings
    });
    const summaryBal = input.direction === "charge" ? summary.chargeBalance : summary.dischargeBalance;
    expect(summaryBal?.residual).toBe(residualJ.toString() + " J");
    expect(summaryBal?.residualKWh).not.toBeNull();
    const roundTrippedJ = parseMetrologicalEnergyToJoules(summaryBal?.residualKWh ?? "");
    expect(roundTrippedJ).not.toBeNull();
    if (residualJ % 9n === 0n)
        expect(roundTrippedJ?.toFixed()).toBe(residualJ.toString());
    else
        expect(roundTrippedJ?.minus(residualJ.toString()).abs().lte("1e-25")).toBe(true);

    // Fail-closed: any untrusted station or vehicle DCC refuses uncertainty credit (even with self-declared EV reading bounds).
    if (input.tamperStation || input.tamperVehicle) {
        const tampered = evaluateDCCEnergyBalance({
            direction: input.direction,
            stationDeltaJoules: new Decimal(stJ.toString()),
            vehicleBeginText: "(0 ±1) J, k=2",
            vehicleEndText: `(${evJ.toString()} ±1) J, k=2`,
            vehicleDeltaJoules: new Decimal(evJ.toString()),
            policy: balancePolicy,
            stationDCC: synthDCC("ST-1", input.pCal, !input.tamperStation),
            vehicleDCC: synthDCC("EV-1", input.qCal, !input.tamperVehicle)
        });
        expect(tampered.budget.decision).toBe("notEvaluated");
        expect(tampered.budget.varianceJoulesSquared).toBeNull();
    }
});

const v2gSessionBytes = Buffer.from(JSON.stringify(v2gSessionFixture));
const v2gDccBytes = readFileSync(new URL("./fixtures/DCC/v2g-asymmetric-bias/v2g-station-meter-dcc.xml", import.meta.url));
const v2gEvKeys = collectDocumentPublicKeys(v2gSessionFixture);
const v2gBaseTrust = v2gTrustFixture as unknown as IDCCTrustPolicy;

invariant("CHARGY-INV-014", fc.record({
    toleranceWh: fc.integer({min: 100, max: 1500}),
    maxCalibrationAgeDays: fc.integer({min: 50, max: 400})
}), async ({toleranceWh, maxCalibrationAgeDays}) => {
    const sessionFile: IFileInfo = { name: "session.json", type: "application/json", data: v2gSessionBytes };
    const dccFile: IFileInfo = { name: "v2g-station-meter-dcc.xml", type: "application/xml", data: v2gDccBytes };
    const v2gFiles: readonly IFileInfo[] = [sessionFile, dccFile];
    const dccTrust: IDCCTrustPolicy = { ...v2gBaseTrust, maxCalibrationAgeDays };
    const options = {
        validationRules: { chargingSession: { energyBalance: {
            tolerance: String(toleranceWh) + " Wh",
            coverageFactor: "2",
            unlistedCorrelations: "independent" as const
        } } },
        evPublicKeys: v2gEvKeys,
        dccTrust
    };

    const trust = { trustedManifestSigner: signer.publicKey(), trustedReportSigner: signer.publicKey() };
    const vepBytes = await createVerificationEvidencePackage(v2gFiles, {
        verification: options,
        signing: { manifestKey: signer, reportKey: signer }
    });
    const report = decodeVerificationEvidencePackage(vepBytes, trust).report;
    expect(report["@context"]).toBe(verificationReportContextV6);
    expect(report.policy.dccTrustSha256).toMatch(/^[0-9a-f]{64}$/);
    const v6StationMeter = report.sessions[0]?.dccVerification?.meters[0];
    expect(v6StationMeter).toMatchObject({
        binding: "match",
        schema: "valid",
        signature: "intact",
        signer: "trusted",
        contentBasis: "authenticated"
    });

    // Independent BigInt oracle for v2g-asymmetric-bias:
    // endPerformanceDate 2026-05-21 to session end 2026-12-15T20:00Z = 208 days;
    // residual = 0.7 kWh = 2,520,000 J; V_charge = 136,890² + 180,000² = 51,138,872,100 J²; V_discharge = 133,110² + 180,000² = 50,118,272,100 J².
    const stationValid = maxCalibrationAgeDays >= 208;
    const tolJ = BigInt(toleranceWh) * 3600n;
    const chargeBal = report.sessions[0]?.dccVerification?.balances.charge;
    const dischargeBal = report.sessions[0]?.dccVerification?.balances.discharge;
    expect(chargeBal?.stationDCCTrusted).toBe(stationValid);
    expect(dischargeBal?.stationDCCTrusted).toBe(stationValid);
    if (!stationValid) {
        expect(chargeBal?.budget.decision).toBe("notEvaluated");
        expect(dischargeBal?.budget.decision).toBe("notEvaluated");
    } else {
        expect(chargeBal?.budget.decision).toBe(bigintGuardDecision(2520000n, tolJ, 51138872100n));
        expect(dischargeBal?.budget.decision).toBe(bigintGuardDecision(2520000n, tolJ, 50118272100n));
    }

    // Lossless JSON, mCBOR, COSE_Sign1 (via signed VEP report) & VEP archive replay + tamper rejection
    expect(parseVerificationReport(serializeVerificationReport(report))).toEqual(report);
    expect(decodeVerificationReportMcbor(encodeVerificationReportToMcbor(report))).toEqual(report);
    expect((await reproduceEvidencePackage(vepBytes, {
        trust,
        approvedPolicySha256: evidencePolicySha256(options)
    })).reproduced).toBe(true);

    const alteredFiles: readonly IFileInfo[] = [
        sessionFile,
        { ...dccFile, data: Buffer.concat([v2gDccBytes, Buffer.from("\n")]) }
    ];
    expect(await reproduceVerificationReport(report, alteredFiles, options)).toBe(false);
    expect((await reproduceEvidencePackage(vepBytes, {
        trust,
        verification: { ...options, dccTrust: { ...dccTrust, maxCalibrationAgeDays: maxCalibrationAgeDays + 1 } }
    })).reproduced).toBe(false);
});
