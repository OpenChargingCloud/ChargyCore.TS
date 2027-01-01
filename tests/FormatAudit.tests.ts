import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { Decimal } from "decimal.js";
import { expect, test } from "vitest";
import { verifyChargeData } from "./testHelper";
import { createTestChargy } from "./chargyTestRuntime";
import { Chargy, GDFCrypt01, IsAChargeTransparencyRecord, OCPI, SessionVerificationResult as S,
    VerificationResult as V, XMLContainer, type IChargingSession, type IGDFMeasurementValue,
    type IMeasurement, type IChargeTransparencyRecord, type JSONObject } from "@open-charging-cloud/chargy-core";
import vector from "./fixtures/format-audit/gdf.json";

const fixture = (name: string): string => readFileSync(new URL("fixtures/" + name, import.meta.url), "utf8").trim();
const xml = fixture("format-audit/edl.xml");
const ptb = JSON.parse(fixture("POISession/completed-session-with-evse-proof.chargy")) as {
    ocmfBegin: string; ocmfEnd: string; publicKey: string
};
const context = "https://open.charging.cloud/contexts/ocpi-2.1";
const alfen = fixture("ALFEN/signed-negative-scale.alfen").split(/\r?\n/u).map(payload => ({ format: "ALFEN", payload }));
const bsm = JSON.parse(fixture("chargeIT/bsm/bsm-ws36a-good.json")) as {
    placeInfo: JSONObject; signedMeterValues: JSONObject[]
};
const envelope = {
    "@context": context, "@id": "test", chargingStationInfo: {},
    chargePointInfo: { evseId: bsm.placeInfo["evseId"], placeInfo: bsm.placeInfo }, signedMeterValues: alfen
};
const parse = async (input: JSONObject): ReturnType<OCPI["tryToParseOCPIFormat"]> =>
    new OCPI(createTestChargy(Chargy)).tryToParseOCPIFormat(input);
const signed = (...documents: string[]): JSONObject => ({ encoding_method: "OCMF", public_key: ptb.publicKey,
    signed_values: documents.map(signed_data => ({ signed_data })) });

async function imported(input: string | JSONObject): Promise<IChargeTransparencyRecord> {
    const result = await (typeof input === "string" ? verifyChargeData("edl.xml", input)
        : verifyChargeData("ocpi.json", JSON.stringify(input)));
    if (!IsAChargeTransparencyRecord(result)) throw new Error(JSON.stringify(result));
    return result;
}

function gdf(key: string | null = vector.publicKey): {
    method: GDFCrypt01; session: IChargingSession; measurement: IMeasurement; first: IGDFMeasurementValue
} {
    const method = new GDFCrypt01(createTestChargy(Chargy), id => key === null ? null : {
        "@id": id, publicKeys: key === "" ? [] : [{ value: key, format: "SEC1", algorithm: "secp256r1", signatures: [] }]
    });
    const values: IGDFMeasurementValue[] = vector.readings.map(({timestamp, value, r, s}) => ({
        timestamp, value: new Decimal(value), signatures: [{ r, s }], prevSignature: ""
    }));
    const measurement: IMeasurement = { name: "ENERGY_TOTAL", energyMeterId: "METER12345", obis: "0100010800ff",
        unitEncoded: 30, scale: -1, values };
    const session: IChargingSession = { "@id": "test", measurements: [measurement],
        authorizationStart: { "@id": "ab12", timestamp: "2023-11-14T22:13:20+00:00" } };
    const first = values[0];
    if (!first) throw new Error("Missing vector");
    return { method, session, measurement, first };
}

test("GDF reconstructs the independent 320 byte vector without rounding", async () => {
    const { method, session, first } = gdf();
    const key = createPublicKey({ format: "der", type: "spki", key: Buffer.from(
        "3059301306072a8648ce3d020106082a8648ce3d030107034200" + vector.publicKey, "hex") });
    for (const reading of vector.readings) {
        const bytes = Buffer.alloc(320);
        bytes.write("METER12345");
        bytes.writeUInt32LE(Date.parse(reading.timestamp) / 1000, 10);
        bytes.write("0100010800ff1eff", 23, "hex");
        bytes.writeBigUInt64LE(BigInt(reading.value), 31);
        bytes.write("ab12", 41, "hex");
        bytes.writeUInt32LE(1700000000, 169);
        expect(createHash("sha256").update(bytes).digest("hex")).toBe(reading.sha256);
        expect(verify("sha256", bytes, { key, dsaEncoding: "ieee-p1363" }, Buffer.from(reading.r + reading.s, "hex"))).toBe(true);
    }
    const verdict = await method.VerifyChargingSession(session);
    expect(verdict.status).toBe(S.ValidSignature);
    expect((await method.VerifyMeasurement(first)).sha256value).toBe(vector.readings[0]?.sha256);
    expect(await method.BuildMeasurementDetails(first)).toMatchObject({
        signatureCheck: { valid: true }, expectedSignature: { kind: "rs" }, publicKey: { value: vector.publicKey },
        hashedPlainText: { header: "Hashed plain text (SHA256, 32 bytes, hex)" }
    });
    first.value = first.value.plus(1);
    expect((await method.VerifyChargingSession(session)).status).toBe(S.InvalidSignature);
    expect(first.result?.status).toBe(V.InvalidSignature);
});

test("GDF rejects lossy fields and malformed signatures without breaking detail rendering", async () => {
    for (const fields of [{ scale: 255 }, { unitEncoded: 286 }, { obis: "0100010800ff00" }, { energyMeterId: "METER12345X" }]) {
        const { method, session, measurement, first } = gdf();
        Object.assign(measurement, fields);
        expect((await method.VerifyChargingSession(session)).status).toBe(S.InvalidSignature);
        expect(first.result?.status).toBe(V.InvalidMeasurement);
    }
    const { method, session, first } = gdf();
    first.value = new Decimal("18446744073709551616");
    await method.VerifyChargingSession(session);
    expect(first.result?.status).toBe(V.InvalidMeasurement);
    first.value = new Decimal(10);
    for (const signatures of [[], [{ value: "bad" }], [{ r: "", s: "" }], [{ r: "zz", s: "00" }]]) {
        first.signatures = signatures;
        expect((await method.VerifyChargingSession(session)).status).toBe(S.InvalidSignature);
        expect(await method.BuildMeasurementDetails(first)).toMatchObject({ signatureCheck: { valid: false } });
    }
});

test("GDF reports missing keys and incomplete sessions separately", async () => {
    for (const [key, status] of [[null, V.EnergyMeterNotFound], ["", V.PublicKeyNotFound], ["bad", V.InvalidPublicKey],
        ["04" + "00".repeat(64), V.InvalidPublicKey]] as const) {
        const { method, session, first } = gdf(key);
        expect((await method.VerifyMeasurement(first)).status).toBe(V.InvalidMeasurement);
        expect(await method.BuildMeasurementDetails(first)).toBeInstanceOf(Error);
        await method.VerifyChargingSession(session);
        expect(first.result?.status).toBe(status);
        expect(await method.BuildMeasurementDetails(first)).toMatchObject({ signatureCheck: { valid: false } });
    }
    const { method, session, measurement } = gdf();
    measurement.values.pop();
    expect((await method.VerifyChargingSession(session)).status).toBe(S.AtLeastTwoMeasurementsRequired);
    expect((await method.VerifyChargingSession({ "@id": "empty" })).status).toBe(S.UnknownSessionFormat);
});

test("EDL XML preserves the exact signed bytes and verifies both readings", async () => {
    const record = await imported(xml);
    const session = record.chargingSessions?.[0];
    expect(session?.verificationResult?.status).toBe(S.ValidSignature);
    const values = session?.measurements?.[0]?.values ?? [];
    expect(values).toHaveLength(2);
    for (const [index, block] of xml.split("<signedMeterValue>").slice(1).entries()) {
        const get = (tag: string): Buffer => Buffer.from(block.split("<" + tag + ' encoding="base64">')[1]?.split("<")[0] ?? "", "base64");
        const bytes = get("encodedMeterValue");
        const key = createPublicKey({ format: "der", type: "spki", key: Buffer.concat([
            Buffer.from("3049301306072a8648ce3d020106082a8648ce3d03010103320004", "hex"), get("publicKey")]) });
        expect(verify("sha256", bytes, { key, dsaEncoding: "ieee-p1363" }, get("meterValueSignature").subarray(0, 48))).toBe(true);
        expect(values[index]?.value.toString()).toBe(bytes.readBigUInt64LE(31).toString());
        expect(values[index]?.result).toMatchObject({ status: V.ValidSignature,
            sha256value: createHash("sha256").update(bytes).digest("hex").slice(0, 48) });
    }
});

function alter(tag: string, offset: number): string {
    return xml.replace(
        /<(publicKey|encodedMeterValue|meterValueSignature) encoding="base64">([^<]+)</gu,
        (all: string, name: string, raw: string, pos: number) => {
            if (name !== tag || pos > xml.lastIndexOf("<signedMeterValue>")) return all;
            const bytes = Buffer.from(raw, "base64");
            bytes[offset] = bytes.readUInt8(offset) ^ 1;
            return all.replace(raw, bytes.toString("base64"));
        });
}

test("EDL XML rejects structural ambiguity and invalid binary encodings", () => {
    const read = (input: string): ReturnType<XMLContainer["tryToParseXMLContainer"]> => new XMLContainer(createTestChargy(Chargy))
        .tryToParseXMLContainer(new DOMParser().parseFromString(input, "application/xml"));
    for (const bad of ["<other/>", "<signedMeterValues/>", xml.replace("<signedMeterValues>", "<signedMeterValues>extra"),
        xml.replace("<publicKey ", '<publicKey xmlns="urn:other" '), xml.replace("EDL", "OTHER"), xml.replace("ECDSA192SHA256", "RSA"),
        xml.replace("base64", "unknown"), xml.replace("base64", "hex"), xml.replace("wicw", "!icw"),
        xml.replace("<publicKey", "<publicKey/><publicKey"), xml.replace(/<encodedMeterValue[^<]+<\/encodedMeterValue>/u, ""),
        xml.replace("<signatureMethod>", "<signatureMethod><x/></signatureMethod><signatureMethod>"),
        xml.replace("wicw", "AAAAwicw"), alter("publicKey", 3), alter("meterValueSignature", 49),
        ...[0, 23, 29, 30, 41, 169, 319].map(offset => alter("encodedMeterValue", offset))]) {
        expect(read(bad)).toMatchObject({ status: S.InvalidSessionFormat });
    }
    const hex = xml.replace(/encoding="base64">([^<]+)/gu, (_, data: string) =>
        'encoding="hex">' + Buffer.from(data, "base64").toString("hex"));
    expect(IsAChargeTransparencyRecord(read(hex))).toBe(true);
});

test("EDL XML detects modified readings and signatures", async () => {
    for (const bad of [alter("meterValueSignature", 0), alter("encodedMeterValue", 31)])
        expect((await imported(bad)).chargingSessions?.[0]?.verificationResult?.status).toBe(S.InvalidSignature);
});

test("OCPI verifies every OCMF entry and detects changes in the last one", async () => {
    for (const [end, status] of [[ptb.ocmfEnd, V.ValidSignature], [ptb.ocmfEnd.replace("1011,", "1012,"), V.InvalidSignature]] as const) {
        const session = (await imported(signed(ptb.ocmfBegin, end))).chargingSessions?.[0];
        const values = session?.measurements?.[0]?.values;
        expect(values).toHaveLength(2);
        expect(values?.[0]?.result?.status).toBe(V.ValidSignature);
        expect(values?.[1]?.result?.status).toBe(status);
    }
});

test("OCPI rejects malformed, mixed and silently truncated envelopes", async () => {
    for (const bad of [{}, { "@context": "unknown" }, signed(), signed(""), signed(ptb.ocmfBegin, "garbage"),
        signed(ptb.ocmfBegin, ptb.ocmfEnd.replace("METER-001", "METER-002")), signed(ptb.ocmfBegin + " tail"),
        signed(ptb.ocmfBegin.replace("Demo meter", "Demo|meter"), ptb.ocmfEnd.replace("Demo meter", "Demo").replace("CHARGY-POI-METER-001","meter|CHARGY-POI-METER-001")),
        { ...signed(ptb.ocmfBegin), public_key: " " },
        { ...signed(ptb.ocmfBegin), signed_values: [null] }, { ...signed(ptb.ocmfBegin), encoding_method: "other" },
        { "@context": context }, { ...envelope, signedMeterValues: [null, null] },
        { ...envelope, signedMeterValues: [{ format: "ALFEN" }, { format: "OTHER" }] },
        { ...envelope, chargingCostsInfo: { total: 0, currency: "EUR", energy: "bad" } },
        { ...envelope, meterInfo: "bad" }, { ...envelope, chargingStationInfo: { type: 5 } }]) {
        expect(await parse(bad)).toMatchObject({ status: S.InvalidSessionFormat });
    }
});

test("OCPI routes declared Alfen and BSM profiles through the public importer", async () => {
    for (const signedMeterValues of [alfen, bsm.signedMeterValues]) {
        const record = await imported({ ...envelope, signedMeterValues });
        expect(record.chargingSessions?.[0]?.verificationResult?.status).toBe(S.ValidSignature);
    }
});

test("OCPI validates nested station, address, meter and cost fields before dispatch", async () => {
    const invalidFields = (names: string): JSONObject => Object.fromEntries(names.split(" ").map(name => [name, false]));
    const badCost = { cost: false, unit: 5 };
    const bad = await parse({ ...envelope, "@id": 42,
        chargePointInfo: { evseId: 5, placeInfo: { geoLocation: { lat: null, lon: null },
            address: invalidFields("street zipCode town country") } },
        chargingStationInfo: invalidFields("manufacturer type serialNumber controllerSoftwareVersion compliance complianceURL conformity conformityURL conformityCertificateId calibration calibrationURL calibrationCertificateId"),
        meterInfo: invalidFields("meterId manufacturer manufacturerURL model modelURL hardwareVersion firmwareVersion publicKey publicKeyFormat publicKeyEncoding signatureFormat signatureEncoding"),
        connectorInfo: { type: 1, losses: 2 },
        chargingCostsInfo: { total: null, currency: null, reservation: badCost, energy: badCost, time: badCost, idle: badCost, flat: badCost }
    });
    expect(bad.status).toBe(S.InvalidSessionFormat);
    expect(bad.errors?.length).toBeGreaterThan(40);
    expect(bad.certainty).toBeGreaterThanOrEqual(0);
    for (const chargePointInfo of [{}, { placeInfo: {} }])
        expect(await parse({ ...envelope, chargePointInfo })).toMatchObject({ status: S.InvalidSessionFormat });
});

test("OCPI validates optional cost components and preserves the absence of an operator", async () => {
    const item = { cost: 0, unit: "Wh" };
    const valid = { ...envelope, signedMeterValues: bsm.signedMeterValues, meterInfo: {}, connectorInfo: {},
        chargingCostsInfo: { total: 0, currency: "EUR", reservation: item, energy: item, time: item, idle: item, flat: item } };
    const ctr = await imported(valid);
    expect(ctr.chargingStationOperators?.[0]?.["@id"]).toBe("");
    expect(ctr.chargingStationOperators?.[0]?.contact).toBeUndefined();
    expect(ctr.chargingSessions?.[0]?.verificationResult?.status).toBe(S.ValidSignature);
    expect(IsAChargeTransparencyRecord(await parse({ ...valid, chargingCostsInfo: { total: 1, currency: "EUR" } }))).toBe(true);
    expect(await parse({ ...valid, signedMeterValues: alfen.map(row => ({ ...row, format: "ALFEN-unknown" })) }))
        .toMatchObject({ status: S.InvalidSessionFormat });
});

test.each([
    ["the unit",             (measurement: IMeasurement): void => { measurement.unit = "kWh"; }],
    ["a phenomenon",         (measurement: IMeasurement): void => { measurement.phenomena = [{ unit: "kWh", scale: 3 }]; }],
    ["a dropped scale",      (measurement: IMeasurement): void => { measurement.alreadyScaled = true; }],
    ["a time 2^32 s later",  (measurement: IMeasurement): void => {
        const first = measurement.values[0];
        if (first) first.timestamp = new Date(Date.parse(first.timestamp) + 2 ** 32 * 1000).toISOString();
    }]
])("GDF refuses %s beside the signed bytes", async (_, change) => {
    const { method, session, measurement, first } = gdf();
    measurement.unit = "Wh";
    expect((await method.VerifyChargingSession(session)).status).toBe(S.ValidSignature);
    change(measurement);
    expect((await method.VerifyChargingSession(session)).status).toBe(S.InvalidSignature);
    expect(first.result?.status).not.toBe(V.ValidSignature);
});

test("GDF validates authorization width and the evidence shown for malformed input", async () => {
    const { method, session, first, measurement } = gdf();
    for (const id of ["zz", "f", "00".repeat(129)]) {
        session.authorizationStart = { "@id": id, timestamp: first.timestamp };
        expect((await method.VerifyChargingSession(session)).status).toBe(S.InvalidSignature);
        expect(first.result?.status).toBe(V.InvalidMeasurement);
        expect(await method.BuildMeasurementDetails(first)).toMatchObject({ signatureCheck: { valid: false } });
    }
    delete session.authorizationStart;
    delete measurement.unitEncoded;
    expect((await method.VerifyChargingSession(session)).status).toBe(S.InvalidSignature);
    expect(first.result?.status).toBe(V.InvalidMeasurement);
});

test("EDL authorization must be the complete binary field", async () => {
    const exported = JSON.parse(JSON.stringify(await imported(xml))) as { chargingSessions: { authorizationStart: { "@id": string } }[] };
    const session  = exported.chargingSessions[0];
    const signedId = session?.authorizationStart["@id"] ?? "";
    expect(signedId).toHaveLength(256);
    const verdict = async (id: string): Promise<(string | undefined)[]> => {
        Object.assign(session?.authorizationStart ?? {}, { "@id": id });
        const again = (await imported(JSON.stringify(exported))).chargingSessions?.[0];
        return [again?.verificationResult?.status, again?.measurements?.[0]?.values[0]?.result?.status];
    };
    expect(await verdict(signedId)).toEqual([S.ValidSignature, V.ValidSignature]);
    // A shorter one is refused instead of being padded.
    for (const id of ["ab12", signedId.slice(0, -2), signedId + "00"]) {
        const [status, reading] = await verdict(id);
        expect(status).not.toBe(S.ValidSignature);
        expect(reading).toBe(V.InvalidMeasurement);
    }
});

test("GDF refuses an authorization 2^32 s later and another meter of the session", async () => {
    for (const change of [
        (session: IChargingSession): void => { session.meterId = "METER12346"; },
        (session: IChargingSession): void => {
            const start = session.authorizationStart;
            if (start?.timestamp !== undefined) start.timestamp = new Date(Date.parse(start.timestamp) + 2 ** 32 * 1000).toISOString();
        }
    ]) {
        const { method, session, first } = gdf();
        expect((await method.VerifyChargingSession(session)).status).toBe(S.ValidSignature);
        change(session);
        expect((await method.VerifyChargingSession(session)).status).toBe(S.InvalidSignature);
        expect(first.result?.status).not.toBe(V.ValidSignature);
    }
});

test("OCPI refuses a second document of another user", async () => {
    const user  = /"ID":"([^"]+)"/u.exec(ptb.ocmfEnd)?.[1] ?? "";
    const other = ptb.ocmfEnd.replace(`"ID":"${user}"`, `"ID":"${user}X"`);
    expect(user).not.toBe("");
    expect(IsAChargeTransparencyRecord(await parse(signed(ptb.ocmfBegin, ptb.ocmfEnd)))).toBe(true);
    expect(await parse(signed(ptb.ocmfBegin, other))).toMatchObject({ status: S.InvalidSessionFormat });
});
