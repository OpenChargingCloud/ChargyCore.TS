import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import {
    ChargeIT, Chargy, IsAChargeTransparencyRecord, SessionVerificationResult
} from "@open-charging-cloud/chargy-core";
import type { IChargeTransparencyRecord, ISessionCryptoResult } from "@open-charging-cloud/chargy-core";
import { createTestChargy, parseI18NDictionary } from "./chargyTestRuntime";

const i18n     = parseI18NDictionary(readFileSync(new URL("../i18n.json", import.meta.url), "utf8"));
const chargeIT = new ChargeIT(createTestChargy(Chargy, { i18n }));

type JSONObject = Record<string, unknown>;

function fixture(name: string): JSONObject {
    return JSON.parse(readFileSync(new URL("fixtures/chargeIT/" + name, import.meta.url), "utf8")) as JSONObject;
}

/** A copy with another value at the path, or without it when the value is undefined. */
function change(record: JSONObject, path: string, value?: unknown): JSONObject {
    const copy   = structuredClone(record);
    const names  = path.split(".");
    const last   = names.pop() ?? "";
    let   parent = copy;
    for (const name of names) {
        parent[name] ??= {};
        parent = parent[name] as JSONObject;
    }
    if (value === undefined) Reflect.deleteProperty(parent, last);
    else                     parent[last] = value;
    return copy;
}

function read(record: unknown): IChargeTransparencyRecord | ISessionCryptoResult {
    return chargeIT.TryToParseChargeITContainerFormat(record);
}

/** The English texts of the errors of a container that must be refused. */
function refusal(record: unknown): { messages: (string | undefined)[]; certainty: number } {
    const result = read(record);
    if (IsAChargeTransparencyRecord(result))
        throw new Error("Expected the container to be refused");
    const { status, errors, certainty } = result;
    expect(status).toBe(SessionVerificationResult.InvalidSessionFormat);
    return { messages: (errors ?? []).map(error => error.message["en"]), certainty };
}

function message(key: string, parameter = 2): string {
    const text = i18n[key]?.["en"];
    if (text === undefined)
        throw new Error("Missing text " + key);
    return text.replace("%p", String(parameter));
}

/** The JSON type that a member must have decides which value is a wrong one. */
const wrong = { text: 1, number: "1", object: "text" } as const;
type Kind = keyof typeof wrong;

describe("Texts of the messages", () => {

    test("every message key in the sources has a German and an English text", () => {
        const folder  = new URL("../src/", import.meta.url);
        const sources = readdirSync(folder, { recursive: true, encoding: "utf8" }).filter(name => name.endsWith(".ts"));
        const keys    = sources.flatMap(name =>
            [...readFileSync(new URL(name.replaceAll("\\", "/"), folder), "utf8").
                 matchAll(/GetMultilanguageText(?:WithParameter)?\(\s*"([^"]+)"\s*[,)]/gu)].map(match => match[1] ?? ""));
        expect(keys.length).toBeGreaterThan(100);
        const incomplete = [...new Set(keys)].filter(key => i18n[key]?.["de"] === undefined || i18n[key]["en"] === undefined);
        expect(incomplete).toEqual([]);
    });

});

describe("Old chargeIT container", () => {

    const valid = fixture("chargeIT-Testdata-02.chargy");

    const reading: readonly (readonly [string, Kind, string])[] = [
        ["measurementId",                             "text",   "MissingOrInvalid_SignedMeterValue_MeasurementIdP"],
        ["timestamp",                                 "number", "MissingOrInvalid_SignedMeterValue_TimestampP"],
        ["transactionId",                             "text",   "MissingOrInvalid_SignedMeterValue_TransactionIdP"],
        ["signature",                                 "text",   "MissingOrInvalid_SignedMeterValue_SignatureP"],
        ["meterInfo",                                 "object", "MissingOrInvalid_SignedMeterValue_MeterInfoP"],
        ["meterInfo.meterId",                         "text",   "MissingOrInvalid_SignedMeterValue_MeterInfo_MeterIdP"],
        ["meterInfo.type",                            "text",   "MissingOrInvalid_SignedMeterValue_MeterInfo_TypeP"],
        ["meterInfo.firmwareVersion",                 "text",   "MissingOrInvalid_SignedMeterValue_MeterInfo_FirmwareVersionP"],
        ["meterInfo.publicKey",                       "text",   "MissingOrInvalid_SignedMeterValue_MeterInfo_PublicKeyP"],
        ["meterInfo.manufacturer",                    "text",   "MissingOrInvalid_SignedMeterValue_MeterInfo_ManufacturerP"],
        ["contract",                                  "object", "MissingOrInvalid_SignedMeterValue_ContractP"],
        ["contract.id",                               "text",   "MissingOrInvalid_SignedMeterValue_Contract_IdP"],
        ["contract.type",                             "text",   "MissingOrInvalid_SignedMeterValue_Contract_TypeP"],
        ["contract.timestamp",                        "number", "MissingOrInvalid_SignedMeterValue_Contract_TimestampP"],
        ["contract.timestampLocal",                   "object", "MissingOrInvalid_SignedMeterValue_Contract_TimestampLocalP"],
        ["contract.timestampLocal.timestamp",         "number", "MissingOrInvalid_SignedMeterValue_Contract_TimestampLocal_TimestampP"],
        ["contract.timestampLocal.localOffset",       "number", "MissingOrInvalid_SignedMeterValue_Contract_TimestampLocal_LocalOffsetP"],
        ["contract.timestampLocal.seasonOffset",      "number", "MissingOrInvalid_SignedMeterValue_Contract_TimestampLocal_SeasonOffsetP"],
        ["measuredValue",                             "object", "MissingOrInvalid_SignedMeterValue_MeasuredValueP"],
        ["measuredValue.value",                       "text",   "MissingOrInvalid_SignedMeterValue_MeasuredValue_ValueP"],
        ["measuredValue.unit",                        "text",   "MissingOrInvalid_SignedMeterValue_MeasuredValue_UnitP"],
        ["measuredValue.scale",                       "number", "MissingOrInvalid_SignedMeterValue_MeasuredValue_ScaleP"],
        ["measuredValue.valueType",                   "text",   "MissingOrInvalid_SignedMeterValue_MeasuredValue_ValueTypeP"],
        ["measuredValue.unitEncoded",                 "number", "MissingOrInvalid_SignedMeterValue_MeasuredValue_UnitEncodedP"],
        ["measuredValue.timestampLocal",              "object", "MissingOrInvalidMeasuredValueTimestampLocalP"],
        ["measuredValue.timestampLocal.timestamp",    "number", "MissingOrInvalidMeasuredValueTimestampLocalTimestampP"],
        ["measuredValue.timestampLocal.localOffset",  "number", "MissingOrInvalidMeasuredValueTimestampLocalOffsetP"],
        ["measuredValue.timestampLocal.seasonOffset", "number", "MissingOrInvalidMeasuredValueTimestampSeasonOffsetP"],
        ["measurand",                                 "object", "MissingOrInvalid_SignedMeterValue_MeasurandP"],
        ["measurand.id",                              "text",   "MissingOrInvalid_SignedMeterValue_Measurand_IdP"],
        ["measurand.name",                            "text",   "MissingOrInvalid_SignedMeterValue_Measurand_NameP"],
        ["additionalInfo",                            "object", "MissingOrInvalid_SignedMeterValue_AdditionalInformationP"],
        ["additionalInfo.status",                     "text",   "MissingOrInvalid_SignedMeterValue_AdditionalInformation_StatusP"],
        ["additionalInfo.indexes",                    "object", "MissingOrInvalid_SignedMeterValue_AdditionalInformation_IndexesP"],
        ["additionalInfo.indexes.timer",              "number", "MissingOrInvalid_SignedMeterValue_AdditionalInformation_Indexes_TimerP"],
        ["additionalInfo.indexes.logBook",            "text",   "MissingOrInvalid_SignedMeterValue_AdditionalInformation_Indexes_LogBookP"]
    ];

    test("refuses a container whose second reading misses a member or states it with a wrong type", () => {
        for (const [path, kind, key] of reading)
            for (const value of [undefined, wrong[kind]]) {
                const { messages, certainty } = refusal(change(valid, "signedMeterValues.1." + path, value));
                expect(messages, path).toEqual([message(key)]);
                // Still the best match among the formats without an identifier.
                expect(certainty, path).toBeGreaterThan(0.8);
                expect(certainty, path).toBeLessThan(1);
            }
    });

    test("names the reading with the error, also after more than two readings", () => {
        const readings = valid["signedMeterValues"] as JSONObject[];
        const three    = { ...valid, signedMeterValues: [...readings, change(readings[1] ?? {}, "signature")] };
        expect(refusal(three).messages).toEqual([message("MissingOrInvalid_SignedMeterValue_SignatureP", 3)]);
        expect(refusal({ ...valid, signedMeterValues: [readings[0], "text"] }).messages).
            toEqual([message("MissingOrInvalidSignedMeterValueP")]);
    });

    test("refuses a container without a complete place", () => {
        const place: readonly (readonly [string, Kind, string])[] = [
            ["placeInfo",                 "object", "MissingOrInvalidPlaceInfo"],
            ["placeInfo.evseId",          "text",   "MissingOrInvalidEVSEId"],
            ["placeInfo.address",         "object", "MissingOrInvalidAddress"],
            ["placeInfo.address.street",  "text",   "MissingOrInvalidAddressStreetName"],
            ["placeInfo.address.zipCode", "text",   "MissingOrInvalidAddressZIPCode"],
            ["placeInfo.address.town",    "text",   "MissingOrInvalidAddressCityName"],
            ["placeInfo.geoLocation",     "object", "MissingOrInvalidGeoLocation"],
            ["placeInfo.geoLocation.lat", "number", "MissingOrInvalidGeoLocationLatitude"],
            ["placeInfo.geoLocation.lon", "number", "MissingOrInvalidGeoLocationLongitude"]
        ];
        for (const [path, kind, key] of place)
            for (const value of [undefined, wrong[kind]])
                expect(refusal(change(valid, path, value)).messages, path).toEqual([message(key)]);
    });

    test("refuses fewer than two readings and readings of different formats", () => {
        const readings = valid["signedMeterValues"] as JSONObject[];
        for (const values of [undefined, "text", [], [readings[0]]])
            expect(refusal(change(valid, "signedMeterValues", values)).messages).toEqual([message("MissingOrInvalidSignedMeterValues")]);
        expect(refusal(change(valid, "signedMeterValues.1.@context", "https://example.org/other")).messages).
            toEqual([message("InconsistentJSONContextInformation")]);
        const unknown = readings.map(value => ({ ...value, "@context": "https://example.org/other" }));
        expect(refusal({ ...valid, signedMeterValues: unknown }).messages).toEqual([]);
    });

    test("checks the optional members and keeps them", () => {
        const signatures = "signedMeterValues.1.meterInfo.publicKeySignatures";
        expect(refusal(change(valid, signatures, "text")).messages).
            toEqual([message("Invalid_SignedMeterValue_MeterInfo_PublicKeySignaturesP")]);
        expect(IsAChargeTransparencyRecord(read(change(valid, signatures, [])))).toBe(true);

        const station = "signedMeterValues.1.chargePoint";
        expect(refusal(change(valid, station, "text")).messages).
            toEqual([message("MissingOrInvalid_SignedMeterValue_ChargePointInformationP")]);
        expect(refusal(change(valid, station, {})).messages).
            toEqual([message("MissingOrInvalid_SignedMeterValue_ChargePointInformation_SoftwareVersionP")]);
        expect(IsAChargeTransparencyRecord(read(change(valid, station, { softwareVersion: "1.0" })))).toBe(true);
    });

    test("reads the complete container without a verdict on its signatures", () => {
        const accepted = read(valid);
        expect(IsAChargeTransparencyRecord(accepted)).toBe(true);
        expect(accepted).toMatchObject({ status: SessionVerificationResult.Unvalidated });
    });

});

describe("New chargeIT container", () => {

    const valid = fixture("new_container_format/bsm-ws36a-good-new-style-header.json");
    // Readings of an unknown format, so that the errors of the container are the result.
    const other = { ...valid, signedMeterValues: [{ format: "other" }, { format: "other" }] };

    test("accepts the contexts of all operators and refuses others", () => {
        for (const operator of ["lichtblick.de", "eneco.com", "chargeit-mobility.com"])
            for (const version of ["v0", "v1"]) {
                const context = `https://www.${operator}/contexts/charging-station-json-${version}`;
                expect(IsAChargeTransparencyRecord(read({ ...valid, "@context": context })), context).toBe(true);
            }
        const result = read({ ...valid, "@context": "https://www.example.org/contexts/charging-station-json-v1" }) as ISessionCryptoResult;
        expect(result).toMatchObject({ status: SessionVerificationResult.InvalidSessionFormat, certainty: 0 });
        for (const value of [undefined, null, "text", [valid]])
            expect(refusal(value).certainty).toBe(0);
    });

    test("names each mandatory member that is missing or has a wrong type", () => {
        const members: readonly (readonly [string, Kind, string])[] = [
            ["chargePointInfo",                           "object", "MissingOrInvalidChargePointInfo"],
            ["chargePointInfo.evseId",                    "text",   "MissingOrInvalidEVSEIdentification"],
            ["chargePointInfo.placeInfo",                 "object", "MissingOrInvalidPlaceInfo"],
            ["chargePointInfo.placeInfo.geoLocation",     "object", "MissingOrInvalidGeoLocation"],
            ["chargePointInfo.placeInfo.geoLocation.lat", "number", "MissingOrInvalidGeoLocationLatitude"],
            ["chargePointInfo.placeInfo.geoLocation.lon", "number", "MissingOrInvalidGeoLocationLongitude"],
            ["chargePointInfo.placeInfo.address",         "object", "MissingOrInvalidAddress"],
            ["chargePointInfo.placeInfo.address.street",  "text",   "MissingOrInvalidAddressStreetName"],
            ["chargePointInfo.placeInfo.address.zipCode", "text",   "MissingOrInvalidAddressZIPCode"],
            ["chargePointInfo.placeInfo.address.town",    "text",   "MissingOrInvalidAddressCityName"],
            ["chargingStationInfo",                       "object", "MissingOrInvalidChargingStationInfo"]
        ];
        const complete = change(other, "chargePointInfo.placeInfo.address.country", "Deutschland");
        expect(refusal(complete).messages).toEqual([]);
        for (const [path, kind, key] of members)
            for (const value of [undefined, wrong[kind]])
                expect(refusal(change(complete, path, value)).messages, path).toEqual([message(key)]);
        expect(refusal(change(complete, "chargePointInfo.placeInfo.address.country", 1)).messages).
            toEqual([message("MissingOrInvalidAddressCountryName")]);
        expect(refusal(change(complete, "@id")).messages).
            toEqual(["Missing or invalid charge transparency record identification!"]);
    });

    test("names each optional member and each price with a wrong type", () => {
        const complete = change(other, "chargePointInfo.placeInfo.address.country", "Deutschland");
        const station  = [
            "manufacturer", "type", "serialNumber", "controllerSoftwareVersion", "compliance", "complianceURL", "conformity",
            "conformityURL", "conformityCertificateId", "calibration", "calibrationURL", "calibrationCertificateId"
        ];
        for (const name of station)
            expect(refusal(change(complete, "chargingStationInfo." + name, 1)).messages, name).
                toEqual([expect.stringMatching(/^Invalid charging station /u)]);

        const parts: readonly (readonly [string, string])[] = [
            ["meterInfo.meterId",           "energy meter identification"],
            ["meterInfo.manufacturer",      "energy meter manufacturer"],
            ["meterInfo.manufacturerURL",   "energy meter manufacturer URL"],
            ["meterInfo.model",             "energy meter model"],
            ["meterInfo.modelURL",          "energy meter model URL"],
            ["meterInfo.firmwareVersion",   "energy meter firmware version"],
            ["meterInfo.hardwareVersion",   "energy meter hardware version"],
            ["meterInfo.publicKey",         "energy meter public key"],
            ["meterInfo.publicKeyFormat",   "energy meter public key format"],
            ["meterInfo.publicKeyEncoding", "energy meter public key encoding"],
            ["meterInfo.signatureFormat",   "energy meter signature format"],
            ["meterInfo.signatureEncoding", "energy meter signature encoding"],
            ["connectorInfo.type",          "connector type"],
            ["connectorInfo.losses",        "connector losses"]
        ];
        for (const [path, part] of parts) {
            expect(refusal(change(complete, path, "text")).messages, path).toEqual([]);
            expect(refusal(change(complete, path, 1)).messages, path).toEqual([`Invalid ${part}!`]);
        }
        // An identification such as DE-MTP-20-B-012-M is text, not a URL.
        for (const name of ["conformityCertificateId", "calibrationCertificateId"])
            expect(refusal(change(complete, "chargingStationInfo." + name, "DE-MTP-20-B-012-M")).messages).toEqual([]);

        const totalCosts = {
            total: 5, currency: "EUR", flat: { cost: 1 }, reservation: { cost: 1, unit: "min" },
            energy: { cost: 1, unit: "kWh" }, time: { cost: 1, unit: "min" }, idle: { cost: 1, unit: "min" }
        };
        const priced = { ...complete, totalCosts, chargingTariffs: [] };
        expect(refusal(priced).messages).toEqual([]);
        for (const path of ["total", "currency", "flat.cost", ...["reservation", "energy", "time", "idle"].flatMap(name => [name + ".cost", name + ".unit"])])
            expect(refusal(change(priced, "totalCosts." + path)).messages, path).
                toEqual([expect.stringMatching(/^Missing or invalid .+ within the charging costs!$/u)]);
    });

    test("refuses fewer than two readings and mixed formats in the new container", () => {
        for (const values of [undefined, "text", [], [{ format: "other" }]])
            expect(refusal(change(valid, "signedMeterValues", values)).messages).toContain(message("MissingOrInvalidSignedMeterValues"));
        const mixed = read({ ...valid, signedMeterValues: [{ format: "ALFEN" }, { format: "other" }] }) as ISessionCryptoResult;
        expect(mixed.status).toBe(SessionVerificationResult.InvalidSessionFormat);
        expect(mixed.message?.["en"]).toBe("Inconsistent signed meter value format!");
    });

    test("reads Alfen readings from both containers and refuses unreadable ones", () => {
        const [first, second] = readFileSync(new URL("fixtures/ALFEN/signed-negative-scale.alfen", import.meta.url), "utf8").trim().split(/\s+/u);
        const readings = [first, second].map(payload => ({ "@context": "ALFEN", format: "ALFEN", payload }));
        const old      = fixture("chargeIT-Testdata-02.chargy");
        for (const container of [valid, old]) {
            expect(IsAChargeTransparencyRecord(read({ ...container, signedMeterValues: readings }))).toBe(true);
            expect(IsAChargeTransparencyRecord(read({ ...container, signedMeterValues: readings.map(({ payload, ...reading }) => ({ ...reading, payload: payload?.slice(0, 20) })) }))).toBe(false);
        }
    });

    test("finds a changed Alfen signature inside both chargeIT containers", async () => {
        const payloads = readFileSync(new URL("fixtures/ALFEN/signed-negative-scale.alfen", import.meta.url), "utf8").trim().split(/\s+/u);
        const parts    = (payloads[1] ?? "").split(";");
        parts[5]       = (parts[5]?.startsWith("A") === true ? "B" : "A") + (parts[5] ?? "").slice(1);
        for (const container of [valid, fixture("chargeIT-Testdata-02.chargy")])
            for (const [second, status] of [[payloads[1], SessionVerificationResult.ValidSignature], [parts.join(";"), SessionVerificationResult.InvalidSignature]] as const) {
                const signedMeterValues = [payloads[0], second].map(payload => ({ "@context": "ALFEN", format: "ALFEN", payload }));
                const record = await createTestChargy(Chargy, { i18n }).DetectAndConvertContentFormat([{
                    name: "container.chargy", data: new TextEncoder().encode(JSON.stringify({ ...container, signedMeterValues })) }]);
                if (!IsAChargeTransparencyRecord(record)) throw new Error("Expected a record: " + JSON.stringify(record));
                expect(record.chargingSessions?.[0]?.verificationResult?.status).toBe(status);
            }
    });

});
