import { describe, expect, test }                       from 'vitest';
import { expectBinaryVerificationReport,
         expectVerificationReport,
         expectVerificationReportWithValidationRules }  from './testHelper';
import { readFileSync }                                 from "node:fs";
import { Alfen, AlfenCrypt01, Chargy, IsAChargeTransparencyRecord, SessionVerificationResult, VerificationResult, WarningLevel,
         readQRCodeTextFromImage }                      from '@open-charging-cloud/chargy-core';
import { getSessionCostEvidence, getSessionSourceFile, normalizeXMLText } from '@open-charging-cloud/chargy-core';
import type { IAlfenMeasurementValue, IChargeTransparencyRecord } from '@open-charging-cloud/chargy-core';

function priceContainer(total: number): { name: string; data: Uint8Array } {
    const readings = readFileSync(new URL("fixtures/ALFEN/signed-negative-scale.alfen", import.meta.url), "utf8");
    const data = new TextEncoder().encode(JSON.stringify({
        placeInfo: {
            evseId: "DE*BDO*74778874*1", geoLocation: {lat: 48, lon: 10},
            address: {street: "Test", zipCode: "12345", town: "Test"}
        },
        signedMeterValues: readings.trim().split(/\r?\n/).map(payload => ({"@context": "ALFEN", payload})),
        chargingTariffs: [{"@id": "T1"}], chargingPeriods: [{tariffId: "T1"}],
        totalCosts: {currency: "EUR", total},
        costEvidence: {verification: "valid", meterSignature: "covered"}
    }));
    return {name: "session.chargy", data};
}


describe('ALFEN Tests', () => {

    test("changing only the outer price leaves both Alfen signatures valid and costs unverified", async () => {
        for (const price of [1, 900]) {
            const file = priceContainer(price);
            const record = await new Chargy({}, ["en"]).DetectAndConvertContentFormat([file]);
            if (!IsAChargeTransparencyRecord(record)) throw new Error("Missing Alfen record");
            const session = record.chargingSessions?.[0];
            if (!session) throw new Error("Missing Alfen session");
            expect(session.measurements?.[0]?.values.map(value => value.result?.status))
                .toEqual([VerificationResult.ValidSignature, VerificationResult.ValidSignature]);
            expect(session.verificationResult?.dimensions?.signature).toBe("valid");
            expect(session.totalCosts?.total).toBe(price);
            expect(getSessionSourceFile(session)?.data).toEqual(file.data);
            expect(getSessionCostEvidence(session)).toEqual(["chargingTariffs", "chargingPeriods", "totalCosts"].map(field =>
                ({field, source: "alfen-container", meterSignature: "not-covered", verification: "not-evaluated"})));
            const detached = {...session, chargingTariffs: undefined, chargingPeriods: undefined,
                costEvidence: {source: "alfen-container", meterSignature: "covered", verification: "valid"}};
            expect(getSessionCostEvidence(detached))
                .toEqual([{field: "totalCosts", source: "session", meterSignature: "not-evaluated", verification: "not-evaluated"}]);
            session.totalCosts = {currency: "EUR", total: 42};
            expect(getSessionCostEvidence(session).at(-1)?.source).toBe("session");
        }
    });

    test("keeps Alfen cost provenance scoped to the original session across a joint import", async () => {
        const data = readFileSync(new URL("fixtures/ALFEN/signed-negative-scale.alfen", import.meta.url));
        const files = [priceContainer(2), {name: "bare.alfen", data}];
        for (const ordered of [files, [...files].reverse()]) {
            const record = await new Chargy({}, ["en"]).DetectAndConvertContentFormat(ordered);
            if (!IsAChargeTransparencyRecord(record)) throw new Error("Missing merged record");
            expect(record.chargingSessions?.map(session => getSessionCostEvidence(session).map(item => item.source)))
                .toEqual(ordered.map(file => file.name === "bare.alfen" ? [] : ["alfen-container", "alfen-container", "alfen-container"]));
        }
    });


    test("ALFEN Testdata 03 - SAFE XML-Container", async () => {
        await expectVerificationReport(
            "ALFEN/ALFEN-Testdata-03_SAFEXMLContainer.xml",
            "ALFEN/ALFEN-Testdata-03_SAFEXMLContainer.expected.txt"
        );
    });

    test("ALFEN Testdata 03 - SAFE XML-Container as QR Code PNG", async () => {
        await expectBinaryVerificationReport(
            "ALFEN/ALFEN-Testdata-03_SAFEXMLContainer_asQRCode.png",
            "ALFEN/ALFEN-Testdata-03_SAFEXMLContainer_asQRCode.expected.txt"
        );
    });

    test("ALFEN Testdata 03 - SAFE XML-Container as QR Code JPEG", async () => {
        await expectBinaryVerificationReport(
            "ALFEN/ALFEN-Testdata-03_SAFEXMLContainer_asQRCode.jpg",
            "ALFEN/ALFEN-Testdata-03_SAFEXMLContainer_asQRCode.expected.txt"
        );
    });

    test("ALFEN Testdata 03 - SAFE XML-Container as QR Code SVG", async () => {
        await expectBinaryVerificationReport(
            "ALFEN/ALFEN-Testdata-03_SAFEXMLContainer_asQRCode.svg",
            "ALFEN/ALFEN-Testdata-03_SAFEXMLContainer_asQRCode.expected.txt"
        );
    });


    // with Chargy Extensions...
    test("ALFEN Testdata 03 - SAFE XML-Container with Extensions", async () => {
        await expectVerificationReport(
            "ALFEN/ALFEN-Testdata-03_SAFEXMLContainer_withExtensions.xml",
            "ALFEN/ALFEN-Testdata-03_SAFEXMLContainer_withExtensions.expected.txt"
        );
    });



    // Low-level tests for QR code reading...
    test.each([
        { extension: "png", mimeType: "image/png" },
        { extension: "png", mimeType: undefined },
        { extension: "svg", mimeType: "image/svg+xml" },
        { extension: "svg", mimeType: undefined }
    ])("ALFEN Testdata 03 - QR Code $extension ($mimeType) can be decoded", async ({ extension, mimeType }) => {

        const qrCodeImage  = new Uint8Array(
            readFileSync(new URL(`fixtures/ALFEN/ALFEN-Testdata-03_SAFEXMLContainer_asQRCode.${extension}`, import.meta.url))
        );

        const expectedXML  = readFileSync(
            new URL("fixtures/ALFEN/ALFEN-Testdata-03_SAFEXMLContainer.xml", import.meta.url),
            "utf8"
        );

        const qrText       = await readQRCodeTextFromImage(qrCodeImage, mimeType);

        expect(normalizeXMLText(qrText)).toBe(normalizeXMLText(expectedXML));

    });


    test.each([
        ["=", "0.1", SessionVerificationResult.InplausibleMeasurement],
        [">", "0.1", SessionVerificationResult.ValidSignature]
    ] as const)("compares the exact signed delta %s %s Wh", async (operator, threshold, expected) => {
        // The signed mantissas differ by one above 2^53, with a decimal scale of -1.
        const chargy = new Chargy({}, ["en"], {
            chargingSession: { totalEnergy: { rule: [operator, threshold, "Wh"], level: WarningLevel.low } }
        });
        const name = "signed-negative-scale.alfen";
        const data = readFileSync(new URL("fixtures/ALFEN/" + name, import.meta.url));
        const result = await chargy.DetectAndConvertContentFormat([{ name, data }]);
        if (!IsAChargeTransparencyRecord(result)) throw new Error("Expected an Alfen CTR");

        const session = result.chargingSessions?.[0];
        const measurement = session?.measurements?.[0];
        expect(measurement?.scale).toBe(-1);
        expect(measurement?.values.map(v => v.value.toFixed())).toEqual(["9007199254740992", "9007199254740993"]);
        expect(measurement?.values.map(v => v.result?.status)).toEqual([VerificationResult.ValidSignature, VerificationResult.ValidSignature]);
        expect(session?.verificationResult?.status).toBe(expected);
    });

    // Signed, yet still implausible...
    test("ALFEN Testdata 04 - SAFE XML-Container with 2.1 MWh signed delta", async () => {
        await expectVerificationReport(
            "ALFEN/ALFEN-Testdata-04_2_1MWh_SAFEXMLContainer.xml",
            "ALFEN/ALFEN-Testdata-04_2_1MWh_SAFEXMLContainer.expected.txt"
        );
    });

    test("ALFEN Testdata 04 - SAFE XML-Container with 2.1 MWh signed delta and relaxed validation rules", async () => {
        await expectVerificationReportWithValidationRules(
            "ALFEN/ALFEN-Testdata-04_2_1MWh_SAFEXMLContainer.xml",
            "ALFEN/ALFEN-Testdata-04_2_1MWh_SAFEXMLContainer_relaxedValidationRules.expected.txt",
            "validationRules/validationRules_5MWh.json"
        );
    });

    test("ALFEN Testdata 05 - SAFE XML-Container with 1.9 MWh and 8 intermediate values", async () => {
        await expectVerificationReport(
            "ALFEN/ALFEN-Testdata-05_1_9MWh_8Intermediates_SAFEXMLContainer.xml",
            "ALFEN/ALFEN-Testdata-05_1_9MWh_8Intermediates_SAFEXMLContainer.expected.txt"
        );
    });

    const readings = (): string[] =>
        readFileSync(new URL("fixtures/ALFEN/signed-negative-scale.alfen", import.meta.url), "utf8").trim().split(/\r?\n/);

    async function verifyText(text: string): Promise<IChargeTransparencyRecord> {
        const record = await new Chargy({}, ["en"]).DetectAndConvertContentFormat([{ name: "session.alfen", data: new TextEncoder().encode(text) }]);
        if (!IsAChargeTransparencyRecord(record)) throw new Error("Missing Alfen record: " + JSON.stringify(record));
        return record;
    }

    // r and s side by side. One signature in 256 begins with 0x30, the byte that also begins every DER SEQUENCE.
    // Written by the ModbusTLSEnergyMeter simulator.
    test("an Alfen signature that begins with 0x30 is not read as DER", async () => {
        const payload = "AP;0;3;AKNLSR2RNJASZAVKXX4RWLWGM4PB5SCEI75NWLVA;" +
            "BIFQYDIOB4IBCEQTOYYS4MFLZUAQEAYEAUDAOCAJBIAAAAAA5ABQAAGACC2WUAIAAEEAAAA6ABAOEAIAAAAAAACUIVJVIVCBI4YDCAAAAAAAAAAAAAAAAAAHAAAAAAIAAAAA====;" +
            "GCNYRNJLOZGYGS5WSHKR5RVPECFUQ4LFKRHZQPTO6YPBPQGDXMVELH5ZK3JRXV6GNKADORTPZTN2E===;";
        const parsed = new Alfen(new Chargy({}, ["en"])).TryToParseALFENFormat(payload, {});
        if (!IsAChargeTransparencyRecord(parsed)) throw new Error("Missing Alfen record");

        const session     = parsed.chargingSessions?.[0];
        const measurement = session?.measurements?.[0];
        const value       = measurement?.values[0];
        const meter       = parsed.chargingStations?.[0]?.EVSEs?.[0]?.energyMeters?.[0] ??
                            parsed.chargingPools?.[0]?.chargingStations?.[0]?.EVSEs?.[0]?.energyMeters?.[0] ??
                            parsed.chargingStationOperators?.[0]?.chargingStations?.[0]?.EVSEs?.[0]?.energyMeters?.[0];
        if (!session || !measurement || !value || !meter) throw new Error("Missing Alfen reading");
        Object.defineProperty(measurement, "chargingSession", { value: session });
        Object.defineProperty(value,       "measurement",     { value: measurement });
        expect(value.signatures?.[0]).toMatchObject({ r: expect.stringMatching(/^30/u) as unknown });

        const verify = new AlfenCrypt01(new Chargy({}, ["en"]), () => meter);
        expect((await verify.VerifyMeasurement(value as IAlfenMeasurementValue)).status).toBe(VerificationResult.ValidSignature);
        value.value = value.value.plus(1);
        expect((await verify.VerifyMeasurement(value as IAlfenMeasurementValue)).status).toBe(VerificationResult.InvalidSignature);
    });

    test("a single Alfen reading is no charging session", async () => {
        const record = await verifyText(readings()[0] ?? "");
        expect(record.chargingSessions?.[0]?.verificationResult?.status).toBe(SessionVerificationResult.AtLeastTwoMeasurementsRequired);
        expect(record.chargingSessions?.[0]?.measurements?.[0]?.values.map(value => value.result?.status)).not.toContain(VerificationResult.ValidSignature);
    });

    test.each([
        ["value",        "9007199254740999"],
        ["timestamp",    "2020-01-01T00:00:00.000Z"],
        ["statusMeter",  "0100"],
        ["secondsIndex", "1"]
    ])("an exported Alfen record marks only the reading whose %s was changed", async (field, value) => {
        const record = JSON.parse(JSON.stringify(await verifyText(readings().join("\n")))) as
            { chargingSessions: { measurements: { values: Record<string, unknown>[] }[] }[] };
        Object.assign(record.chargingSessions[0]?.measurements[0]?.values[1] ?? {}, { [field]: value });
        const again = await verifyText(JSON.stringify(record));
        const session = again.chargingSessions?.[0];
        expect(session?.measurements?.[0]?.values.map(reading => reading.result?.status)).
            toEqual([VerificationResult.ValidSignature, VerificationResult.InvalidSignature]);
        expect(session?.verificationResult?.status).toBe(SessionVerificationResult.InvalidSignature);
    });

    test("Alfen readings with different keys or a wrong number of parts are refused", () => {
        const [first] = readings();
        if (first === undefined) throw new Error("Missing reading");
        const other = /AP;[^<]+/u.exec(readFileSync(new URL("fixtures/ALFEN/ALFEN-Testdata-03_SAFEXMLContainer.xml", import.meta.url), "utf8"))?.[0].trim() ?? "";
        const parse = (...lines: string[]): unknown => new Alfen(new Chargy({}, ["en"])).TryToParseALFENFormat(lines, {});
        const refused = (text: string): object => ({ status: SessionVerificationResult.InvalidSessionFormat, message: { en: text } });
        expect(IsAChargeTransparencyRecord(parse(...readings()))).toBe(true);
        expect(parse(first, other)).toMatchObject(refused("Inconsistent public keys!"));
        expect(parse(first, "AP;1;3")).toMatchObject(refused("Invalid number of signed meter values!"));
        for (const bad of [first.replace(";3;", ";4;"), first.toLowerCase(), first.replace("AP;", "AP;1;")])
            expect(parse(bad)).toMatchObject({ status: SessionVerificationResult.InvalidSessionFormat });
    });

});
