import { generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { DOMParser } from "@oozcitak/dom";
import { describe, expect, test, vi } from 'vitest';
import { Chargy } from '@open-charging-cloud/chargy-core';
import {
    IsAChargeTransparencyRecord
} from '@open-charging-cloud/chargy-core';
import {
    SessionVerificationResult,
    VerificationResult
} from '@open-charging-cloud/chargy-core';
import {
    buildMennekesSignatureData,
    dateToMennekesLocalEpochSeconds,
    extractMennekesChargingProcesses,
    hexToBytes
} from '@open-charging-cloud/chargy-core';
import type {
    IChargingSession,
    IFileInfo
} from '@open-charging-cloud/chargy-core';
import {
    createTestChargy
} from "./chargyTestRuntime";

type DetectionResult = ReturnType<Chargy["DetectAndConvertContentFormat"]>;

vi.mock('pdfjs-dist', async () => {
    const pdfjs = await import('pdfjs-dist/legacy/build/pdf.mjs');
    pdfjs.GlobalWorkerOptions.workerSrc = 'pdfjs-dist/legacy/build/pdf.worker.mjs';
    return pdfjs;
});

vi.stubGlobal('window', {
    navigator: {
        language: 'en-US'
    }
});

vi.stubGlobal('DOMParser', DOMParser);

function readFixture(fileName: string): string {
    return readFileSync(new URL("fixtures/Mennekes/" + fileName, import.meta.url), "utf8").trim();
}

function parseXML(xml: string): Document {
    return new DOMParser().parseFromString(xml, "text/xml");
}

async function verifyMennekesXML(fileName: string, xml: string): DetectionResult {

    const fileInfo: IFileInfo = {
        name:  fileName,
        type:  "application/xml",
        data:  new TextEncoder().encode(xml)
    };

    return createTestChargy(Chargy).DetectAndConvertContentFormat([ fileInfo ]);

}

describe('Mennekes EDL40 Tests', () => {

    test("parses standalone ChargingProcess without namespace", () => {

        const chargingProcesses = extractMennekesChargingProcesses(parseXML(readFixture("test1.xml")));

        expect(chargingProcesses).toHaveLength(1);
        expect(chargingProcesses[0]).toMatchObject({
            serverId:               "0901454D4800005BAE2F",
            publicKey:              "6DACB9C5466A25B3EB9F6466B53457C84A27448B01A64A278C0A28DAC95F2B45DF39B79918A9A4D2E3551F3FE925D09D",
            meteringPoint:          "DE*PWC*E00003*005",
            customerIdent:          "874AD0FE",
            timestampCustomerIdent: "2018-09-04T12:22:10+02:00"
        });
        expect(chargingProcesses[0]?.measurementStart).toMatchObject({
            timestamp:    "2018-09-04T12:22:14+02:00",
            eventCounter: 8,
            meterStatus:  65800,
            value:        519116,
            scaler:       -1,
            pagination:   25,
            secondIndex:  74650
        });

    });

    test("parses Billing wrapper with Mennekes namespace", () => {

        const chargingProcesses = extractMennekesChargingProcesses(parseXML(readFixture("test2.xml")));

        expect(chargingProcesses).toHaveLength(1);
        expect(chargingProcesses[0]?.measurementEnd).toMatchObject({
            timestamp:    "2018-09-04T12:26:45+02:00",
            eventCounter: 8,
            meterStatus:  65800,
            value:        520535,
            scaler:       -1,
            pagination:   26,
            secondIndex:  74921
        });

    });

    test("converts Mennekes local timestamp like the Java reference", () => {

        expect(dateToMennekesLocalEpochSeconds("2018-09-04T12:22:14+02:00")).toBe(1536063734);

    });

    test("builds the 320 byte extended SML signature data at documented offsets", () => {

        const chargingProcess = extractMennekesChargingProcesses(parseXML(readFixture("test1.xml"))).at(0);

        if (chargingProcess === undefined)
            throw new Error("Missing Mennekes charging process");

        const signedData      = buildMennekesSignatureData(chargingProcess, chargingProcess.measurementStart);

        expect(signedData).toHaveLength(320);
        expect(Array.from(signedData.subarray(0, 10))).toEqual(Array.from(hexToBytes("0901454D4800005BAE2F")));
        expect(signedData[14]).toBe(0x08);
        expect(Array.from(signedData.subarray(15, 19))).toEqual([ 0x9A, 0x23, 0x01, 0x00 ]);
        expect(Array.from(signedData.subarray(19, 23))).toEqual([ 0x19, 0x00, 0x00, 0x00 ]);
        expect(Array.from(signedData.subarray(23, 29))).toEqual([ 0x01, 0x00, 0x01, 0x11, 0x00, 0xFF ]);
        expect(signedData[29]).toBe(30);
        expect(signedData[30]).toBe(0xFF);
        expect(Array.from(signedData.subarray(39, 41))).toEqual([ 0x00, 0x08 ]);
        expect(Array.from(signedData.subarray(41, 45))).toEqual(Array.from(hexToBytes("874AD0FE")));
        expect(Array.from(signedData.subarray(173))).toEqual(new Array(147).fill(0));

    });

    test("verifies standalone Mennekes XML through Chargy", async () => {

        const result = await verifyMennekesXML("test1.xml", readFixture("test1.xml"));

        expect(IsAChargeTransparencyRecord(result)).toBe(true);

        if (IsAChargeTransparencyRecord(result))
        {
            expect(result.chargingSessions).toHaveLength(1);
            expect(result.chargingSessions?.[0]?.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);
            expect(result.chargingSessions?.[0]?.measurements?.[0]?.verificationResult?.status).toBe(VerificationResult.ValidSignature);
            expect(result.chargingSessions?.[0]?.measurements?.[0]?.values.map(value => value.result?.status)).toEqual([
                VerificationResult.ValidSignature,
                VerificationResult.ValidSignature
            ]);
        }

    });

    test("verifies Billing wrapped Mennekes XML through Chargy", async () => {

        const result = await verifyMennekesXML("test2.xml", readFixture("test2.xml"));

        expect(IsAChargeTransparencyRecord(result)).toBe(true);

        if (IsAChargeTransparencyRecord(result))
            expect(result.chargingSessions?.[0]?.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);

    });

    test("rejects a tampered Mennekes measurement value", async () => {

        const tamperedXML = readFixture("test1.xml").replace("<Value>519116</Value>", "<Value>519117</Value>");
        const result      = await verifyMennekesXML("test1-tampered.xml", tamperedXML);

        expect(IsAChargeTransparencyRecord(result)).toBe(true);

        if (IsAChargeTransparencyRecord(result))
        {
            expect(result.chargingSessions?.[0]?.verificationResult?.status).toBe(SessionVerificationResult.InvalidSignature);
            expect(result.chargingSessions?.[0]?.measurements?.[0]?.values[0]?.result?.status).toBe(VerificationResult.InvalidSignature);
        }

    });

    const sessionsOf = async (xml: string): Promise<IChargingSession[]> => {
        const result = await verifyMennekesXML("changed.xml", xml);
        if (!IsAChargeTransparencyRecord(result))
            throw new Error("Expected a charge transparency record: " + JSON.stringify(result));
        return result.chargingSessions ?? [];
    };

    test.each([
        [ "the value",                 "<Value>519116",              "<Value>519117" ],
        [ "a fraction of the value",   "<Value>519116",              "<Value>519116.5" ],
        [ "the scaler",                "<Scaler>-1",                 "<Scaler>0" ],
        [ "the pagination",            "<Pagination>25",             "<Pagination>24" ],
        [ "the event counter",         "<EventCounter>8",            "<EventCounter>9" ],
        [ "the meter status",          "<MeterStatus>65800",         "<MeterStatus>65801" ],
        [ "the second index",          "<SecondIndex>74650",         "<SecondIndex>74651" ],
        [ "the customer",              "<CustomerIdent>874AD0FE",    "<CustomerIdent>874AD0FF" ],
        [ "the time of the customer",  "2018-09-04T12:22:10+02:00",  "2018-09-04T12:22:11+02:00" ],
        [ "the time of the reading",   "2018-09-04T12:22:14+02:00",  "2018-09-04T12:22:15+02:00" ],
        [ "the meter",                 "0901454D4800005BAE2F",       "0901454D4800005BAE30" ],
        [ "the signature",             "55CB60BB",                   "55CB60BC" ]
    ])("rejects an original document with a change of: %s", async (_name, from, to) => {

        const original = readFixture("test1.xml");
        expect(original).toContain(from);

        // The customer and its time are stated twice.
        const [ session ] = await sessionsOf(original.replaceAll(from, to));
        expect(session?.verificationResult?.status).toBe(SessionVerificationResult.InvalidSignature);
        expect(session?.measurements?.[0]?.values[0]?.result?.status).toBe(VerificationResult.InvalidSignature);

    });

    test("rejects valid Mennekes signatures in the wrong order", async () => {

        const swapped = readFixture("test1.xml").
            replaceAll("MeasurementStart>", "Other>").
            replaceAll("MeasurementEnd>",   "MeasurementStart>").
            replaceAll("Other>",            "MeasurementEnd>");
        const [ session ] = await sessionsOf(swapped);

        expect(session?.verificationResult?.status).toBe(SessionVerificationResult.InvalidMeasurement);
        // Both the time and the pagination run backwards.
        expect(session?.measurements?.[0]?.verificationResult?.errors).toHaveLength(2);

    });

    test("verifies all charging processes of a Billing", async () => {

        const process  = readFixture("test1.xml");
        const sessions = await sessionsOf(`<Billing>${process}${process.replace("<Value>519116", "<Value>519117")}${process}</Billing>`);

        expect(sessions.map(session => session.verificationResult?.status)).toEqual([
            SessionVerificationResult.ValidSignature,
            SessionVerificationResult.InvalidSignature,
            SessionVerificationResult.ValidSignature
        ]);

    });

    // A record shows one scale for all readings. A station that signs the last reading
    // with another one would show an energy that nobody signed.
    test.each([ [ -1, true ], [ 0, false ] ])("checks the scale %i of a correctly signed last reading", async (endScale, valid) => {

        const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime192v1" });
        const document = (signatures: readonly [ string, string ]): string => {
            const reading = (name: string, time: string, value: number, scale: number, pagination: number, signature: string): string =>
                `<${name}><Timestamp>${time}</Timestamp><Signature>${signature}</Signature><EventCounter>8</EventCounter>` +
                `<MeterStatus>8</MeterStatus><Value>${value.toString()}</Value><Scaler>${scale.toString()}</Scaler>` +
                `<Pagination>${pagination.toString()}</Pagination><SecondIndex>100</SecondIndex></${name}>`;
            return "<ChargingProcess><ServerId>0901454D4800005BAE2F</ServerId>" +
                `<PublicKey>${publicKey.export({ type: "spki", format: "der" }).subarray(-48).toString("hex").toUpperCase()}</PublicKey>` +
                "<CustomerIdent>874AD0FE</CustomerIdent><TimestampCustomerIdent>2018-09-04T12:22:10+02:00</TimestampCustomerIdent>" +
                reading("MeasurementStart", "2018-09-04T12:22:14+02:00", 519116, -1,       25, signatures[0]) +
                reading("MeasurementEnd",   "2018-09-04T12:26:45+02:00", 520535, endScale, 26, signatures[1]) + "</ChargingProcess>";
        };
        const [ process ] = extractMennekesChargingProcesses(parseXML(document([ "00".repeat(48), "00".repeat(48) ])));
        if (process === undefined)
            throw new Error("Missing Mennekes charging process");

        const signed = (reading: typeof process.measurementStart): string =>
            sign("sha256", buildMennekesSignatureData(process, reading), { key: privateKey, dsaEncoding: "ieee-p1363" }).toString("hex").toUpperCase();
        const [ session ] = await sessionsOf(document([ signed(process.measurementStart), signed(process.measurementEnd) ]));

        // The first reading shows that the signer is right.
        expect(session?.measurements?.[0]?.values[0]?.result?.status).toBe(VerificationResult.ValidSignature);
        expect(session?.verificationResult?.status === SessionVerificationResult.ValidSignature).toBe(valid);

    });

});
