import { createHash } from "node:crypto";
import { verifyEVConfirmations } from "../src/EVConfirmationVerification";
import type { IEDL40MeasurementValue } from "../src/EDL40";
import { readFileSync } from "node:fs";
import { DOMParser } from "@oozcitak/dom";
import { describe, expect, test, vi } from "vitest";
import { Chargy } from "@open-charging-cloud/chargy-core";
import {
    IsAChargeTransparencyRecord,
    decodeSmlMessages,
    isaListNameContext,
    parseEDL40,
    readTLV,
    SessionVerificationResult,
    stripTransport,
    VerificationResult,
    verifyEDL40Document,
    WarningLevel
} from "@open-charging-cloud/chargy-core";
import type {
    IFileInfo
} from "@open-charging-cloud/chargy-core";
import {
    createTestChargy
} from "./chargyTestRuntime";

vi.mock("pdfjs-dist", async () => {
    const pdfjs = await import("pdfjs-dist/legacy/build/pdf.mjs");
    pdfjs.GlobalWorkerOptions.workerSrc = "pdfjs-dist/legacy/build/pdf.worker.mjs";
    return pdfjs;
});

vi.stubGlobal("window", {
    navigator: {
        language: "en-US"
    }
});

vi.stubGlobal("DOMParser", DOMParser);

function readFixture(path: string): string {
    return readFileSync(new URL("fixtures/" + path, import.meta.url), "utf8").trim();
}

function signedData(xml: string): string {

    const match = /<signedData[^>]*>([\s\S]*?)<\/signedData>/i.exec(xml);

    if (match?.[1] == null)
        throw new Error("Missing signedData");

    return match[1].trim();

}

async function verifyXML(fileName: string,
                         xml:      string): ReturnType<Chargy["DetectAndConvertContentFormat"]> {

    const fileInfo: IFileInfo = {
        name: fileName,
        type: "application/xml",
        data: new TextEncoder().encode(xml)
    };

    return createTestChargy(Chargy).DetectAndConvertContentFormat([ fileInfo ]);

}

describe("EDL40/ISA SML parser", () => {

    test("parses EDL40 SML fixture and builds the 320 byte signature block", () => {

        const parsed = parseEDL40(signedData(readFixture("EDL40/edl-40-01.xml")));

        expect(parsed.variant).toBe("EDL_40_P");
        expect(parsed.signedData).toHaveLength(320);
        expect(parsed.pagination).toBe(33);

        if (parsed.variant !== "EDL_40_P")
            throw new Error("Expected EDL40");

        expect(parsed.meterValue).toBe(3275n);
        expect(parsed.serverId).toEqual(Uint8Array.from([ 0x09, 0x01, 0x45, 0x53, 0x59, 0x11, 0x03, 0x95, 0x69, 0x40 ]));

    });

    test("parses ISA SML fixture with start and stop meter values", () => {

        const parsed = parseEDL40(signedData(readFixture("ISA_EDL40/isa-edl-40p-ok.xml")));

        expect(parsed.variant).toBe("ISA_EDL_40_P");
        expect(parsed.signedData).toHaveLength(320);

        if (parsed.variant !== "ISA_EDL_40_P")
            throw new Error("Expected ISA");

        expect(parsed.startEcValue).toBe(0x0f50e354n);
        expect(parsed.actualEcValue).toBe(0x0f544b92n);
        expect(isaListNameContext(parsed.listName)).toBe("STOP");

    });

});

describe("EDL40/ISA Chargy integration", () => {

    test("converts SAFE SML_EDL40_P container into a normal CTR", async () => {

        const result = await verifyXML(
            "edl40plus-sml-within-safe-xml-container-01.xml",
            readFixture("EDL40plus/edl40plus-sml-within-safe-xml-container-01.xml")
        );

        expect(IsAChargeTransparencyRecord(result)).toBe(true);

        if (IsAChargeTransparencyRecord(result))
        {
            const session = result.chargingSessions?.[0];
            const measurement = session?.measurements?.[0];
            const value = measurement?.values[0] as IEDL40MeasurementValue | undefined;
            if (!session || !measurement || !value) throw new Error("Missing EDL40 sample");
            const hash = createHash("sha256").update(Buffer.from(value.edl40Document.signedData, "hex")).digest("hex");
            const [confirmation] = verifyEVConfirmations([{ "@id": "confirmation", timestamp: value.timestamp, decision: "accepted",
                stationReadingRef: { energyMeterId: measurement.energyMeterId, timestamp: value.timestamp, obis: measurement.obis,
                    paginationId: value.paginationId, reading: value.value.toString() + " kWh", rawPayloadFormat: "EDL40", rawPayloadHash: "sha256:" + hash }
            }], session, {});
            expect(confirmation?.stationReadingMatched).toBe(true);
            expect(result.chargingSessions).toHaveLength(1);
            expect(result.chargingSessions?.[0]?.["@context"]).toBe("https://open.charging.cloud/contexts/SessionSignatureFormats/EDL40+json");
            expect(result.chargingSessions?.[0]?.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);
            expect(result.chargingSessions?.[0]?.measurements?.[0]?.values).toHaveLength(2);
            expect(result.chargingSessions?.[0]?.measurements?.[0]?.values.map(value => value.result?.status)).toEqual([
                VerificationResult.ValidSignature,
                VerificationResult.ValidSignature
            ]);
        }

    });

    test("compares the already scaled ISA energy difference in kWh", async () => {
        const chargy = new Chargy({}, ["en"], {
            chargingSession: { totalEnergy: { rule: [">", "22", "kWh"], level: WarningLevel.low } }
        });
        const name = "isa-edl-40p-ok.xml";
        const result = await chargy.DetectAndConvertContentFormat([{
            name, data: new TextEncoder().encode(readFixture("ISA_EDL40/" + name))
        }]);
        if (!IsAChargeTransparencyRecord(result)) throw new Error("Expected an ISA CTR");
        expect(result.chargingSessions?.[0]?.verificationResult?.status).toBe(SessionVerificationResult.InplausibleMeasurement);
    });

    test("converts ISA_EDL_40_P SAFE container into start and stop values", async () => {

        const result = await verifyXML(
            "isa-edl-40p-ok.xml",
            readFixture("ISA_EDL40/isa-edl-40p-ok.xml")
        );

        expect(IsAChargeTransparencyRecord(result)).toBe(true);

        if (IsAChargeTransparencyRecord(result))
        {
            const values = result.chargingSessions?.[0]?.measurements?.[0]?.values ?? [];

            expect(values).toHaveLength(2);
            expect(values[0]?.value.toNumber()).toBeCloseTo(25695.9316, 4);
            expect(values[1]?.value.toNumber()).toBeCloseTo(25718.261, 4);
        }

    });

    const warningsOf = (result: unknown): unknown[] => {
        if (!IsAChargeTransparencyRecord(result)) throw new Error("Expected an ISA CTR");
        expect(result.chargingSessions).toHaveLength(1);
        const session = result.chargingSessions?.[0]?.verificationResult;
        expect(session?.status).toBe(SessionVerificationResult.ValidSignature);
        expect(session?.dimensions?.completeness).toBe("not-evaluated");
        return (session?.warnings ?? []).map(({ level, code, details }) => ({ level, code, details }));
    };
    const notCompleted = (details: string): unknown[] =>
        [{ level: WarningLevel.medium, code: "Verification_TransactionNotCompleted", details }];

    test.each([["begin-fail", "START"], ["update-fail", "UPDATE"]])("warns about an ISA transaction without its end: %s", async (name, details) => {
        const result = await verifyXML("isa.xml", readFixture(`ISA_EDL40/isa-edl-40p-${name}.xml`));
        expect(warningsOf(result)).toEqual(notCompleted(details));

        // The signed list name decides, not what an exported record states.
        const exported = JSON.stringify(result);
        expect(exported).toContain(`"listNameContext":"${details}"`);
        const forged = exported.replaceAll(`"listNameContext":"${details}"`, '"listNameContext":"STOP"');
        const again = await createTestChargy(Chargy).DetectAndConvertContentFormat([{ name: "isa.json", data: new TextEncoder().encode(forged) }]);
        expect(warningsOf(again)).toEqual(notCompleted(details));
        expect(JSON.stringify(again)).toContain(`"listNameContext":"${details}"`);
    });

    test("does not warn about an ISA transaction with its end", async () => {
        const [begin, end] = ["begin-fail", "ok"].map(name => readFixture(`ISA_EDL40/isa-edl-40p-${name}.xml`));
        if (begin === undefined || end === undefined) throw new Error("Missing fixtures");
        expect(warningsOf(await verifyXML("isa.xml", end))).toEqual([]);
        const value = /<value [\s\S]*<\/value>/u.exec(begin)?.[0] ?? "";
        const both = await verifyXML("isa.xml", end.replace("<value ", () => value + "<value "));
        expect(warningsOf(both)).toEqual([]);
        expect(IsAChargeTransparencyRecord(both) && both.chargingSessions?.[0]?.measurements?.[0]?.values).toHaveLength(4);
    });

    test("does not call an ISA transaction with an invalid signature unfinished", async () => {
        const result = await verifyXML("isa.xml", readFixture("ISA_EDL40/isa-edl-40p-data-fail.xml"));
        const session = IsAChargeTransparencyRecord(result) ? result.chargingSessions?.[0]?.verificationResult : undefined;
        expect(session?.status).toBe(SessionVerificationResult.InvalidSignature);
        expect(session?.warnings).toBeUndefined();
    });

});

describe("EDL40/ISA changed, foreign and malformed documents", () => {

    const keyOf = (xml: string): string => /<publicKey>([\s\S]*?)<\/publicKey>/u.exec(xml)?.[1] ?? "";
    const edl   = readFixture("EDL40/edl-40-01.xml");

    // These fixtures name no format, so the container cannot tell whose data it carries.
    const container = (data: string, key = keyOf(edl)): string =>
        `<values><value><signedData format="EDL_40_P">${data}</signedData><publicKey>${key}</publicKey></value></values>`;

    async function read(xml: string): Promise<{ session: unknown; readings: unknown[]; message: unknown }> {
        const result = await verifyXML("edl40.xml", xml);
        if (!IsAChargeTransparencyRecord(result))
            return { session: (result as { status: unknown }).status, readings: [], message: (result as { message?: unknown }).message };
        const session = result.chargingSessions?.[0];
        return { session: session?.verificationResult?.status, message: undefined,
                 readings: session?.measurements?.[0]?.values.map(value => value.result?.status) ?? [] };
    }

    test.each(["edl-40-01", "edl-40-02", "edl-40-03"])("%s verifies with its own public key and with no other", async name => {

        const xml      = readFixture(`EDL40/${name}.xml`);
        const document = parseEDL40(signedData(xml));
        const chargy   = createTestChargy(Chargy);

        expect(await verifyEDL40Document(document, keyOf(xml), chargy)).toMatchObject({
            status: VerificationResult.ValidSignature, curve: "secp192r1"
        });
        expect((await read(container(signedData(xml)))).readings).toEqual([ VerificationResult.ValidSignature ]);

        const foreign = keyOf(readFixture("EDL40plus/edl40plus-sml-within-safe-xml-container-01.xml"));
        expect((await verifyEDL40Document(document, foreign, chargy)).status).toBe(VerificationResult.InvalidSignature);

    });

    test.each([
        ["the value",      "0c cb",       "0c cc"],
        ["the pagination", "00 00 00 21", "00 00 00 22"],
        ["the contract",   "36 32 34 38", "36 32 34 39"],
        ["the scaler",     "62 1e 52 ff", "62 1e 52 fe"],
        ["the signature",  "3d 22 c9",    "3d 22 c8"]
    ])("an EDL40 document with a change of %s does not verify", async (_name, from, to) => {
        expect(signedData(edl)).toContain(from);
        expect(await read(container(signedData(edl).replace(from, to)))).toMatchObject({
            session: SessionVerificationResult.InvalidSignature, readings: [ VerificationResult.InvalidSignature ]
        });
    });

    test("EDL40 data of another unit and data without a reading are refused", async () => {
        expect(() => parseEDL40(signedData(edl).replace("62 1e 52", "62 1d 52"))).toThrow(/unit must be 30/u);
        expect(() => parseEDL40("1b1b1b1b01010101 7605")).toThrow(/No verifiable SML data/u);
        for (const data of [ signedData(edl).replace("62 1e 52", "62 1d 52"), "1b1b1b1b01010101 7605" ])
            expect((await read(container(data))).session).toBe(SessionVerificationResult.InvalidSessionFormat);
    });

    test("the key of somebody else does not verify an ISA document", async () => {
        const result = await read(readFixture("ISA_EDL40/isa-edl-40p-sign-fail.xml"));
        expect(result.session).toBe(SessionVerificationResult.InvalidSignature);
        expect(result.readings).toHaveLength(2);
        expect(result.readings).not.toContain(VerificationResult.ValidSignature);
    });

    // The attribute is unsigned text of whoever wrote the file; the signature is a statement of the meter.
    test("the unsigned context attribute does not overrule the signature", async () => {
        const [ good, doubted ] = [ "ok", "veri-fail" ].map(name => readFixture(`ISA_EDL40/isa-edl-40p-${name}.xml`));
        if (good === undefined || doubted === undefined) throw new Error("Missing fixtures");
        expect(signedData(doubted)).toBe(signedData(good));
        expect(doubted).toContain("Data not verified");
        expect(await read(doubted)).toEqual(await read(good));
        expect((await read(doubted)).session).toBe(SessionVerificationResult.ValidSignature);

        const invalid = readFixture("ISA_EDL40/isa-edl-40p-data-fail.xml").replace(/context="[^"]*"/u, 'context="Transaction.End - valid"');
        expect((await read(invalid)).session).toBe(SessionVerificationResult.InvalidSignature);
    });

    test.each([
        ["the value of the second reading", (values: Record<string, unknown>[]): void => { Object.assign(values[1] ?? {}, { value: "1" }); },
            [ VerificationResult.ValidSignature, VerificationResult.InvalidMeasurement ]],
        ["the pagination of the first reading", (values: Record<string, unknown>[]): void => { Object.assign(values[0] ?? {}, { paginationId: 1 }); },
            [ VerificationResult.InvalidMeasurement, VerificationResult.ValidSignature ]],
        ["the missing text of the second document", (values: Record<string, unknown>[]): void => { delete (values[1]?.["edl40Document"] as Record<string, unknown>)["raw"]; },
            [ VerificationResult.ValidSignature, VerificationResult.Unvalidated ]],
        ["the text of the second document", (values: Record<string, unknown>[]): void => { Object.assign(values[1]?.["edl40Document"] ?? {}, { raw: "1b" }); },
            [ VerificationResult.ValidSignature, VerificationResult.InvalidSignature ]]
    ] as const)("an exported ISA record marks only the reading with a change of: %s", async (_name, change, expected) => {
        const record = JSON.parse(JSON.stringify(await verifyXML("isa.xml", readFixture("ISA_EDL40/isa-edl-40p-ok.xml")))) as {
            chargingSessions: { measurements: { values: Record<string, unknown>[] }[] }[]
        };
        change(record.chargingSessions[0]?.measurements[0]?.values ?? []);
        const again   = await createTestChargy(Chargy).DetectAndConvertContentFormat([{ name: "isa.json", data: new TextEncoder().encode(JSON.stringify(record)) }]);
        const session = IsAChargeTransparencyRecord(again) ? again.chargingSessions?.[0] : undefined;
        expect(session?.measurements?.[0]?.values.map(value => value.result?.status)).toEqual(expected);
        expect(session?.verificationResult?.status).not.toBe(SessionVerificationResult.ValidSignature);
    });

});

describe("SML values", () => {

    const value = (...bytes: number[]): unknown => readTLV(Uint8Array.from(bytes), 0);

    test("are read with their sign, their length and their position", () => {
        expect(value(0x53, 0xff, 0xfe, 9)).toEqual({ value: { kind: "int", value: -2n }, next: 3 });
        expect(value(0x63, 0xff, 0xfe)).toEqual({ value: { kind: "uint", value: 65534n }, next: 3 });
        // A length of two bytes: 0x12 bytes in total.
        expect(value(0x81, 0x02, ...new Array<number>(16).fill(7))).toEqual({ value: { kind: "octet", bytes: new Uint8Array(16).fill(7) }, next: 18 });
        expect(value(0x72, 0x01, 0x42, 1)).toEqual({ value: { kind: "list", items: [ null, { kind: "bool", value: true } ] }, next: 4 });
    });

    test.each([
        ["nothing",                         []],
        ["an octet string without its end", [0x05, 1]],
        ["a length without its end",        [0x80]],
        ["a length below its own header",   [0x80, 0x00]],
        ["an unknown type",                 [0x22, 1]],
        ["a list without its entries",      [0x7f, 1]],
        ["a list of 2^28 - 1 entries",      [0xff, 0x8f, 0x8f, 0x8f, 0x8f, 0x8f, 0x0f, 1]],
        ["a list of 2^32 - 1 entries",      [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f]],
        ["a list of 2^32 entries",          [0xf1, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00, 0x52, 0x42]],
        ["an octet string beyond 2^32",     [0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x0c, 0xaa, 0xbb]]
    ])("refuse %s", (_name, bytes) => {
        expect(() => value(...bytes)).toThrow();
    });

    test("are read in 64 nested lists and refused in 65", () => {
        expect(() => value(...new Array<number>(64).fill(0x71), 1)).not.toThrow();
        expect(() => value(...new Array<number>(65).fill(0x71), 1)).toThrow(/nested too deeply/u);
    });

    test("refuse 100,000 nested lists, also as a signed document", async () => {
        const nested = new Uint8Array(100_000).fill(0x71);
        expect(() => decodeSmlMessages(nested)).toThrow();
        const data = Buffer.from(nested).toString("hex");
        expect(() => parseEDL40(data)).toThrow(/No verifiable SML data/u);
        const result = await verifyXML("nested.xml", `<values><value><signedData format="EDL_40_P">${data}</signedData><publicKey>${"00".repeat(48)}</publicKey></value></values>`);
        expect(result).toMatchObject({ status: SessionVerificationResult.InvalidSessionFormat });
    });

    test("are refused for every truncation of a real document", () => {
        const bytes = Buffer.from(signedData(readFixture("EDL40/edl-40-01.xml")).replace(/\s/gu, ""), "hex");
        // The end of the signed message; only the closing message and the frame follow it.
        const end = bytes.lastIndexOf(Buffer.from("63 1d f7".replace(/ /gu, ""), "hex"));
        expect(end).toBeGreaterThan(200);
        for (let length = 0; length < end; length++)
            expect(() => parseEDL40(bytes.subarray(0, length).toString("hex")), length.toString()).toThrow();
    });

    test("leave their transport frame with the escaped bytes restored", () => {
        const frame = (...inner: number[]): Uint8Array =>
            Uint8Array.from([ 9, 0x1b, 0x1b, 0x1b, 0x1b, 1, 1, 1, 1, ...inner, 0x1b, 0x1b, 0x1b, 0x1b, 0x1a, 0, 1, 2 ]);
        expect([ ...stripTransport(frame(1, 2, 3)) ]).toEqual([ 1, 2, 3 ]);
        expect([ ...stripTransport(frame(5, ...new Array<number>(8).fill(0x1b), 6)) ]).toEqual([ 5, 0x1b, 0x1b, 0x1b, 0x1b, 6 ]);
        expect([ ...stripTransport(Uint8Array.from([ 1, 2 ])) ]).toEqual([ 1, 2 ]);
    });

});
