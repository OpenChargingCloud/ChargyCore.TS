import { createHash } from "node:crypto";
import { verifyEVConfirmations } from "../src/EVConfirmationVerification";
import type { IEDL40MeasurementValue } from "../src/EDL40";
import { readFileSync } from "node:fs";
import { DOMParser } from "@oozcitak/dom";
import { describe, expect, test, vi } from "vitest";
import { Chargy } from "@open-charging-cloud/chargy-core";
import {
    IsAChargeTransparencyRecord,
    isaListNameContext,
    parseEDL40,
    SessionVerificationResult,
    VerificationResult,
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
