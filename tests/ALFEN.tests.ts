import { describe, expect, test }                       from 'vitest';
import { expectBinaryVerificationReport,
         expectVerificationReport,
         expectVerificationReportWithValidationRules }  from './testHelper';
import { readFileSync }                                 from "node:fs";
import { Chargy, IsAChargeTransparencyRecord, SessionVerificationResult, VerificationResult, WarningLevel,
         readQRCodeTextFromImage }                      from '@open-charging-cloud/chargy-core';
import { normalizeXMLText }                             from '@open-charging-cloud/chargy-core';


describe('ALFEN Tests', () => {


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

});
