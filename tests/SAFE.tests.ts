import { DOMParser } from "@oozcitak/dom";
import { describe, expect, test, vi } from 'vitest';
import { expectVerificationReport, expectArchiveVerificationReport } from './testHelper';
import { Chargy } from '@open-charging-cloud/chargy-core';
import { SAFEXML } from '@open-charging-cloud/chargy-core';
import { createTestChargy } from './chargyTestRuntime';

describe('SAFE Tests', () => {

    test("SAFE value without signedData should fail", async () => {

        const xmlDocument = new DOMParser().parseFromString(`<?xml version="1.0" encoding="UTF-8"?>
<values>
    <value transactionId="begin" context="Transaction.Begin">
        <publicKey encoding="plain">abc</publicKey>
    </value>
</values>`, "text/xml");

        const result = await new SAFEXML(createTestChargy(Chargy)).tryToParseSAFEXML(xmlDocument);

        expect(result).toMatchObject({
            status:  "InvalidSessionFormat",
            message: {
                en: "Each value within the given XML container must contain signed data!"
            }
        });

    });


    test("SAFE Testdata 01", async () => {
        await expectVerificationReport(
            "SAFE/SAFE-Testdata-01_OCMFv0.1.xml",
            "SAFE/SAFE-Testdata-01_OCMFv0.1.expected.txt"
        );
    });


    test("SAFE Testdata 02 empty XML namespace", async () => {
        await expectVerificationReport(
            "SAFE/SAFE-Testdata-02_emptyXMLNamespace.xml",
            "SAFE/SAFE-Testdata-02.expected.txt"
        );
    });

    // Firefox's DOMParser answers lookupNamespaceURI(null) with "" instead of
    // null for <values xmlns="">, unlike the DOM specification, Chromium,
    // WebKit and Node. The same file must verify either way.
    test("SAFE Testdata 02 empty XML namespace, with Firefox's lookupNamespaceURI", async () => {

        class FirefoxLikeDOMParser extends DOMParser {
            override parseFromString(source: string, mimeType: Parameters<DOMParser["parseFromString"]>[1]): Document {
                const xmlDocument           = super.parseFromString(source, mimeType);
                const lookupNamespaceURI    = xmlDocument.lookupNamespaceURI.bind(xmlDocument);
                xmlDocument.lookupNamespaceURI = (prefix: string | null): string | null =>
                    lookupNamespaceURI(prefix) ??
                        (prefix === null && xmlDocument.documentElement.getAttribute("xmlns") === "" ? "" : null);
                return xmlDocument;
            }
        }

        vi.stubGlobal('DOMParser', FirefoxLikeDOMParser);

        try
        {
            await expectVerificationReport(
                "SAFE/SAFE-Testdata-02_emptyXMLNamespace.xml",
                "SAFE/SAFE-Testdata-02.expected.txt"
            );
        }
        finally
        {
            vi.stubGlobal('DOMParser', DOMParser);
        }

    });

    test("SAFE Testdata 02 without XML namespace", async () => {
        await expectVerificationReport(
            "SAFE/SAFE-Testdata-02_withoutXMLNamespace.xml",
            "SAFE/SAFE-Testdata-02.expected.txt"
        );
    });

    test("SAFE Testdata 02 with XML namespace", async () => {
        await expectVerificationReport(
            "SAFE/SAFE-Testdata-02_withXMLNamespace.xml",
            "SAFE/SAFE-Testdata-02.expected.txt"
        );
    });

    test("SAFE Testdata 02 with XML namespace via PDF/A-3", async () => {
        await expectArchiveVerificationReport(
            "SAFE/SAFE-Testdata-02_withXMLNamespace.pdf",
            "SAFE/SAFE-Testdata-02.expected.txt"
        );
    });


    test("SAFE Testdata 03 single measurement - should fail", async () => {
        await expectVerificationReport(
            "SAFE/SAFE-Testdata-03_singleMeasurement_ShouldFail.xml",
            "SAFE/SAFE-Testdata-03.expected.txt"
        );
    });


    test("SAFE Testdata 04", async () => {
        await expectVerificationReport(
            "SAFE/SAFE-Testdata-04.xml",
            "SAFE/SAFE-Testdata-04.expected.txt"
        );
    });

});
