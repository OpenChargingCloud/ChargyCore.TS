import { describe, expect, test, vi } from "vitest";
import { readFileSync }               from "node:fs";

import { Chargy }         from "@open-charging-cloud/chargy-core";
import { addValidationError } from "../src/OCMFSignatureValidation";
import type { IError }     from "@open-charging-cloud/chargy-core";

import { createTestChargy, parseI18NDictionary } from "./chargyTestRuntime";

vi.mock("pdfjs-dist", () => ({
    GlobalWorkerOptions: {}
}));

vi.stubGlobal("window", {
    navigator: {
        language: "en"
    }
});

const i18n = parseI18NDictionary(readFileSync(new URL("../i18n.json", import.meta.url), "utf8"));
const chargy = createTestChargy(Chargy, { i18n });

// OCMF carries verification diagnostics on the document (own result model), via
// its own helper exercised here directly.
describe("OCMF verification diagnostics", () => {

    test("records a structured reason (i18n key + raw detail) on the OCMF document", () => {

        const doc: { validationErrors?: IError[] } = {};

        addValidationError(chargy, doc, "Verification_SignatureMismatch", new Error("boom"));

        const error = doc.validationErrors?.[0];

        expect(error?.code).toBe("Verification_SignatureMismatch");
        expect(error?.details).toBe("boom");
        expect(error?.message["en"]).toBe("The signature does not match the data. Either the data was changed, or the public key is not the right one!");
        expect(error?.message["de"]).toBe("Die Signatur passt nicht zu den Daten. Entweder wurden die Daten verändert, oder der öffentliche Schlüssel ist nicht der richtige!");

    });

    test("omits the technical detail when none is supplied (e.g. a genuine mismatch)", () => {

        const doc: { validationErrors?: IError[] } = {};

        addValidationError(chargy, doc, "Verification_SignatureMismatch");

        expect(doc.validationErrors?.[0]?.code).toBe("Verification_SignatureMismatch");
        expect(doc.validationErrors?.[0]?.details).toBeUndefined();

    });

});
