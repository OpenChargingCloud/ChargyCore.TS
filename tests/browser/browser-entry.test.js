import { describe, expect, test } from "vitest";
import i18n from "@open-charging-cloud/chargy-core/i18n.json";
import { Chargy, Alfen, OCMF, SAFEXML, SessionVerificationResult, VerificationResult } from "@open-charging-cloud/chargy-core";

import signedXML from "../fixtures/ALFEN/ALFEN-Testdata-03_SAFEXMLContainer.xml?raw";

describe("browser package entry", () => {

  test("imports the browser build in Chromium", () => {
    expect(typeof window).toBe("object");
    expect(typeof window.DOMParser).toBe("function");
    expect(typeof Chargy).toBe("function");
    expect(typeof Alfen).toBe("function");
    expect(typeof OCMF).toBe("function");
    expect(typeof SAFEXML).toBe("function");
  });

  test("creates a Chargy instance with browser-resolved dependencies", () => {
    const chargy = new Chargy(
      i18n,
      [ "en" ]
    );

    expect(chargy).toBeInstanceOf(Chargy);
    expect(chargy.GetLocalizedMessage("No charge transparency records found!")).toBeTruthy();
  });

  test("verifies both signed Alfen readings from a SAFE XML container", async () => {
    const chargy = new Chargy(i18n, ["en"]);
    const record = await chargy.DetectAndConvertContentFormat([{
      name: "session.xml",
      data: new TextEncoder().encode(signedXML)
    }]);

    expect(record.chargingSessions, JSON.stringify(record.message ?? record.errors)).toHaveLength(1);
    const [session] = record.chargingSessions;
    expect(session["@id"]).toBe("19");
    expect(session.verificationResult.status).toBe(SessionVerificationResult.ValidSignature);
    expect(session.measurements[0].values.map(reading => reading.result.status)).toEqual([
      VerificationResult.ValidSignature, VerificationResult.ValidSignature
    ]);
  });

});
