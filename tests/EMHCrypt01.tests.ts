import { describe, expect, test, vi } from "vitest";
import { readFileSync }               from "node:fs";
import { ecdsa, weierstrass }         from "@noble/curves/abstract/weierstrass.js";
import { sha256 }                     from "@noble/hashes/sha2.js";
import Decimal                        from "decimal.js";

const testP192 = ecdsa(weierstrass({
    p:  BigInt("0xfffffffffffffffffffffffffffffffeffffffffffffffff"),
    n:  BigInt("0xffffffffffffffffffffffff99def836146bc9b1b4d22831"),
    h:  BigInt(1),
    a:  BigInt("0xfffffffffffffffffffffffffffffffefffffffffffffffc"),
    b:  BigInt("0x64210519e59c80e70fa7e9ab72243049feb8deecc146b9b1"),
    Gx: BigInt("0x188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012"),
    Gy: BigInt("0x07192b95ffc8da78631011ed6b24cdd573f977a11e794811")
}), sha256);

import {
    Chargy,
    EMHCrypt01,
    VerificationResult
} from "@open-charging-cloud/chargy-core";
import type {
    ICryptoResult,
    IEMHMeasurementValue,
    IEnergyMeter,
    IMeasurement,
    IChargingSession,
    ISignatureRS
} from "@open-charging-cloud/chargy-core";

import { createTestChargy, parseI18NDictionary } from "./chargyTestRuntime";

vi.mock("pdfjs-dist", () => ({
    GlobalWorkerOptions: {}
}));

vi.stubGlobal("window", {
    navigator: {
        language: "en"
    }
});

const i18n   = parseI18NDictionary(readFileSync(new URL("../i18n.json", import.meta.url), "utf8"));
const chargy = createTestChargy(Chargy, { i18n });
const crypt  = new EMHCrypt01(chargy);

// DecodeStatus and AddVerificationError are non-public, DOM-free helpers,
// exercised here directly.
type EMHCrypt01Internals = {
    DecodeStatus(statusValue: string): string[];
    AddVerificationError(cryptoResult: ICryptoResult, reasonKey: string, detail?: unknown): void;
};

function decodeStatus(statusValue: string): string[] {
    return (crypt as unknown as EMHCrypt01Internals).DecodeStatus(statusValue);
}

function makeMeasurementValue(signatures: ISignatureRS[]): IEMHMeasurementValue {

    const chargingSession: IChargingSession = { "@id": "session-1" };

    const measurement: IMeasurement = {
        energyMeterId:  "METER-1",
        name:           "ENERGY_TOTAL",
        obis:           "1-0:1.8.0*255",
        scale:          0,
        unitEncoded:    30,
        values:         [],
        chargingSession
    };

    return {
        measurement,
        timestamp:     "2024-01-01T00:00:00Z",
        value:         new Decimal(123000),
        infoStatus:    "08",
        secondsIndex:  0,
        paginationId:  "00000001",
        logBookIndex:  "0000",
        signatures
    };

}

function withMeter(publicKeyValue: string): void {

    const meter: IEnergyMeter = {
        "@id":       "METER-1",
        publicKeys:  [{ algorithm: "secp192r1", format: "rs", value: publicKeyValue }]
    };

    chargy.GetMeter = (): IEnergyMeter => meter;

}

function errorCodes(result: ICryptoResult): Array<string | undefined> {
    return (result.errors ?? []).map(error => error.code);
}

describe("EMHCrypt01.DecodeStatus", () => {

    test("interprets the info status as a hexadecimal value", () => {
        // 0x40 = 64 sets bit 64 ('Magnetfeld erkannt').
        // Parsing "40" as decimal (the previous bug) yields 0b101000 and never sets bit 64.
        expect(decodeStatus("40")).toContain("Magnetfeld erkannt");
    });

    test("decodes hexadecimal digits A-F", () => {
        // 0x1A = 26 = 0b11010 sets bits 2, 8 and 16.
        // parseInt("1A") without radix 16 stops at 'A' and yields 1 ('Fehler erkannt').
        const flags = decodeStatus("1A");

        expect(flags).toContain("Synchrone Messwertübermittlung"); // bit 2
        expect(flags).toContain("System-Uhr ist synchron");        // bit 8
        expect(flags).toContain("Rücklaufsperre aktiv");           // bit 16
        expect(flags).not.toContain("Fehler erkannt");             // bit 1 must stay unset
    });

});

describe("EMHCrypt01 verification diagnostics", () => {

    test("records a structured reason (i18n key + raw detail) for a verification error", () => {

        const cryptoResult: ICryptoResult = { status: VerificationResult.InvalidSignature };

        (crypt as unknown as EMHCrypt01Internals).AddVerificationError(
            cryptoResult,
            "Verification_SignatureMismatch",
            new Error("boom")
        );

        const error = cryptoResult.errors?.[0];

        expect(error?.code).toBe("Verification_SignatureMismatch");            // stable, machine-switchable
        expect(error?.details).toBe("boom");                                   // raw technical detail
        expect(error?.message["en"]).toBe("The signature does not match the data. Either the data was changed, or the public key is not the right one!");
        expect(error?.message["de"]).toBe("Die Signatur passt nicht zu den Daten. Entweder wurden die Daten verändert, oder der öffentliche Schlüssel ist nicht der richtige!");

    });

    test("reports an undecodable public key as PublicKeyDecodingFailed", async () => {

        withMeter("ff".repeat(20));

        const result = await crypt.VerifyMeasurement(makeMeasurementValue([{ r: "01", s: "01" }]));

        expect(result.status).toBe(VerificationResult.InvalidPublicKey);
        expect(errorCodes(result)).toContain("Verification_PublicKeyDecodingFailed");

    });

    test("reports a public key that is not on the curve as PublicKeyNotOnCurve", async () => {

        withMeter("04" + "00".repeat(48));

        const result = await crypt.VerifyMeasurement(makeMeasurementValue([{ r: "01", s: "01" }]));

        expect(result.status).toBe(VerificationResult.InvalidPublicKey);
        expect(errorCodes(result)).toContain("Verification_PublicKeyNotOnCurve");

    });

    test("distinguishes a genuine signature mismatch from malformed input", async () => {

        const { secretKey }  = testP192.keygen();
        const publicKeyHex   = Buffer.from(testP192.getPublicKey(secretKey, false)).toString("hex");
        const otherSignature = testP192.sign(new Uint8Array(24).fill(0xab), secretKey, { prehash: false, lowS: false });

        withMeter(publicKeyHex);

        const result = await crypt.VerifyMeasurement(makeMeasurementValue([{
            r: Buffer.from(otherSignature.subarray(0, 24)).toString("hex"),
            s: Buffer.from(otherSignature.subarray(24, 48)).toString("hex")
        }]));

        expect(result.status).toBe(VerificationResult.InvalidSignature);
        expect(errorCodes(result)).toContain("Verification_SignatureMismatch");

        // A genuine cryptographic mismatch carries no exception detail.
        const mismatch = result.errors?.find(error => error.code === "Verification_SignatureMismatch");
        expect(mismatch?.details).toBeUndefined();

    });

});
