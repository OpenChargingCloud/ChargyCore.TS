import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';
import { ChargePoint, Chargy, IsAChargeTransparencyRecord, SessionVerificationResult, VerificationResult } from '@open-charging-cloud/chargy-core';
import type { IChargingSession, IFileInfo } from '@open-charging-cloud/chargy-core';
import { createTestChargy } from './chargyTestRuntime';
import { archive } from './testArchive';
import { expectArchiveVerificationReport, expectMultiArchiveVerificationReport } from './testHelper';


describe('ChargePoint Tests', () => {

    test("ChargePoint Testdata 2020-02 within BZIP2 container", async () => {
        await expectArchiveVerificationReport(
            "ChargePoint/Testdata-2020-02/0024b1000002e300_2_123017065_payload.tar.bz2",
            "ChargePoint/Testdata-2020-02/0024b1000002e300_2_123017065_payload.expected.txt"
        );
    });

    test("ChargePoint Testdata 2020-02 within BZIP2 container with public key 1", async () => {
        await expectMultiArchiveVerificationReport(
            [
                "ChargePoint/Testdata-2020-02/0024b1000002e300_2_123017065_payload.tar.bz2",
                "ChargePoint/Testdata-2020-02/0024b1000002e300_2.pem"
            ],
            "ChargePoint/Testdata-2020-02/0024b1000002e300_2_123017065_payload-withPublicKey.expected.txt"
        );
    });

    test("ChargePoint Testdata 2020-02 within BZIP2 container with public key 2", async () => {
        await expectMultiArchiveVerificationReport(
            [
                "ChargePoint/Testdata-2020-02/0024b1000002e300_2_123017065_payload.tar.bz2",
                "ChargePoint/Testdata-2020-02/0024b1000002e300_2-publicKey.chargy"
            ],
            "ChargePoint/Testdata-2020-02/0024b1000002e300_2_123017065_payload-withPublicKey.expected.txt"
        );
    });

    test("ChargePoint Testdata 2020-02 within BZIP2 container with public key 3", async () => {
        await expectMultiArchiveVerificationReport(
            [
                "ChargePoint/Testdata-2020-02/0024b1000002e300_2_123017065_payload.tar.bz2",
                "ChargePoint/Testdata-2020-02/0024b1000002e300_2-publicKey_minimal.chargy"
            ],
            "ChargePoint/Testdata-2020-02/0024b1000002e300_2_123017065_payload-withPublicKey.expected.txt"
        );
    });




    test("ChargePoint Testdata 2020-02 as .chargy file", async () => {
        await expectArchiveVerificationReport(
            "ChargePoint/Testdata-2020-02/0024b1000002e300_2.chargy",
            "ChargePoint/Testdata-2020-02/0024b1000002e300_2_123017065_payload-withPublicKey.expected.txt"
        );
    });

    test("ChargePoint Testdata 2020-02 with public key within ZIP container", async () => {
        await expectArchiveVerificationReport(
            "ChargePoint/Testdata-2020-02/0024b1000002e300_2_123017065_withPublicKey.zip",
            "ChargePoint/Testdata-2020-02/0024b1000002e300_2_123017065_payload-withPublicKey.expected.txt"
        );
    });

    type JSONObject = Record<string, unknown>;
    const fixtureBytes = (name: string): Uint8Array => new Uint8Array(readFileSync(new URL("fixtures/ChargePoint/" + name, import.meta.url)));
    const original     = new TextDecoder().decode(fixtureBytes("Testdata-2020-02/0024b1000002e300_2.chargy"));

    async function verifySession(...files: IFileInfo[]): Promise<IChargingSession> {
        const record = await createTestChargy(Chargy).DetectAndConvertContentFormat(files);
        const session = IsAChargeTransparencyRecord(record) ? record.chargingSessions?.[0] : undefined;
        if (session === undefined) throw new Error("Missing ChargePoint session: " + JSON.stringify(record));
        return session;
    }

    async function changed(change: (session: JSONObject, keys: JSONObject[]) => void): Promise<IChargingSession> {
        const record = JSON.parse(original) as { chargingSessions: JSONObject[]; publicKeys: JSONObject[] };
        change(record.chargingSessions[0] ?? {}, record.publicKeys);
        return verifySession({ name: "changed.chargy", data: new TextEncoder().encode(JSON.stringify(record)) });
    }

    const signedText = (session: JSONObject): string => Buffer.from(session["original"] as string, "base64").toString("utf8");

    test.each([
        ["the signed text", (session: JSONObject): void => {
            expect(signedText(session)).toContain("86.6");
            session["original"] = Buffer.from(signedText(session).replace("86.6", "87.6")).toString("base64");
        }],
        ["the base64 of the signed text", (session: JSONObject): void => { session["original"] = "*" + (session["original"] as string); }],
        ["the signature", (session: JSONObject): void => { session["signature"] = (session["signature"] as string).replace(/0d$/u, "0e"); }],
        ["a truncated signature", (session: JSONObject): void => { session["signature"] = (session["signature"] as string).slice(0, -2); }],
        ["r = 0", (session: JSONObject): void => { session["signature"] = { r: "00", s: "01" }; }],
        ["s = 0", (session: JSONObject): void => { session["signature"] = { r: "01", s: "00" }; }]
    ])("a ChargePoint record with a change of %s does not verify", async (_name, change) => {
        expect((await changed(() => undefined)).verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);
        expect((await changed(change)).verificationResult?.status).toBe(SessionVerificationResult.InvalidSignature);
    });

    test("two different keys for one ChargePoint EVSE are refused, whatever their order", async () => {
        const other = "04" + "11".repeat(56);
        for (const first of [false, true]) {
            const session = await changed((_session, keys) => {
                const key = { ...keys[0], value: other };
                if (first) keys.unshift(key); else keys.push(key);
            });
            expect(session.verificationResult?.status).toBe(SessionVerificationResult.InvalidPublicKey);
            expect(session.verificationResult?.errors?.map(error => error.code)).toEqual(["AMBIGUOUS_EXTERNAL_KEY"]);
        }
        // The same key twice is no contradiction.
        const twice = await changed((_session, keys) => { keys.push({ ...keys[0], value: (keys[0]?.["value"] as string).toUpperCase() }); });
        expect(twice.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);
    });

    // The older ChargePoint shape: an invoice with the session in its "additional_info".
    const tariffs = [
        ["0024b10000027b29_1_121708795_payload.FLAT_SESSION.tar.bz2",         true],
        ["0024b10000027b29_1_121708845_payload.Per_Min.tar.bz2",              false],
        ["0024b10000027b29_1_121709375_payload._Per_KWh.tar.bz2",             false],
        ["0024b10000027b29_1_121709405_payload_Min_Variation_.tar.bz2",       true],
        ["0024b10000027b29_1_121709415_payload._TOU_.tar.bz2",                false],
        ["0024b10000027b29_1_121709465_payload_Parking_Tap_ToCharge.tar.bz2", true]
    ] as const;

    test.each([
        ["secp224k1", "0024b10000027b29_1.pem"],
        ["secp256r1", "0024b10000027b29_1-publicKey.pem"]
    ].flatMap(([curve, key]) => tariffs.map(([file, hasParking]) => [curve, file, key, hasParking] as const)))(
        "verifies the ChargePoint invoice on %s: %s", async (curve, file, key, hasParking) => {
            const directory = `Testdata-${curve ?? ""}/1/compressed/`;
            const archive   = { name: file, data: fixtureBytes(directory + file) };
            const record    = await createTestChargy(Chargy).DetectAndConvertContentFormat([archive, { name: key ?? "", data: fixtureBytes(directory + (key ?? "")) }]);
            if (!IsAChargeTransparencyRecord(record)) throw new Error("Missing ChargePoint record");
            const session = record.chargingSessions?.[0];

            expect(session?.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);
            // The readings are not signed one by one: they are named after their place in the session.
            expect(session?.measurements?.[0]?.values.map(value => value.result?.status)).toEqual([VerificationResult.StartValue, VerificationResult.StopValue]);
            expect((session?.parking?.length ?? 0) > 0).toBe(hasParking);
            expect(record.chargingStationOperators?.[0]?.chargingTariffs?.[0]?.currency).toBeTypeOf("string");
            expect(Date.parse(session?.begin ?? "")).toBeLessThanOrEqual(Date.parse(session?.end ?? ""));

            expect((await verifySession(archive)).verificationResult?.status).not.toBe(SessionVerificationResult.ValidSignature);
        });

    test("reads a ChargePoint invoice with parking and without energy", () => {
        const record = new ChargePoint(createTestChargy(Chargy)).TryToParseChargepointFormat({
            company_name: "", display_unit: 0, minMaxAdj: [], subtotal: 0, totalAmount: 0,
            additional_info: { station_mac: "00:11", outlet: 2, session_id: 3, meter_startreading: 1.5 },
            parking: [{ seq_num: 1, start_time_utc: 10, end_time_utc: 20, overstay: 1 }, { seq_num: "SUBTOTAL" }]
        });
        const session = IsAChargeTransparencyRecord(record) ? record.chargingSessions?.[0] : undefined;
        expect(session?.["@id"]).toBe("00:11-2-3");
        expect(Date.parse(session?.end ?? "")).toBe(20_000);
        // A missing reading stays recognizable and becomes no zero.
        expect(session?.measurements?.[0]?.values.map(value => value.value.toString())).toEqual(["1.5", "NaN"]);
        expect(session?.parking).toHaveLength(1);
        expect(session?.parking?.[0]?.overstay).toBe(true);
        expect([session?.parking?.[0]?.begin, session?.parking?.[0]?.end].map(time => Date.parse(time ?? ""))).toEqual([10_000, 20_000]);
    });

    describe("a signed text with characters outside of ASCII", () => {

        const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        const keyValue = publicKey.export({ type: "spki", format: "der" }).subarray(-65).toString("hex");
        const names    = ["Stadtwerke K\u00f6ln", "\u0141\u00f3d\u017a \u20ac", "\u{1f50c}"];

        const stored = async (name: string, encode: (text: string) => string): Promise<IChargingSession> => changed((session, keys) => {
            const text = signedText(session).replace("{", `{ "company_name": "${name}",`);
            Object.assign(keys[0] ?? {}, { algorithm: "secp256r1", value: keyValue });
            session["original"]  = encode(text);
            session["signature"] = sign("sha256", Buffer.from(text, "utf8"), privateKey).toString("hex");
        });
        const utf8 = (text: string): string => Buffer.from(text, "utf8").toString("base64");

        test.each(names)("verifies in a record that stores the signed bytes: %s", async name => {
            const session = await stored(name, utf8);
            expect(session.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);
        });

        // Records written up to 0.27.0. The signature covers the UTF-8 bytes here as well.
        test("verifies in a record that stores the text as Latin-1", async () => {
            const session = await stored(names[0] ?? "", text => Buffer.from(text, "latin1").toString("base64"));
            expect(session.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);
        });

        test("does not verify when its base64 is damaged or another character is stored", async () => {
            for (const encode of [
                (text: string): string => utf8(text.replace("K\u00f6ln", "K\u00f8ln")),
                (text: string): string => utf8(text + " ".repeat((4 - Buffer.byteLength(text) % 3) % 3)).replace(/.(=+)$/u, "/$1"),
            ])
                expect((await stored(names[0] ?? "", encode)).verificationResult?.status).toBe(SessionVerificationResult.InvalidSignature);
        });

        const imported = (signed: Uint8Array): { name: string; data: Uint8Array }[] => [
            { name: "payload.tar.gz", data: archive({ name: "secrrct", data: Buffer.from(signed) },
                                                    { name: "secrrct.sign", data: sign("sha256", signed, privateKey) }) },
            { name: "key.chargy", data: new TextEncoder().encode(JSON.stringify({
                ...JSON.parse(new TextDecoder().decode(fixtureBytes("Testdata-2020-02/0024b1000002e300_2-publicKey_minimal.chargy"))) as JSONObject,
                algorithm: "secp256r1", value: keyValue })) }
        ];
        const textOf = (name: string): string => signedText((JSON.parse(original) as { chargingSessions: JSONObject[] }).chargingSessions[0] ?? {})
            .replace("{", `{ "company_name": "${name}",`);

        test.each([...names, "a byte order mark"])("is imported from the files of the station as it was signed: %s", async name => {
            const signed  = new TextEncoder().encode((name.startsWith("a ") ? "\ufeff" : "") + textOf(name));
            const session = await verifySession(...imported(signed));
            expect(session.verificationResult?.status).toBe(SessionVerificationResult.ValidSignature);
            expect(Buffer.from(session.original ?? "", "base64").equals(Buffer.from(signed))).toBe(true);
        });

        test("is refused when the files of the station are not UTF-8", async () => {
            const signed = Uint8Array.from(Buffer.from(textOf(names[0] ?? ""), "latin1"));
            const result = await createTestChargy(Chargy).DetectAndConvertContentFormat(imported(signed));
            expect(IsAChargeTransparencyRecord(result) ? result.chargingSessions ?? [] : []).toEqual([]);
        });

    });

});
