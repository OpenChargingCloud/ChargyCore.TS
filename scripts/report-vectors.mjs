import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { basename } from "node:path";

const read = file => readFileSync(new URL("../tests/fixtures/" + file, import.meta.url));
const policy = file => JSON.parse(read(file));
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const input = (file, bytes = read(file)) => ({name: basename(file), hex: bytes.toString("hex")});

// Meters with public test keys. Ed25519 signs deterministically, so every run gives the same bytes.
function meter(seed) {
    const key = createPrivateKey({
        key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, seed)]), format: "der", type: "pkcs8"
    });
    return {
        // `id` is JSON source text, so that it can hold any escape. `signed` is what the meter signed.
        document(id, {stop = 2, signed = stop, signature = text => text} = {}) {
            const payload = value => `{"FV":"1.0","GS":"GW-1","PG":"T1","MS":"M-${seed}","IS":true,"IT":"ISO14443","ID":"${id}","RD":[` +
                '{"TM":"2026-01-01T10:00:00,000+0000 S","TX":"B","RV":1,"RI":"1-0:1.8.0","RU":"kWh","ST":"G"},' +
                `{"TM":"2026-01-01T11:00:00,000+0000 S","TX":"E","RV":${value},"RI":"1-0:1.8.0","RU":"kWh","ST":"G"}]}`;
            const SD = signature(sign(null, Buffer.from(payload(signed)), key).toString("hex"));
            return input("session.ocmf", Buffer.from(`OCMF|${payload(stop)}|${JSON.stringify({SA: "EdDSA-Ed25519", SD})}`));
        },
        key: name => input(name, Buffer.from(createPublicKey(key).export({type: "spki", format: "der"}).toString("hex")))
    };
}

export function reportVectors() {
    const evaluatedAt = 1793492181000;
    const createdAt = new Date(evaluatedAt).toISOString();
    const historical = input("POISession/historical-session.chargy");
    const edl = "format-audit/edl.xml";
    const tampered = Buffer.from(read(edl).toString("utf8").replace("GKC2", "AKC2"));
    const dcc = "DCC/dc-overbilling-60kwh/";
    const companions = ["session.json", "station-meter-dcc.xml", "ev-inlet-meter-dcc.xml"].map(file => input(dcc + file));
    const validationRules = {chargingSession: {energyBalance: {
        tolerance: "1.2 kWh", coverageFactor: "2", unlistedCorrelations: "independent"
    }}};
    // Explicit fixture key. Never derive the verifier's policy from the document under test.
    const evPublicKeys = [{
        source: "electricVehicles[0].publicKeys[0]", subject: "urn:ev:driver:4401", id: "urn:key:ev:4401",
        certificateRole: "oem-measurement", algorithm: "ECDSA-secp256r1", encodings: ["raw", "hex"],
        value: "04b06d3c984975f0cc5cd886869775e0998c5662c61487a838c12fb32900c03d186eee80ee868f0b0f0b1bdfe1e68ee40872f8fc67c0e2aaa6ac7bbb4d03b2db69",
        keyUsage: ["signEVMeasurements", "signClockComparisons", "signEVConfirmations"]
    }];
    return [
        {
            id: "legacy-limit", reportVersion: 1, inputs: [input("chargeIT/chargeIT-Testdata-02.chargy")],
            options: {createdAt, validationRules: {chargingSession: {totalEnergy: {rule: [">=", "648.4", "Wh"], level: "low"}}}},
            checks: {
                "/sessions/0/dimensions/signature": "valid",
                "/sessions/0/dimensions/totalEnergyPlausibility": "implausible",
                "/sessions/0/measurements/0/energyDelta": "2334240 J"
            }
        },
        ...["valid", "invalid"].map(signature => ({
            id: "edl-" + signature, reportVersion: 1,
            inputs: [signature === "valid" ? input(edl) : input(edl, tampered)],
            options: {}, checks: {"/sessions/0/dimensions/signature": signature}
        })),
        {
            id: "historical-binding", reportVersion: 2, inputs: [historical],
            options: {createdAt, meterKeyTrust: policy("VerificationReport/historical.key-policy.json")},
            checks: {"/sessions/0/dimensions/signature": "valid", "/sessions/0/dimensions/keyTrust": "verified"}
        },
        {
            id: "poi-proof", reportVersion: 3, inputs: [historical],
            options: {createdAt, meterKeyTrust: {
                association: "historical-attestation", evaluatedAt, poiTrust: policy("VerificationReport/poi-trust.json")
            }},
            checks: {"/sessions/0/dimensions/keyTrust": "verified", "/sessions/0/dimensions/proofChecks/0/status": "verified"}
        },
        {
            id: "composite-poi", reportVersion: 3,
            inputs: [input("POISession/composite/MLDSA65-ECDSA-P384-SHA512.chargy")],
            options: {createdAt, meterKeyTrust: {
                association: "historical-attestation", evaluatedAt,
                poiTrust: {...policy("POISession/composite/policy.json"), keyAlgorithm: "MLDSA65-ECDSA-P384-SHA512"}
            }},
            checks: {
                "/sessions/0/dimensions/signature": "valid", "/sessions/0/dimensions/keyTrust": "verified",
                "/sessions/0/dimensions/proofChecks/0/status": "verified"
            }
        },
        {
            id: "ev-balance", reportVersion: 4, inputs: [input("CTR-EV/full-session-ctr-ev.json")],
            options: {createdAt, validationRules},
            checks: {"/sessions/0/dimensions/ev": "warning", "/sessions/0/energyBalances/charge/budget/reason": "BALANCE_UNAVAILABLE"}
        },
        {
            id: "dcc-no-anchor", reportVersion: 6, inputs: companions,
            options: {createdAt, validationRules, evPublicKeys},
            checks: {
                "/sessions/0/dccVerification/meters/0/signature": "intact",
                "/sessions/0/dccVerification/meters/0/signer": "noTrustAnchors",
                "/sessions/0/dccVerification/meters/0/contentBasis": "unauthenticated"
            }
        },
        {
            id: "dcc-overbilling", reportVersion: 6, inputs: companions,
            options: {createdAt, validationRules, evPublicKeys, dccTrust: policy(dcc + "dcc-trust-policy.json")},
            checks: {
                "/sessions/0/dccVerification/meters/0/signer": "trusted",
                "/sessions/0/dccVerification/balances/charge/budget/decision": "nonConforming"
            }
        },
        {
            id: "v7-dcc", reportVersion: 7, inputs: companions,
            options: {reportVersion: 7, createdAt, validationRules, evPublicKeys, dccTrust: policy(dcc + "dcc-trust-policy.json")},
            checks: {
                "/policy/trust/profile": "evqi-trust/v1",
                "/policy/trust/anchors/0/kind": "ev-key",
                "/policy/trust/anchors/1/kind": "dcc-key",
                "/sessions/0/dccVerification/meters/0/signer": "trusted",
                "/sessions/0/dccVerification/balances/charge/budget/decision": "nonConforming"
            }
        },
        {
            id: "v7-billing", reportVersion: 7,
            inputs: [input("session.chargy", Buffer.from(JSON.stringify({
                placeInfo: {evseId: "DE*BDO*74778874*1", geoLocation: {lat: 48, lon: 10},
                    address: {street: "Test", zipCode: "12345", town: "Test"}},
                signedMeterValues: read("ALFEN/signed-negative-scale.alfen").toString("utf8").trim()
                    .split(/\r?\n/).map(payload => ({"@context": "ALFEN", payload})),
                totalCosts: {currency: "EUR", total: 9}
            })))],
            options: {reportVersion: 7},
            checks: {
                "/sessions/0/dimensions/signature": "valid",
                "/sessions/0/costEvidence/0/source": "alfen-container",
                "/sessions/0/costEvidence/0/meterSignature": "not-covered",
                "/sessions/0/costEvidence/0/verification": "not-evaluated"
            }
        },
        // What an implementation refuses, and the reason it gives.
        ...refusedInputs()
    ];
}

function refusedInputs() {
    const a = meter(1), b = meter(2), c = meter(3);
    const reading = "/sessions/0/measurements/0/readings/0/";
    const edited = policy("DCC/dc-overbilling-60kwh/session.json");
    edited.chargingSessions[0].measurements[0].values[0].value = "12501";
    const described = {...policy("CTR-EV/full-session-ctr-ev.json"), description: {en: "\ud83d"}};
    const refused = {"/importStatus": "InvalidSessionFormat"};
    return [
        ["ocmf-surrogate-pair", [a.document("\\ud83d\\ude00"), a.key("publicKey.txt")], {"/sessions/0/dimensions/signature": "valid"}],
        ["ocmf-lone-surrogate", [a.document("\\ud83d"), a.key("publicKey.txt")], refused],
        ["record-lone-surrogate", [input("session.json", Buffer.from(JSON.stringify(described)))], refused],
        ["ocmf-several-keys", [a.document("1"), c.key("1_publicKey.txt"), b.key("session_publicKey.txt"), a.key("2_publicKey.txt")],
            {"/sessions/0/dimensions/signature": "valid"}],
        ["ocmf-no-key-fits", [a.document("1"), c.key("1_publicKey.txt"), b.key("2_publicKey.txt")],
            {[reading + "status"]: "InvalidSignature", [reading + "errorCodes/1"]: "Verification_NoSuppliedKeyFits"}],
        ["ocmf-changed-reading", [a.document("1", {stop: 9, signed: 2}), a.key("publicKey.txt")],
            {[reading + "status"]: "InvalidSignature", [reading + "errorCodes/0"]: "Verification_SignatureMismatch"}],
        ["ocmf-unreadable-signature", [a.document("1", {signature: text => text + "zz"}), a.key("publicKey.txt")],
            {[reading + "errorCodes/0"]: "Verification_SignatureMalformed"}],
        ["record-edited-reading", [input("session.json", Buffer.from(JSON.stringify(edited)))],
            {[reading + "status"]: "InvalidMeasurement", [reading + "errorCodes/0"]: "Verification_SignatureMismatch"}, 6]
    ].map(([id, inputs, checks, reportVersion = 1]) => ({id, reportVersion, inputs, options: {}, checks}));
}

// Keep the transferable reference deterministic. Live COSE signatures travel only
// between the two consumers and are checked with separate, fixed test keys.
export function exportVectors(cases) {
    return {
        format: "ChargyCore.TS/report-parity/v1",
        vectors: cases.map(({vector, expected: {reportJson, mcborHex, decisionLogJson}}) => ({
            ...vector, expected: {reportJson, mcborHex, decisionLogJson},
            sha256: {
                report: sha256(reportJson), mcbor: sha256(Buffer.from(mcborHex, "hex")), decisionLog: sha256(decisionLogJson)
            }
        }))
    };
}
