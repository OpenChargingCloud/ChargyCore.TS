// Copied into the packed consumer and executed independently by both package entries.
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import {
    createVerificationReport, serializeVerificationReport, encodeVerificationReportToMcbor,
    decodeVerificationReportMcbor, verificationReportDifferences, createWWCPPOIEvidenceVerifier,
    createVerificationDecisionLog, serializeVerificationDecisionLog, verifyVerificationDecisionLog,
    signVerificationReportCose, verifyVerificationReportCose
} from "@open-charging-cloud/chargy-core";

function atPointer(value, pointer) {
    for (const token of pointer.split("/").slice(1)) {
        const key = token.replaceAll("~1", "/").replaceAll("~0", "~");
        if (value == null || !Object.hasOwn(value, key)) return undefined;
        value = value[key];
    }
    return value;
}

function mismatch(where, expected, actual) {
    const show = value => value === undefined ? "<missing>" : JSON.stringify(value);
    throw new Error(where + " expected " + show(expected) + ", actual " + show(actual));
}

export function compareOutputs(id, expected, actual) {
    for (const field of ["reportJson", "decisionLogJson", "mcborHex"]) {
        const left = expected[field], right = actual[field];
        if (left === right && typeof left === "string") continue;
        const where = id + " " + field;
        if (typeof left !== "string" || typeof right !== "string") mismatch(where, left, right);
        if (field !== "mcborHex") {
            const a = JSON.parse(left), b = JSON.parse(right);
            const [pointer] = verificationReportDifferences(a, b).differences;
            if (pointer !== undefined)
                mismatch(where + " pointer " + JSON.stringify(pointer), atPointer(a, pointer), atPointer(b, pointer));
        }
        // Equivalent JSON values can still differ on the wire. Count UTF-8 bytes, not UTF-16 units.
        const bytes = text => field === "mcborHex" ? hexToBytes(text) : new TextEncoder().encode(text);
        const a = bytes(left), b = bytes(right);
        let offset = 0;
        while (offset < a.length && a[offset] === b[offset]) offset++;
        if (offset !== a.length || offset !== b.length)
            mismatch(where + " byte " + offset, a[offset], b[offset]);
    }
}

// Public test material only. Distinct signers catch a reflected envelope.
function testKey(runtime) {
    const scalar = {node: 5, chromium: 8}[runtime];
    if (!scalar) throw new Error("Unknown test signer");
    return CoseKey.fromPrivateScalar(CoseCurves.P384, new Uint8Array(48).fill(scalar), {algorithm: CoseAlgorithms.ES384});
}

export function verifyEnvelope(id, coseHex, signer, reportJson) {
    const checked = verifyVerificationReportCose(hexToBytes(coseHex), testKey(signer).publicKey());
    if (!checked.verified || checked.algorithm !== "ES384" || serializeVerificationReport(checked.report) !== reportJson)
        throw new Error(id + " COSE verification or report binding failed for " + signer);
}

export async function evaluateVector(vector, runtime) {
    const {id, inputs, reportVersion, checks} = vector;
    const options = structuredClone(vector.options);
    if (options.createdAt !== undefined) options.createdAt = new Date(options.createdAt);
    if (options.meterKeyTrust?.poiTrust) {
        const {poiTrust, ...policy} = options.meterKeyTrust;
        options.meterKeyTrust = {...policy, verifiers: [createWWCPPOIEvidenceVerifier(poiTrust)]};
    }
    const report = await createVerificationReport(inputs.map(({name, hex}) => ({name, data: hexToBytes(hex)})), options);
    const reportJson = serializeVerificationReport(report);
    const mcbor = encodeVerificationReportToMcbor(report);
    const log = createVerificationDecisionLog(report);
    const decisionLogJson = serializeVerificationDecisionLog(log);
    const expected = {
        "/@context": "https://open.charging.cloud/contexts/ChargyVerificationReport/v" + reportVersion,
        "/createdAt": vector.options.createdAt ?? null, ...checks
    };
    for (const [pointer, value] of Object.entries(expected)) {
        const actual = atPointer(report, pointer);
        if (actual !== value) mismatch(id + " " + pointer, value, actual);
    }
    if (!log["@context"].endsWith(reportVersion === 7 ? "/v3" : reportVersion === 6 ? "/v2" : "/v1") ||
        !verifyVerificationDecisionLog(decisionLogJson, report) ||
        serializeVerificationReport(decodeVerificationReportMcbor(mcbor)) !== reportJson)
        throw new Error(id + " decision log or mCBOR round trip failed");
    const coseHex = bytesToHex(signVerificationReportCose(report, testKey(runtime)));
    verifyEnvelope(id, coseHex, runtime, reportJson);
    return {reportJson, mcborHex: bytesToHex(mcbor), decisionLogJson, coseHex};
}
