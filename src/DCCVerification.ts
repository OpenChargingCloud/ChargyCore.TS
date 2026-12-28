/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.TS>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import {
    DCCMcborSignature,
    DCCSchema,
    type DCCSignatureAlgorithm,
    DCCSignaturePolicy,
    type DCCSignatureResult,
    type DCCVerificationKey,
    DCCXmlSignature,
    DigitalCalibrationCertificate
} from "@vanaheimr/dcc";
import { DCCKey } from "@vanaheimr/dcc/crypto";
import type { Decimal } from "decimal.js";
import {
    addIsoDatePeriod,
    Calc,
    cleanDecimalString,
    evaluateConnectorDegradation,
    extractMetrologicalProfile,
    flattenItems,
    formatUtcDate,
    HUNDRED,
    parseRelativeUncertaintyTextToStdPercent,
    parseUtcDate,
    textValues
} from "./DCCCalibration";
import {
    computeDCCSha256,
    hasMcborDccTagPrefix,
    isCoseSignMcborDcc,
    isMcborHexText,
    normalizeExpectedDccHash,
    rawBytesOf,
    rawXmlTextOf,
    resolveTrustedKeys
} from "./DCCDocuments";
import type {
    DCCBindingStatus,
    DCCContentBasis,
    DCCOperatingQuantityKind,
    DCCSchemaStatus,
    DCCSignatureIntegrity,
    DCCSignerTrust,
    DCCVerificationOutcome,
    IDCCMeterVerificationOptions,
    IDCCRangeViolation,
    IDCCTrustPolicy,
    IDCCVerificationResult
} from "./DCCTypes";
import type { IEVFinding } from "./interfaces/IChargeTransparencyRecordEV";

// DCC 0.4.0 reports "Missing embedded SPKI/x5chain key material in COSE_Signature unprotected header.",
// DCC 0.5.0 "Missing SPKI/x5chain key material in COSE signer headers.".
function isMissingEmbeddedKeyError(reason: string): boolean {
    return reason.includes("Expected exactly one KeyInfo") ||
           reason.includes("Expected exactly one DEREncodedKeyValue") ||
           (reason.startsWith("Missing ") && reason.includes("SPKI/x5chain key material"));
}

interface SignatureLayerOutcome {
    readonly signature: DCCSignatureIntegrity;
    readonly signer: DCCSignerTrust;
    readonly policySatisfied: boolean;
    readonly algorithms: readonly DCCSignatureAlgorithm[];
    readonly isHybridProtected: boolean;
    readonly isQuantumResistant: boolean;
}

async function verifyDCCSignatureLayer(
    kind: "xml" | "mcbor-cose" | "mcbor-preserved-xml" | "mcbor-unsigned",
    payload: string | Uint8Array,
    resolvedKeys: readonly DCCVerificationKey[],
    signaturePolicy: DCCSignaturePolicy,
    findings: IEVFinding[]
): Promise<SignatureLayerOutcome> {
    const hasKeys = resolvedKeys.length > 0;
    const empty = (signature: DCCSignatureIntegrity, signer: DCCSignerTrust): SignatureLayerOutcome => ({
        signature,
        signer,
        policySatisfied: false,
        algorithms: [],
        isHybridProtected: false,
        isQuantumResistant: false
    });

    if (kind === "mcbor-unsigned") {
        findings.push({
            code: "DCC_UNSIGNED",
            severity: "error",
            details: "Binary mCBOR-DCC carries neither an RFC 9052 COSE_Sign signature nor preserved W3C XMLDSig signatures."
        });
        return empty("unsigned", hasKeys ? "unknown" : "noTrustAnchors");
    }

    const verifyWith = async (opts: {
        readonly trustedKeys?: readonly DCCVerificationKey[];
        readonly policy?: DCCSignaturePolicy;
        readonly importEmbeddedKey?: (alg: DCCSignatureAlgorithm, spki: Uint8Array) => Promise<DCCVerificationKey>;
    }): Promise<DCCSignatureResult> => {
        if (kind === "mcbor-cose") {
            return DCCMcborSignature.verify(payload as Uint8Array, { ...opts, validateSchema: false });
        }
        return DCCXmlSignature.verify(payload as string, { ...opts, validateSchema: false });
    };

    const probeEmbedded = async (): Promise<DCCSignatureResult> =>
        verifyWith({
            importEmbeddedKey: async (alg, spki) => DCCKey.importSubjectPublicKeyInfo(alg, spki)
        });

    const formatLabel = kind === "mcbor-cose" ? "mCBOR-DCC COSE_Sign"
        : kind === "mcbor-preserved-xml" ? "mCBOR-DCC preserved XMLDSig"
        : "DCC XMLDSig";

    if (!hasKeys) {
        const probe = await probeEmbedded();
        const probeReason = probe.errors[0] ?? "Signature verification failed";
        if (probeReason === "Unsigned DCC") {
            findings.push({
                code: "DCC_UNSIGNED",
                severity: "error",
                details: "Digital Calibration Certificate carries no W3C XMLDSig signature."
            });
            return empty("unsigned", "noTrustAnchors");
        }
        if (probe.allValid) {
            findings.push({
                code: "DCC_NO_TRUST_ANCHORS",
                severity: "informational",
                details: `${formatLabel} signature is mathematically intact, but no trusted laboratory public keys are configured (no TOFU).`
            });
            return {
                signature: "intact",
                signer: "noTrustAnchors",
                policySatisfied: false,
                algorithms: probe.signatures,
                isHybridProtected: probe.isHybridProtected,
                isQuantumResistant: probe.isQuantumResistant
            };
        }
        if (isMissingEmbeddedKeyError(probeReason)) {
            findings.push({
                code: "DCC_NO_TRUST_ANCHORS",
                severity: "informational",
                details: `${formatLabel} signature could not be checked because neither trusted laboratory keys nor an embedded public key are present.`
            });
            return empty("notCheckable", "noTrustAnchors");
        }
        findings.push({
            code: "DCC_SIGNATURE_INVALID",
            severity: "error",
            details: `${formatLabel} verification failed: ${probeReason}`
        });
        findings.push({
            code: "DCC_NO_TRUST_ANCHORS",
            severity: "informational",
            details: "No trusted laboratory public keys are configured (no TOFU)."
        });
        return empty("invalid", "noTrustAnchors");
    }

    const sigResult = await verifyWith({
        trustedKeys: resolvedKeys,
        policy: signaturePolicy
    });

    if (sigResult.allValid) {
        return {
            signature: "intact",
            signer: "trusted",
            policySatisfied: true,
            algorithms: sigResult.signatures,
            isHybridProtected: sigResult.isHybridProtected,
            isQuantumResistant: sigResult.isQuantumResistant
        };
    }

    const reason = sigResult.errors[0] ?? "Signature verification failed";
    if (reason === "Unsigned DCC") {
        findings.push({
            code: "DCC_UNSIGNED",
            severity: "error",
            details: "Digital Calibration Certificate carries no W3C XMLDSig signature."
        });
        return empty("unsigned", "unknown");
    }
    if (reason.startsWith("Signature policy not satisfied")) {
        findings.push({
            code: "DCC_SIGNATURE_POLICY_UNSATISFIED",
            severity: "error",
            details: `${formatLabel} verification failed: ${reason}`
        });
        return {
            signature: "intact",
            signer: "trusted",
            policySatisfied: false,
            algorithms: sigResult.signatures,
            isHybridProtected: sigResult.isHybridProtected,
            isQuantumResistant: sigResult.isQuantumResistant
        };
    }
    if (reason.startsWith("No matching verification key or invalid signature")) {
        const probe = await probeEmbedded();
        const probeReason = probe.errors[0] ?? "";
        if (probe.allValid) {
            findings.push({
                code: "DCC_UNTRUSTED_SIGNER",
                severity: "warning",
                details: `${formatLabel} signature is intact, but the signing key is not in the caller's trusted laboratory key set.`
            });
            return {
                signature: "intact",
                signer: "unknown",
                policySatisfied: false,
                algorithms: probe.signatures,
                isHybridProtected: probe.isHybridProtected,
                isQuantumResistant: probe.isQuantumResistant
            };
        }
        if (isMissingEmbeddedKeyError(probeReason)) {
            findings.push({
                code: "DCC_UNTRUSTED_SIGNER",
                severity: "warning",
                details: `${formatLabel} signature did not match any configured laboratory key and carries no embedded public key.`
            });
            return empty("notCheckable", "unknown");
        }
    }

    findings.push({
        code: "DCC_SIGNATURE_INVALID",
        severity: "error",
        details: `${formatLabel} verification failed: ${reason}`
    });
    return empty("invalid", "unknown");
}

/**
 * Verifies a single PTB Digital Calibration Certificate (DCC v3.4.0 / D-SI v2.3.0
 * XML or binary `mCBOR-DCC`) strictly offline against caller-pinned laboratory keys
 * (`policy.trustedKeys`). Answers binding, schema, signature integrity, and signer
 * trust separately, populates schema-valid descriptive fields even without trust
 * anchors (marked `contentBasis: "unauthenticated"`), and sets `trusted: true` only
 * when all cryptographic and metrological checks pass.
 */
export async function verifyDigitalCalibrationCertificate(
    xmlInput: string | Uint8Array | undefined,
    policy: IDCCTrustPolicy,
    options: IDCCMeterVerificationOptions = {}
): Promise<IDCCVerificationResult> {
    const findings: IEVFinding[] = [];
    const expectedRawHash = options.expectedDccHash ?? options.meter?.dccHash;
    const baseFailure = (
        status: DCCVerificationOutcome,
        sha256Digest: string | null,
        binding: DCCBindingStatus,
        schema: DCCSchemaStatus,
        signature: DCCSignatureIntegrity,
        signer: DCCSignerTrust
    ): IDCCVerificationResult => ({
        status,
        binding,
        schema,
        signature,
        signer,
        contentBasis: "unauthenticated",
        trusted: false,
        sha256: sha256Digest,
        certificateId: null,
        schemaVersion: null,
        laboratoryName: null,
        laboratoryCode: null,
        beginPerformanceDate: null,
        endPerformanceDate: null,
        validUntilDate: null,
        signatureAlgorithms: [],
        isHybridProtected: false,
        isQuantumResistant: false,
        matchedItemIdentifications: [],
        matchedModel: null,
        matchedFirmwareVersions: [],
        calibratedRanges: [],
        rangeViolations: [],
        uncertaintyConsistent: true,
        findings
    });

    const resolvedKeys = await resolveTrustedKeys(policy);
    for (const err of resolvedKeys.errors) {
        findings.push({ code: "DCC_TRUST_KEY_INVALID", severity: "error", details: err });
    }
    const defaultSigner: DCCSignerTrust = resolvedKeys.keys.length > 0 ? "unknown" : "noTrustAnchors";

    if (xmlInput === undefined) {
        findings.push({
            code: "DCC_CERTIFICATE_MISSING",
            severity: "warning",
            details: `No Digital Calibration Certificate document available for meter '${options.meterId ?? options.meter?.["@id"] ?? "unknown"}'.`
        });
        // Placeholders, see IDCCVerificationResult: reports v6 and v7 have no value for "not
        // available", and their parsers require schema "invalid" here.
        return baseFailure("missing-certificate", null, "undeclared", "invalid", "notCheckable", defaultSigner);
    }

    const digest = computeDCCSha256(xmlInput);
    let binding: DCCBindingStatus = "undeclared";
    if (expectedRawHash !== undefined) {
        const expectedHex = normalizeExpectedDccHash(expectedRawHash);
        if (expectedHex === null || expectedHex !== digest) {
            binding = "mismatch";
            findings.push({
                code: "DCC_HASH_MISMATCH",
                severity: "error",
                details: `DCC SHA-256 '${digest}' does not match declared dccHash '${expectedRawHash}'.`
            });
        } else {
            binding = "match";
        }
    }

    const allowFinal = policy.allowFinalReleaseVersion ?? true;
    const mcborBytes = typeof xmlInput !== "string"
        ? (hasMcborDccTagPrefix(xmlInput) ? xmlInput : null)
        : (isMcborHexText(xmlInput) ? rawBytesOf(xmlInput) : null);

    let cert: DigitalCalibrationCertificate;
    let sigKind: "xml" | "mcbor-cose" | "mcbor-preserved-xml" | "mcbor-unsigned";
    let sigPayload: string | Uint8Array;

    if (mcborBytes !== null) {
        let parsedMcbor: DigitalCalibrationCertificate;
        try {
            parsedMcbor = DigitalCalibrationCertificate.parseAuto(mcborBytes);
        } catch (error) {
            findings.push({
                code: "DCC_SCHEMA_INVALID",
                severity: "error",
                details: `mCBOR-DCC decoding failed: ${error instanceof Error ? error.message : String(error)}`
            });
            return baseFailure(binding === "mismatch" ? "hash-mismatch" : "schema-invalid", digest, binding, "invalid", "notCheckable", defaultSigner);
        }

        const schemaValidation = parsedMcbor.validate({ allowFinalReleaseVersion: allowFinal });
        if (!schemaValidation.isValid) {
            findings.push({
                code: "DCC_SCHEMA_INVALID",
                severity: "error",
                details: `mCBOR-DCC failed PTB v3.4.0 / D-SI v2.3.0 XSD validation: ${schemaValidation.errors[0] ?? "invalid schema"}`
            });
            return baseFailure(binding === "mismatch" ? "hash-mismatch" : "schema-invalid", digest, binding, "invalid", "notCheckable", defaultSigner);
        }

        cert = parsedMcbor;
        if (isCoseSignMcborDcc(mcborBytes)) {
            sigKind = "mcbor-cose";
            sigPayload = mcborBytes;
        } else if ((parsedMcbor.xmlSignatures?.length ?? 0) > 0) {
            sigKind = "mcbor-preserved-xml";
            sigPayload = parsedMcbor.toCanonicalXmlString();
        } else {
            sigKind = "mcbor-unsigned";
            sigPayload = mcborBytes;
        }
    } else {
        const rawXml = rawXmlTextOf(xmlInput);
        let schemaValidation: { isValid: boolean; errors: readonly string[] };
        try {
            schemaValidation = DCCSchema.validate(rawXml, { allowFinalReleaseVersion: allowFinal });
        } catch (error) {
            findings.push({
                code: "DCC_SCHEMA_INVALID",
                severity: "error",
                details: `DCC XML parsing failed: ${error instanceof Error ? error.message : String(error)}`
            });
            return baseFailure(binding === "mismatch" ? "hash-mismatch" : "schema-invalid", digest, binding, "invalid", "notCheckable", defaultSigner);
        }

        if (!schemaValidation.isValid) {
            findings.push({
                code: "DCC_SCHEMA_INVALID",
                severity: "error",
                details: `DCC failed PTB v3.4.0 / D-SI v2.3.0 XSD validation: ${schemaValidation.errors[0] ?? "invalid schema"}`
            });
            return baseFailure(binding === "mismatch" ? "hash-mismatch" : "schema-invalid", digest, binding, "invalid", "notCheckable", defaultSigner);
        }

        const parsedXml = DigitalCalibrationCertificate.tryParse(rawXml);
        if (parsedXml === undefined) {
            findings.push({
                code: "DCC_SCHEMA_INVALID",
                severity: "error",
                details: "DCC XML could not be parsed into a DigitalCalibrationCertificate domain model."
            });
            return baseFailure(binding === "mismatch" ? "hash-mismatch" : "schema-invalid", digest, binding, "invalid", "notCheckable", defaultSigner);
        }
        cert = parsedXml;
        sigKind = "xml";
        sigPayload = rawXml;
    }

    const signaturePolicy = policy.signaturePolicy ?? DCCSignaturePolicy.RequireAllPresentValid;
    const sigLayer = await verifyDCCSignatureLayer(sigKind, sigPayload, resolvedKeys.keys, signaturePolicy, findings);

    const isAuthenticated =
        binding !== "mismatch" &&
        sigLayer.signature === "intact" &&
        sigLayer.signer === "trusted" &&
        sigLayer.policySatisfied;
    const contentBasis: DCCContentBasis = isAuthenticated ? "authenticated" : "unauthenticated";
    const contentErrorSeverity: IEVFinding["severity"] = isAuthenticated
        ? "error"
        : sigLayer.signer === "noTrustAnchors" ? "informational" : "warning";
    const contentWarnSeverity: IEVFinding["severity"] = isAuthenticated
        ? "warning"
        : sigLayer.signer === "noTrustAnchors" ? "informational" : "warning";

    const core = cert.administrativeData.coreData;
    const lab = cert.administrativeData.calibrationLaboratory;
    const labName = textValues(lab.contact.name)[0] ?? null;
    const labCode = lab.calibrationLaboratoryCode?.trim() ?? null;

    const outcomeBox: { current: DCCVerificationOutcome } = { current: "verified" };
    const promoteOutcome = (next: DCCVerificationOutcome): void => {
        if (outcomeBox.current === "verified") outcomeBox.current = next;
    };

    if (binding === "mismatch") promoteOutcome("hash-mismatch");
    else if (sigLayer.signature === "unsigned") promoteOutcome("unsigned");
    else if (sigLayer.signature === "invalid") promoteOutcome("signature-invalid");
    else if (sigLayer.signer !== "trusted") promoteOutcome("untrusted-signer");
    else if (!sigLayer.policySatisfied) promoteOutcome("signature-invalid");

    // 1. Device, manufacturer, model & firmware binding
    const allItems = flattenItems(cert.administrativeData.items);
    const rootIds = (cert.administrativeData.items.identifications ?? []).map(id => id.value.trim()).filter(v => v.length > 0);
    const expectedIds = [...new Set(
        [options.meterId, options.meter?.["@id"], options.meter?.hardware?.serialNumber]
            .map(v => v?.trim() ?? "")
            .filter(v => v.length > 0)
    )];

    const matchingItems = expectedIds.length === 0
        ? allItems
        : allItems.filter(item =>
            item.identifications.some(id => expectedIds.includes(id.value.trim())) ||
            rootIds.some(rid => expectedIds.includes(rid))
        );

    const matchedItemIdentifications = [...new Set([
        ...rootIds.filter(rid => expectedIds.length === 0 || expectedIds.includes(rid)),
        ...matchingItems.flatMap(item => item.identifications.map(id => id.value.trim()).filter(v => v.length > 0))
    ])];

    if (expectedIds.length > 0 && matchingItems.length === 0) {
        findings.push({
            code: "DCC_DEVICE_MISMATCH",
            severity: contentErrorSeverity,
            details: `DCC calibrated items [${allItems.flatMap(i => i.identifications.map(x => x.value)).join(", ")}] do not match meter [${expectedIds.join(", ")}].`
        });
        promoteOutcome("device-mismatch");
    }

    const inspectItems = matchingItems.length > 0 ? matchingItems : allItems;
    const matchedModels = inspectItems.map(i => i.model?.trim() ?? "").filter(m => m.length > 0);
    const matchedModel = matchedModels[0] ?? null;

    const expectedManufacturer = options.meter?.manufacturer?.name?.trim();
    if (expectedManufacturer !== undefined && expectedManufacturer.length > 0) {
        const dccManufacturers = [
            ...textValues(cert.administrativeData.items.manufacturer?.name),
            ...inspectItems.flatMap(i => textValues(i.manufacturer?.name))
        ];
        if (dccManufacturers.length > 0) {
            const needle = expectedManufacturer.toLowerCase();
            const matchesMfg = dccManufacturers.some(m => {
                const hay = m.toLowerCase();
                return hay === needle || hay.includes(needle) || needle.includes(hay);
            });
            if (!matchesMfg) {
                findings.push({
                    code: "DCC_MANUFACTURER_MISMATCH",
                    severity: contentErrorSeverity,
                    details: `Meter manufacturer '${expectedManufacturer}' disagrees with DCC manufacturer '${dccManufacturers.join(", ")}'.`
                });
                promoteOutcome("device-mismatch");
            }
        }
    }

    const expectedModel = options.meter?.model?.name?.trim();
    if (expectedModel !== undefined && expectedModel.length > 0 && matchedModels.length > 0) {
        if (!matchedModels.some(m => m.toLowerCase() === expectedModel.toLowerCase())) {
            findings.push({
                code: "DCC_MODEL_MISMATCH",
                severity: contentErrorSeverity,
                details: `Meter model '${expectedModel}' disagrees with DCC model '${matchedModels.join(", ")}'.`
            });
            promoteOutcome("device-mismatch");
        }
    }

    const matchedFirmwareVersions = [...new Set(
        inspectItems.flatMap(i => (i.installedSoftwares ?? [])
            .filter(sw => sw.type === "firmware" || sw.type === undefined)
            .map(sw => sw.release.trim())
            .filter(v => v.length > 0))
    )];
    const expectedFirmware = options.meter?.firmware?.version?.trim();
    if (expectedFirmware !== undefined && expectedFirmware.length > 0) {
        if (matchedFirmwareVersions.length > 0 && !matchedFirmwareVersions.some(fw => fw === expectedFirmware)) {
            findings.push({
                code: "DCC_FIRMWARE_MISMATCH",
                severity: contentErrorSeverity,
                details: `Meter firmware '${expectedFirmware}' disagrees with calibrated DCC firmware [${matchedFirmwareVersions.join(", ")}].`
            });
            promoteOutcome("firmware-mismatch");
        } else if (matchedFirmwareVersions.length === 0 && policy.requireFirmwareMatch === true) {
            findings.push({
                code: "DCC_FIRMWARE_MISMATCH",
                severity: contentErrorSeverity,
                details: `Policy requires firmware binding, but DCC lists no firmware version for '${expectedFirmware}'.`
            });
            promoteOutcome("firmware-mismatch");
        }
    } else if (policy.requireFirmwareMatch === true && matchedFirmwareVersions.length === 0) {
        findings.push({
            code: "DCC_FIRMWARE_MISMATCH",
            severity: contentErrorSeverity,
            details: "Policy requires firmware binding, but neither meter nor DCC specifies a firmware version."
        });
        promoteOutcome("firmware-mismatch");
    }

    // 2. Temporal validity window
    const endPerfParts = parseUtcDate(core.endPerformanceDate);
    const endPerfStartMs = endPerfParts !== null
        ? Date.UTC(endPerfParts.year, endPerfParts.month - 1, endPerfParts.day, 0, 0, 0, 0)
        : null;

    let validUntilMs: number | null = null;
    let validUntilDate: string | null = null;

    for (const stmt of cert.administrativeData.statements ?? []) {
        if (stmt.valid === false || stmt.conformity === "fail" || stmt.conformity === "noPass") {
            findings.push({
                code: "DCC_STATEMENT_INVALID",
                severity: contentErrorSeverity,
                details: `DCC administrative statement marks certificate as non-valid or failed conformity ('${stmt.conformity ?? "valid=false"}').`
            });
            promoteOutcome("expired");
        }
        if (stmt.period !== undefined) {
            const anchor = stmt.date ?? core.endPerformanceDate;
            const computed = addIsoDatePeriod(anchor, stmt.period);
            if (computed !== null && (validUntilMs === null || computed.endOfDayMs < validUntilMs)) {
                validUntilMs = computed.endOfDayMs;
                validUntilDate = computed.dateText;
            }
        }
    }

    if (policy.maxCalibrationAgeDays !== undefined && endPerfStartMs !== null) {
        if (!Number.isFinite(policy.maxCalibrationAgeDays) || policy.maxCalibrationAgeDays <= 0) {
            findings.push({
                code: "DCC_EXPIRED",
                severity: contentErrorSeverity,
                details: `Invalid maxCalibrationAgeDays policy value '${String(policy.maxCalibrationAgeDays)}'.`
            });
            promoteOutcome("expired");
        } else {
            const policyEndMs = endPerfStartMs + Math.floor(policy.maxCalibrationAgeDays) * 86_400_000 + 86_399_999;
            if (validUntilMs === null || policyEndMs < validUntilMs) {
                validUntilMs = policyEndMs;
                const dt = new Date(policyEndMs);
                validUntilDate = formatUtcDate(dt.getUTCFullYear(), dt.getUTCMonth() + 1, dt.getUTCDate());
            }
        }
    }

    if (options.sessionInterval !== undefined) {
        const beginMs = Date.parse(options.sessionInterval.begin);
        const endMs = Date.parse(options.sessionInterval.end);
        if (Number.isFinite(beginMs) && Number.isFinite(endMs)) {
            if (endPerfStartMs !== null && beginMs < endPerfStartMs) {
                findings.push({
                    code: "DCC_NOT_YET_VALID",
                    severity: contentErrorSeverity,
                    details: `Charging session began at '${options.sessionInterval.begin}', before DCC calibration completion '${core.endPerformanceDate}'.`
                });
                promoteOutcome("not-yet-valid");
            }
            if (validUntilMs !== null && endMs > validUntilMs) {
                findings.push({
                    code: "DCC_EXPIRED",
                    severity: contentErrorSeverity,
                    details: `Charging session ended at '${options.sessionInterval.end}', after DCC validity expiration '${validUntilDate ?? ""}'.`
                });
                promoteOutcome("expired");
            }
        }
    }

    // 3. Metrological profile: operating ranges, uncertainties, systematic bias & cable resistance
    const profile = extractMetrologicalProfile(cert);

    const rangeViolations: IDCCRangeViolation[] = [];
    const checkRange = (kind: DCCOperatingQuantityKind, samples: readonly Decimal[] | undefined): void => {
        if (samples === undefined || samples.length === 0) return;
        const interval = profile.calibratedRanges.find(r => r.quantity === kind);
        if (interval === undefined) return;
        const minVal = new Calc(interval.min);
        const maxVal = new Calc(interval.max);
        for (const sample of samples) {
            if (sample.lt(minVal) || sample.gt(maxVal)) {
                rangeViolations.push({
                    quantity: kind,
                    observed: `${cleanDecimalString(sample, 4)} ${interval.unit}`,
                    calibratedMin: `${interval.min} ${interval.unit}`,
                    calibratedMax: `${interval.max} ${interval.unit}`
                });
                break;
            }
        }
    };

    checkRange("current", options.observedTelemetry?.currentsAmpere);
    checkRange("voltage", options.observedTelemetry?.voltagesVolt);
    checkRange("power", options.observedTelemetry?.powersWatt);
    checkRange("temperature", options.observedTelemetry?.temperaturesKelvin);

    if (rangeViolations.length > 0) {
        for (const violation of rangeViolations) {
            findings.push({
                code: "DCC_OPERATING_RANGE_EXCEEDED",
                severity: contentWarnSeverity,
                details: `Observed ${violation.quantity} (${violation.observed}) lies outside DCC calibrated interval [${violation.calibratedMin}, ${violation.calibratedMax}].`
            });
        }
        promoteOutcome("out-of-range");
    }

    // 4. Anti-understatement of uncertainty
    let uncertaintyConsistent = true;
    const certifiedStdPercents = [
        profile.chargeAccumulator.maxStdPercent,
        profile.dischargeAccumulator.maxStdPercent
    ].filter((v): v is Decimal => v !== null);
    const minCertifiedStdPercent = certifiedStdPercents.reduce<Decimal | null>(
        (acc, cur) => (acc === null || cur.lt(acc) ? cur : acc),
        null
    );

    const declaredRelText = options.declaredRelativeUncertaintyText ??
        (options.meter !== undefined && "estimatedRelativeUncertainty" in options.meter
            ? options.meter.estimatedRelativeUncertainty
            : undefined);
    if (declaredRelText !== undefined && minCertifiedStdPercent !== null) {
        const declaredStdPercent = parseRelativeUncertaintyTextToStdPercent(declaredRelText);
        if (declaredStdPercent?.lt(minCertifiedStdPercent) === true) {
            uncertaintyConsistent = false;
            findings.push({
                code: "DCC_UNCERTAINTY_UNDERSTATED",
                severity: contentErrorSeverity,
                details: `Declared relative standard uncertainty (${cleanDecimalString(declaredStdPercent, 6)} %) understates DCC-certified standard uncertainty (${cleanDecimalString(minCertifiedStdPercent, 6)} %).`
            });
            promoteOutcome("uncertainty-understated");
        }
    }

    for (const seriesDecl of options.declaredSeriesUncertainties ?? []) {
        if (seriesDecl.deltaJoules.lte(0)) continue;
        if (minCertifiedStdPercent !== null) {
            const requiredStdJoules = seriesDecl.deltaJoules.times(minCertifiedStdPercent).div(HUNDRED);
            if (seriesDecl.endpointStandardUncertaintyJoules.lt(requiredStdJoules)) {
                uncertaintyConsistent = false;
                findings.push({
                    code: "DCC_UNCERTAINTY_UNDERSTATED",
                    severity: contentErrorSeverity,
                    details: `Reading standard uncertainty (${cleanDecimalString(seriesDecl.endpointStandardUncertaintyJoules, 3)} J) understates DCC-certified uncertainty (${cleanDecimalString(requiredStdJoules, 3)} J).`
                });
                promoteOutcome("uncertainty-understated");
                break;
            }
        }
    }

    // 5. V2G round-trip asymmetric bias check
    if (profile.v2gRoundTripBiasPercent !== undefined) {
        const roundTripAbs = new Calc(profile.v2gRoundTripBiasPercent.slice(0, -2)).abs();
        const combinedStd = (profile.chargeAccumulator.maxStdPercent ?? new Calc(0)).pow(2)
            .plus((profile.dischargeAccumulator.maxStdPercent ?? new Calc(0)).pow(2))
            .sqrt();
        if (roundTripAbs.gt(combinedStd.times(2))) {
            findings.push({
                code: "DCC_V2G_ASYMMETRIC_BIAS",
                severity: contentWarnSeverity,
                details: `DCC calibration reveals ${profile.v2gRoundTripBiasPercent} round-trip import/export bias (charge ${profile.chargeCalibration?.systematicBiasPercent ?? "0 %"}, discharge ${profile.dischargeCalibration?.systematicBiasPercent ?? "0 %"}).`
            });
        }
    }

    // 6. 4-wire cable & HPC connector resistance degradation check
    const connectorCheck = profile.cableResistance !== undefined
        ? evaluateConnectorDegradation(profile.cableResistance, options.observedTelemetry, options.sessionInterval)
        : undefined;
    if (connectorCheck?.status === "degraded") {
        findings.push({
            code: "DCC_CONNECTOR_RESISTANCE_EXCEEDED",
            severity: contentWarnSeverity,
            details: `Observed loop resistance (${connectorCheck.observedResistance}) exceeds DCC-calibrated resistance (${connectorCheck.calibratedResistance})${connectorCheck.peakExcessHeatPowerWatts !== undefined ? `, peak excess contact heating ${connectorCheck.peakExcessHeatPowerWatts}` : ""}.`
        });
    }

    return {
        status: outcomeBox.current,
        binding,
        schema: "valid",
        signature: sigLayer.signature,
        signer: sigLayer.signer,
        contentBasis,
        trusted: isAuthenticated && outcomeBox.current === "verified",
        sha256: digest,
        certificateId: core.uniqueIdentifier,
        schemaVersion: cert.schemaVersion,
        laboratoryName: labName,
        laboratoryCode: labCode,
        beginPerformanceDate: core.beginPerformanceDate,
        endPerformanceDate: core.endPerformanceDate,
        validUntilDate,
        signatureAlgorithms: sigLayer.algorithms,
        isHybridProtected: sigLayer.isHybridProtected,
        isQuantumResistant: sigLayer.isQuantumResistant,
        matchedItemIdentifications,
        matchedModel,
        matchedFirmwareVersions,
        calibratedRanges: profile.calibratedRanges,
        rangeViolations,
        uncertaintyConsistent,
        ...(profile.chargeCalibration !== undefined ? { chargeCalibration: profile.chargeCalibration } : {}),
        ...(profile.dischargeCalibration !== undefined ? { dischargeCalibration: profile.dischargeCalibration } : {}),
        ...(profile.v2gRoundTripBiasPercent !== undefined ? { v2gRoundTripBiasPercent: profile.v2gRoundTripBiasPercent } : {}),
        ...(profile.cableResistance !== undefined ? { cableResistance: profile.cableResistance } : {}),
        ...(connectorCheck !== undefined ? { connectorCheck } : {}),
        findings
    };
}
