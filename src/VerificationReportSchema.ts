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

import { SessionVerificationResult, VerificationResult, WarningLevel } from "./interfaces/chargyInterfaces";
import type { ISessionVerificationDimensions, ValidationRuleOperator } from "./interfaces/chargyInterfaces";
import { canonicalJSONBytes, canonicalJSONStringify } from "./interfaces/CryptoUtils";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { parseJSONWithoutDuplicateKeys } from "./interfaces/chargyLib";
import { ocmfSessionContext, readingOutcome } from "./SessionVerification";

export const verificationReportContext = "https://open.charging.cloud/contexts/ChargyVerificationReport/v1";

export interface IVerificationReportInput {
    readonly name: string;
    readonly mediaType: string | null;
    readonly bytes: number;
    readonly sha256: string;
}

export interface IVerificationReportReading {
    readonly timestamp: string | null;
    readonly status: VerificationResult | null;
    readonly errorCodes: readonly string[];
    /** Exact normalized energy in J, when the station register can be interpreted. */
    readonly energy: string | null;
    /** Available only when the reading was verified against its OCMF document. */
    readonly ocmf: {
        readonly documentSha256: string;
        readonly payloadSha256: string | null;
        readonly signatureAlgorithm: string;
        readonly ecPointSha256: string | null;
    } | null;
}

export interface IVerificationReportMeasurement {
    readonly meterId: string | null;
    readonly obis: string | null;
    readonly direction: "charge" | "discharge" | null;
    readonly energyDelta: string | null;
    readonly readings: readonly IVerificationReportReading[];
}

export interface IVerificationReportSession {
    readonly id: string;
    readonly context: string | null;
    readonly evseId: string | null;
    readonly status: SessionVerificationResult;
    readonly dimensions: ISessionVerificationDimensions;
    readonly errorCodes: readonly string[];
    readonly evFindingCodes: readonly string[];
    readonly measurements: readonly IVerificationReportMeasurement[];
}

export interface IVerificationReportPolicy {
    readonly totalEnergy: {
        readonly operator: ValidationRuleOperator;
        readonly threshold: string;
        readonly unit: string;
        readonly level: WarningLevel;
    } | null;
    readonly evPublicKeysSha256: string | null;
}

export interface IVerificationReport {
    readonly "@context": typeof verificationReportContext;
    readonly software: { readonly name: string; readonly version: string };
    /** Optional caller-supplied UTC instant. No wall clock is read by the report writer. */
    readonly createdAt: string | null;
    readonly inputs: readonly IVerificationReportInput[];
    readonly policy: IVerificationReportPolicy;
    readonly policySha256: string;
    readonly recordId: string | null;
    readonly importStatus: "record" | "unsupported" | Exclude<SessionVerificationResult, SessionVerificationResult.ValidSignature>;
    readonly invalidDataSetCount: number;
    readonly recordWarningCount: number;
    readonly recordErrorCount: number;
    readonly sessions: readonly IVerificationReportSession[];
}

// The closed v1 schema is shared by the wire-format readers and external JSON
// Schema consumers. Only the fixed nodes below are interpreted, never a caller's schema.
type Field =
    | { type: "object"; properties: Record<string, Field>; required: string[]; additionalProperties: false }
    | { type: "array"; items: Field }
    | { type: "integer"; minimum: number; maximum: number }
    | { type: "string"; pattern?: string; enum?: readonly string[] }
    | { anyOf: [Field, { type: "null" }] };

function object<T>(properties: Record<keyof T, Field>): Field {
    return { type: "object", properties, required: Object.keys(properties), additionalProperties: false };
}
function list(items: Field): Field { return { type: "array", items }; }
function nullable(field: Field): Field { return { anyOf: [field, { type: "null" }] }; }
function choice(...values: string[]): Field { return { type: "string", enum: values }; }

const text: Field = { type: "string" };
const count: Field = { type: "integer", minimum: 0, maximum: Number.MAX_SAFE_INTEGER };
const hash: Field = { type: "string", pattern: "^[0-9a-f]{64}$" };
const energy = nullable({ type: "string", pattern: "^-?(?:0|[1-9][0-9]*)(?:[.][0-9]+)? J$" });
const sessionStatus = choice(...Object.values(SessionVerificationResult));
const verdict = choice("withinTolerance", "deviation", "unknown", "not-evaluated");
const dimensions = object<ISessionVerificationDimensions>({
    verifierStatus: sessionStatus,
    format: choice("recognized", "unknown", "invalid"),
    signatureScope: choice("session", "readings", "unknown"),
    signature: choice("valid", "invalid", "partial", "not-evaluated"),
    readings: object<ISessionVerificationDimensions["readings"]>({ valid: count, invalid: count, notEvaluated: count }),
    publicKey: choice("used", "missing", "invalid", "unsupported", "conflict", "not-evaluated"),
    keyTrust: choice("not-evaluated"),
    completeness: choice("complete", "incomplete", "not-evaluated"),
    timestampOrder: choice("increasing", "non-increasing", "not-evaluated"),
    totalEnergyPlausibility: choice("plausible", "implausible", "not-evaluated"),
    ev: choice("valid", "invalid", "warning", "unsigned", "not-evaluated"),
    evReconciliation: object<ISessionVerificationDimensions["evReconciliation"]>({ charge: verdict, discharge: verdict })
});
const measurement = object<IVerificationReportMeasurement>({
    meterId: nullable(text), obis: nullable(text), direction: nullable(choice("charge", "discharge")),
    energyDelta: energy,
    readings: list(object<IVerificationReportReading>({
        timestamp: nullable(text), status: nullable(choice(...Object.values(VerificationResult))),
        errorCodes: list(text), energy,
        ocmf: nullable(object<NonNullable<IVerificationReportReading["ocmf"]>>({
            documentSha256: hash, payloadSha256: nullable(hash), signatureAlgorithm: text, ecPointSha256: nullable(hash)
        }))
    }))
});
const schema = object<IVerificationReport>({
    "@context": choice(verificationReportContext),
    software: object<IVerificationReport["software"]>({ name: choice("@open-charging-cloud/chargy-core"), version: text }),
    createdAt: nullable({ type: "string", pattern: "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{3}Z$" }),
    inputs: list(object<IVerificationReportInput>({ name: text, mediaType: nullable(text), bytes: count, sha256: hash })),
    policy: object<IVerificationReportPolicy>({
        totalEnergy: nullable(object<NonNullable<IVerificationReportPolicy["totalEnergy"]>>({
            operator: choice(">", ">=", "<", "<=", "=", "=="), threshold: text, unit: text, level: choice(...Object.values(WarningLevel))
        })),
        evPublicKeysSha256: nullable(hash)
    }),
    policySha256: hash, recordId: nullable(text),
    importStatus: choice("record", "unsupported", ...Object.values(SessionVerificationResult).filter(s => s !== SessionVerificationResult.ValidSignature)),
    invalidDataSetCount: count, recordWarningCount: count, recordErrorCount: count,
    sessions: list(object<IVerificationReportSession>({
        id: text, context: nullable(text), evseId: nullable(text), status: sessionStatus, dimensions,
        errorCodes: list(text), evFindingCodes: list(text), measurements: list(measurement)
    }))
});

function freeze<T>(value: T): T {
    if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
        for (const child of Object.values(value) as unknown[]) freeze(child);
        Object.freeze(value);
    }
    return value;
}

export const verificationReportSchema: Readonly<Record<string, unknown>> = freeze({
    $schema: "http://json-schema.org/draft-07/schema#",
    title: "Chargy verification report v1",
    ...schema
});

function conforms(field: Field, value: unknown): boolean {
    if ("anyOf" in field) return value === null || conforms(field.anyOf[0], value);
    switch (field.type) {
        case "integer": return typeof value === "number" && Number.isSafeInteger(value) && value >= field.minimum && value <= field.maximum;
        case "string": return typeof value === "string" && !/[\uD800-\uDFFF]/u.test(value) &&
            (field.enum === undefined || field.enum.includes(value)) &&
            (field.pattern === undefined || new RegExp(field.pattern).test(value));
        case "array": return Array.isArray(value) && value.every((item: unknown) => conforms(field.items, item));
        case "object": {
            if (value === null || typeof value !== "object" || Array.isArray(value) || Object.keys(value).length !== field.required.length)
                return false;
            return Object.entries(field.properties).every(([name, child]) =>
                Object.hasOwn(value, name) && conforms(child, (value as Record<string, unknown>)[name]));
        }
    }
}

/** Structural validation never authenticates the report or its measurements. */
export function parseVerificationReport(json: string): IVerificationReport {
    const value = parseJSONWithoutDuplicateKeys(json);
    if (!conforms(schema, value)) throw new Error("Invalid Chargy verification report v1");
    const report = value as IVerificationReport;
    if (report.createdAt !== null && new Date(report.createdAt).toISOString() !== report.createdAt)
        throw new Error("Invalid report timestamp");
    if (report.importStatus !== "record" && report.sessions.length !== 0)
        throw new Error("Unexpected sessions without a record");
    if (report.policySha256 !== bytesToHex(sha256(canonicalJSONBytes(report.policy))))
        throw new Error("Verification policy digest mismatch");
    for (const session of report.sessions) {
        const counts = session.dimensions.readings;
        const actual = { valid: 0, invalid: 0, notEvaluated: 0 };
        for (const series of session.measurements) {
            for (const reading of series.readings) {
                actual[readingOutcome(reading.status)]++;
                if (reading.ocmf !== null && (session.context !== ocmfSessionContext || reading.status !== VerificationResult.ValidSignature))
                    throw new Error("Unexpected OCMF evidence");
            }
        }
        if (counts.valid !== actual.valid || counts.invalid !== actual.invalid || counts.notEvaluated !== actual.notEvaluated)
            throw new Error("Inconsistent report reading counts");
    }
    return freeze(report);
}

/** RFC 8785 JSON, identical for reports that differ only in object key order. */
export function serializeVerificationReport(report: IVerificationReport): string {
    return canonicalJSONStringify(report);
}
