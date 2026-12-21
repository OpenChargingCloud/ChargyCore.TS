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


import type { IChargeTransparencyRecord, IChargingSession } from "./interfaces/IChargeTransparencyRecord";
import type { IFileInfo } from "./interfaces/chargyInterfaces";
import type { JSONObject } from "./interfaces/chargyLib";

// Provenance is verifier-owned. Neither a session ID nor an imported JSON
// property can select a different document's keys or issuer declarations.
const scopes = new WeakMap<object, WeakMap<object, JSONObject>>();
const files = new WeakMap<IChargingSession, IFileInfo>();

const costFields = ["chargingTariffs", "chargingPeriods", "totalCosts"] as const;
type CostField = typeof costFields[number];
const alfenCosts = new WeakMap<IChargingSession, Map<CostField, object>>();

export interface ISessionCostEvidence {
    readonly field: CostField;
    readonly source: "alfen-container" | "session";
    readonly meterSignature: "not-covered" | "not-evaluated";
    readonly verification: "not-evaluated";
}

/** The Alfen AP signature covers the adapter dataset. Billing data comes from its wrapper. */
export function rememberAlfenCosts(session: IChargingSession, original: IChargingSession = session): void {
    const fields = new Map<CostField, object>();
    for (const field of costFields) {
        const value = session[field];
        if (value !== undefined && (original === session ||
            (original[field] !== undefined && alfenCosts.get(original)?.get(field) === original[field])))
            fields.set(field, value);
    }
    if (fields.size > 0) alfenCosts.set(session, fields);
}

/** Reports provenance only. No tariff, period or monetary amount is independently verified. */
export function getSessionCostEvidence(session: IChargingSession): readonly ISessionCostEvidence[] {
    const evidence: ISessionCostEvidence[] = [];
    for (const field of costFields) {
        const value: unknown = session[field];
        if (value === undefined || value === null) continue;
        const fromContainer = alfenCosts.get(session)?.get(field) === value;
        evidence.push({
            field,
            source: fromContainer ? "alfen-container" : "session",
            meterSignature: fromContainer ? "not-covered" : "not-evaluated",
            verification: "not-evaluated"
        });
    }
    return evidence;
}

export function rememberSourceFile(record: IChargeTransparencyRecord, file: IFileInfo): void {
    if (!file.data) return;
    const source = { name: file.name, type: file.type, data: file.data instanceof ArrayBuffer
        ? new Uint8Array(file.data.slice(0)) : Uint8Array.from(file.data) };
    for (const session of record.chargingSessions ?? []) files.set(session, source);
}

/** Original expanded file, before parsing or removing cached results. Returns an owned copy. */
export function getSessionSourceFile(session: IChargingSession): IFileInfo | undefined {
    const file = files.get(session);
    return file && structuredClone(file);
}

/** CloneCTR copies the data model. Preserve verifier-owned provenance separately. */
export function copySources(copy: IChargeTransparencyRecord, original: IChargeTransparencyRecord): void {
    for (const [index, session] of (copy.chargingSessions ?? []).entries()) {
        const from = original.chargingSessions?.[index];
        if (!from) continue;
        const file = files.get(from);
        if (file) files.set(session, file);
        if (alfenCosts.has(from)) rememberAlfenCosts(session, from);
        if (scopes.has(original)) bindSource(copy, session, original, from);
    }
}

/** Resolve by object identity, failing closed for receipts detached from an aggregate. */
export function sourceDocument(document: JSONObject, receipt: object): JSONObject {
    const map = scopes.get(document);
    return map ? map.get(receipt) ?? {} : document;
}

/** Record the source of each receipt, including separately copied countersignatures. */
export function bindSource<T extends object>(aggregate: JSONObject, child: T, source: JSONObject, from: object = child): T {
    const map = scopes.get(aggregate) ?? new WeakMap<object, JSONObject>();
    scopes.set(aggregate, map);
    const pending: [object, object][] = [[child, from]];
    const seen = new WeakSet();
    for (const [item, original] of pending) {
        if (seen.has(item)) continue;
        seen.add(item);
        const owner = sourceDocument(source, original);
        const previous = map.get(item);
        map.set(item, previous && previous !== owner ? {} : owner);
        for (const [key, value] of Object.entries(item) as [string, unknown][]) {
            if (value === null || typeof value !== "object" || ArrayBuffer.isView(value)) continue;
            const previousValue = (original as JSONObject)[key];
            if (previousValue !== null && typeof previousValue === "object")
                pending.push([value, previousValue]);
        }
    }
    return child;
}
