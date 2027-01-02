/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

import * as chargyInterfaces from "./interfaces/chargyInterfaces";
import * as chargeTransparencyRecord from "./interfaces/IChargeTransparencyRecord";
import * as publicKeyInfo from "./interfaces/IPublicKeyInfo";
import * as chargyLib from "./interfaces/chargyLib";
import { bindSource } from "./CTRSource";
import { RecordIndex } from "./RecordIndex";
import type { Chargy } from "./chargy";
import type { CompanionScopes } from "./ImportScopes";
import { MAX_KEY_ATTEMPTS } from "./ResourceLimits";

export interface VerifiedRecord {
    readonly original: chargeTransparencyRecord.IChargeTransparencyRecord;
    readonly record:   chargeTransparencyRecord.IChargeTransparencyRecord;
    readonly index:    RecordIndex;
}

export interface DetachedKeys {
    readonly detachedKeys: publicKeyInfo.IPublicKey[];
    /** Whether all of them are tried, or only those for the EVSE of a session. */
    readonly tryAll:       boolean;
}

export async function mergeImports(
    chargy: Chargy,
    processedFiles: readonly chargeTransparencyRecord.IExtendedFileInfo[],
    scopes: CompanionScopes,
    verify: (record: chargeTransparencyRecord.IChargeTransparencyRecord, keys: DetachedKeys) =>
        Promise<VerifiedRecord | chargyInterfaces.ISessionCryptoResult>
): Promise<VerifiedRecord | undefined> {
    const combinedIndex = new RecordIndex();
    const originals: chargeTransparencyRecord.IChargeTransparencyRecord[] = [];
    const mergedCTR:chargeTransparencyRecord.IChargeTransparencyRecord = {
        "@id":      "",
        "@context": "",
        certainty:   0
    };

    const sessions = processedFiles.reduce((count, { result }) =>
        count + (chargeTransparencyRecord.IsAChargeTransparencyRecord(result) ? result.chargingSessions?.length ?? 0 : 0), 0);

    for (const processedFile of processedFiles)
    {

        const processedFileResult = processedFile.result;

        if (chargeTransparencyRecord.IsAChargeTransparencyRecord(processedFileResult))
        {

            // Finish each verification against its own index, issuers, proofs
            // and key ID pipeline before combining any presentation data.
            const detachedKeys = scopes.of(processedFile).chargePoint;
            const checked = await verify(processedFileResult, {
                detachedKeys,
                tryAll: detachedKeys.length * sessions <= MAX_KEY_ATTEMPTS
            });
            if ("status" in checked) {
                mergedCTR.invalidDataSets ??= [];
                mergedCTR.invalidDataSets.push({ ...processedFile, result: checked });
                continue;
            }
            originals.push(processedFileResult);
            combinedIndex.include(checked.index);
            mergeRecordInto(mergedCTR, checked.record, originals.length === 1);

        }

        else if (publicKeyInfo.IsAPublicKey(processedFileResult))
        {

            mergedCTR.publicKeys ??= new Array<publicKeyInfo.IPublicKey>();

            mergedCTR.publicKeys.push(processedFileResult);

        }

        else if (publicKeyInfo.IsAPublicKeyLookup(processedFileResult))
        {

            mergedCTR.publicKeys ??= new Array<publicKeyInfo.IPublicKey>();

            for (const publicKey of processedFileResult.publicKeys)
                mergedCTR.publicKeys.push(publicKey);

        }

        else
        {

            mergedCTR.invalidDataSets ??= new Array<chargeTransparencyRecord.IExtendedFileInfo>();

            mergedCTR.invalidDataSets.push(processedFile);

        }

    }

    if (chargeTransparencyRecord.IsAChargeTransparencyRecord(mergedCTR)) {
        for (const id of combinedIndex.conflictingMeterIds) {
            mergedCTR.errors ??= [];
            mergedCTR.errors.push(chargyInterfaces.CreateError(
                chargy.GetMultilanguageText(`Conflicting public keys for energy meter '${id}' in the combined lookup.`),
                chargyInterfaces.ErrorLevel.high, "AMBIGUOUS_METER_KEY"));
        }
        return { original: chargy.MergeChargeTransparencyRecords(originals), record: mergedCTR, index: combinedIndex };
    }
    return undefined;
}

export function MergeChargeTransparencyRecords(CTRs: Array<chargeTransparencyRecord.IChargeTransparencyRecord>): chargeTransparencyRecord.IChargeTransparencyRecord
{

    const mergedCTR:chargeTransparencyRecord.IChargeTransparencyRecord = {
        "@id":       "",
        "@context":  "",
        certainty:    0
    };

    for (const [index, ctr] of CTRs.entries())
        mergeRecordInto(mergedCTR, ctr, index === 0);

    return mergedCTR;
}

function mergeRecordInto(merged: chargeTransparencyRecord.IChargeTransparencyRecord,
                        source: chargeTransparencyRecord.IChargeTransparencyRecord,
                        first: boolean): void
{
    // A shared pipeline is meaningful only if every contributing CTR declares it.
    if (first && Array.isArray(source.keyIdGeneration))
        merged.keyIdGeneration = [...source.keyIdGeneration];
    else if (JSON.stringify(merged.keyIdGeneration) !== JSON.stringify(source.keyIdGeneration))
        delete merged.keyIdGeneration;
    // The same holds for what an OCMF document states beside its sessions, such
    // as its tariff text. It must not appear to belong to the other sessions.
    const ocmf = chargyLib.asJSONObject(source["ocmf"]);
    const kept = first ? ocmf : chargyLib.asJSONObject(merged["ocmf"]);
    const common = Object.entries(kept ?? {}).filter(([key, value]) => JSON.stringify(ocmf?.[key]) === JSON.stringify(value));
    if (common.length > 0)
        merged["ocmf"] = Object.fromEntries(common);
    else
        delete merged["ocmf"];
    for (const session of source.chargingSessions ?? [])
        bindSource(merged, session, source);
    if (merged["@id"] === "")
        merged["@id"] = source["@id"];
    if (merged["@context"] === "" || merged["@context"] === undefined)
        merged["@context"] = Array.isArray(source["@context"]) ? [...source["@context"]] : source["@context"];
    if (source.description !== undefined)
        merged.description = { ...source.description, ...merged.description };

    for (const key of ["begin", "end"] as const) {
        const incoming = source[key];
        if (incoming === undefined || incoming === "") continue;
        const current = merged[key];
        if (current === undefined || current === "") {
            merged[key] = incoming;
            continue;
        }

        const next = timestampForMerge(incoming);
        const previous = timestampForMerge(current);
        if (Number.isFinite(next) &&
            (!Number.isFinite(previous) || (key === "begin" ? next < previous : next > previous)))
            merged[key] = incoming;
    }

    // Preserve all contributions, including conflicting contracts or key claims.
    for (const key of ["contracts", "chargingStationOperators", "chargingPools", "chargingStations",
                       "electricVehicles", "chargingTariffs", "publicKeys", "chargingSessions", "eMobilityProviders",
                       "gridOperators", "mediationServices", "warnings", "errors", "invalidDataSets"] as const) {
        const items = source[key];
        if (items === undefined) continue;
        const destination: unknown[] = merged[key] ??= [];
        for (const item of items)
            destination.push(item);
    }
}

function timestampForMerge(timestamp: string): number {
    const iso = timestamp.trim().replace(",", ".");
    // Bare local timestamps use UTC on every host.
    return Date.parse(/^\d{4}-\d\d-\d\dT[\d:.]+$/i.test(iso) ? iso + "Z" : iso);
}
