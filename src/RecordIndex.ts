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

import type * as chargyInterfaces from "./interfaces/chargyInterfaces";
import type * as chargeTransparencyRecord from "./interfaces/IChargeTransparencyRecord";
import * as chargyLib from "./interfaces/chargyLib";

function meterPublicKeyFingerprint(meter: chargyInterfaces.IEnergyMeter): string {
    return (meter.publicKeys ?? [])
        .map(pk => `${typeof pk.algorithm === "string" ? pk.algorithm : pk.algorithm.name}|${pk.value.replace(/\s+/g, "").toLowerCase()}`)
        .sort((a, b) => a < b ? -1 : a > b ? 1 : 0)
        .join(";");
}

// A private index is built for each record before any verification.
export class RecordIndex {
    readonly chargingPools:       chargyInterfaces.IChargingPool[] = [];
    readonly chargingStations:    chargyInterfaces.IChargingStation[] = [];
    readonly EVSEs:               chargyInterfaces.IEVSE[] = [];
    readonly meters:              chargyInterfaces.IEnergyMeter[] = [];
    readonly conflictingMeterIds: Set<string> = new Set();

    public include(index: RecordIndex): void {
        for (const meter of index.meters) this.addMeter(meter);
        for (const pool of index.chargingPools) this.chargingPools.push(pool);
        for (const station of index.chargingStations) this.chargingStations.push(station);
        for (const evse of index.EVSEs) this.EVSEs.push(evse);
    }

    public addMeter(meter: chargyInterfaces.IEnergyMeter): void {
        const id           = meter["@id"];
        const incomingKeys = meterPublicKeyFingerprint(meter);

        if (incomingKeys.length > 0)
        {
            for (const existing of this.meters)
            {
                if (existing["@id"] !== id)
                    continue;
                const existingKeys = meterPublicKeyFingerprint(existing);
                if (existingKeys.length > 0 && existingKeys !== incomingKeys)
                {
                    this.conflictingMeterIds.add(id);
                    break;
                }
            }
        }

        this.meters.push(meter);
    }

    readonly getMeter: chargyInterfaces.GetMeterFunc = id => {
        if (this.conflictingMeterIds.has(id))
            return null;

        return this.meters.find(meter => meter["@id"] === id && (meter.publicKeys?.length ?? 0) > 0)
            ?? this.meters.find(meter => meter["@id"] === id)
            ?? null;
    };
}

export function indexRecord(record: chargeTransparencyRecord.IChargeTransparencyRecord): RecordIndex {
    const index = new RecordIndex();

    function addMeter(meter: chargyInterfaces.IEnergyMeter, station?: chargyInterfaces.IChargingStation): void {
        if (station) {
            chargyLib.setInternalReference(meter, "chargingStation", station);
            meter.chargingStationId = station["@id"];
        }
        index.addMeter(meter);
    }

    function addEVSE(evse: chargyInterfaces.IEVSE, station?: chargyInterfaces.IChargingStation): void {
        if (station) {
            chargyLib.setInternalReference(evse, "chargingStation", station);
            evse.chargingStationId = station["@id"];
        }
        index.EVSEs.push(evse);
        for (const meter of evse.energyMeters ?? []) {
            chargyLib.setInternalReference(meter, "EVSE", evse);
            meter.EVSEId = evse["@id"];
            addMeter(meter, station);
        }
    }

    function addStation(station: chargyInterfaces.IChargingStation): void {
        index.chargingStations.push(station);
        for (const evse of station.EVSEs ?? [])
            addEVSE(evse, station);
    }

    function addPool(pool: chargyInterfaces.IChargingPool): void {
        index.chargingPools.push(pool);
        for (const station of pool.chargingStations ?? [])
            addStation(station);
    }

    // Preserve traversal order for the legacy first-match lookups. Only
    // top-level stations contribute direct meters in the existing CTR model.
    for (const operator of record.chargingStationOperators ?? []) {
        for (const pool of operator.chargingPools ?? []) addPool(pool);
        for (const station of operator.chargingStations ?? []) addStation(station);
        for (const evse of operator.EVSEs ?? []) addEVSE(evse);
    }
    for (const pool of record.chargingPools ?? []) addPool(pool);
    for (const station of record.chargingStations ?? []) {
        addStation(station);
        for (const meter of station.energyMeters ?? []) addMeter(meter, station);
    }
    return index;
}
