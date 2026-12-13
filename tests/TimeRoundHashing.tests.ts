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

import "./testHelper";
import { readFileSync } from "node:fs";
import { expect, test, vi } from "vitest";
import { CoseAlgorithms, CoseCurves, CoseKey } from "@vanaheimr/cose";
import type * as Sha2 from "@noble/hashes/sha2.js";
import {
    appendEvidenceTimestamp, appendTimeRound, createEvidenceTimeRequest, createTimeRoundRequest,
    createVerificationEvidencePackage, signEvidenceTimeRequest, signTimeRound
} from "@open-charging-cloud/chargy-core";

// Every renewal binds all earlier rounds. Hashing them all again for each
// round made reading an archive quadratic in its size, before any signature
// check. Each entry must be hashed at most once per algorithm and read.

const calls = vi.hoisted(() => ({ count: 0 }));
vi.mock("@noble/hashes/sha2.js", async original => {
    const sha2 = await original<typeof Sha2>();
    const counted = <T extends (data: Uint8Array) => Uint8Array>(hash: T): T =>
        Object.assign((data: Uint8Array) => { calls.count++; return hash(data); }, hash);
    return { ...sha2, sha384: counted(sha2.sha384), sha512: counted(sha2.sha512) };
});

const authority = CoseKey.fromPrivateScalar(CoseCurves.P384, new Uint8Array(48).fill(4), { algorithm: CoseAlgorithms.ES384 });
const vep = await createVerificationEvidencePackage([{ name: "meter.alfen",
    data: Uint8Array.from(readFileSync(new URL("./fixtures/ALFEN/signed-negative-scale.alfen", import.meta.url))) }],
    { signing: { manifestKey: authority } });
const t = Date.UTC(2027, 0);
const entries = 48;

function counted(run: () => unknown): number {
    calls.count = 0;
    run();
    return calls.count;
}

test("a time round request hashes each earlier round once", () => {
    let archive = vep;
    for (let i = 0; i < entries; i++) {
        // Alternate algorithms: each one keeps its own digests.
        const req = createTimeRoundRequest(archive, [], i % 2 === 0 ? "SHA-384" : "SHA-512");
        archive = appendTimeRound(archive, req, [signTimeRound(req, t + i, 1, authority)]);
    }
    const hashes = counted(() => createTimeRoundRequest(archive, [], "SHA-512"));
    expect(hashes).toBeGreaterThanOrEqual(entries);
    // Quadratic hashing needed more than entries * (entries - 1) / 2 = 1128 calls.
    expect(hashes).toBeLessThanOrEqual(4 * entries + 16);
});

test("an evidence timestamp request hashes each earlier timestamp once", () => {
    let archive = vep;
    for (let i = 0; i < entries; i++)
        archive = appendEvidenceTimestamp(archive, signEvidenceTimeRequest(
            createEvidenceTimeRequest(archive, i % 2 === 0 ? "SHA-384" : "SHA-512"), t + i, authority));
    const hashes = counted(() => createEvidenceTimeRequest(archive, "SHA-512"));
    expect(hashes).toBeGreaterThanOrEqual(entries);
    expect(hashes).toBeLessThanOrEqual(4 * entries + 16);
});
