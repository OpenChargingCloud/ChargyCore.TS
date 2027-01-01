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

import { gzipSync } from "node:zlib";

// Minimal USTAR archive with ordinary files. The same file name
// can occur in several archives.
export function archive(...entries: { name: string; data: Buffer }[]): Buffer {
    const blocks: Buffer[] = [];
    for (const { name, data } of entries) {
        const header = Buffer.alloc(512);
        header.write(name);
        header.write(data.length.toString(8).padStart(11, "0"), 124);
        header.fill(32, 148, 156);
        header.write("0", 156);
        header.write("ustar", 257);
        const sum = header.reduce((n, byte) => n + byte, 0);
        header.write(sum.toString(8).padStart(6, "0") + "\0 ", 148);
        blocks.push(header, data, Buffer.alloc((512 - data.length % 512) % 512));
    }
    return gzipSync(Buffer.concat([...blocks, Buffer.alloc(1024)]));
}
