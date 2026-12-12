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

import { bytesEqual } from "@vanaheimr/cose";
import { MAX_ARCHIVE_ENTRIES, MAX_DECOMPRESSED_BYTES } from "./ResourceLimits";

// VEP v1 uses a canonical STORE-only ZIP subset. No filesystem extraction,
// decompression, extra fields, comments, timestamps from the host or ZIP64.
const crcTable = Uint32Array.from({ length: 256 }, (_, value) => {
    let n = value;
    for (let bit = 0; bit < 8; bit++) n = (n >>> 1) ^ ((n & 1) === 0 ? 0 : 0xedb88320);
    return n;
});

function crc32(bytes: Uint8Array): number {
    let crc = 0xffffffff;
    for (const byte of bytes) crc = (crc >>> 8) ^ (crcTable[(crc ^ byte) & 255] ?? 0);
    return (crc ^ 0xffffffff) >>> 0;
}

const utf8 = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const maxPath = 80;
const trailerSize = 22;

function checkBounds(entries: number, size: number): void {
    if (entries < 1 || entries > MAX_ARCHIVE_ENTRIES || size < trailerSize || size > MAX_DECOMPRESSED_BYTES)
        throw new Error("VEP archive outside size or entry limits");
}

export function encodeEvidenceArchive(entries: ReadonlyMap<string, Uint8Array>): Uint8Array {
    const paths = [...entries.keys()].sort();
    let size = trailerSize;
    for (const [path, data] of entries) {
        if (path.length > maxPath || !/^[a-z0-9]+(?:\/[a-z0-9]+)*(?:\.[a-z0-9]+)+$/.test(path))
            throw new Error("Invalid VEP entry path");
        size += 30 + 46 + 2 * path.length + data.length;
    }
    checkBounds(entries.size, size);
    const out = new Uint8Array(size);
    const view = new DataView(out.buffer);
    let pos = 0;
    const u16 = (n: number): void => { view.setUint16(pos, n, true); pos += 2; };
    const u32 = (n: number): void => { view.setUint32(pos, n, true); pos += 4; };
    const put = (b: Uint8Array): void => { out.set(b, pos); pos += b.length; };
    const index = [];
    for (const path of paths) {
        const data = entries.get(path);
        if (!data) throw new Error("Missing VEP entry");
        const offset = pos;
        u32(0x04034b50);
        u16(10); u16(0); u16(0); // version 1.0, flags, STORE
        u16(0); u16(33); // 1980-01-01 00:00
        u32(crc32(data)); u32(data.length); u32(data.length);
        u16(path.length); u16(0);
        const name = utf8.encode(path);
        put(name);
        put(data);
        index.push({ offset, name });
    }
    const start = pos;
    for (const { offset, name } of index) {
        u32(0x02014b50); u16(10);
        put(out.subarray(offset + 4, offset + 30));
        u16(0); u16(0); u16(0); u32(0);
        u32(offset);
        put(name);
    }
    const length = pos - start;
    u32(0x06054b50); u16(0); u16(0);
    u16(index.length); u16(index.length);
    u32(length); u32(start); u16(0);
    return out;
}

export function decodeEvidenceArchive(input: Uint8Array): Map<string, Uint8Array> {
    checkBounds(1, input.length);
    const bytes = Uint8Array.from(input);
    const view = new DataView(bytes.buffer);
    const end = bytes.length - trailerSize;
    const count = view.getUint16(end + 10, true);
    checkBounds(count, bytes.length);
    const entries = new Map<string, Uint8Array>();
    let pos = 0;
    for (let i = 0; i < count; i++) {
        if (pos + 30 > end || view.getUint32(pos, true) !== 0x04034b50 || view.getUint16(pos + 8, true) !== 0)
            throw new Error("Expected a VEP STORE entry");
        const nameSize = view.getUint16(pos + 26, true);
        const start = pos + 30 + nameSize;
        const stop = start + view.getUint32(pos + 18, true);
        if (nameSize > maxPath || stop > end) throw new Error("Invalid VEP entry length");
        const path = decoder.decode(bytes.subarray(pos + 30, start));
        if (entries.has(path)) throw new Error("Duplicate VEP entry");
        entries.set(path, bytes.subarray(start, stop));
        pos = stop;
    }
    // One interpretation only. This also checks every CRC, directory entry,
    // offset, second copy of each filename, flags, ordering and the entire EOCD.
    if (!bytesEqual(bytes, encodeEvidenceArchive(entries))) throw new Error("Non-canonical or damaged VEP archive");
    return entries;
}
