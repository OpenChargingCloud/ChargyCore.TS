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

import { Buffer } from "buffer";
import { fileTypeFromBuffer } from "file-type";
import type * as chargyInterfaces from "./interfaces/chargyInterfaces";
import * as chargyLib from "./interfaces/chargyLib";
import seekBzip from "seek-bzip";
import { MAX_ARCHIVE_NESTING_DEPTH, MAX_ARCHIVE_ENTRIES, MAX_DECOMPRESSED_BYTES } from "./ResourceLimits";
import { CompanionKeys, type CompanionScopes } from "./ImportScopes";
import { isDigitalCalibrationCertificateMcbor } from "./DCCDocuments";
import { getQRCodeImageMIMEType, isSupportedQRCodeImageFileType } from "./ImportMedia";

// Each import owns its budget. Charge extracted bytes across all levels.
// The entry limit applies to the expanded list at each breadth-first step.
class ArchiveBudget {
    private bytes = MAX_DECOMPRESSED_BYTES;
    private depth = 0;

    public get atDepthLimit(): boolean {
        return this.depth >= MAX_ARCHIVE_NESTING_DEPTH;
    }

    public descend(): void {
        this.depth++;
    }

    public async extract(name: string, data: ArrayBuffer | Uint8Array, mime: string,
                         entriesInLevel: number): Promise<chargyInterfaces.TarInfo[]> {
        const entries = MAX_ARCHIVE_ENTRIES - entriesInLevel;
        if (entries <= 0)
            throw new Error('Archive entry count exceeded limit (' + String(MAX_ARCHIVE_ENTRIES) + ').');
        if (this.bytes <= 0)
            throw new Error('Decompressed archive size exceeded limit (' + String(MAX_DECOMPRESSED_BYTES) + ' bytes).');

        const files = await extractArchive(name, data, mime, entries, this.bytes);
        for (const file of files) this.bytes -= file.data.byteLength;
        if (this.bytes < 0)
            throw new Error('Decompressed archive size exceeded limit (' + String(MAX_DECOMPRESSED_BYTES) + ' bytes).');
        if (files.length > entries)
            throw new Error('Archive entry count exceeded limit (' + String(MAX_ARCHIVE_ENTRIES) + ').');
        return files;
    }
}

// A compressed stream can contain an ordinary document longer than 512
// bytes. Only interpret it as TAR when its first header has a valid checksum.
function hasTarHeader(data: Uint8Array): boolean {
    if (data.length < 512) return false;
    const field = readTarString(data, 148, 8);
    if (!/^[0-7]+$/.test(field)) return false;
    const sum = data.subarray(0, 512).reduce((total, byte, offset) =>
        total + (offset >= 148 && offset < 156 ? 32 : byte), 0);
    return sum === parseInt(field, 8);
}

function documentInfo(name: string, mime: string | undefined, data: Uint8Array | ArrayBuffer): string | undefined {
    if (name.endsWith(".chargy")) return ".chargy file";
    if (mime === "text/xml" || mime === "application/xml") return "XML file";
    if (mime === "text/json" || mime === "application/json") return "JSON file";
    if (mime === "application/vnd.ptb.dcc+cbor" || mime === "application/cbor" ||
        isDigitalCalibrationCertificateMcbor(chargyLib.toUint8Array(data))) return "mCBOR file";
    return undefined;
}

function isEvidencePackage(name: string, files: readonly chargyInterfaces.TarInfo[]): boolean {
    const paths = new Set(files.map(file => file.path));
    return name.toLowerCase().endsWith(".vep") || name.toLowerCase().endsWith(".vepl") ||
        (paths.has("evidence.vep") && paths.has("timestamps/0001.cose")) ||
        (paths.has("manifest.mcbor") && paths.has("reports/verification.mcbor"));
}

// A ChargePoint pair represents one document. Keep the exact signed JSON
// (including its whitespace) alongside the detached signature.
function chargePointDocument(files: readonly chargyInterfaces.TarInfo[]): Uint8Array | undefined {
    let payload: chargyInterfaces.TarInfo | undefined;
    let signature: chargyInterfaces.TarInfo | undefined;
    for (const file of files) {
        if (file.type !== "file") continue;
        if (file.path === "secrrct") payload = file;
        if (file.path === "secrrct.sign") signature = file;
    }
    if (!payload || !signature || payload.data.byteLength === 0 || signature.data.byteLength === 0) return undefined;
    const original = chargyLib.toUint8Array(payload.data);
    const text     = new TextDecoder("utf-8", { fatal: true }).decode(original);
    if (text.length === 0) return undefined;
    const record: unknown = JSON.parse(text);
    if (!chargyLib.isMandatoryJSONObject(record))
        throw new Error("Invalid chargepoint 'secrrct' JSON file!");
    record["original"] = chargyLib.bytesToBase64(original);
    record["signature"] = chargyLib.buf2hex(signature.data);
    return new TextEncoder().encode(JSON.stringify(record));
}

function appendEntries(output: chargyInterfaces.IFileInfo[], parent: chargyInterfaces.IFileInfo,
                       files: readonly chargyInterfaces.TarInfo[], scopes: CompanionScopes): void {
    if (files.length === 1) {
        output.push({
            name: parent.name.substring(0, parent.name.lastIndexOf(".")),
            data: scopes.attach(files[0]?.data, scopes.of(parent))
        });
        return;
    }

    const document = chargePointDocument(files);
    if (document !== undefined) {
        output.push({ name: parent.name, data: scopes.attach(document, scopes.of(parent)) });
        return;
    }

    const container = new CompanionKeys();
    for (const file of files) {
        if (file.type === "file")
            output.push({
                name: file.path.substring(file.path.lastIndexOf("/") + 1),
                data: scopes.attach(file.data, container)
            });
    }
}

export async function decompressFiles(files: chargyInterfaces.IFileInfo[],
                                      scopes: CompanionScopes): Promise<chargyInterfaces.IFileInfo[]> {
    const budget = new ArchiveBudget();
    let pending = files;
    for (;;) {
        const expanded: chargyInterfaces.IFileInfo[] = [];
        let archiveFound = false;
        for (const file of pending) {
            const { name, data } = file;
            if (data == null || data.byteLength === 0) continue;
            try {
                const detected = await fileTypeFromBuffer(data);
                const mime = getQRCodeImageMIMEType(file, detected?.mime);
                if (isSupportedQRCodeImageFileType(mime)) {
                    expanded.push({ name, data, type: file.type ?? mime, info: "QR code image file" });
                    continue;
                }

                const info = documentInfo(name, mime, data);
                if (info !== undefined) {
                    expanded.push({ name, data, info });
                    continue;
                }
                if (mime !== "application/zip" && mime !== "application/x-bzip2" &&
                    mime !== "application/gzip" && mime !== "application/x-tar") {
                    expanded.push({ name, data, exception: "Unknown file type!" });
                    continue;
                }

                if (budget.atDepthLimit)
                    throw new Error("Archive nesting depth exceeded limit (" + String(MAX_ARCHIVE_NESTING_DEPTH) + ").");
                const entries = await budget.extract(name, data, mime, expanded.length);
                if (entries.length === 0) continue;

                // Only the authenticated entry point may open these packages.
                if (isEvidencePackage(name, entries))
                    throw new Error("Open VEP inputs with decodeVerificationEvidencePackage");

                appendEntries(expanded, file, entries, scopes);
                archiveFound = true;
            }
            catch (exception) {
                expanded.push({ name, data, exception });
            }
        }
        if (!archiveFound) return expanded;
        budget.descend();
        pending = expanded;
    }
}

async function extractArchive(fileName:    string,
                             data:        ArrayBuffer | Uint8Array,
                             mimeType:    string,
                             maxEntries:  number = MAX_ARCHIVE_ENTRIES,
                             maxBytes:    number = MAX_DECOMPRESSED_BYTES): Promise<Array<chargyInterfaces.TarInfo>> {

    const archiveData = chargyLib.toUint8Array(data);

    if (mimeType === "application/zip")
        return extractZipArchive(archiveData, maxEntries, maxBytes);

    if (mimeType === "application/x-tar")
        return extractTarArchive(archiveData, maxEntries, maxBytes);

    if (mimeType === "application/gzip" || mimeType === "application/x-bzip2") {
        const decompressed = mimeType === "application/gzip"
            ? await decompressStream(archiveData, "gzip", maxBytes)
            : decodeBzip2WithinLimit(archiveData, maxBytes);
        const tarFiles     = hasTarHeader(decompressed) ? extractTarArchive(decompressed, maxEntries, maxBytes) : [];

        return tarFiles.length > 0
                   ? tarFiles
                   : [{
                         data:  Buffer.from(decompressed),
                         mode:  0,
                         mtime: "",
                         path:  fileName.substring(0, fileName.lastIndexOf('.')),
                         type:  "file"
                     }];
    }

    return [];

}

function extractTarArchive(data:        Uint8Array,
                          maxEntries:  number = MAX_ARCHIVE_ENTRIES,
                          maxBytes:    number = MAX_DECOMPRESSED_BYTES): Array<chargyInterfaces.TarInfo> {

    const files      = new Array<chargyInterfaces.TarInfo>();
    let   totalBytes = 0;

    for (let offset = 0; offset + 512 <= data.byteLength;) {

        const header = data.subarray(offset, offset + 512);

        if (header.every(byte => byte === 0))
            break;

        const name = readTarString(header, 0,   100);
        const size = readTarOctal (header, 124, 12);

        if (name.length === 0 || !Number.isSafeInteger(size) || size < 0)
            break;

        const prefix    = readTarString(header, 345, 155);
        const path      = prefix.length > 0 ? prefix + "/" + name : name;
        const typeFlag  = String.fromCharCode(chargyLib.getArrayElement(header, 156, "Missing tar header type flag"));
        const dataStart = offset + 512;
        const dataEnd   = dataStart + size;

        if (dataEnd > data.byteLength)
            break;

        if (typeFlag !== "5")
        {
            if (files.length >= maxEntries)
                throw new Error(`TAR archive entry count exceeded limit (${String(maxEntries)}).`);

            totalBytes += size;
            if (totalBytes > maxBytes)
                throw new Error(`TAR archive size exceeded limit (${String(maxBytes)} bytes).`);

            files.push({
                data:  Buffer.from(data.subarray(dataStart, dataEnd)),
                mode:  readTarOctal(header, 100, 8),
                mtime: readTarOctal(header, 136, 12).toString(),
                path,
                type:  "file"
            });
        }

        offset += 512 + Math.ceil(size / 512) * 512;

    }

    return files;

}

async function extractZipArchive(data:        Uint8Array,
                                maxEntries:  number = MAX_ARCHIVE_ENTRIES,
                                maxBytes:    number = MAX_DECOMPRESSED_BYTES): Promise<Array<chargyInterfaces.TarInfo>> {

    const files      = new Array<chargyInterfaces.TarInfo>();
    const view       = new DataView(data.buffer, data.byteOffset, data.byteLength);
    let   totalBytes = 0;

    const endOfCentralDirectory = findZipEndOfCentralDirectory(data);

    if (endOfCentralDirectory < 0)
        return files;

    const entryCount             = view.getUint16(endOfCentralDirectory + 10, true);
    let centralDirectoryOffset   = view.getUint32(endOfCentralDirectory + 16, true);

    if (entryCount > maxEntries)
        throw new Error(`ZIP archive entry count (${String(entryCount)}) exceeded limit (${String(maxEntries)}).`);

    for (let index = 0; index < entryCount && centralDirectoryOffset + 46 <= data.byteLength; index++) {

        if (view.getUint32(centralDirectoryOffset, true) !== 0x02014b50)
            break;

        const compression        = view.getUint16(centralDirectoryOffset + 10, true);
        const compressedSize     = view.getUint32(centralDirectoryOffset + 20, true);
        const uncompressedSize   = view.getUint32(centralDirectoryOffset + 24, true);
        const fileNameLength     = view.getUint16(centralDirectoryOffset + 28, true);
        const extraLength        = view.getUint16(centralDirectoryOffset + 30, true);
        const commentLength      = view.getUint16(centralDirectoryOffset + 32, true);
        const localHeaderOffset  = view.getUint32(centralDirectoryOffset + 42, true);
        const pathStart          = centralDirectoryOffset + 46;
        const pathEnd            = pathStart + fileNameLength;

        if (pathEnd > data.byteLength ||
            localHeaderOffset + 30 > data.byteLength ||
            view.getUint32(localHeaderOffset, true) !== 0x04034b50)
            break;

        const localNameLength    = view.getUint16(localHeaderOffset + 26, true);
        const localExtraLength   = view.getUint16(localHeaderOffset + 28, true);
        const dataStart          = localHeaderOffset + 30 + localNameLength + localExtraLength;
        const dataEnd          = dataStart + compressedSize;

        if (dataEnd > data.byteLength)
            break;

        const path           = new TextDecoder("utf-8").decode(data.subarray(pathStart, pathEnd));
        const compressedData = data.subarray(dataStart, dataEnd);

        if (!path.endsWith("/")) {

            const remainingBytes = maxBytes - totalBytes;
            if (remainingBytes < 0 ||
                uncompressedSize > remainingBytes ||
                (compression === 0 && compressedSize > remainingBytes))
                throw new Error(`ZIP archive decompressed size exceeded limit (${String(maxBytes)} bytes).`);

            let fileData: Uint8Array;

            if (compression === 0)
                fileData = compressedData;

            else if (compression === 8)
                fileData = await decompressStream(compressedData, "deflate-raw", remainingBytes);

            else
                fileData = new Uint8Array(0);

            totalBytes += fileData.byteLength;
            if (totalBytes > maxBytes)
                throw new Error(`ZIP archive decompressed size exceeded limit (${String(maxBytes)} bytes).`);

            if (compression === 0 || compression === 8)
                files.push({
                    data:  Buffer.from(fileData),
                    mode:  0,
                    mtime: "",
                    path,
                    type:  "file"
                });

            if (uncompressedSize > 0 && fileData.byteLength !== uncompressedSize)
                console.debug("Unexpected ZIP entry size for '" + path + "'!");

        }

        centralDirectoryOffset = pathEnd + extraLength + commentLength;

    }

    return files;

}

function decodeBzip2WithinLimit(data:     Uint8Array,
                               maxBytes: number = MAX_DECOMPRESSED_BYTES): Uint8Array {

    const chunkSize   = 65536;
    const chunks: Uint8Array[] = [];
    let   current     = new Uint8Array(Math.min(chunkSize, Math.max(1, maxBytes)));
    let   chunkOffset = 0;
    let   totalLength = 0;

    seekBzip.decode(Buffer.from(data), {
        writeByte(byte: number): void {
            if (totalLength >= maxBytes)
                throw new Error(`Decompressed bzip2 archive exceeded limit (${String(maxBytes)} bytes).`);

            if (chunkOffset >= current.length)
            {
                chunks.push(current);
                const nextSize = Math.min(chunkSize, maxBytes - totalLength);
                current     = new Uint8Array(Math.max(1, nextSize));
                chunkOffset = 0;
            }

            current[chunkOffset++] = byte & 0xff;
            totalLength++;
        }
    });

    const result = new Uint8Array(totalLength);
    let   offset = 0;
    for (const chunk of chunks)
    {
        result.set(chunk, offset);
        offset += chunk.length;
    }
    if (chunkOffset > 0)
        result.set(current.subarray(0, chunkOffset), offset);

    return result;

}

async function decompressStream(data:     Uint8Array,
                               format:   CompressionFormat,
                               maxBytes: number = MAX_DECOMPRESSED_BYTES): Promise<Uint8Array> {

    const buffer = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
    const stream = new Blob([ buffer ]).stream().pipeThrough(new DecompressionStream(format));
    const reader = stream.getReader();
    const chunks: Uint8Array[] = [];
    let   totalLength          = 0;

    try
    {
        for (;;)
        {
            const { done, value } = await reader.read();
            if (done)
                break;

            totalLength += value.byteLength;
            if (totalLength > maxBytes)
            {
                await reader.cancel();
                throw new Error(`Decompressed stream exceeded limit (${String(maxBytes)} bytes).`);
            }

            chunks.push(value);
        }
    }
    finally
    {
        reader.releaseLock();
    }

    const result = new Uint8Array(totalLength);
    let   offset = 0;

    for (const chunk of chunks)
    {
        result.set(chunk, offset);
        offset += chunk.byteLength;
    }

    return result;

}

function findZipEndOfCentralDirectory(data: Uint8Array): number {

    const view      = new DataView(data.buffer, data.byteOffset, data.byteLength);
    const maxOffset = Math.max(0, data.byteLength - 65557);

    for (let offset = data.byteLength - 22; offset >= maxOffset; offset--)
        if (view.getUint32(offset, true) === 0x06054b50)
            return offset;

    return -1;

}

function readTarString(data: Uint8Array, offset: number, length: number): string {

    let end = offset;

    while (end < offset + length && data[end] !== 0)
        end++;

    return new TextDecoder("utf-8").decode(data.subarray(offset, end)).trim();

}

function readTarOctal(data: Uint8Array, offset: number, length: number): number {

    const value = readTarString(data, offset, length).replace(/\0/g, "").trim();
    return value.length > 0 ? parseInt(value, 8) : 0;

}
