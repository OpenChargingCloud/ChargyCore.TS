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

import { Buffer } from "buffer";
import { Decimal } from "decimal.js";
import type { Chargy } from "./chargy";
import { edlXMLSessionContext, type IEMHMeasurementValue } from "./EMHCrypt01";
import { SessionVerificationResult, type ISessionCryptoResult } from "./interfaces/chargyInterfaces";
import type { IChargeTransparencyRecord } from "./interfaces/IChargeTransparencyRecord";
import { parseOBIS, OBIS2MeasurementName } from "./interfaces/chargyLib";

function elements(parent: Element): Element[] {
    const children = Array.from(parent.children);
    if (children.some(child => (child.namespaceURI ?? "") !== "" || (child.prefix ?? "") !== "") ||
        Array.from(parent.childNodes).some(node => (node.nodeType === 3 || node.nodeType === 4) && (node.textContent ?? "").trim() !== ""))
        throw new Error("Ambiguous XML structure");
    return children;
}

function field(children: Element[], name: string): Element {
    const child = children.find(entry => entry.tagName === name);
    if (child?.children.length !== 0) throw new Error("Expected a single text field");
    return child;
}

// The public key, signature and preimage are binary. Never round-trip them
// through UTF-8 or let a permissive decoder ignore trailing characters.
function binary(children: Element[], name: string, length: number): Buffer {
    const node = field(children, name);
    const encoding = node.getAttribute("encoding")?.trim().toLowerCase();
    const text = node.textContent.replace(/[ \t\r\n]/gu, "");
    if (encoding !== "hex" && encoding !== "base64") throw new Error("Unsupported EDL encoding");
    const bytes = Buffer.from(text, encoding);
    if (bytes.length !== length || bytes.toString(encoding) !== (encoding === "hex" ? text.toLowerCase() : text))
        throw new Error("Non-canonical EDL field");
    return bytes;
}

// EDL supplies a wall-clock count without a zone. Use an explicit zero
// offset for the lossless projection. This is not trusted UTC evidence.
function timestamp(data: Buffer, offset: number): string {
    return new Date(data.readUInt32LE(offset) * 1000).toISOString().replace("Z", "+00:00");
}

interface EDLReading {
    key: string;
    meter: string;
    obis: string;
    scale: number;
    authorization: string;
    start: string;
    value: IEMHMeasurementValue;
}

function reading(element: Element): EDLReading {
    const fields = elements(element);
    if (element.tagName !== "signedMeterValue" || fields.length !== 5 ||
        field(fields, "signatureMethod").textContent.trim() !== "ECDSA192SHA256" ||
        field(fields, "encodingMethod").textContent.trim() !== "EDL")
        throw new Error("Unsupported EDL profile");

    const key = binary(fields, "publicKey", 48).toString("hex");
    const signature = binary(fields, "meterValueSignature", 50);
    const bytes = binary(fields, "encodedMeterValue", 320);
    const hex = (begin: number, end: number): string => bytes.subarray(begin, end).toString("hex");
    if (bytes[29] !== 30 || bytes.subarray(173).some(byte => byte !== 0) ||
        signature.subarray(48).toString("hex") !== hex(39, 41))
        throw new Error("Unsupported EDL unit, padding or logbook index");

    const value: IEMHMeasurementValue = {
        timestamp: timestamp(bytes, 10), value: new Decimal(bytes.readBigUInt64LE(31).toString()),
        infoStatus: hex(14, 15), secondsIndex: bytes.readUInt32LE(15),
        paginationId: bytes.readUInt32LE(19).toString(16).padStart(8, "0"), logBookIndex: hex(39, 41),
        signatures: [{ r: signature.subarray(0, 24).toString("hex"), s: signature.subarray(24, 48).toString("hex") }]
    };
    return { key, meter: hex(0, 10), obis: parseOBIS(hex(23, 29)), scale: bytes.readInt8(30),
        authorization: hex(41, 169), start: timestamp(bytes, 169), value };
}

export class XMLContainer {
    constructor(private readonly chargy: Chargy) {}

    /** Decode only the documented EDL envelope. EMHCrypt01 verifies every
     * reconstructed 320-byte message in the normal session verification step. */
    public tryToParseXMLContainer(document: Document): IChargeTransparencyRecord | ISessionCryptoResult {
        try {
            const root = document.documentElement;
            if (document.doctype || (root.namespaceURI ?? "") !== "" || root.tagName !== "signedMeterValues")
                throw new Error("Expected a namespace-free EDL container");
            const readings = elements(root).map(reading);
            const first = readings[0], last = readings.at(-1);
            if (!first || !last || readings.length < 2 ||
                readings.some(item => item.key !== first.key || item.meter !== first.meter ||
                    item.obis !== first.obis || item.scale !== first.scale ||
                    item.authorization !== first.authorization || item.start !== first.start))
                throw new Error("Incomplete or mixed EDL session");

            const id = first.meter + "/" + first.value.paginationId + "/" + last.value.paginationId;
            return {
                "@id": id, "@context": "https://open.charging.cloud/contexts/CTR+json", certainty: 1,
                chargingStations: [{ "@id": "", energyMeters: [{
                    "@id": first.meter, publicKeys: [{ algorithm: "secp192r1", format: "SEC1",
                        encoding: "hex", value: "04" + first.key }]
                }] }],
                chargingSessions: [{
                    "@id": id, "@context": edlXMLSessionContext, begin: first.value.timestamp, end: last.value.timestamp,
                    authorizationStart: { "@id": first.authorization, timestamp: first.start },
                    measurements: [{
                        energyMeterId: first.meter, obis: first.obis, name: OBIS2MeasurementName(first.obis),
                        unit: "Wh", unitEncoded: 30, scale: first.scale, values: readings.map(item => item.value)
                    }]
                }]
            };
        } catch {
            return { status: SessionVerificationResult.InvalidSessionFormat, certainty: 0,
                message: this.chargy.GetMultilanguageText("UnknownOrInvalidChargingSessionFormat") };
        }
    }
}
