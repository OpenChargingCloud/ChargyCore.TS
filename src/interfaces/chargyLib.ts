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

import type * as chargyInterfaces from "./chargyInterfaces"
import { Decimal }                from 'decimal.js';


export type JSONLDObject = {
    "@context":    string | unknown[];
    [key: string]: unknown;
};

export function isJSONLDObject(value: unknown): value is JSONLDObject {

    if (typeof value !== "object" || value === null || Array.isArray(value))
        return false;

    const obj = value as Record<string, unknown>;

    return typeof obj["@context"] === "string" ||
           Array.isArray(obj["@context"]);

}

export function toArrayBuffer(data: ArrayBuffer | Uint8Array): ArrayBuffer {

    if (data instanceof ArrayBuffer)
        return data;

    return data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;

}

export function toUint8Array(data: ArrayBuffer | Uint8Array): Uint8Array {

    return data instanceof Uint8Array
               ? data
               : new Uint8Array(data);

}

export function getArrayElement<T>(values:  ArrayLike<T>,
                                   index:   number,
                                   message: string = "Missing array element"): T {

    const value = values[index];

    if (value === undefined)
        throw new Error(message + " at index " + index.toString());

    return value;

}

export function getFirstArrayElement<T>(values:  readonly T[],
                                        message: string = "Missing first array element"): T {

    return getArrayElement(values, 0, message);

}

export function getLastArrayElement<T>(values:  readonly T[],
                                       message: string = "Missing last array element"): T {

    return getArrayElement(values, values.length - 1, message);

}

export function getArrayLikeElement<T>(values:  ArrayLike<T>,
                                       index:   number,
                                       message: string = "Missing array-like element"): T {

    if (index < 0 || index >= values.length)
        throw new Error(message + " at index " + index.toString());

    const value = values[index];

    if (value === undefined)
        throw new Error(message + " at index " + index.toString());

    return value;

}

export function normalizeXMLText(xmlText: string | undefined): string {

    return (xmlText ?? "").
               replace(/^\uFEFF/, "").
               replace(/\r\n?/g, "\n").
               replace(/>\s+</g, "><").
               trim();

}

export function getDirectChildrenByLocalName(parent: Document | Element, localName: string): Element[] {
    return Array.from(parent.childNodes).
                    filter((child): child is Element => child.nodeType === 1).
                    filter(child => child.localName === localName || child.nodeName === localName);
}

export function getDirectChildByLocalName(parent: Document | Element, localName: string): Element | undefined {
    return getDirectChildrenByLocalName(parent, localName)[0];
}

export function getTrimmedTextContent(element?: Element): string | undefined {
    const text = element?.textContent.trim();
    return text != null && text.length > 0 ? text : undefined;
}

export function parseDescription(parent: Element): I18NString | undefined {

    const descriptions = getDirectChildrenByLocalName(parent, "description");

    const textMap: I18NString = {};

    for (const description of descriptions)
    {
        const languageAttribute = description.getAttribute("language")?.trim();
        const language          = languageAttribute != null && languageAttribute.length > 0
                                      ? languageAttribute
                                      : "und";
        const text     = description.textContent.trim();

        if (text.length > 0)
            textMap[language] = text;
    }

    return Object.keys(textMap).length > 0
                ? textMap
                : undefined;

}

export function getElementsByLocalName(parent:     Document | Element,
                                       localName:  string)

    : Element[]

{

    const elements = new Set<Element>();

    try
    {
        for (const element of Array.from(parent.getElementsByTagName(localName)))
            elements.add(element);
    }
    catch (exception)
    {
        console.error("Error while getting elements by tag name: " + (exception instanceof Error ? exception.message : String(exception)));
    }

    try
    {
        for (const element of Array.from(parent.getElementsByTagNameNS("*", localName)))
            elements.add(element);
    }
    catch (exception)
    {
        console.error("Error while getting elements by tag name with namespace: " + (exception instanceof Error ? exception.message : String(exception)));
    }

    try
    {
        for (const element of Array.from(parent.getElementsByTagName("*")))
            if (element.localName === localName)
                elements.add(element);
    }
    catch (exception)
    {
        console.error("Error while getting elements from parent and filtering by local name: " + (exception instanceof Error ? exception.message : String(exception)));
    }

    return Array.from(elements);

}

export function ParseJSON_LD(Text:      string,
                             _Context:  string = ""): Record<string, unknown> {

    const JObject = JSON.parse(Text) as Record<string, unknown>;

    JObject["id"] = JObject["@id"];

    return JObject;

}

export function firstKey<T extends Record<string, unknown>>(obj: T): keyof T | undefined {
    for (const a in obj)
        return a;

    return undefined;
}

export function firstValue<T>(obj: Record<string, T> | undefined): T | undefined {
    if (obj == undefined)
        return undefined;

    for (const a in obj)
        return obj[a];

    return undefined;
}

/**
 * Links an object of a charge transparency record to its parent (a reading to
 * its measurement, a measurement to its session, a session to its record, an
 * energy meter to its EVSE or charging station) or to the verifier that
 * checked it ("method").
 *
 * The link stays an ordinary, readable and writable property, but it is not
 * enumerable. JSON.stringify, object spread and Object.keys therefore see only
 * the data and none of the links. As enumerable properties, these links made a
 * verified record cyclic, and through "method" (verifier -> Chargy -> current
 * record) every reading carried the whole record again. Serialised, a record
 * with a few hundred readings grew to hundreds of megabytes.
 *
 * Plain assignments later on keep a property hidden once it was defined here.
 */
export function setInternalReference<T extends object, K extends keyof T>(target:  T,
                                                                          key:     K,
                                                                          value:   T[K]): void
{
    Object.defineProperty(target, key, {
        value,
        writable:      true,
        configurable:  true,
        enumerable:    false
    });
}

export interface ITimestampWithOffset {
    unix():      number;
    utcOffset(): number;
}

let uiLocale = typeof window !== "undefined"
                   ? window.navigator.language
                   : "de";

export function setUILocale(locale: string): void {

    uiLocale = locale;

}

const explicitUTCOffsetPattern = /([+-])(\d{2}):?(\d{2})$/;
const isoLocalDateTimePattern  = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?$/;

function toDate(time: string | number | Date, assumeUTC: boolean): Date {

    if (time instanceof Date)
        return new Date(time.getTime());

    if (typeof time === "number")
        return new Date(time * 1000);

    const trimmed = time.trim();

    if (assumeUTC)
    {
        const match = isoLocalDateTimePattern.exec(trimmed);
        if (match !== null)
        {
            return new Date(Date.UTC(
                Number(match[1]),
                Number(match[2]) - 1,
                Number(match[3]),
                Number(match[4]),
                Number(match[5]),
                Number(match[6] ?? "0")
            ));
        }
    }

    return new Date(trimmed.replace(",", "."));

}

function formatHumanDate(date: Date, utc: boolean): string {

    if (!Number.isFinite(date.getTime()))
        return "Invalid date";

    const parts = new Intl.DateTimeFormat(uiLocale, {
        weekday: "long",
        day:     "numeric",
        month:   "short",
        year:    "numeric",
        hour:    "2-digit",
        minute:  "2-digit",
        second:  "2-digit",
        hour12:  false,
        ...(utc ? { timeZone: "UTC" } : {})
    }).formatToParts(date);

    const part = (type: Intl.DateTimeFormatPartTypes): string =>
        parts.find(entry => entry.type === type)?.value ?? "";

    const weekday = part("weekday");
    const day     = part("day");
    const month   = part("month").replace(/\.$/, "");
    const year    = part("year");
    const hour    = part("hour") === "24" ? "00" : part("hour");
    const minute  = part("minute");
    const second  = part("second");
    const suffix  = uiLocale.toLowerCase().startsWith("de") ? " Uhr" : "";

    return `${weekday}, ${day}. ${month} ${year} ${hour}:${minute}:${second}${suffix}`;

}

export function formatUnixTimestamp(unixSeconds:    number,
                                    offsetMinutes?: number): string {

    if (!Number.isFinite(unixSeconds))
        return "Invalid date";

    const resolvedOffset = offsetMinutes !== undefined && Number.isFinite(offsetMinutes)
                               ? Math.trunc(offsetMinutes)
                               : 0;

    const shifted = new Date((unixSeconds + resolvedOffset * 60) * 1000);
    if (!Number.isFinite(shifted.getTime()))
        return "Invalid date";

    const year   = String(shifted.getUTCFullYear()).padStart(4, "0");
    const month  = String(shifted.getUTCMonth() + 1).padStart(2, "0");
    const day    = String(shifted.getUTCDate()).padStart(2, "0");
    const hour   = String(shifted.getUTCHours()).padStart(2, "0");
    const minute = String(shifted.getUTCMinutes()).padStart(2, "0");
    const second = String(shifted.getUTCSeconds()).padStart(2, "0");

    if (resolvedOffset === 0)
        return `${year}-${month}-${day}T${hour}:${minute}:${second}Z`;

    const sign      = resolvedOffset > 0 ? "+" : "-";
    const absOffset = Math.abs(resolvedOffset);
    const offHours  = String(Math.floor(absOffset / 60)).padStart(2, "0");
    const offMins   = String(absOffset % 60).padStart(2, "0");

    return `${year}-${month}-${day}T${hour}:${minute}:${second}${sign}${offHours}:${offMins}`;

}

export function parseUTC(UTCTime: string | number | Date): Date {

    return toDate(UTCTime, true);

}

export function formatLocalDate(time:   string | number | Date,
                                locale: string = uiLocale): string {

    const date = toDate(time, true);
    if (!Number.isFinite(date.getTime()))
        return "Invalid date";

    const parts = new Intl.DateTimeFormat(locale, {
        weekday: "long",
        day:     "numeric",
        month:   "long",
        year:    "numeric"
    }).formatToParts(date);

    const part = (type: Intl.DateTimeFormatPartTypes): string =>
        parts.find(entry => entry.type === type)?.value ?? "";

    return `${part("weekday")}, ${part("day")}. ${part("month")} ${part("year")}`;

}

export function formatLocalWeekday(time:   string | number | Date,
                                   locale: string = uiLocale): string {

    const date = toDate(time, true);
    if (!Number.isFinite(date.getTime()))
        return "Invalid date";

    return new Intl.DateTimeFormat(locale, { weekday: "long" }).format(date);

}

export function formatLocalTimeHMS(time: string | number | Date): string {

    const date = toDate(time, true);
    if (!Number.isFinite(date.getTime()))
        return "Invalid date";

    const hour   = String(date.getHours()).padStart(2, "0");
    const minute = String(date.getMinutes()).padStart(2, "0");
    const second = String(date.getSeconds()).padStart(2, "0");

    return `${hour}:${minute}:${second}`;

}

export function formatLocalDateTimeNumeric(time: string | number | Date): string {

    const date = toDate(time, true);
    if (!Number.isFinite(date.getTime()))
        return "Invalid date";

    const day    = String(date.getDate()).padStart(2, "0");
    const month  = String(date.getMonth() + 1).padStart(2, "0");
    const year   = String(date.getFullYear()).padStart(4, "0");
    const hour   = String(date.getHours()).padStart(2, "0");
    const minute = String(date.getMinutes()).padStart(2, "0");
    const second = String(date.getSeconds()).padStart(2, "0");

    return `${day}.${month}.${year} ${hour}:${minute}:${second}`;

}

export function time2human(Time: string | number | Date): string {

    return formatHumanDate(toDate(Time, false), false);

}

export function UTC2human(UTCTime: string | number | Date): string {

    return formatHumanDate(toDate(UTCTime, true), true);

}

export function parseOBIS(OBIS: string): string
{

    if (OBIS.length != 12)
        throw new Error(`Invalid OBIS number '${OBIS}'!`);

    // DIN EN 62056-61:2002
    // https://wiki.volkszaehler.org/software/obis
    // https://github.com/volkszaehler/vzlogger/blob/master/src/Obis.cpp
    // https://www.promotic.eu/en/pmdoc/Subsystems/Comm/PmDrivers/IEC62056_OBIS.htm
    // https://www.bundesnetzagentur.de/DE/Service-Funktionen/Beschlusskammern/BK06/BK6_81_GPKE_GeLi/Mitteilung_nr_62/Anlagen/Codeliste_OBIS_Kennzahlen_2.2g.pdf?__blob=publicationFile&v=2
    // https://www.bundesnetzagentur.de/DE/Beschlusskammern/BK06/BK6_81_GPKE_GeLi/Mitteilung_Nr_20/Anlagen/Obis-Kennzahlen-System_2.0.pdf?__blob=publicationFile&v=2
    // https://www.edi-energy.de/index.php?id=38&tx_bdew_bdew%5Buid%5D=2084&tx_bdew_bdew%5Baction%5D=download&tx_bdew_bdew%5Bcontroller%5D=Dokument&cHash=0db4ac05eb3e647669c5e9ac7bca093b
    // http://www.nzr.de/download.php?id=612: 1.17.0 => Signierter Zählerstand (nur im EDL40-Modus)

    // format: "A-B:C.D.E[*&]F"
    // A, B, E, F are optional
    // C & D are mandatory
    const media       = parseInt(OBIS.substring( 0,  2), 16); // A =>  1: Energie
    const channel     = parseInt(OBIS.substring( 2,  4), 16); // B =>  0: No channels available
    const indicator   = parseInt(OBIS.substring( 4,  6), 16); // C =>  1: Wirkenergie Bezug P+, kWh
    const mode        = parseInt(OBIS.substring( 6,  8), 16); // D => 17: Signierter Momentanwert (vgl. 7)
    const quantities  = parseInt(OBIS.substring( 8, 10), 16); // E =>  0: Total
    const storage     = parseInt(OBIS.substring(10, 12), 16); // F

    return `${String(media)}-${String(channel)}:${String(indicator)}.${String(mode)}.${String(quantities)}*${String(storage)}`;

}

export const OBIS_RegExpr: RegExp = new RegExp("((\\d+)\\-)?((\\d+):)?((\\d+)\\.)(\\d+)(\\.(\\d+))?(\\*(\\d+))?");

function optionalOBISMatchValue(value: string | undefined): string {
    return value ?? "0";
}

export function OBIS2Hex(OBIS: string): string
{

    //  1-0:1.8.0*255 => 0100010800ff

    const OBISElements = OBIS.match(OBIS_RegExpr);

    return OBISElements == null
               ? "000000000000"
               : parseInt(optionalOBISMatchValue(OBISElements[ 2])).toString(16).padStart(2, "0") +   // optional  A
                 parseInt(optionalOBISMatchValue(OBISElements[ 4])).toString(16).padStart(2, "0") +   // optional  B
                 parseInt(optionalOBISMatchValue(OBISElements[ 6])).toString(16).padStart(2, "0") +   // mandatory C
                 parseInt(optionalOBISMatchValue(OBISElements[ 7])).toString(16).padStart(2, "0") +   // mandatory D
                 parseInt(optionalOBISMatchValue(OBISElements[ 9])).toString(16).padStart(2, "0") +   // optional  E
                 parseInt(optionalOBISMatchValue(OBISElements[11])).toString(16).padStart(2, "0");    // optional  F

}

/** Classify total active energy only. Keep the original identifier for signature checks.
 * OCMF also uses a literal "b" channel and may omit the storage suffix.
 */
export function obisEnergyDirection(obis: string): "charge" | "discharge" | undefined {
    const register = /^(?:1-(?:[0-9]+|b):|0:)?([12])\.8\.0(?:\*[0-9]+)?$/.exec(obis);
    if (register)
        return register[1] === "1" ? "charge" : "discharge";

    // Six-byte hexadecimal OBIS as used in some meter exports.
    const hex = /^01[0-9a-f]{2}0([12])0800[0-9a-f]{2}$/i.exec(obis);
    if (hex)
        return hex[1] === "1" ? "charge" : "discharge";

    switch (obis) {
        // https://www.dzg.de/fileadmin/dzg/content/downloads/produkte-zaehler/gsh/DZG_GSH01_product_manual_2022_12_08.pdf
        // Obis Code         Description                                                                      Data Type   Unit   Scaler   Displayed Accuracy   OCMF Accuracy
        // ---------------   -------------------------------------------------------------------------------- ----------- ------ -------- -------------------- ---------------
        // 1-0:1.8.0*255     Total Import Mains Energy                Upper Line Content (Billing Relevant)   int64_t     kWh    -4       2                    3
        // 1-0:140.7.0*255   Line Loss Impedance                      Upper Line Content (Billing Relevant)   uint16_t    Ohm    -4
        // 1-0:152.8.0*255   Total Transaction Import Device Energy   Upper Line Content (Billing Relevant)
        //--------------------------------------------------------------------------------------------------------------------------------------------------------------------
        // 1-0:31.7.0*255    Phase L1 Current                         -                                       int32_t     A      -2       1                    -
        // 1-0:32.7.0*255    Phase L1 Voltage                         -                                       int32_t     V      -2       1                    -
        // 1-0:1.7.0*255     Total Import Mains Power                 -                                       int32_t     W      -2       1                    -
        // 1.0:156.7.0*255   Import Device Power                      -                                       int32_t     W      -2       1                    -
        // 1.0:154.7.0*255   Import Line Loss Power                   -                                       int32_t     W      -2       1                    -
        // 1-0:16.7.0*255    Total Device Power                       -                                       int64_t     W      -2       1                    -
        // 1-0:154.8.0*255   Total Import Line Loss Energy            -                                       int64_t     kWh    -4       2                    3
        // 1-0:156.8.0*255   Total Import Device Energy               -                                       int64_t     kWh    -4       2                    3
        case "1-0:1.17.0*255":
        case "1-0:152.8.0*255":
        case "01-00:98.08.00.FF":
            return "charge";
        default:
            return undefined;
    }
}

export function OBIS2MeasurementName(OBISString: string) : string
{
    switch (obisEnergyDirection(OBISString)) {
        case "charge":    return "ENERGY_TOTAL";
        case "discharge": return "ENERGY_DISCHARGED";
        default:          return OBISString === "1-0:1.7.0*255" ? "Total Real Power" : OBISString;
    }
}

export function measurementName2human(In: string) : string
{
    switch (In)
    {

        case "ENERGY_TOTAL":
            return "Bezogene Energiemenge";

        case "ENERGY_DISCHARGED":
            return "Rückgespeiste Energiemenge";

        default:
            return In;

    }
}

export function IsNullOrEmpty(value: string|undefined): boolean {
    return value == null || value.length === 0;
}

export function WhenNullOrEmpty(value: string|undefined, replacement: string): string {

    if (value == null || value.length === 0)
        return replacement;

    return value;

}

export function hex2bin(hex: string, Reverse?: boolean) : string {

    if (Reverse === true)
    {

        const reversed: string[] = [];

        for (let i = 0; i < hex.length; i += 2)
            reversed.push(hex.substring(i, i + 2));

        return ("00000000" + (parseInt(reversed.reverse().join(""), 16)).toString(2)).slice(-8);

    }

    return ("00000000" + (parseInt(hex, 16)).toString(2)).slice(-8);

}

export function hex32(val: number): string {
    val &= 0xFFFFFFFF;
    const hex = val.toString(16).toUpperCase();
    return ("00000000" + hex).slice(-8);
}

export function parseHexString(str: string): number[] {

    const result:number[] = [];

    while (str.length >= 2) {
        result.push(parseInt(str.substring(0, 2), 16));
        str = str.substring(2, str.length);
    }

    return result;

}

export function createHexString(arr: Iterable<number>): string {

    let result = "";

    for (const value of arr) {
        let str = value.toString(16);
        str = str.length == 0 ? "00" :
              str.length == 1 ? "0" + str : 
              str.length == 2 ? str :
              str.substring(str.length-2, str.length);
        result += str;
    }

    return result;

}

export function buf2hex(buffer: ArrayBuffer|Uint8Array): string {
    return Array.prototype.map.call(new Uint8Array(buffer), (x:number) => ('00' + x.toString(16)).slice(-2)).join('');
}

export function hexToArrayBuffer(hex: string): ArrayBuffer {

    if ((hex.length % 2) !== 0) {
        throw new RangeError('Expected string to be an even number of characters')
    }

    const view = new Uint8Array(hex.length / 2)

    for (let i = 0; i < hex.length; i += 2) {
        view[i / 2] = parseInt(hex.substring(i, i + 2), 16)
    }

    return view.buffer

}

export function ConcatenateBuffers(buffers: ArrayBuffer[]): ArrayBuffer {

    const totalLength  = buffers.reduce((acc, value) => acc + value.byteLength, 0);
    const result       = new Uint8Array(totalLength);
    let   length       = 0;

    for (const buffer of buffers) {
        result.set(new Uint8Array(buffer), length);
        length += buffer.byteLength;
    }

    return result.buffer;

}

export function intFromBytes(x: number[]): number {

    let val = 0;

    for (let i = 0; i < x.length; ++i) {
        val += x[i] ?? 0;
        if (i < x.length-1) {
            val = val << 8;
        }
    }

    return val;

}

export function getInt8Bytes(x: number) : number[] {

    const bytes:number[] = [];
    let i                = 1;

    do {
        bytes[--i] = x & (255);
        x = x>>8;
    } while (i)

    return bytes;

}

export function getInt16Bytes(x: number) : number[] {

    const bytes:number[] = [];
    let i                = 2;

    do {
        bytes[--i] = x & (255);
        x = x>>8;
    } while (i)

    return bytes;

}

export function getInt32Bytes(x: number) : number[] {

    const bytes:number[]  = [];
    let i                 = 4;

    do {
        bytes[--i] = x & (255);
        x = x>>8;
    } while (i)

    return bytes;

}

export function getInt64Bytes(x: number) : number[] {

    const bytes:number[]  = [];
    let i                 = 8;

    do {
        bytes[--i] = x & (255);
        x = x>>8;
    } while (i)

    return bytes;

}

export function SetHex(dv: DataView, hex: string, offset: number, reverse?: boolean): string
{

    const bytes   = parseHexString(hex);
    const buffer  = new ArrayBuffer(bytes.length);
    const tv      = new DataView(buffer);

    if (reverse === true)
        bytes.reverse();

    for (let i = 0; i < bytes.length; i++) {
        dv.setUint8(offset + i, bytes[i] ?? 0);
        tv.setUint8(i,          bytes[i] ?? 0);
    }

    return buf2hex(buffer);

}

// EMH and GDF energy meters write their own *local* time into the signed buffer
// as if it were a unix timestamp. Reconstructing that buffer therefore needs the
// offset the meter used, which must never be taken from the verifying machine:
// the same charge transparency record would otherwise verify in one time zone
// and fail in another.
//
// These meters are deployed under German calibration law, so their local time is
// Europe/Berlin unless the record states otherwise.
export const meterTimeZone = "Europe/Berlin";

// The offset of the given time zone at the given instant, honouring daylight
// saving time, resolved through the runtime's IANA time zone database.
export function timeZoneOffsetMinutes(instant: Date, timeZone: string = meterTimeZone): number {

    const parts = new Intl.DateTimeFormat("en-US", {
                          timeZone,
                          hour12: false,
                          year:   "numeric",
                          month:  "2-digit",
                          day:    "2-digit",
                          hour:   "2-digit",
                          minute: "2-digit",
                          second: "2-digit"
                      }).formatToParts(instant);

    const field = (type: string): number => Number(parts.find(part => part.type === type)?.value ?? "0");

    const asUTC = Date.UTC(field("year"),
                           field("month") - 1,
                           field("day"),
                           field("hour") % 24,   // Intl may report midnight as hour 24
                           field("minute"),
                           field("second"));

    return (asUTC - Math.floor(instant.getTime() / 1000) * 1000) / 60000;

}

// Resolves a timestamp into the instant it denotes plus the offset the meter used.
function meterLocalTime(timestamp: string | ITimestampWithOffset): { unixSeconds: number; offsetMinutes: number } {

    // A caller passing an ITimestampWithOffset has already chosen an offset explicitly.
    if (typeof timestamp !== "string")
        return { unixSeconds: timestamp.unix(), offsetMinutes: timestamp.utcOffset() };

    const trimmed     = timestamp.trim();
    const offsetMatch = explicitUTCOffsetPattern.exec(trimmed);

    if (offsetMatch !== null)
    {
        const sign          = offsetMatch[1] === "-" ? -1 : 1;
        const offsetHours   = Number(offsetMatch[2]);
        const offsetMins    = Number(offsetMatch[3]);
        const offsetMinutes = sign * (offsetHours * 60 + offsetMins);
        const normalized    = trimmed.replace(",", ".").replace(/([+-]\d{2})(\d{2})$/, "$1:$2");
        const ms            = Date.parse(normalized);

        if (!Number.isFinite(ms))
            throw new Error(`Invalid timestamp '${timestamp}'!`);

        return {
            unixSeconds: Math.floor(ms / 1000),
            offsetMinutes
        };
    }

    // No explicit numeric offset: parse as UTC (whether 'Z'-suffixed or bare
    // ISO local time) so verification never depends on the host's time zone.
    let ms: number;
    const localMatch = isoLocalDateTimePattern.exec(trimmed);

    if (localMatch !== null)
    {
        ms = Date.UTC(
            Number(localMatch[1]),
            Number(localMatch[2]) - 1,
            Number(localMatch[3]),
            Number(localMatch[4]),
            Number(localMatch[5]),
            Number(localMatch[6] ?? "0")
        );
    }
    else
    {
        ms = Date.parse(trimmed.replace(",", "."));
    }

    if (!Number.isFinite(ms))
        throw new Error(`Invalid timestamp '${timestamp}'!`);

    return {
        unixSeconds:   Math.floor(ms / 1000),
        offsetMinutes: timeZoneOffsetMinutes(new Date(ms))
    };

}

export function SetTimestamp(dv: DataView, timestamp: string | ITimestampWithOffset | undefined, offset: number, addLocalOffset: boolean = true): string
{

    if (timestamp == undefined)
        throw new Error("Timestamp is missing!");

    const meterTime = meterLocalTime(timestamp);

    const unixtime  = meterTime.unixSeconds + (addLocalOffset ? 60 * meterTime.offsetMinutes : 0); // Usage of the local offset is afaik EMH specific!
    const bytes     = getInt64Bytes(unixtime);
    const buffer    = new ArrayBuffer(8);
    const tv        = new DataView(buffer);

    for (let i = 4; i < bytes.length; i++) {
        dv.setUint8(offset + (bytes.length - i - 1), bytes[i] ?? 0);
        tv.setUint8(bytes.length - i - 1,            bytes[i] ?? 0);
    }

    return buf2hex(buffer);

}

export function SetTimestamp32(dv: DataView, timestamp: string | ITimestampWithOffset | undefined, offset: number, addLocalOffset: boolean = true): string
{

    if (timestamp == undefined)
        throw new Error("Timestamp is missing!");

    const meterTime = meterLocalTime(timestamp);

    const unixtime  = meterTime.unixSeconds + (addLocalOffset ? 60 * meterTime.offsetMinutes : 0); // Usage of the local offset is afaik EMH specific!
    const bytes     = getInt64Bytes(unixtime);
    const buffer    = new ArrayBuffer(4);
    const tv        = new DataView(buffer);

    for (let i = 4; i < bytes.length; i++) {
        dv.setUint8(offset + (bytes.length - i - 1), bytes[i] ?? 0);
        tv.setUint8(bytes.length - i - 1,            bytes[i] ?? 0);
    }

    return buf2hex(buffer);

}

export function SetInt8(dv: DataView, value: number, offset: number): string
{

    const buffer  = new ArrayBuffer(1);
    const tv      = new DataView(buffer);

    dv.setInt8(offset, value);
    tv.setInt8(0,      value);

    return buf2hex(buffer);

}

export function SetUInt32(dv: DataView, value: number, offset: number, reverse?: boolean): string
{

    const bytes   = getInt32Bytes(value);
    const buffer  = new ArrayBuffer(bytes.length);
    const tv      = new DataView(buffer);

    if (reverse === true)
        bytes.reverse();

    for (let i = 0; i < bytes.length; i++) {
        dv.setUint8(offset + i, bytes[i] ?? 0);
        tv.setUint8(i,          bytes[i] ?? 0);
    }

    return buf2hex(buffer);

}

export function SetUInt64(dv: DataView, value: number, offset: number, reverse?: boolean): string
{

    const bytes   = getInt64Bytes(value);
    const buffer  = new ArrayBuffer(bytes.length);
    const tv      = new DataView(buffer);

    if (reverse === true)
        bytes.reverse();

    for (let i = 0; i < bytes.length; i++) {
        dv.setUint8(offset + i, bytes[i] ?? 0);
        tv.setUint8(i,          bytes[i] ?? 0);
    }

    return buf2hex(buffer);

}

export function SetUInt64D(dv: DataView, value: Decimal, offset: number, reverse?: boolean): string
{
    if (!value.isInteger() || value.lt(0) || value.gt("18446744073709551615"))
        throw new RangeError("Unsigned 64-bit meter reading must be an integer in [0, 2^64 - 1]");

    dv.setBigUint64(offset, BigInt(value.toFixed()), reverse === true);
    return buf2hex(new Uint8Array(dv.buffer, dv.byteOffset + offset, 8));
}

export function SetInt64D(dv: DataView, value: Decimal, offset: number, reverse?: boolean): string
{
    if (!value.isInteger() || value.lt("-9223372036854775808") || value.gt("9223372036854775807"))
        throw new RangeError("Signed 64-bit meter reading must be an integer in [-2^63, 2^63 - 1]");

    dv.setBigInt64(offset, BigInt(value.toFixed()), reverse === true);
    return buf2hex(new Uint8Array(dv.buffer, dv.byteOffset + offset, 8));
}

export function SetText(dv: DataView, text: string, offset: number): string
{

    //var bytes = new TextEncoder("utf-8").encode(text);
    const bytes   = new TextEncoder().encode(text);
    const buffer  = new ArrayBuffer(bytes.length);
    const tv      = new DataView(buffer);

    for (let i = 0; i < bytes.length; i++) {
        dv.setUint8(offset + i, bytes[i] ?? 0);
        tv.setUint8(i,          bytes[i] ?? 0);
    }

    return buf2hex(buffer);

}


export function SetUInt32_withCode(dv: DataView, value: number, scale: number, obis: number, offset: number, reverse?: boolean): string
{

    const valueBytes  = getInt32Bytes(value);
    const scaleBytes  = getInt8Bytes(scale);
    const obisBytes   = getInt8Bytes(obis);
    const buffer      = new ArrayBuffer(valueBytes.length + 2);
    const tv          = new DataView(buffer);

    if (reverse === true)
        valueBytes.reverse();

    for (let i = 0; i < valueBytes.length; i++) {
        dv.setUint8(offset + i, valueBytes[i] ?? 0);
        tv.setUint8(i,          valueBytes[i] ?? 0);
    }

    dv.setUint8(offset + valueBytes.length,     scaleBytes[0] ?? 0);
    tv.setInt8 (         valueBytes.length,     scaleBytes[0] ?? 0);
    dv.setUint8(offset + valueBytes.length + 1, obisBytes[0]  ?? 0);
    tv.setInt8 (         valueBytes.length + 1, obisBytes[0]  ?? 0);

    const result = buf2hex(buffer);

    return result.slice(0, 8) + "·" + result.slice(8, 10) + "·" + result.slice(10, 12);

}

export function SetText_withLength(dv: DataView, text: string, offset: number): string
{

    //var bytes = new TextEncoder("utf-8").encode(text);
    const bytes   = new TextEncoder().encode(text);
    const buffer  = new ArrayBuffer(4 + bytes.length);
    const tv      = new DataView(buffer);

    dv.setInt32(offset, bytes.length);
    tv.setInt32(0,      bytes.length);

    for (let i = 0; i < bytes.length; i++) {
        dv.setUint8(offset + 4 + i, bytes[i] ?? 0);
        tv.setUint8(         4 + i, bytes[i] ?? 0);
    }

    const result = buf2hex(buffer);

    return bytes.length > 0
               ? result.slice(0, 8) + "·" + result.slice(8)
               : result;

}


export function Clone<T>(obj: T): T {

    if (obj == null || typeof(obj) != 'object')
        return obj;

    const source = obj as Record<string, unknown>;
    const temp   = new ((obj as { constructor: new () => Record<string, unknown> }).constructor)();

    for(const key in source)
        temp[key] = Clone(source[key]);

    return temp as T;

}


export interface String {
    isNullOrEmpty():    boolean;
    isNotNullOrEmpty(): boolean;
}

// String.prototype.isNullOrEmpty = function() {
//     return !(typeof this === "string" && this.length > 0);
// }

// String.prototype.isNotNullOrEmpty = function() {
//     return typeof this === "string" && this.length > 0;
// }

export function pad(text: string|undefined, paddingValue: number): string {

    text ??= "";

    return (text + Array(2*paddingValue).join('0')).substring(0, 2*paddingValue);

};

/**
 * A JSON object after runtime validation. Property values stay `unknown`
 * and have to be narrowed individually (e.g. via isMandatoryString).
 */
export type JSONObject = Record<string, unknown>;

/**
 * Returns the given value as a json object, or undefined when it is not a json object.
 */
export function asJSONObject(value: unknown): JSONObject | undefined {
    return isMandatoryJSONObject(value) ? value : undefined;
}

/**
 * Returns the given value as a json array, or undefined when it is not a json array.
 */
export function asJSONArray(value: unknown): unknown[] | undefined {
    return Array.isArray(value) ? value : undefined;
}

/**
 * Returns the given value as a string, or undefined when it is not a string.
 */
export function asString(value: unknown): string | undefined {
    return typeof value === "string" ? value : undefined;
}

/**
 * Returns the given value as a number, or undefined when it is not a number.
 */
export function asNumber(value: unknown): number | undefined {
    return typeof value === "number" ? value : undefined;
}

/**
 * Ensures, that the given json object exists and is a valid json object
 * @param value a json object
 * @returns true, when the given json object exists and is a valid json object
 */
export function isMandatoryJSONObject(value: unknown): value is JSONObject {

    return typeof value === "object" && 
                  value !== null     &&
                  !Array.isArray(value);

}

/**
 * Checks, whether the given json object exists and if yes wether it is a valid json object
 * @param jsonObject a json object
 * @returns true, when the given json object does not exist or when it exists, that it is a valid json object
 */
export function isOptionalJSONObject(value: unknown): value is JSONObject | undefined | null {

    return value === null      ||
           value === undefined ||
           (typeof value === "object" && !Array.isArray(value));

}

/**
 * Ensures, that the given json array exists and is a valid json array
 * @param value a json array
 * @returns true, when the given json array exists and is a valid json array
 */
export function isMandatoryJSONArray(value: unknown): value is unknown[] {
    return Array.isArray(value);
}

/**
 * Ensures, that the given json array of strings exists and is a valid json array of strings
 * @param value a json array of strings
 * @returns true, when the given json array exists of strings and is a valid json array of strings
 */
export function isMandatoryArrayOfStrings(value: unknown): value is string[] {
    return Array.isArray(value) && value.every(element => typeof element === "string");
}

/**
 * Checks, whether the given json array exists and if yes wether it is a valid json array
 * @param value a json array
 * @returns true, when the given json array does not exist or when it exists and is a valid json array
 */
export function isOptionalJSONArray(value: unknown): value is unknown[] | undefined | null {

    return value === undefined ||
           value === null      ||
           Array.isArray(value);

}

/**
 * Checks, whether the given json array of strings exists and if yes wether it is a valid json array of strings
 * @param value a json array of strings
 * @returns true, when the given json array of strings does not exist or when it exists and is a valid json array of strings
 */
export function isOptionalArrayOfStrings(value: unknown): value is string[] | undefined | null {

    return value === undefined ||
           value === null      ||
           (Array.isArray(value) && value.every(element => typeof element === "string"));

}






/**
 * Checks, whether the given json array exists and if yes wether it is a valid json object
 * @param jsonArray a json object
 * @returns true, when the given json array does not exist or when it exists, that it is a valid json array
 */
export function isOptionalJSONArrayError(jsonArray: unknown): boolean {

    if (jsonArray !== undefined && jsonArray !== null)
        return typeof jsonArray !== "object" || !Array.isArray(jsonArray);

    return false;

}

/**
 * Checks, whether the given json array exists and if yes wether it is a valid json object
 * @param jsonArray a json object
 * @returns true, when the given json array does not exist or when it exists, that it is a valid json array
 */
 export function isOptionalJSONArrayOk(jsonArray: unknown): boolean {

    if (jsonArray !== undefined && jsonArray !== null)
        return typeof jsonArray === "object" && Array.isArray(jsonArray);

    return true;

}


/**
 * Ensures, that the given boolean exists and is a valid boolean
 * @param value a boolean
 * @returns true, when the given boolean exists and is a valid boolean
 */
export function isMandatoryBoolean(value: unknown): value is boolean {
    return typeof value === "boolean";
}

/**
 * Ensures, that the given text exists and is a valid string
 * @param value a string
 * @returns true, when the given text exists and is a valid string
 */
export function isMandatoryString(value: unknown): value is string {
    return typeof value === "string";
}

/**
 * Ensures, that the given text is a valid string, if it exists
 * @param value a string
 * @returns true, when the given text is a valid string, if it exists
 */
export function isOptionalString(value: unknown): value is string | undefined | null {

    return typeof value === "string"  ||
                  value === undefined ||
                  value === null;

}

/**
 * Ensures, that the given text exists and is a valid URL
 * @param value an URL
 * @returns true, when the given text exists and is a valid URL
 */
export function isMandatoryURL(value: unknown): value is string {
    return typeof value === "string" && value.startsWith("https://");
}

/**
 * Ensures, that the given text is a valid URL, if it exists
 * @param value an URL
 * @returns true, when the given text is a valid URL, if it exists
 */
export function isOptionalURL(value: unknown): value is string | undefined | null {

    return (typeof value === "string" && value.startsWith("https://") ||
                   value === undefined ||
                   value === null);

}


/**
 * Ensures, that the given number exists and is a valid number
 * @param value a number
 * @returns true, when the given number exists and is a valid number
 */
export function isMandatoryNumber(value: unknown): value is number {
    return typeof value === "number";
}

/**
 * Ensures, that the given number is a valid number, if it exists
 * @param value a number
 * @returns true, when the given number is a valid number, if it exists
 */
export function isOptionalNumber(value: unknown): value is number | undefined | null {

    return typeof value === "number"  ||
                  value === undefined ||
                  value === null;

}

/**
 * Whether two numbers given as Decimal, number or numeric string are equal.
 * Anything else, including a missing value, is never equal.
 */
export function sameDecimalValue(left: unknown, right: unknown): boolean {

    const toDecimal = (value: unknown): Decimal | null => {
        if (Decimal.isDecimal(value))
            return value;
        if (typeof value === "number" || typeof value === "string")
        {
            try {
                return new Decimal(value);
            }
            catch {
                return null;
            }
        }
        return null;
    };

    const leftDecimal  = toDecimal(left);
    const rightDecimal = toDecimal(right);

    return leftDecimal !== null && rightDecimal !== null && leftDecimal.eq(rightDecimal);

}

/**
 * Ensures, that the given decimal number exists and is a valid decimal number
 * @param value a decimal number
 * @returns true, when the given decimal number exists and is a valid decimal number
 */
export function isMandatoryDecimal(value: unknown): value is Decimal {

    if (value instanceof Decimal || typeof value === "number")
        return true;

    if (typeof value === "string") {
        try
        {
            new Decimal(value);
            return true;
        }
        catch {
            console.error(`Value "${value}" is not a valid decimal number!`);
        }
    }

    return false;

}

/**
 * Ensures, that the given decimal number is a valid decimal number, if it exists
 * @param value a decimal number
 * @returns true, when the given decimal number is a valid decimal number, if it exists
 */
export function isOptionalDecimal(value: unknown): value is Decimal | undefined | null {

    if (value instanceof Decimal ||
        typeof value === "number"||
        value === undefined ||
        value === null)
    {
        return true;
    }

    if (typeof value === "string") {
        try
        {
            new Decimal(value);
            return true;
        }
        catch {
            console.error(`Value "${value}" is not a valid decimal number!`);
        }
    }

    return false;

}




export function parseNumber(value: string): number | null {

    if (value.trim().length > 0) {

        const parsedNumber = Number(value);

        if (!isNaN(parsedNumber) && isFinite(parsedNumber))
            return parsedNumber;

    }

    return null;

}






export type LanguageString  = string;
export type LanguageStrings = Array<LanguageString>;

export interface I18NString {
    [key: LanguageString]: string | undefined;
}

// The i18n.json dictionary: message key => language => localized text
export interface I18NDictionary {
    [key: string]: I18NString | undefined;
}

export function isObject(data: unknown): data is Record<string, unknown> {
    return typeof data === "object" && data !== null;
}

export function isI18NString(data: unknown): data is I18NString {
    return isObject(data) &&
           Object.values(data).every(value => typeof value === "string");
}

export function isString(value: unknown): value is string {
    return typeof value === "string";
}

export function isStringArray(value: unknown): value is string[] {
    return Array.isArray(value) &&
           value.every(item => typeof item === "string");
}

export function isStringOrStringArray(value: unknown): value is string | string[] {
    return typeof value === "string" ||
           isStringArray(value);
}

export interface IOIDInfo
{
    oid:                        string;
    name:                       string;
}

export function isOIDInfo(data: unknown): data is IOIDInfo
{

    if (!isObject(data))
        return false;

    return typeof data["oid"]  === "string" &&
           typeof data["name"] === "string";

}

export function isStringOrOIDInfo(value: unknown): value is string | IOIDInfo {
    return typeof value === "string" ||
           isOIDInfo(value);
}



export function isOptionalStringArray(data: unknown): boolean
{

    return data === undefined ||
          (Array.isArray(data) &&
           data.every(isString));

}

export function isOptionalStringOrOIDInfo(data: unknown): boolean
{

    return data === undefined ||
           isStringOrOIDInfo(data);

}

export function isEncodedValue(data: unknown): boolean
{

    if (isString(data))
        return true;

    if (!isMandatoryJSONObject(data))
        return false;

    if (!isString(data["value"]))
        return false;

    if (!isOptionalString(data["format"]))
        return false;

    if (!isOptionalString(data["encoding"]))
        return false;

    return true;

}




export function InformationRelevanceToString(InfoRelevance: chargyInterfaces.InformationRelevance) : string
{
    const value: string = InfoRelevance;
    return value === "Ignored" || value === "Informative" || value === "Important" ? value : "Unknown";
}


//#endregion








export function base64ToBytes(value: string): Uint8Array {

    if (typeof Buffer !== "undefined")
        return Uint8Array.from(Buffer.from(value, "base64"));

    const binary = atob(value);
    const bytes  = new Uint8Array(binary.length);

    for (let i = 0; i < binary.length; i++)
        bytes[i] = binary.charCodeAt(i);

    return bytes;

}

/**
 * The signed text of a record that stores it as base64. The bytes are the
 * signed ones, in UTF-8. Records written up to 0.27.0 hold the text as Latin-1,
 * which is no valid UTF-8 as soon as the two differ.
 */
export function signedTextFromBase64(value: string): string {

    const binary = atob(value);

    // A damaged text must not count as the original one.
    if (btoa(binary).replace(/=+$/u, "") !== value.replace(/[\t\n\f\r ]/gu, "").replace(/=+$/u, ""))
        throw new Error("The signed text is not correctly encoded.");

    const bytes  = Uint8Array.from(binary, character => character.charCodeAt(0));

    try
    {
        return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    }
    catch
    {
        return binary;
    }

}

export function bytesToBase64(bytes: Uint8Array): string {

    if (typeof Buffer !== "undefined")
        return Buffer.from(bytes).toString("base64");

    let binary = "";
    for (const byte of bytes)
        binary += String.fromCharCode(byte);

    return btoa(binary);

}








export function cleanHex(hex: string): string {
    return hex.replace(/\s+/g, "");
}

export function hexToBytes(hex: string): Uint8Array {

    const cleanedHex = cleanHex(hex);

    if (cleanedHex.length % 2 !== 0)
        throw new Error("Hex strings must have even length!");

    if (!/^[0-9a-fA-F]*$/.test(cleanedHex))
        throw new Error("Invalid hexadecimal string!");

    const bytes = new Uint8Array(cleanedHex.length / 2);

    for (let index = 0; index < cleanedHex.length; index += 2)
        bytes[index / 2] = Number.parseInt(cleanedHex.substring(index, index + 2), 16);

    return bytes;

}

export function bytesToHex(bytes: Uint8Array): string {
    return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
}



export async function sha256(message: string|DataView|Uint8Array): Promise<string> {
    return bytesToHex(await sha256____(message));
}

export async function sha384(message: string|DataView|Uint8Array): Promise<string> {
    return bytesToHex(await sha384____(message));
}

export async function sha512(message: string|DataView|Uint8Array): Promise<string> {
    return bytesToHex(await sha512____(message));
}



// export async function sha224(message: string|DataView|Uint8Array) {

//     let hashBuffer = null;
//     const SHA224 = require("sha224");

//     if (typeof message === 'string')
//         hashBuffer = SHA224(Buffer.from(message, 'utf8'));
//     else
//         hashBuffer = SHA224(message);

//     return new Uint8Array(hashBuffer);

// }

/**
 * Calculate the SHA256 hash
 * @param message the message to hash, can be a string, DataView or Uint8Array
 * @returns the SHA256 hash as a Uint8Array
 */
export async function sha256____(message: string|DataView|Uint8Array): Promise<Uint8Array> {

    let hashBuffer: ArrayBuffer | null;

    if (typeof message === 'string')
        hashBuffer = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(message));
    else
        hashBuffer = await crypto.subtle.digest('SHA-256', message as BufferSource);

    return new Uint8Array(hashBuffer);

}

/**
 * Calculate the SHA384 hash
 * @param message the message to hash, can be a string, DataView or Uint8Array
 * @returns the SHA384 hash as a hex string
 */
export async function sha384____(message: string|DataView|Uint8Array): Promise<Uint8Array> {

    let hashBuffer: ArrayBuffer | null;

    if (typeof message === 'string')
        hashBuffer = await crypto.subtle.digest('SHA-384', new TextEncoder().encode(message));
    else
        hashBuffer = await crypto.subtle.digest('SHA-384', message as BufferSource);

    return new Uint8Array(hashBuffer);
}

/**
 * Calculate the SHA512 hash
 * @param message the message to hash, can be a string, DataView or Uint8Array
 * @returns the SHA512 hash as a hex string
 */
export async function sha512____(message: string|DataView|Uint8Array): Promise<Uint8Array> {

    let hashBuffer: ArrayBuffer | null;

    if (typeof message === 'string')
        hashBuffer = await crypto.subtle.digest('SHA-512', new TextEncoder().encode(message));
    else
        hashBuffer = await crypto.subtle.digest('SHA-512', message as BufferSource);

    return new Uint8Array(hashBuffer);

}

/** Half of a Unicode character: a surrogate without its other half. UTF-8 cannot
 * represent it, and RFC 8785 and RFC 7493 (I-JSON) do not allow it. */
export function hasUnpairedSurrogate(text: string): boolean {
    return /[\uD800-\uDFFF]/u.test(text);
}

export class UnpairedSurrogateError extends SyntaxError {
    public constructor() {
        super("JSON text contains half of a Unicode character (unpaired surrogate)");
        this.name = "UnpairedSurrogateError";
    }
}

/** JSON.parse for data from outside. It refuses unpaired surrogates in texts and
 * names, which can neither be signed nor be hashed as canonical JSON. */
export function parseJSONText(rawJSON: string): unknown {

    const parsed: unknown = JSON.parse(rawJSON);

    // Without such an escape or character there is nothing to look for.
    if (/\\u[dD][89a-fA-F]|[\uD800-\uDFFF]/u.test(rawJSON))
        JSON.parse(rawJSON, (name, value: unknown) => {
            if (hasUnpairedSurrogate(name) || (typeof value === "string" && hasUnpairedSurrogate(value)))
                throw new UnpairedSurrogateError();
            return value;
        });

    return parsed;

}

type JSONScanFrame =
    | { readonly kind: "object"; readonly keys: Set<string>; expectKey: boolean; member: string; start: number }
    | { readonly kind: "array"; member: number };

/**
 * Parses a JSON document and rejects any object containing duplicate member names
 * (including Unicode-escaped aliases such as `"\\u0052V"` vs. `"RV"`).
 * Prevents parser-differential attacks on signed JSON payloads such as OCMF.
 * Unpaired surrogates are refused as well.
 */
export function parseJSONWithoutDuplicateKeys(rawJSON: string, originalObjects?: WeakMap<object, string>): unknown {

    const parsed = parseJSONText(rawJSON);

    const stack: JSONScanFrame[] = [];
    const length = rawJSON.length;
    let index = 0;

    while (index < length)
    {
        const ch = rawJSON.charCodeAt(index);

        if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d)
        {
            index++;
            continue;
        }

        if (ch === 0x7b) // '{'
        {
            stack.push({ kind: "object", keys: new Set<string>(), expectKey: true, member: "", start: index });
            index++;
            continue;
        }

        if (ch === 0x7d) // '}'
        {
            const frame = stack.pop();
            // Embedded proofs and bootstrap statements can be nested under chargingSessions[i].
            // Retain original number spellings for signature verification, with bounded traversal depth.
            if (originalObjects && frame?.kind === "object" && stack.length <= 6) {
                let item = parsed;
                for (const parent of stack) item = (item as Record<string, unknown>)[parent.member];
                if (typeof item === "object" && item !== null)
                    originalObjects.set(item, rawJSON.slice(frame.start, index + 1));
            }
            index++;
            continue;
        }

        if (ch === 0x5b) // '['
        {
            stack.push({ kind: "array", member: 0 });
            index++;
            continue;
        }

        if (ch === 0x5d) // ']'
        {
            stack.pop();
            index++;
            continue;
        }

        if (ch === 0x2c) // ','
        {
            const top = stack[stack.length - 1];
            if (top?.kind === "object")
                top.expectKey = true;
            else if (top?.kind === "array")
                top.member++;
            index++;
            continue;
        }

        if (ch === 0x3a) // ':'
        {
            const top = stack[stack.length - 1];
            if (top?.kind === "object")
                top.expectKey = false;
            index++;
            continue;
        }

        if (ch === 0x22) // '"'
        {
            const start = index++;
            while (index < length)
            {
                const sc = rawJSON.charCodeAt(index);
                if (sc === 0x5c) // '\\'
                {
                    index += 2;
                    continue;
                }
                if (sc === 0x22) // '"'
                {
                    index++;
                    break;
                }
                index++;
            }

            const top = stack[stack.length - 1];
            if (top?.kind === "object" && top.expectKey)
            {
                const decodedKey = JSON.parse(rawJSON.slice(start, index)) as string;
                if (top.keys.has(decodedKey))
                    throw new SyntaxError(`Duplicate JSON property key: ${decodedKey}`);
                top.keys.add(decodedKey);
                top.member = decodedKey;
                top.expectKey = false;
            }
            continue;
        }

        index++;
    }

    return parsed;

}
