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

import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { bytesEqual, CoseCurves, CoseKey } from "@vanaheimr/cose";
import { readDERElement, decodeOID, decodeDERECDSASignature } from "./ASN1";
import { instant, type EvidenceHash } from "./EvidenceTimestamps";

// Closed DER profile. The application authenticates an exact TSA leaf out of band.
// Never choose a key from the untrusted certificates carried inside SignedData.
const tst = "1.2.840.113549.1.9.16.1.4";
const sha2 = "2.16.840.1.101.3.4.2.";
const rsa = "1.2.840.113549.1.1.";
const maxToken = 65536;

function requireDER(ok: boolean): void {
    if (!ok) throw new Error("Invalid or unsupported RFC 3161 evidence");
}

class Reader {
    private offset = 0;
    constructor(private readonly data: Uint8Array) {}
    get tag(): number | undefined { return this.data[this.offset]; }
    done(): void { requireDER(this.offset === this.data.length); }
    take(tag: number, full = false): Uint8Array {
        const start = this.offset;
        const el = readDERElement(this.data, start);
        requireDER(el.tag === tag);
        this.offset = el.nextOffset;
        return full ? this.data.subarray(start, this.offset) : el.value;
    }
    group(tag = 48): Reader { return new Reader(this.take(tag)); }
    only(tag = 48): Reader {
        const inner = this.group(tag);
        this.done();
        return inner;
    }
    oid(): string { return decodeOID(this.take(6)); }
    integer(tag = 2): number {
        const bytes = this.take(tag);
        const first = bytes[0] ?? 255;
        requireDER(bytes.length <= 6 && first < 128 && (bytes.length === 1 || first > 0 || (bytes[1] ?? 0) >= 128));
        return bytes.reduce((n, b) => 256 * n + b, 0);
    }
    algorithm(): string {
        const seq = this.group();
        const oid = seq.oid();
        if (seq.tag === 5) requireDER(seq.take(5).length === 0);
        seq.done();
        return oid;
    }
}

function timestamp(r: Reader, utc = false): { ms: number; extra: number } {
    let text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(r.take(utc ? 23 : 24));
    if (utc) text = (Number(text.slice(0, 2)) >= 50 ? "19" : "20") + text;
    const match = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.(\d{0,8}[1-9]))?Z$/u.exec(text);
    if (!match || (utc && match[7] !== undefined)) throw new Error("Invalid TSA time");
    const fraction = (match[7] ?? "").padEnd(9, "0");
    const formatted = match.slice(1, 4).join("-") + "T" + match.slice(4, 7).join(":") + "." + fraction.slice(0, 3) + "Z";
    const ms = Date.parse(formatted);
    requireDER(Number.isFinite(ms) && new Date(ms).toISOString() === formatted);
    return { ms, extra: Number(fraction.slice(3)) };
}

function leaf(der: Uint8Array): { issuer: Uint8Array; serial: Uint8Array; subject: Uint8Array; spki: Uint8Array; from: number; until: number } {
    requireDER(der.length <= maxToken);
    const cert = new Reader(der).only();
    const tbs = cert.group();
    cert.take(48);
    cert.take(3);
    cert.done();
    const version = tbs.group(160);
    requireDER(version.integer() === 2);
    version.done();
    const serial = tbs.take(2);
    tbs.take(48);
    const issuer = tbs.take(48);
    const validity = tbs.group();
    const from = timestamp(validity, validity.tag === 23).ms;
    const until = timestamp(validity, validity.tag === 23).ms;
    validity.done();
    const subject = tbs.take(48);
    const spki = tbs.take(48, true);
    const extensions = tbs.only(163).only();
    const seen = new Set<string>();
    while (extensions.tag !== undefined) {
        const ext = extensions.group();
        const oid = ext.oid();
        requireDER(!seen.has(oid));
        seen.add(oid);
        const critical = ext.tag === 1;
        if (critical) requireDER(bytesToHex(ext.take(1)) === "ff");
        const content = ext.take(4);
        ext.done();
        if (oid === "2.5.29.37") {
            const eku = new Reader(content).only();
            requireDER(critical && eku.oid() === "1.3.6.1.5.5.7.3.8");
            eku.done();
        } else if (oid === "2.5.29.15") {
            const bits = new Reader(content).take(3);
            requireDER(((bits[1] ?? 0) & 0xc0) !== 0);
        } else if (oid === "2.5.29.19") new Reader(content).only().done();
        else requireDER(!critical);
    }
    requireDER(seen.has("2.5.29.37"));
    return { issuer, serial, subject, spki, from, until };
}

export function tsaPublicKey(certificate: Uint8Array): Uint8Array {
    const spki = new Reader(leaf(certificate).spki).only();
    spki.take(48);
    const bits = spki.take(3);
    spki.done();
    requireDER(bits[0] === 0 && (bits[1] === 48 || (bits[1] === 4 && bits.length === 66)));
    return bits.subarray(1);
}

/**
 * The public key of a pinned TSA leaf as a COSE key without an algorithm, to
 * recognize the same key as another signer. RSA and P-256 keys only.
 */
export function tsaCoseKey(certificate: Uint8Array): CoseKey {
    const spki = new Reader(leaf(certificate).spki).only();
    const algorithm = spki.group();
    const oid = algorithm.oid();
    if (oid === rsa + "1") requireDER(algorithm.take(5).length === 0);
    else requireDER(oid === "1.2.840.10045.2.1" && algorithm.oid() === "1.2.840.10045.3.1.7");
    algorithm.done();
    const bits = spki.take(3);
    spki.done();
    requireDER(bits[0] === 0);
    if (oid !== rsa + "1") {
        requireDER(bits[1] === 4 && bits.length === 66);
        return CoseKey.fromCoordinates(CoseCurves.P256, bits.slice(2, 34), bits.slice(34));
    }
    const rsaKey = new Reader(bits.subarray(1)).only();
    const magnitude = (value: Uint8Array): Uint8Array => {
        let start = 0;
        while (start < value.length - 1 && value[start] === 0) start++;
        return value.slice(start);
    };
    const n = magnitude(rsaKey.take(2)), e = magnitude(rsaKey.take(2));
    rsaKey.done();
    return CoseKey.fromRsaPublicKey(n, e);
}

export function rfc3161KeyId(certificate: Uint8Array): string {
    return bytesToHex(sha256(leaf(certificate).spki));
}

export function createRFC3161Request(data: Uint8Array, hash: EvidenceHash = "SHA-384"): Uint8Array {
    requireDER(["SHA-384", "SHA-512"].includes(hash));
    const imprint = (hash === "SHA-384" ? sha384 : sha512)(data);
    const algorithm = hexToBytes("300d06096086480165030402" + (hash === "SHA-384" ? "02" : "03") + "0500");
    // All lengths in this fixed TimeStampReq profile fit in one DER length octet.
    return Uint8Array.of(48, imprint.length + 25, 2, 1, 1, 48, imprint.length + 17, ...algorithm, 4, imprint.length,
                         ...imprint, 1, 1, 255);
}

export interface IRFC3161Timestamp {
    readonly issuedAt: number;
    readonly uncertaintyMs: number;
    readonly hash: EvidenceHash;
    readonly algorithm: string;
    readonly serial: string;
    readonly policyOid: string;
}

function accuracy(r: Reader): number {
    let micros = 0;
    if (r.tag === undefined) throw new Error("Missing TSA accuracy");
    if (r.tag === 2) micros = r.integer() * 1_000_000;
    for (const tag of [128, 129]) {
        if (r.tag !== tag) continue;
        const part = r.integer(tag);
        requireDER(part > 0 && part < 1000);
        micros += part * (tag === 128 ? 1000 : 1);
    }
    r.done();
    requireDER(Number.isSafeInteger(micros) && micros <= 86_400_000_000);
    return micros;
}

function parseInfo(raw: Uint8Array, data: Uint8Array, cert: ReturnType<typeof leaf>, policyOid: string): Omit<IRFC3161Timestamp, "algorithm"> {
    const info = new Reader(raw).only();
    requireDER(info.integer() === 1 && info.oid() === policyOid);
    const imprint = info.group();
    const oid = imprint.algorithm();
    requireDER(oid === sha2 + "2" || oid === sha2 + "3");
    const hash = oid === sha2 + "2" ? "SHA-384" : "SHA-512";
    requireDER(bytesEqual(imprint.take(4), (hash === "SHA-384" ? sha384 : sha512)(data)));
    imprint.done();
    const serial = bytesToHex(info.take(2));
    requireDER(/^(?:00[89a-f]|[0-7][0-9a-f])/u.test(serial) && !/^00(?:[0-7]|$)/u.test(serial) && serial.length <= 42);
    const { ms: issuedAt, extra } = timestamp(info);
    const uncertaintyMs = Math.ceil((accuracy(info.group()) * 1000 + extra) / 1_000_000);
    requireDER(instant(issuedAt - uncertaintyMs) && instant(issuedAt + uncertaintyMs) &&
        issuedAt - uncertaintyMs >= cert.from && issuedAt + uncertaintyMs <= cert.until);
    if (info.tag === 1) requireDER(bytesToHex(info.take(1)) === "ff");
    if (info.tag === 160) {
        const name = info.group(160).only(164);
        requireDER(bytesEqual(name.take(48), cert.subject));
        name.done();
    }
    info.done();
    return { issuedAt, uncertaintyMs, policyOid, hash, serial };
}

function checkAttributes(raw: Uint8Array, payload: Uint8Array, certificate: Uint8Array): void {
    const attrs = new Reader(raw).only(160);
    const prefix = "1.2.840.113549.1.9.";
    const ess = prefix + "16.2.47";
    const seen = new Set<string>();
    let previous = "";
    while (attrs.tag !== undefined) {
        const encoded = attrs.take(48, true);
        const hex = bytesToHex(encoded);
        requireDER(previous < hex);
        previous = hex;
        const attr = new Reader(encoded).only();
        const name = attr.oid();
        requireDER(!seen.has(name));
        seen.add(name);
        const value = attr.only(49);
        if (name === prefix + "3") requireDER(value.oid() === tst);
        else if (name === prefix + "4") requireDER(bytesEqual(value.take(4), sha256(payload)));
        else if (name === prefix + "5") timestamp(value, value.tag === 23);
        else if (name === ess) {
            const id = value.only().only().only();
            requireDER(bytesEqual(id.take(4), sha256(certificate)));
            id.done();
        } else throw new Error("Unsupported TSA signed attribute");
        value.done();
    }
    requireDER(seen.has(prefix + "3") && seen.has(prefix + "4") && seen.has(ess));
}

async function verifyCMS(spki: Uint8Array, attrs: Uint8Array, signature: Uint8Array, oid: string): Promise<string> {
    const data = Uint8Array.from(attrs);
    data[0] = 49; // CMS signs the universal SET OF encoding of SignedAttributes.
    const subtle = globalThis.crypto.subtle;
    if (oid === rsa + "1" || oid === rsa + "11") {
        const name = "RSASSA-PKCS1-v1_5";
        const key = await subtle.importKey("spki", Uint8Array.from(spki), { name, hash: "SHA-256" }, false, ["verify"]);
        requireDER((key.algorithm as RsaKeyAlgorithm).modulusLength >= 2048 &&
            await subtle.verify(name, key, Uint8Array.from(signature), data));
        return name + "-SHA256";
    }
    requireDER(oid === "1.2.840.10045.4.3.2");
    const { rHex, sHex } = decodeDERECDSASignature(signature);
    requireDER(rHex.length <= 64 && sHex.length <= 64);
    const compact = hexToBytes(rHex.padStart(64, "0") + sHex.padStart(64, "0"));
    const key = await subtle.importKey("spki", Uint8Array.from(spki), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    requireDER(await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, Uint8Array.from(compact), data));
    return "ECDSA-secp256r1-SHA256";
}

/** Offline, single-signer TimeStampResp or ContentInfo, with an independently authorized TSA certificate. */
export async function verifyRFC3161Token(token: Uint8Array, data: Uint8Array, certificate: Uint8Array,
                                        policyOid: string): Promise<IRFC3161Timestamp> {
    requireDER(token.length <= maxToken);
    const cert = leaf(certificate);
    let cms = new Reader(token).only();
    if (cms.tag === 48) {
        const status = cms.group();
        requireDER(status.integer() === 0);
        status.done();
        cms = cms.only();
    }
    requireDER(cms.oid() === "1.2.840.113549.1.7.2");
    const signed = cms.only(160).only();
    requireDER(signed.integer() === 3);
    const algs = signed.group(49);
    requireDER(algs.algorithm() === sha2 + "1");
    algs.done();
    const content = signed.group();
    requireDER(content.oid() === tst);
    const wrapped = content.only(160);
    const payload = wrapped.take(4);
    wrapped.done();
    const info = parseInfo(payload, data, cert, policyOid);
    if (signed.tag === 160) {
        const carried = signed.group(160);
        requireDER(bytesEqual(carried.take(48, true), certificate));
        carried.done();
    }
    const signer = signed.only(49).only();
    requireDER(signer.integer() === 1);
    const sid = signer.group();
    requireDER(bytesEqual(sid.take(48), cert.issuer) && bytesEqual(sid.take(2), cert.serial));
    sid.done();
    requireDER(signer.algorithm() === sha2 + "1");
    const attrs = signer.take(160, true);
    checkAttributes(attrs, payload, certificate);
    const oid = signer.algorithm();
    const signature = signer.take(4);
    signer.done();
    return { ...info, algorithm: await verifyCMS(cert.spki, attrs, signature, oid) };
}
