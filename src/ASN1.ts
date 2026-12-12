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

// Strict, zero-dependency ASN.1 DER decoder for the two structures needed
// across ChargyCore: SubjectPublicKeyInfo (RFC 5280) and ECDSA-Sig-Value
// (RFC 3279 / SEC 1).

const TAG_INTEGER           = 0x02;
const TAG_BIT_STRING        = 0x03;
const TAG_NULL              = 0x05;
const TAG_OBJECT_IDENTIFIER = 0x06;
const TAG_SEQUENCE          = 0x30;

export interface IDERSubjectPublicKeyInfo {
    readonly algorithmOID:  string;
    readonly parameterOID?: string;
    readonly oids:          readonly string[];
    readonly unusedBits:    number;
    readonly publicKey:     Uint8Array;
}

export interface IDERECDSASignature {
    readonly r:    bigint;
    readonly s:    bigint;
    readonly rHex: string;
    readonly sHex: string;
}

interface DERElement {
    readonly tag:        number;
    readonly value:      Uint8Array;
    readonly nextOffset: number;
}

function readDERLength(bytes: Uint8Array, offset: number): { length: number; size: number } {

    const first = bytes[offset];
    if (first === undefined)
        throw new Error("Truncated ASN.1 DER length.");

    if (first < 0x80)
        return { length: first, size: 1 };

    const count = first & 0x7f;

    // Indefinite length (0) is forbidden in DER, and lengths > 4 bytes exceed
    // any valid key or signature structure.
    if (count === 0 || count > 4)
        throw new Error("Unsupported ASN.1 DER length encoding.");

    const firstLengthByte = bytes[offset + 1];
    if (firstLengthByte === undefined)
        throw new Error("Truncated ASN.1 DER length.");

    // DER requires minimal-length encoding (no leading zero byte).
    if (firstLengthByte === 0)
        throw new Error("Non-minimal ASN.1 DER length encoding.");

    let length = 0;
    for (let index = 1; index <= count; index++)
    {
        const byte = bytes[offset + index];
        if (byte === undefined)
            throw new Error("Truncated ASN.1 DER length.");
        length = (length * 256) + byte;
    }

    // Values < 128 must use short-form length encoding in DER.
    if (length < 0x80)
        throw new Error("Non-minimal ASN.1 DER long-form length.");

    return { length, size: count + 1 };

}

export function readDERElement(bytes: Uint8Array, offset: number): DERElement {

    const tag = bytes[offset];
    if (tag === undefined)
        throw new Error("Truncated ASN.1 DER element.");

    const { length, size } = readDERLength(bytes, offset + 1);
    const valueStart       = offset + 1 + size;
    const nextOffset       = valueStart + length;

    if (nextOffset > bytes.length)
        throw new Error("Truncated ASN.1 DER value.");

    return {
        tag,
        value: bytes.subarray(valueStart, nextOffset),
        nextOffset
    };

}

export function decodeOID(bytes: Uint8Array): string {

    if (bytes.length === 0)
        throw new Error("Empty ASN.1 OBJECT IDENTIFIER.");

    const components: number[] = [];
    let   offset               = 0;

    while (offset < bytes.length)
    {
        const firstByte = bytes[offset];
        if (firstByte === undefined)
            throw new Error("Truncated ASN.1 OBJECT IDENTIFIER.");

        // X.690 §8.19.2: subidentifier must be minimally encoded (no leading 0x80).
        if (firstByte === 0x80)
            throw new Error("Non-minimal ASN.1 OBJECT IDENTIFIER subidentifier.");

        let value = 0;
        let byte: number;

        do
        {
            const next = bytes[offset++];
            if (next === undefined)
                throw new Error("Truncated ASN.1 OBJECT IDENTIFIER subidentifier.");
            byte  = next;
            value = (value * 128) + (byte & 0x7f);
            if (!Number.isSafeInteger(value))
                throw new Error("ASN.1 OBJECT IDENTIFIER component overflow.");
        }
        while ((byte & 0x80) !== 0);

        if (components.length === 0)
        {
            if (value < 40)
                components.push(0, value);
            else if (value < 80)
                components.push(1, value - 40);
            else
                components.push(2, value - 80);
        }
        else
        {
            components.push(value);
        }
    }

    return components.join(".");

}

function decodePositiveDERInteger(bytes: Uint8Array): bigint {

    if (bytes.length === 0)
        throw new Error("Empty ASN.1 DER INTEGER.");

    const first = bytes[0];
    if (first === undefined)
        throw new Error("Empty ASN.1 DER INTEGER.");

    // Sign bit set => negative integer (invalid for ECDSA r / s).
    if ((first & 0x80) !== 0)
        throw new Error("Negative ASN.1 DER INTEGER is not valid for ECDSA.");

    // DER minimal encoding: a leading 0x00 is only valid to disambiguate a high bit.
    if (bytes.length > 1 && first === 0x00)
    {
        const second = bytes[1];
        if (second === undefined || (second & 0x80) === 0)
            throw new Error("Non-minimal ASN.1 DER INTEGER encoding.");
    }

    let result = 0n;
    for (const byte of bytes)
        result = (result << 8n) | BigInt(byte);

    if (result <= 0n)
        throw new Error("ECDSA signature integer must be strictly positive.");

    return result;

}

/**
 * Decodes a DER-encoded X.509 SubjectPublicKeyInfo:
 *
 *   SubjectPublicKeyInfo ::= SEQUENCE {
 *       algorithm         AlgorithmIdentifier,
 *       subjectPublicKey  BIT STRING
 *   }
 */
export function decodeDERSubjectPublicKeyInfo(der: Uint8Array): IDERSubjectPublicKeyInfo {

    const outer = readDERElement(der, 0);
    if (outer.tag !== TAG_SEQUENCE)
        throw new Error("SubjectPublicKeyInfo must start with an ASN.1 SEQUENCE.");

    if (outer.nextOffset !== der.length)
        throw new Error("SubjectPublicKeyInfo contains trailing data.");

    const algSeq = readDERElement(outer.value, 0);
    if (algSeq.tag !== TAG_SEQUENCE)
        throw new Error("SubjectPublicKeyInfo must begin with an AlgorithmIdentifier SEQUENCE.");

    const algOIDElement = readDERElement(algSeq.value, 0);
    if (algOIDElement.tag !== TAG_OBJECT_IDENTIFIER)
        throw new Error("AlgorithmIdentifier must start with an OBJECT IDENTIFIER.");

    const algorithmOID = decodeOID(algOIDElement.value);
    let   parameterOID: string | undefined = undefined;

    if (algOIDElement.nextOffset < algSeq.value.length)
    {
        const paramElement = readDERElement(algSeq.value, algOIDElement.nextOffset);

        if (paramElement.nextOffset !== algSeq.value.length)
            throw new Error("AlgorithmIdentifier contains unexpected trailing parameters.");

        if (paramElement.tag === TAG_OBJECT_IDENTIFIER)
            parameterOID = decodeOID(paramElement.value);
        else if (paramElement.tag !== TAG_NULL || paramElement.value.length !== 0)
            throw new Error("Unsupported AlgorithmIdentifier parameter in SubjectPublicKeyInfo.");
    }

    const bitString = readDERElement(outer.value, algSeq.nextOffset);
    if (bitString.tag !== TAG_BIT_STRING)
        throw new Error("SubjectPublicKeyInfo must contain a BIT STRING.");

    if (bitString.nextOffset !== outer.value.length)
        throw new Error("SubjectPublicKeyInfo contains trailing fields.");

    const unusedBits = bitString.value[0];
    if (unusedBits === undefined)
        throw new Error("SubjectPublicKeyInfo BIT STRING is empty.");

    if (unusedBits !== 0)
        throw new Error("SubjectPublicKeyInfo BIT STRING has unused bits.");

    const publicKey = bitString.value.subarray(1);
    if (publicKey.length === 0)
        throw new Error("SubjectPublicKeyInfo contains no key material.");

    return {
        algorithmOID,
        ...(parameterOID !== undefined ? { parameterOID } : {}),
        oids: parameterOID !== undefined ? [ algorithmOID, parameterOID ] : [ algorithmOID ],
        unusedBits,
        publicKey
    };

}

/**
 * Decodes a DER-encoded ECDSA signature:
 *
 *   ECDSA-Sig-Value ::= SEQUENCE {
 *       r  INTEGER,
 *       s  INTEGER
 *   }
 */
export function decodeDERECDSASignature(der: Uint8Array): IDERECDSASignature {

    const outer = readDERElement(der, 0);
    if (outer.tag !== TAG_SEQUENCE)
        throw new Error("ECDSA signature must start with an ASN.1 SEQUENCE.");

    if (outer.nextOffset !== der.length)
        throw new Error("ECDSA signature contains trailing data.");

    const rElement = readDERElement(outer.value, 0);
    if (rElement.tag !== TAG_INTEGER)
        throw new Error("ECDSA signature must start with an INTEGER r.");

    const sElement = readDERElement(outer.value, rElement.nextOffset);
    if (sElement.tag !== TAG_INTEGER)
        throw new Error("ECDSA signature must contain an INTEGER s.");

    if (sElement.nextOffset !== outer.value.length)
        throw new Error("ECDSA signature contains trailing fields.");

    const r = decodePositiveDERInteger(rElement.value);
    const s = decodePositiveDERInteger(sElement.value);

    return {
        r,
        s,
        rHex: r.toString(16),
        sHex: s.toString(16)
    };

}
