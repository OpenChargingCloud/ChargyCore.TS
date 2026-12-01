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

import { createSign, generateKeyPairSync, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';
import Decimal from 'decimal.js';

import {
    Chargy,
    IsAChargeTransparencyRecord,
    OCMF,
    OCMFTransactionTypes,
    OCMFv1_x,
    SessionVerificationResult,
    TimeStatusTypes,
    VerificationResult,
    WarningLevel,
    getOCMFSignatureDisplay,
    getSignatureSuite,
    ocmfSessionMaterial,
    verifyHistoricalOCMFSession,
    verifyOCMFSessionWithMeterKey,
    type IChargingSession,
    type IContainerInfos,
    type IMeterKeyBinding,
    type IOCMFJSONDocument,
    type IOCMFMeasurement,
    type IOCMFMeasurementValue,
    type IOCMFv1_0MeasurementValue,
    type IOCMFv1_0Result,
    type IPublicKeyXY,
    type NobleSignatureAlgorithm
} from '../src/index';
import { createTestChargy } from './chargyTestRuntime';
import { verifyChargeData } from './testHelper';


//#region Helpers

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function encodeBase32(bytes: Uint8Array): string {
    let bits = 0;
    let value = 0;
    let output = '';
    for (const byte of bytes) {
        value = (value << 8) | byte;
        bits += 8;
        while (bits >= 5) {
            output += BASE32_ALPHABET.charAt((value >>> (bits - 5)) & 31);
            bits -= 5;
        }
    }
    if (bits > 0)
        output += BASE32_ALPHABET.charAt((value << (5 - bits)) & 31);
    while (output.length % 8 !== 0)
        output += '=';
    return output;
}

interface ECKeyFixture {
    readonly privateKey: KeyObject;
    readonly spkiDer:    Buffer;
    readonly spkiHex:    string;
    readonly spkiBase64: string;
    readonly spkiBase32: string;
}

function generateECKey(namedCurve: 'prime256v1' | 'secp256k1' | 'secp384r1' | 'secp521r1'): ECKeyFixture {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve });
    const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
    return {
        privateKey,
        spkiDer,
        spkiHex:    spkiDer.toString('hex'),
        spkiBase64: spkiDer.toString('base64'),
        spkiBase32: encodeBase32(spkiDer)
    };
}

function signOCMFECDSA(payload: Record<string, unknown>,
                       key: ECKeyFixture,
                       sa: string,
                       hashAlg: 'sha256' | 'sha384' | 'sha512',
                       se: 'hex' | 'base64' = 'hex',
                       extraSigFields: Record<string, unknown> = {}): string {
    const rawPayload = JSON.stringify(payload);
    const signer = createSign(hashAlg);
    signer.update(rawPayload);
    signer.end();
    const derSig = signer.sign(key.privateKey);
    const sigObj: Record<string, unknown> = {
        SA: sa,
        ...(se !== 'hex' ? { SE: se } : {}),
        SD: derSig.toString(se),
        ...extraSigFields
    };
    return `OCMF|${rawPayload}|${JSON.stringify(sigObj)}`;
}

function signOCMFNoble(payload: Record<string, unknown>,
                       ocmfSA: 'EdDSA-Ed25519' | 'EdDSA-Ed448' | 'ML-DSA-44',
                       nobleAlg: NobleSignatureAlgorithm,
                       se: 'hex' | 'base64' = 'hex'): { ocmf: string; publicKeyHex: string; publicKeyBase64: string } {
    const suite = getSignatureSuite(nobleAlg);
    const keyPair = suite.generateKeyPair();
    if (keyPair.publicKey === undefined)
        throw new Error(`Missing publicKey for ${nobleAlg}`);
    const rawPayload = JSON.stringify(payload);
    const sigBytes = suite.sign(new TextEncoder().encode(rawPayload), keyPair.privateKey);
    const sigObj: Record<string, unknown> = {
        SA: ocmfSA,
        ...(se !== 'hex' ? { SE: se } : {}),
        SD: Buffer.from(sigBytes).toString(se)
    };
    return {
        ocmf:            `OCMF|${rawPayload}|${JSON.stringify(sigObj)}`,
        publicKeyHex:    Buffer.from(keyPair.publicKey).toString('hex'),
        publicKeyBase64: Buffer.from(keyPair.publicKey).toString('base64')
    };
}

function makeBasePayload(overrides: Record<string, unknown> = {}): Record<string, unknown> {
    return {
        FV: '1.4',
        GI: 'TestGW',
        GS: 'GW-001',
        GV: '1.0',
        PG: 'T1',
        MV: 'TestVendor',
        MM: 'TestModel',
        MS: 'MS-100',
        MF: '2.0',
        IS: true,
        IL: 'VERIFIED',
        IF: ['RFID_PLAIN'],
        IT: 'ISO14443',
        ID: 'DEADBEEF',
        CT: 'EVSEID',
        CI: 'DE*TEST*E1',
        RD: [
            {
                TM: '2026-06-01T10:00:00,000+0000 S',
                TX: 'B',
                RV: 10.5,
                RI: '1-b:1.8.0',
                RU: 'kWh',
                RT: 'AC',
                EF: '',
                ST: 'G'
            },
            {
                TM: '2026-06-01T10:30:00,000+0000 S',
                TX: 'E',
                RV: 25.5,
                RI: '1-b:1.8.0',
                RU: 'kWh',
                RT: 'AC',
                EF: '',
                ST: 'G'
            }
        ],
        ...overrides
    };
}

//#endregion


describe('MeterKeyVerification branch coverage', () => {
    const poiText = readFileSync(new URL('./fixtures/POISession/completed-session-with-evse-proof.chargy', import.meta.url), 'utf8');
    const poiRaw = JSON.parse(poiText) as { publicKey: string };
    const metadata = JSON.parse(readFileSync(new URL('./fixtures/POISession/provenance.json', import.meta.url), 'utf8')) as {
        generatedAt: string; attestationsValidUntil: string; evseId: string; meterSerial: string; meterKeyId: string;
    };
    const at = Date.parse(metadata.generatedAt);
    const binding: IMeterKeyBinding = {
        evseId:            metadata.evseId,
        meterId:           'DE*POI*M1',
        meterSerialNumber: metadata.meterSerial,
        chargingStationId: 'DE*POI*S1',
        key: {
            id:          metadata.meterKeyId,
            canonicalId: 'provided-by-authorized-caller',
            idScheme:    'sha256-spki',
            value:       poiRaw.publicKey,
            encodings:   ['SubjectPublicKeyInfo', 'DER', 'base64'],
            algorithm:   'ECDSA-secp256r1'
        },
        evidence: {
            verifiedAt:               at,
            validUntil:               Date.parse(metadata.attestationsValidUntil),
            association:              'current-snapshot',
            roamingNetworkId:         'CHARGY-POI-DEMO',
            roamingNetworkOperatorId: 'CHARGY-DEMO-RNO',
            commitId:                 'demo',
            revision:                 1,
            treeRoot:                 'demo',
            keyStatementDigest:       'demo'
        }
    };

    async function loadPOISession(input: string = poiText): Promise<IChargingSession> {
        const result = await verifyChargeData('completed-session-with-evse-proof.chargy', input);
        if (!IsAChargeTransparencyRecord(result) || result.chargingSessions?.[0] === undefined)
            throw new Error('Missing POI fixture session');
        return result.chargingSessions[0];
    }

    test('ocmfSessionMaterial rejects missing raw documents, wrong meter count, and unsupported container key encodings', async () => {
        const emptySession: IChargingSession = { '@id': 'empty', measurements: [] };
        expect(() => ocmfSessionMaterial(emptySession)).toThrow(/Exactly one meter/);

        const noRawSession = await loadPOISession();
        const firstDoc = (noRawSession.measurements?.[0]?.values[0] as IOCMFMeasurementValue | undefined)?.ocmfDocument;
        if (firstDoc !== undefined) delete firstDoc.raw;
        expect(() => ocmfSessionMaterial(noRawSession)).toThrow(/Original OCMF documents are required/);

        const badEncodingSession = await loadPOISession();
        const secondDoc = (badEncodingSession.measurements?.[0]?.values[0] as IOCMFMeasurementValue | undefined)?.ocmfDocument;
        if (secondDoc !== undefined) {
            secondDoc.publicKey = poiRaw.publicKey;
            secondDoc.publicKeyEncoding = 'pem';
        }
        expect(() => ocmfSessionMaterial(badEncodingSession)).toThrow(/hex\/base64 SPKI/);

        const nonStringKeySession = await loadPOISession();
        const thirdDoc = (nonStringKeySession.measurements?.[0]?.values[0] as IOCMFMeasurementValue | undefined)?.ocmfDocument;
        if (thirdDoc?.publicKey !== undefined && typeof thirdDoc.publicKey !== 'string') {
            delete (thirdDoc.publicKey as { value?: string }).value;
        }
        expect(() => ocmfSessionMaterial(nonStringKeySession)).toThrow(/explicitly encoded container key/);
    });

    test('verifyOCMFSessionWithMeterKey handles meter serial conflict, unreadable/non-canonical keys, and malformed originals', async () => {
        const chargy = createTestChargy(Chargy);

        // L116: meterSerialNumber mismatch
        const serialMismatch = await verifyOCMFSessionWithMeterKey(
            chargy,
            await loadPOISession(),
            { ...binding, meterSerialNumber: 'OTHER-METER-SERIAL' },
            { now: () => at }
        );
        expect(serialMismatch.status).toBe('identity-conflict');

        // L119: unreadable authorized key (malformed hex value)
        const unreadableAuthKey = await verifyOCMFSessionWithMeterKey(
            chargy,
            await loadPOISession(),
            { ...binding, key: { ...binding.key, value: 'not-valid-hex-ZZZ', encodings: ['SubjectPublicKeyInfo', 'DER', 'hex'] } },
            { now: () => at }
        );
        expect(unreadableAuthKey.status).toBe('unsupported');

        // L123: authorized key is compressed P-256 SPKI (readable hex, but not canonical uncompressed P-256)
        const spki = Buffer.from(poiRaw.publicKey, 'base64');
        const compressedHex = '3039301306072a8648ce3d020106082a8648ce3d030107032200' +
            ((spki[spki.length - 1] ?? 0) % 2 === 0 ? '02' : '03') + spki.subarray(27, 59).toString('hex');
        const nonCanonicalAuthKey = await verifyOCMFSessionWithMeterKey(
            chargy,
            await loadPOISession(),
            { ...binding, key: { ...binding.key, value: compressedHex, encodings: ['SubjectPublicKeyInfo', 'DER', 'hex'] } },
            { now: () => at }
        );
        expect(nonCanonicalAuthKey.status).toBe('unsupported');

        // L127: undecodable container key
        const badContainerSession = await loadPOISession();
        const containerDoc = (badContainerSession.measurements?.[0]?.values[0] as IOCMFMeasurementValue | undefined)?.ocmfDocument;
        if (containerDoc !== undefined) {
            containerDoc.publicKey = 'not-valid-hex-ZZZ';
            containerDoc.publicKeyEncoding = 'hex';
        }
        const undecodableContainer = await verifyOCMFSessionWithMeterKey(chargy, badContainerSession, binding, { now: () => at });
        expect(undecodableContainer.status).toBe('unsupported');

        // L133 / L135: unparseable original OCMF raw string
        const brokenRawSession = await loadPOISession();
        for (const measurement of brokenRawSession.measurements ?? []) {
            for (const value of measurement.values) {
                const doc = (value as IOCMFMeasurementValue).ocmfDocument;
                if (doc !== undefined) doc.raw = 'OCMF|{broken-json}|{}';
            }
        }
        const brokenRaw = await verifyOCMFSessionWithMeterKey(chargy, brokenRawSession, binding, { now: () => at });
        expect(brokenRaw.status).toBe('unsupported');
    });

    test('verifyOCMFSessionWithMeterKey checks signed CT/CI identity, SA algorithm, historical coverage, and mid-check expiry', async () => {
        const chargy = createTestChargy(Chargy);
        const p256Key = generateECKey('prime256v1');

        // Build a valid P-256 OCMF session whose CT is CBIDC (not EVSEID) -> hits L145
        const cbidcOcmf = signOCMFECDSA(
            makeBasePayload({ MS: 'MS-CBIDC', CT: 'CBIDC', CI: 'ST1 C1' }),
            p256Key,
            'ECDSA-secp256r1-SHA256',
            'sha256'
        );
        const ocmfParser = new OCMF(chargy);
        const parsedCbidc = await ocmfParser.TryToParseOCMFDocuments([cbidcOcmf], p256Key.spkiBase64, 'base64');
        expect(IsAChargeTransparencyRecord(parsedCbidc)).toBe(true);
        if (!IsAChargeTransparencyRecord(parsedCbidc) || parsedCbidc.chargingSessions?.[0] === undefined)
            throw new Error('Expected CTR');

        const customBinding: IMeterKeyBinding = {
            ...binding,
            evseId:            'DE*TEST*E1',
            meterSerialNumber: 'MS-CBIDC',
            key: {
                ...binding.key,
                value:     p256Key.spkiBase64,
                encodings: ['SubjectPublicKeyInfo', 'DER', 'base64']
            }
        };
        const ctConflict = await verifyOCMFSessionWithMeterKey(chargy, parsedCbidc.chargingSessions[0], customBinding, { now: () => at });
        expect(ctConflict.status).toBe('identity-conflict');

        // Build a valid P-384 OCMF session (SA !== ECDSA-secp256r1-SHA256) -> hits L148
        const p384Key = generateECKey('secp384r1');
        const p384Ocmf = signOCMFECDSA(
            makeBasePayload({ MS: 'MS-384', CT: 'EVSEID', CI: 'DE*TEST*E1' }),
            p384Key,
            'ECDSA-secp384r1-SHA384',
            'sha384'
        );
        const parsedP384 = await ocmfParser.TryToParseOCMFDocuments([p384Ocmf], p384Key.spkiBase64, 'base64');
        expect(IsAChargeTransparencyRecord(parsedP384)).toBe(true);
        if (!IsAChargeTransparencyRecord(parsedP384) || parsedP384.chargingSessions?.[0] === undefined)
            throw new Error('Expected CTR');
        // Strip container key so it gets past container-key check to L148
        for (const m of parsedP384.chargingSessions[0].measurements ?? []) {
            for (const v of m.values) {
                const doc = (v as IOCMFMeasurementValue).ocmfDocument;
                if (doc !== undefined) delete doc.publicKey;
            }
        }
        const wrongSA = await verifyOCMFSessionWithMeterKey(
            chargy,
            parsedP384.chargingSessions[0],
            { ...customBinding, meterSerialNumber: 'MS-384' },
            { now: () => at }
        );
        expect(wrongSA.status).toBe('unsupported');

        // L150-152: historical-attestation missing a reading timestamp
        const missingTimeBinding: IMeterKeyBinding = {
            ...binding,
            evidence: {
                ...binding.evidence,
                association:      'historical-attestation',
                measurementTimes: [Date.parse('2020-01-01T00:00:00Z')]
            }
        };
        const missingTime = await verifyOCMFSessionWithMeterKey(chargy, await loadPOISession(), missingTimeBinding, { now: () => at });
        expect(missingTime.status).toBe('identity-conflict');

        // L171: evidence expires between initial check and final check
        let nowCalls = 0;
        const expiredLate = await verifyOCMFSessionWithMeterKey(
            chargy,
            await loadPOISession(),
            binding,
            { now: () => (nowCalls++ === 0 ? at : at + 48 * 3600000) }
        );
        expect(expiredLate.status).toBe('evidence-expired');

        // Reading phase 'start-only' and 'partial'
        const singleStartOcmf = signOCMFECDSA(
            makeBasePayload({
                MS: 'MS-START',
                RD: [{ TM: '2026-06-01T10:00:00,000+0000 S', TX: 'B', RV: 1, RI: '1-b:1.8.0', RU: 'kWh', RT: 'AC', EF: '', ST: 'G' }]
            }),
            p256Key,
            'ECDSA-secp256r1-SHA256',
            'sha256'
        );
        const parsedStart = await ocmfParser.TryToParseOCMFDocuments([singleStartOcmf], p256Key.spkiBase64, 'base64');
        if (!IsAChargeTransparencyRecord(parsedStart) || parsedStart.chargingSessions?.[0] === undefined)
            throw new Error('Expected start CTR');
        const startRes = await verifyOCMFSessionWithMeterKey(
            chargy,
            parsedStart.chargingSessions[0],
            { ...customBinding, meterSerialNumber: 'MS-START' },
            { now: () => at }
        );
        expect(startRes.status).toBe('verified');
        expect(startRes.readingPhase).toBe('start-only');

        const singleIntermediateOcmf = signOCMFECDSA(
            makeBasePayload({
                MS: 'MS-PART',
                RD: [{ TM: '2026-06-01T10:15:00,000+0000 S', TX: 'C', RV: 5, RI: '1-b:1.8.0', RU: 'kWh', RT: 'AC', EF: '', ST: 'G' }]
            }),
            p256Key,
            'ECDSA-secp256r1-SHA256',
            'sha256'
        );
        const parsedPart = await ocmfParser.TryToParseOCMFDocuments([singleIntermediateOcmf], p256Key.spkiBase64, 'base64');
        if (!IsAChargeTransparencyRecord(parsedPart) || parsedPart.chargingSessions?.[0] === undefined)
            throw new Error('Expected partial CTR');
        const partRes = await verifyOCMFSessionWithMeterKey(
            chargy,
            parsedPart.chargingSessions[0],
            { ...customBinding, meterSerialNumber: 'MS-PART' },
            { now: () => at }
        );
        expect(partRes.status).toBe('verified');
        expect(partRes.readingPhase).toBe('partial');
    });

    test('verifyHistoricalOCMFSession rejects one signed document switching bindings between readings', async () => {
        const chargy = createTestChargy(Chargy);
        const p256Key = generateECKey('prime256v1');
        const twoReadingOcmf = signOCMFECDSA(
            makeBasePayload({ MS: 'MS-HIST-1' }),
            p256Key,
            'ECDSA-secp256r1-SHA256',
            'sha256'
        );
        const parsed = await new OCMF(chargy).TryToParseOCMFDocuments([twoReadingOcmf], p256Key.spkiBase64, 'base64');
        if (!IsAChargeTransparencyRecord(parsed) || parsed.chargingSessions?.[0] === undefined)
            throw new Error('Expected CTR');

        const t1 = Date.parse('2026-06-01T10:00:00.000+00:00');
        const t2 = Date.parse('2026-06-01T10:30:00.000+00:00');
        const baseHistBinding: IMeterKeyBinding = {
            ...binding,
            evseId:            'DE*TEST*E1',
            meterSerialNumber: 'MS-HIST-1',
            key: {
                ...binding.key,
                value:     p256Key.spkiBase64,
                encodings: ['SubjectPublicKeyInfo', 'DER', 'base64']
            }
        };
        const p256Key2 = generateECKey('prime256v1');
        const b1: IMeterKeyBinding = {
            ...baseHistBinding,
            evidence: { ...baseHistBinding.evidence, association: 'historical-attestation', measurementTimes: [t1] }
        };
        const b2: IMeterKeyBinding = {
            ...baseHistBinding,
            key: {
                ...baseHistBinding.key,
                id:          'second-meter-key-id',
                canonicalId: 'second-meter-canonical-id',
                value:       p256Key2.spkiBase64
            },
            evidence: { ...baseHistBinding.evidence, association: 'historical-attestation', measurementTimes: [t2] }
        };

        await expect(
            verifyHistoricalOCMFSession(chargy, parsed.chargingSessions[0], [b1, b2], { now: () => at })
        ).rejects.toThrow(/cannot silently switch meter keys/);
    });
});


describe('OCMF branch coverage: algorithms, encodings, SPKI checks, validation, and details', () => {
    const p256 = generateECKey('prime256v1');
    const secp256k1 = generateECKey('secp256k1');
    const p384 = generateECKey('secp384r1');
    const p521 = generateECKey('secp521r1');

    test('verifies multi-curve ECDSA (secp256k1, P-384/SHA-256, P-384/SHA-384, P-521/SHA-512) and rejects tampered signatures', async () => {
        const chargy = createTestChargy(Chargy);
        const ocmf = new OCMF(chargy);

        const cases: ReadonlyArray<{
            sa: string;
            hash: 'sha256' | 'sha384' | 'sha512';
            key: ECKeyFixture;
            se?: 'hex' | 'base64';
        }> = [
            { sa: 'ECDSA-secp256k1-SHA256', hash: 'sha256', key: secp256k1 },
            { sa: 'ECDSA-secp384r1-SHA256', hash: 'sha256', key: p384 },
            { sa: 'ECDSA-secp384r1-SHA384', hash: 'sha384', key: p384, se: 'base64' },
            { sa: 'ECDSA-secp521r1-SHA512', hash: 'sha512', key: p521 }
        ];

        for (const item of cases) {
            const signed = signOCMFECDSA(makeBasePayload(), item.key, item.sa, item.hash, item.se ?? 'hex');
            const validRes = await ocmf.TryToParseOCMFDocuments([signed], item.key.spkiHex, 'hex');
            expect(IsAChargeTransparencyRecord(validRes), item.sa).toBe(true);
            if (IsAChargeTransparencyRecord(validRes)) {
                expect(validRes.status, item.sa).toBe(SessionVerificationResult.ValidSignature);
            }

            const tampered = signed.replace('"RV":10.5', '"RV":10.6');
            const invalidRes = await ocmf.TryToParseOCMFDocuments([tampered], item.key.spkiHex, 'hex');
            expect(IsAChargeTransparencyRecord(invalidRes), `${item.sa} tampered`).toBe(true);
            if (IsAChargeTransparencyRecord(invalidRes)) {
                expect(invalidRes.status, `${item.sa} tampered`).toBe(SessionVerificationResult.InvalidSignature);
            }
        }
    });

    test('verifies EdDSA-Ed25519, EdDSA-Ed448, ML-DSA-44 and handles raw key decoding errors', async () => {
        const chargy = createTestChargy(Chargy);
        const ocmf = new OCMF(chargy);

        const ed25519 = signOCMFNoble(makeBasePayload(), 'EdDSA-Ed25519', 'Ed25519', 'hex');
        const ed25519Hex = await ocmf.TryToParseOCMFDocuments([ed25519.ocmf], ed25519.publicKeyHex);
        expect(IsAChargeTransparencyRecord(ed25519Hex) && ed25519Hex.status).toBe(SessionVerificationResult.ValidSignature);

        const ed25519B64 = await ocmf.TryToParseOCMFDocuments([ed25519.ocmf], ed25519.publicKeyBase64, 'base64');
        expect(IsAChargeTransparencyRecord(ed25519B64) && ed25519B64.status).toBe(SessionVerificationResult.ValidSignature);

        // Tampered Ed25519 signature
        const ed25519Tampered = await ocmf.TryToParseOCMFDocuments([ed25519.ocmf.replace('10.5', '10.6')], ed25519.publicKeyHex, 'hex');
        expect(IsAChargeTransparencyRecord(ed25519Tampered) && ed25519Tampered.status).toBe(SessionVerificationResult.InvalidSignature);

        // Malformed odd-length hex key -> TypeError -> InvalidSignature
        const badHexKey = await ocmf.TryToParseOCMFDocuments([ed25519.ocmf], 'abc', 'hex');
        expect(IsAChargeTransparencyRecord(badHexKey) && badHexKey.status).toBe(SessionVerificationResult.InvalidSignature);

        // Unsupported raw key encoding -> TypeError -> InvalidSignature
        const badRawEnc = await ocmf.TryToParseOCMFDocuments([ed25519.ocmf], ed25519.publicKeyHex, 'rot13');
        expect(IsAChargeTransparencyRecord(badRawEnc) && badRawEnc.status).toBe(SessionVerificationResult.InvalidSignature);

        // Invalid public key length for Ed25519
        const shortKey = await ocmf.TryToParseOCMFDocuments([ed25519.ocmf], '01020304', 'hex');
        expect(IsAChargeTransparencyRecord(shortKey) && shortKey.status).toBe(SessionVerificationResult.InvalidSignature);

        // Non-string IPublicKeyXY passed to Ed25519
        const xyKey: IPublicKeyXY = { algorithm: 'secp256r1', encoding: 'hex', format: 'XY', value: '00', x: '01', y: '02' };
        const xyForEd = await ocmf.TryToParseOCMFDocuments([ed25519.ocmf], xyKey);
        expect(IsAChargeTransparencyRecord(xyForEd) && xyForEd.status).toBe(SessionVerificationResult.InvalidSignature);

        // Ed448 and ML-DSA-44
        const ed448 = signOCMFNoble(makeBasePayload(), 'EdDSA-Ed448', 'Ed448', 'base64');
        const ed448Res = await ocmf.TryToParseOCMFDocuments([ed448.ocmf], ed448.publicKeyHex, 'hex');
        expect(IsAChargeTransparencyRecord(ed448Res) && ed448Res.status).toBe(SessionVerificationResult.ValidSignature);

        const mldsa44 = signOCMFNoble(makeBasePayload(), 'ML-DSA-44', 'ML-DSA-44', 'hex');
        const mldsa44Res = await ocmf.TryToParseOCMFDocuments([mldsa44.ocmf], mldsa44.publicKeyHex, 'hex');
        expect(IsAChargeTransparencyRecord(mldsa44Res) && mldsa44Res.status).toBe(SessionVerificationResult.ValidSignature);
    });

    test('handles public key encodings (explicit & guessed hex/base32/base64, IPublicKeyXY, multi-key candidates) and SPKI/SA errors', async () => {
        const chargy = createTestChargy(Chargy);
        const ocmf = new OCMF(chargy);
        const signedP256 = signOCMFECDSA(makeBasePayload(), p256, 'ECDSA-secp256r1-SHA256', 'sha256');

        // Explicit encodings
        expect(IsAChargeTransparencyRecord(await ocmf.TryToParseOCMFDocuments([signedP256], p256.spkiBase32, 'base32'))).toBe(true);
        const explicitB32 = await ocmf.TryToParseOCMFDocuments([signedP256], p256.spkiBase32, 'base32');
        expect(IsAChargeTransparencyRecord(explicitB32) && explicitB32.status).toBe(SessionVerificationResult.ValidSignature);

        // Guessed encodings (no encoding argument)
        const guessedHex = await ocmf.TryToParseOCMFDocuments([signedP256], p256.spkiHex);
        expect(IsAChargeTransparencyRecord(guessedHex) && guessedHex.status).toBe(SessionVerificationResult.ValidSignature);

        const guessedB32 = await ocmf.TryToParseOCMFDocuments([signedP256], p256.spkiBase32);
        expect(IsAChargeTransparencyRecord(guessedB32) && guessedB32.status).toBe(SessionVerificationResult.ValidSignature);

        const guessedB64 = await ocmf.TryToParseOCMFDocuments([signedP256], p256.spkiBase64);
        expect(IsAChargeTransparencyRecord(guessedB64) && guessedB64.status).toBe(SessionVerificationResult.ValidSignature);

        // Unknown public key format
        const unknownKeyFmt = await ocmf.TryToParseOCMFDocuments([signedP256], '!!!not-a-valid-encoding!!!');
        expect(IsAChargeTransparencyRecord(unknownKeyFmt)).toBe(true);
        if (IsAChargeTransparencyRecord(unknownKeyFmt)) {
            const st = unknownKeyFmt.chargingSessions?.[0]?.measurements?.[0]?.values[0]?.result?.status;
            expect(st).toBe(VerificationResult.UnknownPublicKeyFormat);
        }

        // IPublicKeyXY object directly
        const rawUncompressed = p256.spkiDer.subarray(p256.spkiDer.length - 64);
        const xyObj: IPublicKeyXY = {
            algorithm: 'secp256r1',
            encoding:  'hex',
            format:    'XY',
            value:     p256.spkiHex,
            x:         rawUncompressed.subarray(0, 32).toString('hex'),
            y:         rawUncompressed.subarray(32).toString('hex')
        };
        const xyRes = await ocmf.TryToParseOCMFDocuments([signedP256], xyObj);
        expect(IsAChargeTransparencyRecord(xyRes) && xyRes.status).toBe(SessionVerificationResult.ValidSignature);

        // Candidate array: first fails, second succeeds
        const candidateRes = await ocmf.TryToParseOCMFDocuments([signedP256], [p384.spkiHex, p256.spkiHex]);
        expect(IsAChargeTransparencyRecord(candidateRes) && candidateRes.status).toBe(SessionVerificationResult.ValidSignature);

        // SPKI validation errors -> InvalidPublicKey:
        // 1) Non-EC algorithm OID (Ed25519 SPKI passed to ECDSA)
        const edSpki = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' }).toString('hex');
        const wrongAlgOid = await ocmf.TryToParseOCMFDocuments([signedP256], edSpki, 'hex');
        expect(IsAChargeTransparencyRecord(wrongAlgOid) && wrongAlgOid.chargingSessions?.[0]?.measurements?.[0]?.values[0]?.result?.status)
            .toBe(VerificationResult.InvalidPublicKey);

        // 2) Wrong curve OID (P-384 SPKI passed to P-256 ECDSA)
        const wrongCurveOid = await ocmf.TryToParseOCMFDocuments([signedP256], p384.spkiHex, 'hex');
        expect(IsAChargeTransparencyRecord(wrongCurveOid) && wrongCurveOid.chargingSessions?.[0]?.measurements?.[0]?.values[0]?.result?.status)
            .toBe(VerificationResult.InvalidPublicKey);

        // 3) Compressed EC point (02... instead of 04...)
        const compressedSpki = '3039301306072a8648ce3d020106082a8648ce3d03010703220002' + rawUncompressed.subarray(0, 32).toString('hex');
        const compressedRes = await ocmf.TryToParseOCMFDocuments([signedP256], compressedSpki, 'hex');
        expect(IsAChargeTransparencyRecord(compressedRes) && compressedRes.chargingSessions?.[0]?.measurements?.[0]?.values[0]?.result?.status)
            .toBe(VerificationResult.InvalidPublicKey);

        // 4) Wrong coordinate length (04 + 62 bytes instead of 64)
        const shortCoordSpki = '3057301306072a8648ce3d020106082a8648ce3d03010703400004' + rawUncompressed.subarray(0, 62).toString('hex');
        const shortCoordRes = await ocmf.TryToParseOCMFDocuments([signedP256], shortCoordSpki, 'hex');
        expect(IsAChargeTransparencyRecord(shortCoordRes) && shortCoordRes.chargingSessions?.[0]?.measurements?.[0]?.values[0]?.result?.status)
            .toBe(VerificationResult.InvalidPublicKey);

        // Unsupported signature encoding SE: "rot13"
        const badSeOcmf = signOCMFECDSA(makeBasePayload(), p256, 'ECDSA-secp256r1-SHA256', 'sha256', 'hex', { SE: 'rot13' });
        const badSeRes = await ocmf.TryToParseOCMFDocuments([badSeOcmf], p256.spkiHex, 'hex');
        expect(IsAChargeTransparencyRecord(badSeRes) && badSeRes.chargingSessions?.[0]?.measurements?.[0]?.values[0]?.result?.status)
            .toBe(VerificationResult.UnknownSignatureFormat);

        // Unsupported SA values (rejected curves + unknown algorithm)
        for (const unsupportedSA of [
            'ECDSA-secp192k1-SHA256',
            'ECDSA-secp192r1-SHA256',
            'ECDSA-brainpool256r1-SHA256',
            'ECDSA-brainpool384r1-SHA256',
            'ECDSA-brainpool384r1-SHA384',
            'RSA-PSS-2048'
        ]) {
            const rawDoc = `OCMF|${JSON.stringify(makeBasePayload())}|${JSON.stringify({ SA: unsupportedSA, SD: '3006020101020101' })}`;
            const res = await ocmf.TryToParseOCMFDocuments([rawDoc], p256.spkiHex, 'hex');
            expect(IsAChargeTransparencyRecord(res), unsupportedSA).toBe(true);
            if (IsAChargeTransparencyRecord(res)) {
                expect(res.chargingSessions?.[0]?.measurements?.[0]?.values[0]?.result?.status, unsupportedSA)
                    .toBe(VerificationResult.UnknownSignatureFormat);
            }
        }
    });

    test('validates OCMF payload structure, pagination, timestamps, units, ContainerInfos, and error paths', async () => {
        const chargy = createTestChargy(Chargy);
        const ocmf = new OCMF(chargy);

        // Empty array and unparseable OCMF text
        const emptyRes = await ocmf.TryToParseOCMFDocuments([]);
        expect(IsAChargeTransparencyRecord(emptyRes)).toBe(false);
        const invalidRes = await ocmf.TryToParseOCMFDocuments(['NOT_OCMF']);
        expect(IsAChargeTransparencyRecord(invalidRes)).toBe(false);

        // Unknown format version
        const unknownFv = signOCMFECDSA(makeBasePayload({ FV: '9.9' }), p256, 'ECDSA-secp256r1-SHA256', 'sha256');
        const unknownFvRes = await ocmf.TryToParseOCMFDocuments([unknownFv], p256.spkiHex, 'hex');
        expect(IsAChargeTransparencyRecord(unknownFvRes)).toBe(false);

        // Invalid pagination prefix, non-numeric pagination counter, empty RD
        for (const override of [
            { PG: 'X1' },
            { PG: 'Tabc' },
            { RD: [] },
            { RD: [{ TM: '2026-06-01T10:00:00,000+0000', TX: 'B', RV: 1, RU: 'kWh', ST: 'G' }] },
            { RD: [{ TM: 'bad-timestamp S', TX: 'B', RV: 1, RU: 'kWh', ST: 'G' }] },
            { RD: [{ TM: '2026-06-01T10:00:00,000+0000 Z', TX: 'B', RV: 1, RU: 'kWh', ST: 'G' }] },
            { RD: [{ TM: '2026-06-01T10:00:00,000+0000 S', TX: 'Z', RV: 1, RU: 'kWh', ST: 'G' }] },
            { RD: [{ TM: '2026-06-01T10:00:00,000+0000 S', TX: 'B', RV: 1, RU: 'MW', ST: 'G' }] },
            { RD: [{ TM: '2026-06-01T10:00:00,000+0000 S', TX: 'B', RV: 1, RU: 'kWh', RT: '3P', ST: 'G' }] }
        ]) {
            const badDoc = signOCMFECDSA(makeBasePayload(override), p256, 'ECDSA-secp256r1-SHA256', 'sha256');
            const res = await ocmf.TryToParseOCMFDocuments([badDoc], p256.spkiHex, 'hex');
            expect(IsAChargeTransparencyRecord(res)).toBe(false);
        }

        // Valid fiscal pagination (F42), all four sync flags (U, I, S, R), CBIDC, CF, LC, non-Bonn TT, ContainerInfos + warnings
        const richPayload = makeBasePayload({
            PG: 'F42',
            TT: 'Custom Plain Tariff',
            CF: 'CTRL-3.1',
            LC: { LN: 'CableComp', LI: 7, LR: 12.5, LU: 'mOhm' },
            CT: 'CBIDC',
            CI: 'STATION-1 CONN-1',
            RD: [
                { TM: '2026-06-01T10:00:00,000+0000 U', TX: 'B', RV: 1.0, RI: '1-b:1.8.0', RU: 'kWh', RT: 'DC', CL: 0.25, EI: 2, EF: '', ST: 'G' },
                { TM: '2026-06-01T10:10:00,000+0000 I', TX: 'C', RV: 2.0, RI: '1-b:1.8.0', RU: 'kWh', RT: 'DC', EF: '', ST: 'G' },
                { TM: '2026-06-01T10:20:00,000+0000 R', TX: 'C', RV: 3.0, RI: '1-b:1.8.0', RU: 'kWh', RT: 'DC', EF: '', ST: 'G' },
                { TM: '2026-06-01T10:30:00,000+0000 S', TX: 'E', RV: 4.0, RI: '1-b:1.8.0', RU: 'kWh', RT: 'DC', EF: '', ST: 'G' }
            ]
        });
        const richDoc = signOCMFECDSA(richPayload, p256, 'ECDSA-secp256r1-SHA256', 'sha256');
        const containerInfos: IContainerInfos = {
            chargingStations: [
                {
                    '@id': 'STATION-1',
                    EVSEs: [{
                        '@id': 'DE*TEST*E1',
                        connectors: [{ '@id': 'CONN-1', type: 'CCS' }],
                        energyMeters: [{ '@id': 'MS-100', manufacturer: { name: 'FallbackVendor' } }]
                    }]
                },
                { '@id': 'STATION-2' }
            ],
            warnings: [{ level: WarningLevel.low, message: { en: 'Test container warning' } }]
        };
        const richRes = await ocmf.TryToParseOCMFDocuments([richDoc], p256.spkiHex, 'hex', containerInfos);
        expect(IsAChargeTransparencyRecord(richRes)).toBe(true);
        if (IsAChargeTransparencyRecord(richRes)) {
            expect(richRes.status).toBe(SessionVerificationResult.ValidSignature);
            expect(richRes.warnings?.length).toBe(1);
            expect(richRes.chargingStations?.length).toBe(2);
            expect(richRes.chargingSessions?.[0]?.Connector?.cable?.resistance).toBe(12.5);
        }

        // ContainerInfos chargingStations without CT/CI (hits else-if ContainerInfos.chargingStations)
        const noCtDoc = signOCMFECDSA(makeBasePayload({ CT: undefined, CI: undefined }), p256, 'ECDSA-secp256r1-SHA256', 'sha256');
        const noCtRes = await ocmf.TryToParseOCMFDocuments([noCtDoc], p256.spkiHex, 'hex', {
            chargingStations: [{ '@id': 'STATION-FALLBACK' }]
        });
        expect(IsAChargeTransparencyRecord(noCtRes)).toBe(true);
    });

    test('OCMFv1_x.VerifyChargingSession maps every VerificationResult and BuildMeasurementDetails resolves all dictionaries & display variants', async () => {
        const chargy = createTestChargy(Chargy);
        const verifier = new OCMFv1_x(chargy);
        const ocmf = new OCMF(chargy);

        // VerifyChargingSession with empty measurements -> Unvalidated
        const emptyVerify = await verifier.VerifyChargingSession({ '@id': 's0', measurements: [] });
        expect(emptyVerify.status).toBe(SessionVerificationResult.Unvalidated);

        // Single measurement value -> AtLeastTwoMeasurementsRequired
        const singleVal = await verifier.VerifyChargingSession({
            '@id': 's1',
            measurements: [{
                name: 'Energy',
                obis: '1-b:1.8.0',
                scale: 0,
                energyMeterId: 'M1',
                values: [{ timestamp: '2026-06-01T10:00:00Z', value: new Decimal(1) }]
            }]
        });
        expect(singleVal.status).toBe(SessionVerificationResult.AtLeastTwoMeasurementsRequired);

        // Map every VerificationResult branch in VerifyChargingSession
        const statusPairs: ReadonlyArray<[VerificationResult, SessionVerificationResult]> = [
            [VerificationResult.EnergyMeterNotFound,    SessionVerificationResult.EnergyMeterNotFound],
            [VerificationResult.UnknownSignatureFormat, SessionVerificationResult.UnknownSignatureFormat],
            [VerificationResult.PublicKeyNotFound,      SessionVerificationResult.PublicKeyNotFound],
            [VerificationResult.UnknownPublicKeyFormat, SessionVerificationResult.UnknownPublicKeyFormat],
            [VerificationResult.InvalidPublicKey,       SessionVerificationResult.InvalidPublicKey],
            [VerificationResult.InvalidSignature,       SessionVerificationResult.InvalidSignature],
            [VerificationResult.ValidSignature,         SessionVerificationResult.ValidSignature],
            [VerificationResult.Unvalidated,            SessionVerificationResult.Unvalidated]
        ];
        for (const [valStatus, expectedSessionStatus] of statusPairs) {
            const res = await verifier.VerifyChargingSession({
                '@id': `s-${valStatus}`,
                measurements: [{
                    name: 'Energy',
                    obis: '1-b:1.8.0',
                    scale: 0,
                    energyMeterId: 'M1',
                    values: [
                        { timestamp: '2026-06-01T10:00:00Z', value: new Decimal(1), result: { status: valStatus } },
                        { timestamp: '2026-06-01T10:30:00Z', value: new Decimal(2), result: { status: valStatus } }
                    ]
                }]
            });
            expect(res.status, valStatus).toBe(expectedSessionStatus);
        }

        // BuildMeasurementDetails error branch when measurement/ocmfDocument is missing
        const errDetail = await verifier.BuildMeasurementDetails({
            timestamp: '2026-06-01T10:00:00Z',
            value: new Decimal(1),
            timeSync: TimeStatusTypes.syncronized,
            transactionType: OCMFTransactionTypes.transaction,
            pagination: 1,
            status: 'G',
            statusMeter: 'G',
            secondsIndex: 0,
            paginationId: 'T1',
            logBookIndex: '0'
        });
        expect(errDetail).toBeInstanceOf(Error);

        // BuildMeasurementDetails on a complete ECDSA record + invoke every PayloadDictionary & SignatureDictionary key
        const fullDoc = signOCMFECDSA(
            makeBasePayload({
                TT: '001;EUR;0;35;0;0',
                LC: { LN: 'C', LI: 1, LR: 5, LU: 'mOhm' }
            }),
            p256,
            'ECDSA-secp256r1-SHA256',
            'sha256',
            'hex',
            { SM: 'application/x-der' }
        );
        const parsed = await ocmf.TryToParseOCMFDocuments([fullDoc], p256.spkiHex, 'hex');
        if (!IsAChargeTransparencyRecord(parsed) || parsed.chargingSessions?.[0] === undefined)
            throw new Error('Expected CTR');
        const session = parsed.chargingSessions[0];
        const measurement = session.measurements?.[0] as IOCMFMeasurement | undefined;
        const value = measurement?.values[0] as IOCMFv1_0MeasurementValue | undefined;
        if (measurement === undefined || value === undefined)
            throw new Error('Expected measurement value');
        measurement.chargingSession = session;
        value.measurement = measurement;

        const detail = await verifier.BuildMeasurementDetails(value);
        expect(detail).not.toBeInstanceOf(Error);
        if (!(detail instanceof Error) && detail.plainText.kind === 'ocmf') {
            const rdKeys = ['TM', 'TX', 'RV', 'RI', 'RU', 'RT', 'CL', 'EI', 'EF', 'ST', 'UNKNOWN_RD'];
            for (const key of rdKeys) {
                expect(detail.plainText.payloadLabelResolver('RD', key).length).toBeGreaterThan(0);
            }
            const topKeys = ['FV', 'GI', 'GS', 'GV', 'PG', 'MV', 'MM', 'MS', 'MF', 'IS', 'IL', 'IF', 'IT', 'ID', 'TT', 'LC', 'CT', 'CI', 'RD', 'UNKNOWN_TOP'];
            for (const key of topKeys) {
                expect(detail.plainText.payloadLabelResolver('', key).length).toBeGreaterThan(0);
            }
            const sigKeys = ['SA', 'SE', 'SM', 'SD', 'UNKNOWN_SIG'];
            for (const key of sigKeys) {
                expect(detail.plainText.signatureLabelResolver('', key).length).toBeGreaterThan(0);
            }
        }

        // Badge variants: PublicKeyNotFound, InvalidPublicKey, InvalidSignature
        for (const badgeStatus of [
            VerificationResult.PublicKeyNotFound,
            VerificationResult.InvalidPublicKey,
            VerificationResult.InvalidSignature
        ]) {
            value.result = { status: badgeStatus };
            const badgeDetail = await verifier.BuildMeasurementDetails(value);
            expect(badgeDetail).not.toBeInstanceOf(Error);
            if (!(badgeDetail instanceof Error)) {
                expect(badgeDetail.signatureCheck?.valid).toBe(false);
            }
        }

        // Plain string publicKey + ML-DSA raw signature display (no r/s) in BuildMeasurementDetails
        const mldsa = signOCMFNoble(makeBasePayload(), 'ML-DSA-44', 'ML-DSA-44', 'hex');
        const parsedMl = await ocmf.TryToParseOCMFDocuments([mldsa.ocmf], mldsa.publicKeyHex, 'hex');
        if (IsAChargeTransparencyRecord(parsedMl) && parsedMl.chargingSessions?.[0] !== undefined) {
            const mlSession = parsedMl.chargingSessions[0];
            const mlMeas = mlSession.measurements?.[0] as IOCMFMeasurement | undefined;
            if (mlMeas !== undefined) {
                mlMeas.chargingSession = mlSession;
                const mlVal = mlMeas.values[0] as IOCMFv1_0MeasurementValue | undefined;
                if (mlVal !== undefined) {
                    mlVal.measurement = mlMeas;
                    const mlDetail = await verifier.BuildMeasurementDetails(mlVal);
                    expect(mlDetail).not.toBeInstanceOf(Error);
                    if (!(mlDetail instanceof Error)) {
                        expect(mlDetail.publicKey?.kind).toBe('plain');
                        expect(mlDetail.expectedSignature?.kind).toBe('plain');
                    }
                }
            }
        }

        // getOCMFSignatureDisplay edge cases (short Ed25519 sig without r/s, valid Ed25519/Ed448, ML-DSA-65, ECDSA without signatureRS)
        const shortEd = getOCMFSignatureDisplay({ SA: 'EdDSA-Ed25519', SD: 'deadbeef' });
        expect(shortEd.r).toBeUndefined();
        const validEd = getOCMFSignatureDisplay({ SA: 'EdDSA-Ed25519', SD: 'aa'.repeat(64) });
        expect(validEd.r?.length).toBe(64);
        expect(validEd.s?.length).toBe(64);
        const validEd448 = getOCMFSignatureDisplay({ SA: 'EdDSA-Ed448', SD: 'bb'.repeat(114) });
        expect(validEd448.r?.length).toBe(114);
        const mldsa65Disp = getOCMFSignatureDisplay({ SA: 'ML-DSA-65', SD: 'cc'.repeat(16) });
        expect(mldsa65Disp.format).toBe('raw, hex');
        const ecdsaNoRs = getOCMFSignatureDisplay({ SA: 'ECDSA-secp256r1-SHA256', SD: '3006020101020101' });
        expect(ecdsaNoRs.format).toBe('rs, hex');
        expect(ecdsaNoRs.r).toBeUndefined();

        // Check missing publicKey + publicKeySignatures branch in BuildMeasurementDetails
        const docWithNoKey: IOCMFJSONDocument | undefined = value.ocmfDocument;
        if (docWithNoKey !== undefined) {
            docWithNoKey.publicKey = undefined;
            const resultWithPkSigs: IOCMFv1_0Result = {
                status: VerificationResult.PublicKeyNotFound,
                publicKeySignatures: [{
                    '@context': 'https://open.charging.cloud/contexts/Signature',
                    signature: 'deadbeef'
                }]
            };
            value.result = resultWithPkSigs;
            const noKeyDetail = await verifier.BuildMeasurementDetails(value);
            expect(noKeyDetail).not.toBeInstanceOf(Error);
        }
    });
});
