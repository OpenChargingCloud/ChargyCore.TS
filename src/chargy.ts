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

import { assessImportLimit, stationDeltaEnergy, stationEnergyDirection, type EnergyIssue } from './EnergyQuantities';
import { bindSource, rememberSourceFile } from './CTRSource';
import { Buffer }                           from 'buffer';
import { fileTypeFromBuffer }               from 'file-type';
import { Alfen, AlfenCrypt01 }              from './Alfen'
import { BSMCrypt01 }                       from './BSMCrypt01'
import { ChargeIT }                         from './chargeIT'
import { ChargePoint, ChargePointCrypt01 }  from './chargePoint'
import { EDL40Crypt01 }                     from './EDL40'
import { EMHCrypt01, edlXMLSessionContext } from './EMHCrypt01'
import { GDFCrypt01 }                       from './GDFCrypt01'
import { Mennekes, MennekesCrypt01 }        from './Mennekes'
import { OCMF, OCMFv1_x }                   from './OCMF'
import { PCDF, PCDFCrypt01, isPCDFText }    from './PCDF'
import { PTB }                              from './PTBContainer'
import { compositeForOID } from './OCMFKeyProfiles'
import { SAFEXML }                          from './SAFE_XML'
import { XMLContainer }                     from './XMLContainer'
import { OCPI }                             from './OCPI'
import * as chargyInterfaces                from './interfaces/chargyInterfaces'
import * as chargeTransparencyRecord        from './interfaces/IChargeTransparencyRecord'
import * as chargeTransparencyLiveLink      from './interfaces/IChargeTransparencyLiveLink'
import * as simpleURL                       from './interfaces/IURL'
import * as publicKeyInfo                   from './interfaces/IPublicKeyInfo'
import * as chargyLib                       from './interfaces/chargyLib'
import { readQRCodeTextFromImage }          from './qrCodeReader'
import { importPdfJs }                      from '#pdfjs-runtime'
import defaultValidationRules               from '../validationRules.json'
import seekBzip                             from 'seek-bzip';
import { MAX_ARCHIVE_NESTING_DEPTH, MAX_ARCHIVE_ENTRIES, MAX_DECOMPRESSED_BYTES } from "./ResourceLimits";
export { MAX_ARCHIVE_NESTING_DEPTH, MAX_ARCHIVE_ENTRIES, MAX_DECOMPRESSED_BYTES } from "./ResourceLimits";
import { resolveURL } from "./Network";

import { createCompatibleCurve }            from './SignatureCrypto'
import { decodeDERSubjectPublicKeyInfo }    from './ASN1'
import * as documentSignatures              from './DocumentSignatures'
import * as liveLinkPublicKeys              from './LiveLinkPublicKeys'
import { verifySessionEVData }              from './EVMeasurementVerification'
import { chargePointSessionContext, ocmfSessionContext, sessionVerificationDimensions } from './SessionVerification'
import { evaluateMeterKeyTrust, summarizeMeterKeyTrust } from './MeterKeyTrust'
import { evidenceFailure, indexEmbeddedProofs, resolveEmbeddedProofs, snapshotKeyPolicy, type MeterKeyPolicy, type ProofIndex } from './EmbeddedEvidence'
import {
    isDigitalCalibrationCertificateMcbor,
    isDigitalCalibrationCertificateXml,
    verifySessionDCCs,
    type IDCCDocumentInput,
    type IDCCTrustPolicy
} from './DCCVerification'

// PDF.js only fills 'content' when the bytes happen to be loaded already;
// otherwise they have to be fetched via PDFDocumentProxy.getAttachmentContent().
type PdfAttachment = {
    filename:  string;
    content?:  ArrayBuffer | Uint8Array | null | undefined;
};

function isPdfAttachment(value: unknown): value is PdfAttachment {

    if (!chargyLib.isMandatoryJSONObject(value))
        return false;

    return typeof value["filename"] === "string";

}

// Which embedded file types are extracted from a PDF/A-3 container.
const pdfAttachmentTypes: ReadonlyArray<{ extension: string, type: string, info: string }> = [
    { extension: '.chargy', type: "application/chargy",          info: "A CHARGY file extracted from a PDF/A-3 or newer attachment" },
    { extension: '.mcbor',  type: "application/vnd.ptb.dcc+cbor", info: "An mCBOR file extracted from a PDF/A-3 or newer attachment" },
    { extension: '.cbor',   type: "application/cbor",            info: "A CBOR file extracted from a PDF/A-3 or newer attachment"   },
    { extension: '.dcc',    type: "application/xml",             info: "A DCC file extracted from a PDF/A-3 or newer attachment"    },
    { extension: '.xml',    type: "application/xml",             info: "A XML file extracted from a PDF/A-3 or newer attachment"    },
    { extension: '.json',   type: "application/json",            info: "A JSON file extracted from a PDF/A-3 or newer attachment"   },
    { extension: '.csv',    type: "text/csv",                    info: "A CSV file extracted from a PDF/A-3 or newer attachment"    }
];

export interface IMeterPublicKeySignatureCheckResult {
    readonly valid:  boolean;
    readonly signer: string;
}

function meterPublicKeyFingerprint(meter: chargyInterfaces.IEnergyMeter): string {
    return (meter.publicKeys ?? [])
        .map(pk => `${typeof pk.algorithm === "string" ? pk.algorithm : pk.algorithm.name}|${pk.value.replace(/\s+/g, "").toLowerCase()}`)
        .sort()
        .join(";");
}

/**
 * A charge transparency record read from a file, without the verification
 * results its readings bring along.
 *
 * A reading's result is what this library found, never what a file says it
 * found. The parsers verify while they read and put their results on the
 * readings, and some session verifiers then only collect them: OCMF takes a
 * reading as verified by the OCMF document it came from. A record handed over
 * as JSON has no such document behind it, so a stored "ValidSignature" would
 * become the session's verdict without any signature having been checked, and
 * a reading no verifier gets to would show it as well.
 */
function withoutStoredReadingResults(CTR: chargeTransparencyRecord.IChargeTransparencyRecord): chargeTransparencyRecord.IChargeTransparencyRecord {

    const sessions: unknown = CTR.chargingSessions;

    for (const session of Array.isArray(sessions) ? sessions as unknown[] : [])
    {
        const measurements = chargyLib.asJSONObject(session)?.["measurements"];

        for (const measurement of Array.isArray(measurements) ? measurements : [])
        {
            const values = chargyLib.asJSONObject(measurement)?.["values"];

            for (const value of Array.isArray(values) ? values : [])
            {
                const reading = chargyLib.asJSONObject(value);
                if (reading !== undefined)
                    delete reading["result"];
            }
        }
    }

    return CTR;

}

// A detached key can accompany documents in the same container. Container
// identity is internal and never inferred from an untrusted JSON property.
class CompanionKeys {
    readonly raw = new Map<string, Set<string>>();
    readonly chargePoint: publicKeyInfo.IPublicKey[] = [];
    documents = 0;
}

class CompanionScopes {
    private readonly root = new CompanionKeys();
    private readonly owners = new WeakMap<object, CompanionKeys>();

    public of(file: chargyInterfaces.IFileInfo): CompanionKeys {
        return (file.data && this.owners.get(file.data)) ?? this.root;
    }

    public attach<T extends Uint8Array | ArrayBuffer | undefined>(data: T, owner: CompanionKeys): T {
        if (data) this.owners.set(data, owner);
        return data;
    }
}

class RecordIndex {
    readonly chargingPools       = new Array<chargyInterfaces.IChargingPool>();
    readonly chargingStations    = new Array<chargyInterfaces.IChargingStation>();
    readonly EVSEs               = new Array<chargyInterfaces.IEVSE>();
    readonly meters              = new Array<chargyInterfaces.IEnergyMeter>();
    readonly conflictingMeterIds = new Set<string>();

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

export class Chargy {

    //#region Data

    public  readonly i18n:             chargyLib.I18NDictionary;
    public           uiLanguages:      chargyLib.LanguageStrings;
    public  readonly validationRules:  chargyInterfaces.IValidationRules;
    public  readonly resolveURLs:      boolean;
    public  readonly urlResolver:      simpleURL.URLResolver | undefined;
    private readonly evPublicKeys:     readonly documentSignatures.IDocumentPublicKey[] | undefined;
    private readonly dccTrust:         IDCCTrustPolicy | null | undefined;

    private index = new RecordIndex();

    /**
     * Last completed input CTR (legacy compatibility property).
     * Note: Overwritten by concurrent imports on a shared `Chargy` instance; always use the returned CTR.
     */
    public  currentCTR                = {} as chargeTransparencyRecord.IChargeTransparencyRecord;
    /**
     * Last completed processed CTR (legacy compatibility property).
     * Note: Overwritten by concurrent imports on a shared `Chargy` instance; always use the returned CTR.
     */
    public  internalCTR               = {} as chargeTransparencyRecord.IChargeTransparencyRecord;

    //#endregion

    constructor(i18n:             chargyLib.I18NDictionary,
                UILanguages:      chargyLib.LanguageStrings,
                validationRules:  chargyInterfaces.IValidationRules = defaultValidationRules as chargyInterfaces.IValidationRules,
                resolveURLs:      boolean = false,
                urlResolver?:     simpleURL.URLResolver,
                evPublicKeys?:    readonly documentSignatures.IDocumentPublicKey[],
                dccTrust?:        IDCCTrustPolicy | null) {

        this.i18n             = i18n;
        this.uiLanguages      = this.NormalizeUILanguages(UILanguages);
        this.validationRules  = validationRules;
        this.resolveURLs      = resolveURLs;
        this.urlResolver      = urlResolver;
        this.evPublicKeys     = evPublicKeys;
        this.dccTrust         = dccTrust;

    }

    private async resolveURL(url: simpleURL.IURL): Promise<simpleURL.IURL> {
        return this.resolveURLs ? resolveURL(url, this.urlResolver) : url;
    }

    private fileNameWithoutExtension(fileName: string): string {

        const lastSeparator = Math.max(fileName.lastIndexOf('/'), fileName.lastIndexOf('\\'));
        const lastDot       = fileName.lastIndexOf('.');

        if (lastDot > lastSeparator)
            return fileName.substring(0, lastDot);

        return fileName;

    }

    //#region Public key methods...

    private PublicKeyIdFromFileName(path: string): string {

        const fileName = path.split(/[\\/]/).at(-1) ?? "";
        return (fileName.includes('.')
                    ? fileName.substring(0, fileName.indexOf('.'))
                    : fileName).replace(/[-_]?public[-_]?key/i, "");

    }

    private TryToParseDERPublicKey(keyId:            string,
                                   publicKeyBuffer:  Buffer): publicKeyInfo.IPublicKeyLookup & { "@id": string, "@context": string } {

        const publicKeyDER   = decodeDERSubjectPublicKeyInfo(publicKeyBuffer);
        const KeyType_OID    = publicKeyDER.algorithmOID;
        let   KeyType        = "unknown";
        switch (KeyType_OID)
        {
            case "1.2.840.10045.2.1":
                KeyType      = "ecPublicKey";   // ANSI X9.62 public key type
                break;

            case "1.3.101.112":
            case "1.3.101.113":
                KeyType      = "EdDSA";
                break;

            case "2.16.840.1.101.3.4.3.17":
            case "2.16.840.1.101.3.4.3.18":
            case "2.16.840.1.101.3.4.3.19":
                KeyType      = "ML-DSA";
                break;
        }

        const Algorithm_OID  = publicKeyDER.parameterOID ?? KeyType_OID;
        let   Algorithm      = "unknown";
        switch (Algorithm_OID)
        {

            case "1.3.101.112":
                Algorithm    = "Ed25519";
                break;

            case "1.3.101.113":
                Algorithm    = "Ed448";
                break;

            case "2.16.840.1.101.3.4.3.17":
                Algorithm    = "ML-DSA-44";
                break;

            case "2.16.840.1.101.3.4.3.18":
                Algorithm    = "ML-DSA-65";
                break;

            case "2.16.840.1.101.3.4.3.19":
                Algorithm    = "ML-DSA-87";
                break;

            // Koblitz 224-bit curve
            case "1.3.132.0.32":
                Algorithm    = "secp224k1";
                break;

            // NIST/ANSI X9.62 named 256-bit elliptic curve used with SHA256
            case "1.2.840.10045.3.1.7":
                Algorithm    = "secp256r1";    // also: ANSI prime256v1, NIST P-256
                break;

            // NIST/ANSI X9.62 named 384-bit elliptic curve used with SHA384
            case "1.3.132.0.34":
                Algorithm    = "secp384r1";    // also: ANSI prime384v1, NIST P-384
                break;

            // NIST/ANSI X9.62 named 521-bit elliptic curve used with SHA512
            case "1.3.132.0.35":
                Algorithm    = "secp521r1";    // also: ANSI prime521v1, NIST P-521
                break;

        }

        const composite = compositeForOID(KeyType_OID);
        if (composite) {
            KeyType = "Composite-ML-DSA";
            Algorithm = composite;
        }
        const publicKeyData  = publicKeyDER.publicKey;
        const expectedLength = Algorithm === "Ed25519"
                                   ? 32
                                   : Algorithm === "Ed448"
                                         ? 57
                                         : Algorithm === "ML-DSA-44"
                                               ? 1312
                                               : Algorithm === "ML-DSA-65"
                                                     ? 1952
                                                     : Algorithm === "ML-DSA-87"
                                                           ? 2592
                                                           : undefined;

        if (expectedLength !== undefined && publicKeyData.length !== expectedLength)
            throw new Error(`Invalid ${Algorithm} public key length: expected ${expectedLength} bytes, got ${publicKeyData.length}!`);

        return {
            "@id":       keyId,
            "@context":  "https://open.charging.cloud/contexts/CTR+json",
            publicKeys: [
                {
                    "@id":            keyId,
                    "@context":       "https://open.charging.cloud/contexts/publicKey+json",
                    "subject":        keyId,
                    type:       KeyType === "EdDSA" || KeyType === "ML-DSA"
                                    ? KeyType
                                    : {
                                          oid:  KeyType_OID,
                                          name: KeyType
                                      },
                    algorithm: {
                        oid:          Algorithm_OID,
                        name:         Algorithm
                    },
                    value:      chargyLib.buf2hex(publicKeyData),
                    certainty:  0
                }
            ]
        };

    }

    private IsHexEncodedPublicKeyFile(fileName:     string,
                                      textContent?: string): boolean {

        if (textContent == null)
            return false;

        const fileNameLower = fileName.toLowerCase();
        const publicKeyFile = fileNameLower.includes("publickey") ||
                              fileNameLower.includes("public-key") ||
                              fileNameLower.includes("public_key");
        const publicKeyHEX  = textContent.replace(/\s+/g, "");

        return publicKeyFile                    &&
               publicKeyHEX.length >= 80       &&
               publicKeyHEX.length % 2 === 0   &&
               publicKeyHEX.startsWith("30")   &&
               /^[0-9a-fA-F]+$/.test(publicKeyHEX);

    }

    private TryToGetPublicKeyHEX(fileName:     string,
                                 textContent?: string): string|undefined {

        if (textContent == null)
            return undefined;

        if (textContent.startsWith("-----BEGIN PUBLIC KEY-----") &&
            textContent.endsWith  ("-----END PUBLIC KEY-----"))
        {
            const publicKeyPEM = textContent.replace("-----BEGIN PUBLIC KEY-----", "").
                                             replace("-----END PUBLIC KEY-----",   "").
                                             split  ('\n').
                                             map    ((line) => line.trim()).
                                             filter ((line) => line !== '' && !line.startsWith('#')).
                                             join   ("");

            try
            {
                const publicKeyDER = Buffer.from(publicKeyPEM, 'base64');
                const publicKey    = this.TryToParseDERPublicKey(
                                              this.PublicKeyIdFromFileName(fileName),
                                              publicKeyDER
                                          ).publicKeys[0];

                const algorithm = typeof publicKey?.algorithm === "string"
                                      ? publicKey.algorithm
                                      : publicKey?.algorithm.name;

                return algorithm === "Ed25519" || algorithm === "Ed448" || algorithm?.startsWith("ML-DSA-") === true
                           ? publicKey?.value
                           : chargyLib.buf2hex(publicKeyDER);
            }
            catch
            {
                return undefined;
            }
        }

        if (this.IsHexEncodedPublicKeyFile(fileName, textContent))
        {
            try
            {
                const publicKeyDER = Buffer.from(textContent.replace(/\s+/g, ""), 'hex');
                const publicKey    = this.TryToParseDERPublicKey(
                                              this.PublicKeyIdFromFileName(fileName),
                                              publicKeyDER
                                          ).publicKeys[0];

                const algorithm = typeof publicKey?.algorithm === "string"
                                      ? publicKey.algorithm
                                      : publicKey?.algorithm.name;

                return algorithm === "Ed25519" || algorithm === "Ed448" || algorithm?.startsWith("ML-DSA-") === true
                           ? publicKey?.value
                           : chargyLib.buf2hex(publicKeyDER);
            }
            catch
            {
                return undefined;
            }
        }

        return undefined;

    }

    private TryToCreatePublicKeyLookup(processedFiles: Array<chargeTransparencyRecord.IExtendedFileInfo>): publicKeyInfo.IPublicKeyLookup|undefined {

        if (processedFiles.length === 0)
            return undefined;

        const publicKeys = new Array<publicKeyInfo.IPublicKey>();

        for (const processedFile of processedFiles)
        {

            if (chargeTransparencyRecord.IsAChargeTransparencyRecord(processedFile.result) ||
                chargeTransparencyLiveLink.IsAChargeTransparencyLiveLink(processedFile.result))
            {
                return undefined;
            }

            if (publicKeyInfo.IsAPublicKey(processedFile.result))
                publicKeys.push(processedFile.result);

            else if (publicKeyInfo.IsAPublicKeyLookup(processedFile.result))
                publicKeys.push(...processedFile.result.publicKeys);

            else
                return undefined;

        }

        if (processedFiles.length === 1 &&
            publicKeyInfo.IsAPublicKeyLookup(processedFiles[0]?.result))
        {
            return processedFiles[0].result;
        }

        return { publicKeys };

    }

    //#endregion

    //#region QR code image files...

    private normalizeMIMEType(mimeType?: string): string | undefined {

        return mimeType?.
                   split(";")[0]?.
                   trim().
                   toLowerCase();

    }

    private getQRCodeImageMIMETypeFromFileName(fileName: string): string | undefined {

        fileName = fileName.toLowerCase();

        if (fileName.endsWith(".png"))
            return "image/png";

        if (fileName.endsWith(".jpeg"))
            return "image/jpeg";

        if (fileName.endsWith(".jpg"))
            return "image/jpg";

        if (fileName.endsWith(".gif"))
            return "image/gif";

        if (fileName.endsWith(".webp"))
            return "image/webp";

        if (fileName.endsWith(".bmp"))
            return "image/bmp";

        if (fileName.endsWith(".svg"))
            return "image/svg+xml";

        return undefined;

    }

    private getQRCodeImageMIMEType(fileInfo:   chargyInterfaces.IFileInfo,
                                   mimeType?:  string): string | undefined {

        const detectedMIMEType  = this.normalizeMIMEType(mimeType);
        const declaredMIMEType  = this.normalizeMIMEType(fileInfo.type);
        const fileNameMIMEType  = this.getQRCodeImageMIMETypeFromFileName(fileInfo.name);

        if (this.isSupportedQRCodeImageFileType(detectedMIMEType))
            return detectedMIMEType;

        if (this.isSupportedQRCodeImageFileType(declaredMIMEType))
            return declaredMIMEType;

        if (fileNameMIMEType !== undefined)
            return fileNameMIMEType;

        return detectedMIMEType ?? declaredMIMEType;

    }

    private isSupportedQRCodeImageFileType(MIMEType?: string): boolean
    {

        switch (MIMEType)
        {

            case undefined:
                return false;

            case "image/png":
            case "image/jpeg":
            case "image/jpg":
            case "image/gif":
            case "image/webp":
            case "image/bmp":
            case "image/svg":
            case "image/svg+xml":
                return true;

        }

        return false;

    }

    private async expandQRCodeImageFiles(FileInfos: Array<chargyInterfaces.IFileInfo>, scopes: CompanionScopes)

        : Promise<Array<chargyInterfaces.IFileInfo>>

    {

        const expandedFileInfos = new Array<chargyInterfaces.IFileInfo>();

        for (const fileInfo of FileInfos)
        {

            const mimeType = this.getQRCodeImageMIMEType(fileInfo);

            if (fileInfo.data !=  null &&
                this.isSupportedQRCodeImageFileType(mimeType))
            {

                const qrText = await readQRCodeTextFromImage(
                                         fileInfo.data,
                                         mimeType
                                     );

                if (qrText != null)
                {

                    expandedFileInfos.push({
                        name:  this.textFileNameForQRCodeContent(fileInfo.name, qrText),
                        path:  fileInfo.path,
                        type:  "text/plain",
                        data:  scopes.attach(new TextEncoder().encode(qrText), scopes.of(fileInfo)),
                        info:  "Text extracted from QR code image"
                    });

                    continue;
                }

                expandedFileInfos.push({
                    name:       fileInfo.name,
                    path:       fileInfo.path,
                    type:       fileInfo.type,
                    data:       fileInfo.data,
                    exception:  "No QR code with charge transparency data found!"
                });

                continue;

            }

            expandedFileInfos.push(fileInfo);
        }

        return expandedFileInfos;

    }

    private textFileNameForQRCodeContent(fileName:  string,
                                         qrText:    string): string
    {

        const trimmedQRCodeText = qrText.trimStart();
        const baseFileName      = this.fileNameWithoutExtension(fileName);

        if (trimmedQRCodeText.startsWith("<?xml") || trimmedQRCodeText.startsWith("<"))
            return baseFileName + ".xml";

        if (trimmedQRCodeText.startsWith("{")     || trimmedQRCodeText.startsWith("["))
            return baseFileName + ".json";

        if (trimmedQRCodeText.startsWith("OCMF|"))
            return baseFileName + ".ocmf";

        return baseFileName + ".txt";

    }

    //#endregion

    //#region i18n...

    public SetUILanguages(UILanguages: chargyLib.LanguageStrings): void {

        this.uiLanguages = this.NormalizeUILanguages(UILanguages);

    }


    private NormalizeUILanguages(UILanguages: chargyLib.LanguageStrings): chargyLib.LanguageStrings {

        const languages = new Array<chargyLib.LanguageString>();

        for (const language of UILanguages) {

            const normalized = language.trim();

            if (normalized.length > 0 &&
                !languages.includes(normalized))
            {
                languages.push(normalized);
            }

        }

        return languages.length > 0
                   ? languages
                   : [ "en" ];

    }


    private FindBestMultilanguageText(Text: chargyLib.I18NString): string | undefined {

        for (const language of this.uiLanguages) {

            const localLanguage = Text[language];

            if (localLanguage !== undefined)
                return localLanguage;

        }

        const english = Text["en"];
        if (english !== undefined)
            return english;

        return Object.values(Text).find(value => value !== undefined);

    }


    private CompleteMultilanguageText(Text:         chargyLib.I18NString | undefined,
                                      fallbackText: string): chargyLib.I18NString {

        const result: chargyLib.I18NString = {
            ...(Text ?? {})
        };

        const fallback = this.FindBestMultilanguageText(result) ?? fallbackText;

        for (const language of this.uiLanguages)
            result[language] ??= fallback;

        return result;

    }

    public GetLocalizedMessage(Text: string): string
    {

        const multiLanguage = this.i18n[Text];

        if (multiLanguage !== undefined)
        {

            const localizedMessage = this.FindBestMultilanguageText(multiLanguage);
            if (localizedMessage !== undefined)
                return localizedMessage;

        }

        return Text;

    }

    public GetMultilanguageText(Text: string): chargyLib.I18NString
    {

        const multiLanguage = this.i18n[Text];

        return this.CompleteMultilanguageText(multiLanguage, Text);

    }

    public GetLocalizedMessageWithParameter(Text:       string,
                                            Parameter:  string | number): string
    {

        const multiLanguage = this.i18n[Text];

        if (multiLanguage !== undefined)
        {

            const localizedMessage = this.FindBestMultilanguageText(multiLanguage);
            if (localizedMessage !== undefined)
                return localizedMessage.replace("%p", String(Parameter));

        }

        return Text.replace("%p", String(Parameter));

    }

    public GetMultilanguageTextWithParameter(Text:       string,
                                             Parameter:  string | number): chargyLib.I18NString
    {

        const multiLanguage = this.i18n[Text];

        const parameterizedText: chargyLib.I18NString = {};

        if (multiLanguage !== undefined)
        {

            for (const [language, message] of Object.entries(multiLanguage)) {

                if (message !== undefined)
                    parameterizedText[language] = message.replace("%p", String(Parameter));

            }

        }

        return this.CompleteMultilanguageText(parameterizedText, Text.replace("%p", String(Parameter)));

    }

    public GetLocalizedText(data: chargyLib.I18NString|undefined): string|undefined {

        if (data == null)
            return undefined;

        return this.FindBestMultilanguageText(data);

    }

    //#endregion

    //#region GetDevices...

    public GetChargingPool: chargyInterfaces.GetChargingPoolFunc = (Id: string) => {

        for (const chargingPool of this.index.chargingPools)
        {
            if (chargingPool["@id"] === Id)
                return chargingPool;
        }

        return null;

    }

    public GetChargingStation: chargyInterfaces.GetChargingStationFunc = (Id: string) => {

        for (const chargingStation of this.index.chargingStations)
        {
            if (chargingStation["@id"] === Id)
                return chargingStation;
        }

        return null;

    }

    public GetEVSE: chargyInterfaces.GetEVSEFunc = (Id: string) => {

        for (const evse of this.index.EVSEs)
        {
            if (evse["@id"] === Id)
                return evse;
        }

        return null;

    }

    private readonly getIndexedMeter: chargyInterfaces.GetMeterFunc = id => this.index.getMeter(id);
    /**
     * Legacy instance-level meter lookup reflecting the last completed import.
     * Note: Per-call verification uses an isolated `RecordIndex`; prefer reading meters from the returned CTR.
     */
    public GetMeter: chargyInterfaces.GetMeterFunc = this.getIndexedMeter;

    //#endregion


    //#region CheckMeterPublicKeySignature(...)

    public async CheckMeterPublicKeySignatureResult(chargingStation:  chargyInterfaces.IChargingStation | null | undefined,
                                                    evse:             chargyInterfaces.IEVSE            | null | undefined,
                                                    meter:            chargyInterfaces.IEnergyMeter     | null | undefined,
                                                    publicKey:        publicKeyInfo.   IPublicKey       | null | undefined,
                                                    signature:        unknown): Promise<IMeterPublicKeySignatureCheckResult | null>
    {

        // For now: Do not enforce this feature!
        if (chargingStation == null || evse == null || meter == null || publicKey == null || signature == null)
            return null;

        // Some of the signed legacy property names (softwareVersion, sockets,
        // vendor, ...) are not part of the current interfaces, but must be
        // kept, as they are part of the signed data structure!
        const chargingStationView  = chargingStation as unknown as chargyLib.JSONObject;
        const evseView             = evse            as unknown as chargyLib.JSONObject;
        const meterView            = meter           as unknown as chargyLib.JSONObject;
        const signatureView        = chargyLib.asJSONObject(signature) ?? {};
        const signer               = chargyLib.asString(signatureView["signer"]) ?? "";

        try
        {

            const toCheck = {

                "@id":                  chargingStation["@id"],
                "description":          chargingStation.description,
                "geoLocation":          chargingStation.geoLocation,
                "address":              chargingStation.address,
                "softwareVersion":      chargingStationView["softwareVersion"],

                "EVSE": {
                    "@id":                      evse["@id"],
                    "description":              evse.description,
                    "sockets":                  evseView["sockets"],

                    "energyMeter": {
                        "@id":                      meter["@id"],
                        "vendor":                   meterView["vendor"],
                        "model":                    meter.model,
                        "firmware": {
                            "version":              meter.firmware?.version
                        },
                        "signatureFormat":          meter.signatureFormat,

                        "publicKey": {
                            "algorithm":                publicKey.algorithm,
                            "format":                   publicKey.format,
                            "value":                    publicKey.value,

                            "signature": {
                                "signer":                   signatureView["signer"],
                                "timestamp":                signatureView["timestamp"],
                                "comment":                  signatureView["comment"],
                                "algorithm":                signatureView["algorithm"],
                                "format":                   signatureView["format"]
                            }

                        }

                    }

                }

            };

            //ToDo: Checking the timestamp might be usefull!

            const sha256value = await chargyLib.sha256(JSON.stringify(toCheck));

            const result      = createCompatibleCurve('secp256r1').
                                        keyFromPublic(chargyLib.asString(signatureView["publicKey"]) ?? "", 'hex').
                                        verify       (sha256value,
                                                      signatureView["signature"]);

            if (result)
                return { valid: true, signer };


        }
        catch
        {
            console.log("Error verifying public key signature!");
        }

        return { valid: false, signer };

    }

    //#endregion

    //#region (private) decompressFiles(FileInfos)

    private async decompressFiles(FileInfos: Array<chargyInterfaces.IFileInfo>, scopes: CompanionScopes): Promise<Array<chargyInterfaces.IFileInfo>> {

        //#region Initial checks

        if (FileInfos.length == 0)
            return FileInfos;

        //#endregion

        let archiveFound:      boolean;
        let expandedFileInfos: chargyInterfaces.IFileInfo[];
        let nestingDepth       = 0;
        let totalExtractedSize = 0;

        do
        {

            archiveFound      = false;
            expandedFileInfos = new Array<chargyInterfaces.IFileInfo>();

            for (const FileInfo of FileInfos)
            {

                if (FileInfo.data != null && FileInfo.data.byteLength > 0)
                {

                    try
                    {

                        const filetype  = await fileTypeFromBuffer   (FileInfo.data);
                        const mimeType  = this.getQRCodeImageMIMEType(FileInfo, filetype?.mime);

                        if (this.isSupportedQRCodeImageFileType(mimeType))
                        {
                            expandedFileInfos.push({
                                                    name:  FileInfo.name,
                                                    data:  FileInfo.data,
                                                    type:  FileInfo.type ?? mimeType,
                                                    info:  "QR code image file"
                                                });
                            continue;
                        }

                        else if (FileInfo.name.endsWith(".chargy"))
                        {
                            expandedFileInfos.push({
                                                    name:       FileInfo.name,
                                                    data:       FileInfo.data,
                                                    info:       ".chargy file"
                                                });
                            continue;
                        }

                        else if (mimeType === "text/xml" ||
                                 mimeType === "application/xml")
                        {
                            expandedFileInfos.push({
                                                  name:  FileInfo.name,
                                                  data:  FileInfo.data,
                                                  info:  "XML file"
                                              });
                            continue;
                        }

                        else if (mimeType === "text/json" ||
                                 mimeType === "application/json")
                        {
                            expandedFileInfos.push({
                                                  name:  FileInfo.name,
                                                  data:  FileInfo.data,
                                                  info:  "JSON file"
                                              });
                            continue;
                        }

                        else if (mimeType === "application/vnd.ptb.dcc+cbor" ||
                                 mimeType === "application/cbor"             ||
                                 isDigitalCalibrationCertificateMcbor(this.toUint8Array(FileInfo.data)))
                        {
                            expandedFileInfos.push({
                                                  name:  FileInfo.name,
                                                  data:  FileInfo.data,
                                                  info:  "mCBOR file"
                                              });
                            continue;
                        }

                        else if (mimeType === "application/zip"     ||
                                 mimeType === "application/x-bzip2" ||
                                 mimeType === "application/gzip"    ||
                                 mimeType === "application/x-tar")
                        {

                            if (nestingDepth >= MAX_ARCHIVE_NESTING_DEPTH)
                            {
                                expandedFileInfos.push({
                                    name:      FileInfo.name,
                                    data:      FileInfo.data,
                                    exception: new Error(`Archive nesting depth exceeded limit (${String(MAX_ARCHIVE_NESTING_DEPTH)}).`)
                                });
                                continue;
                            }

                            try
                            {

                                const remainingEntries = MAX_ARCHIVE_ENTRIES - expandedFileInfos.length;
                                const remainingBytes   = MAX_DECOMPRESSED_BYTES - totalExtractedSize;

                                if (remainingEntries <= 0)
                                    throw new Error(`Archive entry count exceeded limit (${String(MAX_ARCHIVE_ENTRIES)}).`);

                                if (remainingBytes <= 0)
                                    throw new Error(`Decompressed archive size exceeded limit (${String(MAX_DECOMPRESSED_BYTES)} bytes).`);

                                const compressedFiles = await this.extractArchive(
                                                                  FileInfo.name,
                                                                  FileInfo.data,
                                                                  mimeType,
                                                                  remainingEntries,
                                                                  remainingBytes
                                                              );

                                if (compressedFiles.length == 0)
                                    continue;

                                // An evidence package has a separate, authenticated entry point.
                                // Do not feed its archived policies and original records to the ZIP importer.
                                if (FileInfo.name.toLowerCase().endsWith(".vep") || FileInfo.name.toLowerCase().endsWith(".vepl") ||
                                    (compressedFiles.some(f => f.path === "evidence.vep") &&
                                     compressedFiles.some(f => f.path === "timestamps/0001.cose")) ||
                                    (compressedFiles.some(f => f.path === "manifest.mcbor") &&
                                     compressedFiles.some(f => f.path === "reports/verification.mcbor")))
                                    throw new Error("Open VEP inputs with decodeVerificationEvidencePackage");

                                for (const compressedFile of compressedFiles)
                                    totalExtractedSize += compressedFile.data.byteLength;

                                if (totalExtractedSize > MAX_DECOMPRESSED_BYTES)
                                    throw new Error(`Decompressed archive size exceeded limit (${String(MAX_DECOMPRESSED_BYTES)} bytes).`);

                                if (expandedFileInfos.length + compressedFiles.length > MAX_ARCHIVE_ENTRIES)
                                    throw new Error(`Archive entry count exceeded limit (${String(MAX_ARCHIVE_ENTRIES)}).`);

                                archiveFound = true;

                                //#region A single compressed file without a path/filename, e.g. within bz2

                                if (compressedFiles.length == 1)// && compressedFiles[0].path == null)
                                {
                                    expandedFileInfos.push({
                                                          name:  FileInfo.name.substring(0, FileInfo.name.lastIndexOf('.')),
                                                          data:  scopes.attach(compressedFiles[0]?.data, scopes.of(FileInfo))
                                                      });
                                    continue;
                                }

                                //#endregion

                                //#region A chargepoint compressed archive file

                                let CTRfile: chargyLib.JSONObject | null = null;
                                let dataFile       = "";
                                let signatureFile  = "";

                                if (compressedFiles.length >= 2)
                                {

                                    for (const file of compressedFiles)
                                    {
                                        if (file.type === "file")
                                        {
                                            switch (file.path)
                                            {

                                                case "secrrct":
                                                {
                                                    try
                                                    {
                                                        dataFile = new TextDecoder('utf-8').decode(file.data);
                                                    }
                                                    catch (exception)
                                                    {
                                                        console.debug("Invalid chargepoint 'secrrct' file: " + (exception instanceof Error ? exception.message : String(exception)));
                                                    }
                                                }
                                                break;

                                                case "secrrct.sign":
                                                {
                                                    try
                                                    {
                                                        signatureFile = chargyLib.buf2hex(file.data);
                                                    }
                                                    catch (exception)
                                                    {
                                                        console.debug("Invalid chargepoint 'secrrct.sign' file: " + (exception instanceof Error ? exception.message : String(exception)));
                                                    }
                                                }
                                                break;

                                            }
                                        }

                                    }

                                    if (dataFile.     length > 0 &&
                                        signatureFile.length > 0)
                                    {
                                        try
                                        {

                                            const parsedCTRFile: unknown = JSON.parse(dataFile);
                                            if (!chargyLib.isMandatoryJSONObject(parsedCTRFile))
                                                throw new Error("Invalid chargepoint 'secrrct' JSON file!");

                                            CTRfile           = parsedCTRFile;

                                            // Save the 'original' JSON with whitespaces for later signature verification!
                                            CTRfile["original"]  = btoa(dataFile);
                                            CTRfile["signature"] = signatureFile;

                                            expandedFileInfos.push({
                                                name: FileInfo.name,
                                                data: scopes.attach(new TextEncoder().encode(JSON.stringify(CTRfile)), scopes.of(FileInfo))
                                            });

                                        }
                                        catch (exception)
                                        {
                                            console.debug("Could not parse chargepoint 'secrrct' file: " + (exception instanceof Error ? exception.message : String(exception)));
                                        }
                                        continue;
                                    }

                                }

                                //#endregion

                                //#region Multiple files

                                const container = new CompanionKeys();
                                for (const compressedFile of compressedFiles)
                                {
                                    if (compressedFile.type === "file")
                                    {
                                        expandedFileInfos.push({
                                            name: compressedFile.path.substring(compressedFile.path.lastIndexOf('/') + 1),// ?? FileInfo.name,
                                            data: scopes.attach(compressedFile.data, container)
                                        });
                                    }
                                }

                                //#endregion

                            }
                            catch (exception) {
                                console.log("Error decompressing files: " + (exception instanceof Error ? exception.message : String(exception)));
                                expandedFileInfos.push({
                                    name:      FileInfo.name,
                                    data:      FileInfo.data,
                                    exception: exception
                                });
                            }

                            continue;

                        }

                        // expandedFileInfos.push({
                        //                       name:  FileInfo.name,
                        //                       data:  FileInfo.data
                        //                   });

                        expandedFileInfos.push({
                                              name:       FileInfo.name,
                                              data:       FileInfo.data,
                                              exception:  "Unknown file type!"
                                          });
                        continue;

                    }
                    catch (exception)
                    {
                        expandedFileInfos.push({
                                              name:       FileInfo.name,
                                              data:       FileInfo.data,
                                              exception:  exception
                                          });
                    }

                }

            }

            if (archiveFound)
            {
                nestingDepth++;
                FileInfos = expandedFileInfos;
            }

        }
        while (archiveFound);

        return expandedFileInfos;

    }

    private async extractArchive(fileName:    string,
                                 data:        ArrayBuffer | Uint8Array,
                                 mimeType:    string,
                                 maxEntries:  number = MAX_ARCHIVE_ENTRIES,
                                 maxBytes:    number = MAX_DECOMPRESSED_BYTES): Promise<Array<chargyInterfaces.TarInfo>> {

        const archiveData = this.toUint8Array(data);

        if (mimeType === "application/zip")
            return this.extractZipArchive(archiveData, maxEntries, maxBytes);

        if (mimeType === "application/x-tar")
            return this.extractTarArchive(archiveData, maxEntries, maxBytes);

        if (mimeType === "application/gzip") {
            const decompressed = await this.decompressStream(archiveData, "gzip", maxBytes);
            const tarFiles     = this.extractTarArchive(decompressed, maxEntries, maxBytes);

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

        if (mimeType === "application/x-bzip2") {
            const decompressed = this.decodeBzip2WithinLimit(archiveData, maxBytes);
            const tarFiles     = this.extractTarArchive(decompressed, maxEntries, maxBytes);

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

    private extractTarArchive(data:        Uint8Array,
                              maxEntries:  number = MAX_ARCHIVE_ENTRIES,
                              maxBytes:    number = MAX_DECOMPRESSED_BYTES): Array<chargyInterfaces.TarInfo> {

        const files      = new Array<chargyInterfaces.TarInfo>();
        let   totalBytes = 0;

        for (let offset = 0; offset + 512 <= data.byteLength;) {

            const header = data.subarray(offset, offset + 512);

            if (header.every(byte => byte === 0))
                break;

            const name = this.readTarString(header, 0,   100);
            const size = this.readTarOctal (header, 124, 12);

            if (name.length === 0 || size < 0)
                break;

            const prefix    = this.readTarString(header, 345, 155);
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
                    mode:  this.readTarOctal(header, 100, 8),
                    mtime: this.readTarOctal(header, 136, 12).toString(),
                    path,
                    type:  "file"
                });
            }

            offset += 512 + Math.ceil(size / 512) * 512;

        }

        return files;

    }

    private async extractZipArchive(data:        Uint8Array,
                                    maxEntries:  number = MAX_ARCHIVE_ENTRIES,
                                    maxBytes:    number = MAX_DECOMPRESSED_BYTES): Promise<Array<chargyInterfaces.TarInfo>> {

        const files      = new Array<chargyInterfaces.TarInfo>();
        const view       = new DataView(data.buffer, data.byteOffset, data.byteLength);
        let   totalBytes = 0;

        const endOfCentralDirectory = this.findZipEndOfCentralDirectory(data);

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
                    fileData = await this.decompressStream(compressedData, "deflate-raw", remainingBytes);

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

    private decodeBzip2WithinLimit(data:     Uint8Array,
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

    private async decompressStream(data:     Uint8Array,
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

    private findZipEndOfCentralDirectory(data: Uint8Array): number {

        const view      = new DataView(data.buffer, data.byteOffset, data.byteLength);
        const maxOffset = Math.max(0, data.byteLength - 65557);

        for (let offset = data.byteLength - 22; offset >= maxOffset; offset--)
            if (view.getUint32(offset, true) === 0x06054b50)
                return offset;

        return -1;

    }

    private toUint8Array(data: ArrayBuffer | Uint8Array): Uint8Array {

        return data instanceof Uint8Array
                   ? data
                   : new Uint8Array(data);

    }

    private readTarString(data: Uint8Array, offset: number, length: number): string {

        let end = offset;

        while (end < offset + length && data[end] !== 0)
            end++;

        return new TextDecoder("utf-8").decode(data.subarray(offset, end)).trim();

    }

    private readTarOctal(data: Uint8Array, offset: number, length: number): number {

        const value = this.readTarString(data, offset, length).replace(/\0/g, "").trim();
        return value.length > 0 ? parseInt(value, 8) : 0;

    }

    //#endregion

    //#region DetectAndConvertContentFormat(FileInfos)

    public async DetectAndConvertContentFormat(FileInfos: Array<chargyInterfaces.IFileInfo>, meterKeyTrust?: MeterKeyPolicy, dccTrust?: IDCCTrustPolicy | null)

        : Promise<chargeTransparencyRecord.  IChargeTransparencyRecord   |
                  chargeTransparencyLiveLink.IChargeTransparencyLiveLink |
                  simpleURL.                    IURL                       |
                  publicKeyInfo.             IPublicKey                  |
                  publicKeyInfo.             IPublicKeyLookup            |
                  chargyInterfaces.          ISessionCryptoResult> {

        //#region Initial checks

        const keyPolicy = meterKeyTrust === undefined ? undefined : snapshotKeyPolicy(meterKeyTrust);
        const proofIndex: ProofIndex = new WeakMap();
        const scopes = new CompanionScopes();
        const embedded = keyPolicy && "verifiers" in keyPolicy ? keyPolicy : undefined;
        if (FileInfos.length == 0)
            return {
                status:    chargyInterfaces.SessionVerificationResult.NoChargeTransparencyRecordsFound,
                message:   this.GetMultilanguageText("No charge transparency records found!"),
                certainty: 0
            }

        let expandedFiles    = new Array<chargyInterfaces.IFileInfo>();
        const processedFiles = new Array<chargeTransparencyRecord.IExtendedFileInfo>();
        const companionDCCs  = new Array<IDCCDocumentInput>();
        const activeDccTrust = dccTrust !== undefined ? dccTrust : this.dccTrust;

        //#endregion

        //#region Process PDF/A-3 and compressed files

        if (FileInfos.length > 0)
        {
            for (const fileInfo of FileInfos)
            {

                //#region Process PDF/A-3 attachments

                if (fileInfo.type === "application/pdf" || fileInfo.name.endsWith(".pdf"))
                {
                    try
                    {
                        const pdfjsLib     = await importPdfJs();

                        const pdfDocument  = fileInfo.data
                                                ? await pdfjsLib.getDocument({ data: fileInfo.data }).promise
                                                : fileInfo.path != null && fileInfo.path.length > 0
                                                      ? await pdfjsLib.getDocument({ url: fileInfo.path }).promise
                                                      : null;

                        if (pdfDocument !== null)
                        {
                            // Since PDF.js 6.2 this is a Map, and its entries usually carry
                            // only metadata: the bytes are fetched lazily per attachment.
                            const attachments = await pdfDocument.getAttachments();

                            const container = new CompanionKeys();
                            for (const [attachmentId, attachmentUnknown] of attachments ?? [])
                            {

                                if (!isPdfAttachment(attachmentUnknown))
                                    continue;

                                const attachment     = attachmentUnknown;

                                const attachmentType = pdfAttachmentTypes.find(
                                                           candidate => attachment.filename.endsWith(candidate.extension)
                                                       );

                                if (attachmentType === undefined)
                                    continue;

                                const content        = attachment.content
                                                           ?? await pdfDocument.getAttachmentContent(attachmentId);

                                if (content == null)
                                    continue;

                                expandedFiles.push({
                                    name:  attachment.filename,
                                    path:  fileInfo.path,
                                    type:  attachmentType.type,
                                    data:  scopes.attach(content, container),
                                    info:  attachmentType.info
                                });

                            }
                        }
                    }
                    catch (error)
                    {
                        console.error(`Error extracting PDF/A-3 attachments: ${String(error)}`);
                    }
                }

                //#endregion

                else
                    expandedFiles.push(fileInfo);

            }
        }

        //#endregion

        expandedFiles = await this.decompressFiles(expandedFiles, scopes);
        expandedFiles = await this.expandQRCodeImageFiles(expandedFiles, scopes);

        const ambiguousKeys = new WeakSet();

        for (const expandedFile of expandedFiles)
        {

            let textContent = new TextDecoder('utf-8').decode(expandedFile.data).trim();

            // Catches EFBBBF (UTF-8 BOM) because the buffer-to-string
            // conversion translates it to FEFF (UTF-16 BOM)
            if (textContent.charCodeAt(0) === 0xFEFF)
                textContent = textContent.substring(1);

            const publicKeyHEX = this.TryToGetPublicKeyHEX(expandedFile.name, textContent);
            const scope = scopes.of(expandedFile);

            if (publicKeyHEX != null) {
                const id = this.PublicKeyIdFromFileName(expandedFile.name);
                const keys = scope.raw.get(id) ?? new Set<string>();
                keys.add(publicKeyHEX.toLowerCase());
                scope.raw.set(id, keys);
            }
            else if (/^"?OCMF/.test(textContent) || isPCDFText(textContent))
                scope.documents++;

        }

        //#region Process JSON/XML/text files

        for (const expandedFile of expandedFiles)
        {

            const processedFile  = { ...expandedFile } as chargeTransparencyRecord.IExtendedFileInfo;
            const scope = scopes.of(expandedFile);
            const candidates = scope.raw.get(this.PublicKeyIdFromFileName(processedFile.name))
                ?? (scope.documents === 1 && scope.raw.size === 1 ? scope.raw.get("") : undefined);
            const publicKeyHEX = candidates?.size === 1 ? candidates.values().next().value : undefined;
            let textContent      = new TextDecoder('utf-8').decode(expandedFile.data).trim();

            // Catches EFBBBF (UTF-8 BOM) because the buffer-to-string
            // conversion translates it to FEFF (UTF-16 BOM)
            if (textContent.charCodeAt(0) === 0xFEFF)
                textContent = textContent.substring(1);

            //#region mCBOR-DCC & XML processing...

            const rawBytes = expandedFile.data !== undefined ? this.toUint8Array(expandedFile.data) : undefined;
            if (rawBytes !== undefined && isDigitalCalibrationCertificateMcbor(rawBytes))
            {
                companionDCCs.push({
                    name: expandedFile.name,
                    xml:  rawBytes
                });
                continue;
            }

            if (textContent.startsWith("<?xml") || textContent.startsWith("<"))
            {
                if (isDigitalCalibrationCertificateXml(textContent))
                {
                    companionDCCs.push({
                        name: expandedFile.name,
                        xml:  expandedFile.data !== undefined ? this.toUint8Array(expandedFile.data) : textContent
                    });
                    continue;
                }
                try
                {

                    const XMLDocument = new DOMParser().parseFromString(textContent, "text/xml");

                    //#region XML namespace found...

                    // An empty default namespace (xmlns="") means "no namespace":
                    // the DOM specification returns null for it, as Chromium, WebKit
                    // and Node do, but Firefox returns "". Both must take the same
                    // path below, or the same file verifies in one browser only.
                    const lookedUp = XMLDocument.lookupNamespaceURI(null);
                    const xmlns    = lookedUp === "" ? null : lookedUp;
                    if (xmlns != null)
                    {

                        switch (xmlns)
                        {

                            case "http://www.mennekes.de/Mennekes.EdlVerification.xsd":
                                processedFile.result = await new Mennekes(this).tryToParseMennekesXML(XMLDocument);
                                break;

                            case "http://transparenz.software/schema/2018/07":
                            case "https://open.charging.cloud/CTR/2020/01":
                                // try
                                // {
                                    processedFile.result = await new SAFEXML(this).tryToParseSAFEXML(XMLDocument);
                                // }
                                // catch (exception)
                                // {
                                //     processedFile.result = {
                                //         status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                                //         exception:  exception,
                                //         certainty:  0
                                //     };
                                // }

                                // if (processedFile.result.status !== undefined &&
                                //     processedFile.result.status !== chargyInterfaces.SessionVerificationResult.Unvalidated)
                                // {
                                //     processedFile.result = await new XMLContainer(this).tryToParseXMLContainer(XMLDocument);
                                // }

                                break;

                        }

                    }

                    //#endregion

                    //#region ..., or plain XML.

                    else
                    {

                        // The SAFE transparency software v1.0 does not understand its own
                        // XML namespace. Therefore we have to guess the format.
                        if (XMLDocument.documentElement.localName === "signedMeterValues")
                            processedFile.result = new XMLContainer(this).tryToParseXMLContainer(XMLDocument);
                        else if (XMLDocument.documentElement.localName === "ChargingProcess" ||
                                 XMLDocument.documentElement.localName === "Billing")
                            processedFile.result = await new Mennekes(this).tryToParseMennekesXML(XMLDocument);
                        else
                            processedFile.result = await new SAFEXML(this).tryToParseSAFEXML(XMLDocument);

                    }

                    //#endregion

                } catch (exception)
                {
                    processedFile.result = {
                        status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:    this.GetMultilanguageText("UnknownOrInvalidXMLChargeTransparencyFormat"),
                        exception:  exception,
                        certainty:  0
                    }
                }
            }

            //#endregion

            //#region OCMF processing

            else if (textContent.startsWith("OCMF"))
            {

                processedFile.result = await new OCMF(this).TryToParseOCMFDocument(
                                                 textContent,
                                                 publicKeyHEX,
                                                 publicKeyHEX != null ? "hex" : undefined
                                             );

            }

            else if (textContent.startsWith("\"OCMF") && textContent.endsWith("\""))
            {

                processedFile.result = await new OCMF(this).TryToParseOCMFDocument(
                                                 textContent.substring(1, textContent.length - 1),
                                                 publicKeyHEX,
                                                 publicKeyHEX != null ? "hex" : undefined
                                             );

            }

            //#endregion

            //#region PCDF processing

            else if (isPCDFText(textContent))
            {

                processedFile.result = await new PCDF(this).TryToParsePCDFDocument(
                                                 textContent,
                                                 publicKeyHEX
                                             );

            }

            //#endregion

            //#region ALFEN processing

            else if (textContent.startsWith("AP;"))
                processedFile.result = new Alfen(this).TryToParseALFENFormat(textContent, {});

            else if (textContent.startsWith("\"AP;") && textContent.endsWith("\""))
                processedFile.result = new Alfen(this).TryToParseALFENFormat(textContent.substring(1, textContent.length - 1), {});

            //#endregion

            //#region Public key processing (PEM format)

            else if (textContent.startsWith("-----BEGIN PUBLIC KEY-----") &&
                     textContent.endsWith  ("-----END PUBLIC KEY-----"))
            {

                try
                {

                    const keyId          = this.PublicKeyIdFromFileName(processedFile.name);

                    const publicKeyPEM   = textContent.replace("-----BEGIN PUBLIC KEY-----", "").
                                                    replace("-----END PUBLIC KEY-----",   "").
                                                    split  ('\n').
                                                    map    ((line) => line.trim()).
                                                    filter ((line) => line !== '' && !line.startsWith('#')).
                                                    join   ("");

                    processedFile.result = this.TryToParseDERPublicKey(
                        keyId,
                        Buffer.from(publicKeyPEM, 'base64')
                    );

                }
                catch (exception)
                {
                    processedFile.result = {
                        status:     chargyInterfaces.SessionVerificationResult.InvalidPublicKey,
                        message:    this.GetMultilanguageText("UnknownOrInvalidPublicKeyFormat"),
                        exception:  exception,
                        certainty: 0
                    }
                }

            }

            //#endregion

            //#region Public key processing (HEX encoded DER format)

            else if (this.IsHexEncodedPublicKeyFile(processedFile.name, textContent))
            {

                try
                {

                    processedFile.result = this.TryToParseDERPublicKey(
                        this.PublicKeyIdFromFileName(processedFile.name),
                        Buffer.from(textContent.replace(/\s+/g, ""), 'hex')
                    );

                }
                catch (exception)
                {
                    processedFile.result = {
                        status:     chargyInterfaces.SessionVerificationResult.InvalidPublicKey,
                        message:    this.GetMultilanguageText("UnknownOrInvalidPublicKeyFormat"),
                        exception:  exception,
                        certainty: 0
                    }
                }

            }

            //#endregion

            //#region JSON processing

            else if (textContent.startsWith("{") && textContent.endsWith("}"))
            {
                try
                {

                    const originals = new WeakMap<object, string>();
                    const JSONContent: unknown = embedded
                        ? chargyLib.parseJSONWithoutDuplicateKeys(new TextDecoder("utf-8", { fatal: true }).decode(expandedFile.data).trim(), originals)
                        : JSON.parse(textContent);

                    if (JSONContent === null || typeof JSONContent !== "object" || !chargyLib.isMandatoryJSONObject(JSONContent))
                        throw new Error("Parsed JSON content is not a JSON object!");


                    const JSONContext = JSONContent["@context"];
                    const ctrContext  = "https://open.charging.cloud/contexts/CTR+json";

                    if (chargeTransparencyLiveLink.IsAChargeTransparencyLiveLink(JSONContent))
                    {

                        // Before anything at all is added to the document: the
                        // signatures cover every property but their own, so a
                        // timestamp defaulted first would become part of what is
                        // verified and would turn a good signature into a bad one.
                        this.verifyLiveLinkSignatures(JSONContent);

                        processedFile.result = JSONContent;

                    }

                    else if (JSONContent["format"] === "ptb") {
                        processedFile.result = await new PTB(this).TryToParsePTBContainer(JSONContent);
                        if (embedded && chargeTransparencyRecord.IsAChargeTransparencyRecord(processedFile.result))
                            indexEmbeddedProofs(JSONContent, processedFile.result, originals, proofIndex, embedded);
                    }

                    else if ((Array.isArray(JSONContext) && JSONContext.includes(ctrContext)) ||
                             (typeof JSONContext === "string" && JSONContext.startsWith(ctrContext)))
                    {
                        if (!chargeTransparencyRecord.IsAChargeTransparencyRecord(JSONContent))
                            throw new Error("Expected chargingSessions to be an array of objects with string @id. Optional begin and end must be strings.");

                        processedFile.result = withoutStoredReadingResults(JSONContent);
                        if (embedded) indexEmbeddedProofs(JSONContent, JSONContent, originals, proofIndex, embedded);
                    }

                    else if ((JSONContext === undefined || JSONContext === "") &&
                             JSONContent["encoding_method"] === "OCMF" && "signed_values" in JSONContent)
                        processedFile.result = await new OCPI(this).tryToParseOCPIFormat(JSONContent);

                    else if (chargyLib.isMandatoryString(JSONContext))
                    {

                        if (JSONContext.startsWith("https://open.charging.cloud/contexts/publicKey+json"))
                            processedFile.result = JSONContent as publicKeyInfo.IPublicKey;

                        else if (JSONContext === "https://open.charging.cloud/contexts/ocpi-2.1")
                            processedFile.result = await new OCPI(this).tryToParseOCPIFormat(JSONContent);

                        else if (JSONContext.startsWith("https://www.lichtblick.de/contexts/charging-station-json") ||
                                 JSONContext.startsWith("https://www.eneco.com/contexts/charging-station-json")     ||
                                 JSONContext.startsWith("https://www.chargeit-mobility.com/contexts/charging-station-json"))
                        {
                            processedFile.result = new ChargeIT(this).TryToParseChargeITContainerFormat(JSONContent);
                        }

                    }

                    // Some formats do not provide any context or format identifiers...
                    else
                    {

                        const results = [
                            new ChargeIT(this).   TryToParseChargeITContainerFormat(JSONContent),
                            new ChargePoint(this).TryToParseChargepointFormat      (JSONContent),
                            await new OCPI(this). tryToParseOCPIFormat             (JSONContent)
                        ];

                        //#region Filter and sort results

                        const filteredResults = results.filter((ctr) => {

                            // At this point we currently only know whether the CTR data format is correct,
                            // but NOT whether the crypto signatures are correct!
                            return chargyInterfaces.isISessionCryptoResult1(ctr);// &&
                                //ctr.status === chargyInterfaces.SessionVerificationResult.Unvalidated;

                        });

                        const sortedResults = filteredResults.sort((ctr1, ctr2) => {

                            if (ctr1.certainty > ctr2.certainty) {
                                return -1;
                            }

                            if (ctr1.certainty < ctr2.certainty) {
                                return 1;
                            }

                            return 0;

                        });

                        if (sortedResults.length >= 1 && sortedResults[0])
                            processedFile.result = sortedResults[0];

                        //#endregion

                    }

                }
                catch (exception) {
                    processedFile.result = {
                        status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:    this.GetMultilanguageText("UnknownOrInvalidJSONChargeTransparencyFormat"),
                        exception:  exception,
                        certainty:  0
                    }
                }
            }

            //#endregion

            //#region Simple URL processing

            else if (simpleURL.IsValidURL(textContent))
                processedFile.result = await this.resolveURL(
                    {
                        "@context": simpleURL.URLContext,
                        "url":      textContent
                    }
                );

            //#endregion


            // if (processedFile.result == undefined) {
            //     processedFile.result = {
            //         status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
            //         message:   this.GetMultilanguageText("UnknownOrInvalidChargeTransparencyRecord"),
            //         certainty: 0
            //     }
            // }

            if (chargeTransparencyRecord.IsAChargeTransparencyRecord(processedFile.result)) {
                rememberSourceFile(processedFile.result, expandedFile);
                if ((candidates?.size ?? 0) > 1 && (/^"?OCMF/.test(textContent) || isPCDFText(textContent)))
                    ambiguousKeys.add(processedFile.result);
            }
            else if (publicKeyInfo.IsAPublicKey(processedFile.result))
                scope.chargePoint.push(processedFile.result);
            else if (publicKeyInfo.IsAPublicKeyLookup(processedFile.result))
                for (const key of processedFile.result.publicKeys) scope.chargePoint.push(key);
            processedFiles.push(processedFile);

        }

        //#endregion


        //#region If only public key files had been found...

        const publicKeyLookup = this.TryToCreatePublicKeyLookup(processedFiles);

        if (publicKeyLookup != null)
            return publicKeyLookup;

        //#endregion


        const effectiveDccTrust: IDCCTrustPolicy | undefined = activeDccTrust === null
            ? undefined
            : activeDccTrust === undefined
                ? { trustedKeys: [], ...(companionDCCs.length > 0 ? { certificates: companionDCCs } : {}) }
                : companionDCCs.length === 0
                    ? activeDccTrust
                    : { ...activeDccTrust, certificates: [...(activeDccTrust.certificates ?? []), ...companionDCCs] };

        if (processedFiles.length === 0 && companionDCCs.length > 0)
            return {
                status:    chargyInterfaces.SessionVerificationResult.NoChargeTransparencyRecordsFound,
                message:   this.GetMultilanguageText("No charge transparency records found!"),
                certainty: 0
            };

        //#region If a single CTR had been found...

        if (processedFiles.length == 1)
        {

            const processedFile = chargyLib.getFirstArrayElement(processedFiles, "Missing processed file");

            if (chargeTransparencyRecord.IsAChargeTransparencyRecord(processedFile.result))
                return this.processChargeTransparencyRecord(processedFile.result, keyPolicy, proofIndex, undefined, effectiveDccTrust);

            if (chargeTransparencyLiveLink.IsAChargeTransparencyLiveLink(processedFile.result))
                return processedFile.result;

            if (simpleURL.IsAURL(processedFile.result))
                return processedFile.result;

            // Can only be an ISessionCryptoResult/error message!
            return processedFile.result;

        }

        //#endregion

        //#region If multiple CTR had been found => Merge them into a single CTR!

        else if (processedFiles.length > 1)
        {

            const combinedIndex = new RecordIndex();
            const originals: chargeTransparencyRecord.IChargeTransparencyRecord[] = [];
            const mergedCTR:chargeTransparencyRecord.IChargeTransparencyRecord = {
                "@id":      "",
                "@context": "",
                certainty:   0
            };

            for (const processedFile of processedFiles)
            {

                const processedFileResult = processedFile.result;

                if (chargeTransparencyRecord.IsAChargeTransparencyRecord(processedFileResult))
                {

                    // Finish each verification against its own index, issuers, proofs
                    // and key ID pipeline before combining any presentation data.
                    const checked = await this.processChargeTransparencyRecord(processedFileResult, keyPolicy, proofIndex,
                        { index: combinedIndex, detachedKeys: scopes.of(processedFile).chargePoint,
                          ambiguous: ambiguousKeys.has(processedFileResult) }, effectiveDccTrust);
                    if (!chargeTransparencyRecord.IsAChargeTransparencyRecord(checked)) {
                        mergedCTR.invalidDataSets ??= [];
                        mergedCTR.invalidDataSets.push({ ...processedFile, result: checked });
                        continue;
                    }
                    originals.push(processedFileResult);
                    this.mergeRecordInto(mergedCTR, checked, originals.length === 1);

                }

                else if (publicKeyInfo.IsAPublicKey(processedFileResult))
                {

                    mergedCTR.publicKeys ??= new Array<publicKeyInfo.IPublicKey>();

                    mergedCTR.publicKeys.push(processedFileResult);

                }

                else if (publicKeyInfo.IsAPublicKeyLookup(processedFileResult))
                {

                    mergedCTR.publicKeys ??= new Array<publicKeyInfo.IPublicKey>();

                    for (const publicKey of processedFileResult.publicKeys)
                        mergedCTR.publicKeys.push(publicKey);

                }

                else
                {

                    mergedCTR.invalidDataSets ??= new Array<chargeTransparencyRecord.IExtendedFileInfo>();

                    mergedCTR.invalidDataSets.push(processedFile);

                }

            }

            if (chargeTransparencyRecord.IsAChargeTransparencyRecord(mergedCTR)) {
                for (const id of combinedIndex.conflictingMeterIds) {
                    mergedCTR.errors ??= [];
                    mergedCTR.errors.push(chargyInterfaces.CreateError(
                        this.GetMultilanguageText(`Conflicting public keys for energy meter '${id}' in the combined lookup.`),
                        chargyInterfaces.ErrorLevel.high, "AMBIGUOUS_METER_KEY"));
                }
                this.currentCTR = this.MergeChargeTransparencyRecords(originals);
                this.internalCTR = mergedCTR;
                this.index = combinedIndex;
                return mergedCTR;
            }

        }

        //#endregion

        return {
            status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
            message:   this.GetMultilanguageText("No charge transparency records found!"),
            certainty: 0
        }

    }

    //#endregion

    //#region TryToParseLiveLinkMeterValues(LiveLink)

    /**
     * The signed meter values a live link carries, parsed and verified with the
     * public keys of the very same document, as an ordinary charge transparency
     * record.
     *
     * A live link is not turned into one: it describes a charging session that
     * is still running, a charge transparency record a collection of finished
     * ones, and an application shows the two differently. The meter values are
     * an optional part of the live link view, so they are only produced when
     * they are asked for.
     *
     * Returns undefined when the live link carries no meter values yet, or none
     * that are understood here.
     */
    public async TryToParseLiveLinkMeterValues(LiveLink: chargeTransparencyLiveLink.IChargeTransparencyLiveLink)

        : Promise<chargeTransparencyRecord.IChargeTransparencyRecord|undefined>

    {

        const signedMeterValues  = chargyLib.asJSONObject(LiveLink["signedMeterValues"]);

        if (signedMeterValues === undefined)
            return undefined;

        const encodings          = signedMeterValues["encodings"];
        const values             = signedMeterValues["values"];

        // Only the plain textual OCMF form is understood here. Anything else -
        // base64, a different meter value format - is left alone rather than
        // guessed at.
        if (!Array.isArray(encodings) || encodings[0] !== "OCMF"                ||
            !Array.isArray(values)    || values.length === 0                    ||
            !values.every(value => typeof value === "string" && value !== ""))
        {
            return undefined;
        }

        const publicKeys = this.collectLiveLinkMeterValueKeys(LiveLink);
        const usableKeys = publicKeys.flatMap(publicKey => publicKey.keyHex !== undefined ? [ publicKey.keyHex ] : []);

        const ctr        = await new OCMF(this).TryToParseOCMFDocuments(
                                     values as string[],
                                     usableKeys.length > 0 ? usableKeys : undefined,
                                     "hex"
                                 );

        // A meter value section that cannot be parsed must not cost us the live
        // link itself: the transports still work, there is just nothing to show.
        if (!chargeTransparencyRecord.IsAChargeTransparencyRecord(ctr))
            return undefined;

        this.reportUnusableKeys(ctr, publicKeys.filter(publicKey => publicKey.keyHex === undefined));

        // The very same verification every other charge transparency record
        // goes through, so the meter values arrive with their crypto results.
        const verifiedCTR = await this.processChargeTransparencyRecord(ctr);

        return chargeTransparencyRecord.IsAChargeTransparencyRecord(verifiedCTR)
                   ? verifiedCTR
                   : undefined;

    }

    //#endregion

    //#region (private) verifyLiveLinkSignatures(LiveLink)

    // A live link may be signed as a whole by the operator, which is what ties
    // the transport URLs and the listed public keys to whoever signed them.
    // Those signatures are verified whenever the document carries any, and so
    // are the signatures its legally relevant log messages carry over
    // themselves - see verifyLiveLinkLogMessages().
    //
    // Nothing here rejects a document. An unsigned live link, an unknown key or
    // even a signature that does not match is reported as a warning and the
    // document stays usable: its transports still work, and its signed meter
    // values carry their own signatures, which are verified separately. What a
    // reader makes of the warning is the reader's decision.
    //
    // Must run before anything is added to the document - see the note at the
    // call site.
    private verifyLiveLinkSignatures(LiveLink: chargeTransparencyLiveLink.IChargeTransparencyLiveLink): void
    {

        const result   = documentSignatures.verifyDocumentSignatures(LiveLink);
        const warnings = new Array<chargyInterfaces.IWarning>();
        const reported = new Set<string>();

        // Two signatures that fail the same way are one thing worth saying, not
        // two. Deduplicated by the message key: GetMultilanguageText() builds a
        // fresh object on every call, so comparing the messages themselves would
        // compare object identity and never match.
        const warn     = (messageKey: string,
                          level:      chargyInterfaces.WarningLevel): void => {

            if (reported.has(messageKey))
                return;

            reported.add(messageKey);
            warnings.push({ level, message: this.GetMultilanguageText(messageKey) });

        };

        if (result.status === "unsigned")
            // Nothing is claimed here, so nothing is broken - but a reader who
            // expects a signed document should be able to tell the difference.
            warn("DocumentSignature_Missing", chargyInterfaces.WarningLevel.low);

        for (const signature of result.signatures)
        {
            switch (signature.status)
            {

                case "validSignature":
                    break;

                // A signature that demonstrably does not match its document is
                // the one case that says something is actually wrong.
                case "invalidSignature":
                    warn("DocumentSignature_Mismatch",             chargyInterfaces.WarningLevel.high);
                    break;

                // The rest mean "cannot be judged here", which is a weaker
                // statement than "is wrong".
                case "ambiguousPublicKey":
                case "unknownPublicKey":
                    warn("DocumentSignature_UnknownPublicKey",     chargyInterfaces.WarningLevel.medium);
                    break;

                case "unsupportedAlgorithm":
                    warn("DocumentSignature_UnsupportedAlgorithm", chargyInterfaces.WarningLevel.medium);
                    break;

                case "malformed":
                    warn("DocumentSignature_Malformed",            chargyInterfaces.WarningLevel.medium);
                    break;

            }
        }

        // Still before any mutation, for the same reason: a log message is
        // verified as it was written, and so is the document around it.
        this.verifyLiveLinkLogMessages(LiveLink, warn);

        LiveLink.signatureVerification = result;

        if (warnings.length > 0)
            LiveLink.warnings = [ ...(LiveLink.warnings ?? []), ...warnings ];

    }

    //#endregion

    //#region (private) verifyLiveLinkLogMessages(LiveLink, Warn)

    // A legally relevant log message - a grid operator's power constraint, say -
    // carries signatures of its own, made by whoever sent it rather than by
    // whoever assembled the document around it. The two prove different things:
    // the document signature says the message has not been changed since the
    // operator collected it, the message signature says the grid operator is
    // who asked for the constraint. Only the second one answers the question the
    // message exists for, which is why a dip in the charging curve has a signed
    // explanation next to it.
    //
    // The keys and the keyIdGeneration come from the live link, the signatures
    // from the message - see verifyEmbeddedSignatures().
    //
    // Nothing here rejects a document either. A message that does not verify is
    // reported and stays where it is; what a reader makes of that is the
    // reader's decision.
    private verifyLiveLinkLogMessages(LiveLink: chargeTransparencyLiveLink.IChargeTransparencyLiveLink,
                                      Warn:     (messageKey: string, level: chargyInterfaces.WarningLevel) => void): void
    {

        const logMessages = LiveLink.legallyRelevantLogMessages;

        if (!Array.isArray(logMessages))
            return;

        for (const logMessage of logMessages)
        {

            const message = chargyLib.asJSONObject(logMessage);

            if (message === undefined)
                continue;

            const result  = documentSignatures.verifyEmbeddedSignatures(message, LiveLink);

            // A message the sender did not sign is not broken - the document
            // signature still covers it - but it carries no proof of its own.
            if (result.status === "unsigned")
            {
                Warn("LogMessageSignature_Missing", chargyInterfaces.WarningLevel.low);
                continue;
            }

            for (const signature of result.signatures)
            {
                switch (signature.status)
                {

                    case "validSignature":
                        break;

                    case "invalidSignature":
                        Warn("LogMessageSignature_Mismatch",             chargyInterfaces.WarningLevel.high);
                        break;

                    case "ambiguousPublicKey":
                    case "unknownPublicKey":
                        Warn("LogMessageSignature_UnknownPublicKey",     chargyInterfaces.WarningLevel.medium);
                        break;

                    case "unsupportedAlgorithm":
                        Warn("LogMessageSignature_UnsupportedAlgorithm", chargyInterfaces.WarningLevel.medium);
                        break;

                    case "malformed":
                        Warn("LogMessageSignature_Malformed",            chargyInterfaces.WarningLevel.medium);
                        break;

                }
            }

        }

    }

    //#endregion

    //#region (private) collectLiveLinkMeterValueKeys(LiveLink)

    // Every public key of the document that is allowed to sign meter values,
    // including the ones that cannot be read. A charging session is regularly
    // signed by more than one of them: the meter signs its start and end
    // values, the operator the intermediate ones.
    //
    // A key whose encoding cannot be read is kept, with the reason, rather than
    // left out: it is still a key that may have signed some of the readings,
    // and leaving it out would make those readings look as if they did not
    // match rather than as if they could not be checked.
    private collectLiveLinkMeterValueKeys(LiveLink: chargeTransparencyLiveLink.IChargeTransparencyLiveLink): Array<liveLinkPublicKeys.ILiveLinkPublicKey>
    {

        const publicKeys  = new Array<liveLinkPublicKeys.ILiveLinkPublicKey>();

        const collectFrom = (candidates: unknown): void => {

            if (!Array.isArray(candidates))
                return;

            for (const candidate of candidates)
            {

                const entry     = chargyLib.asJSONObject(candidate);

                if (entry === undefined)
                    continue;

                // A key for something else is not a candidate, however it is
                // encoded - and so it is not a key that could not be read.
                const keyUsage  = entry["keyUsage"];

                if (Array.isArray(keyUsage) &&
                    !keyUsage.some(usage => usage === "signMeterValues" ||
                                            usage === "signEnergyMeterValues"))
                    continue;

                const publicKey = liveLinkPublicKeys.readLiveLinkPublicKey(entry);

                if (publicKey !== undefined)
                    publicKeys.push(publicKey);

            }

        };

        const chargingStation = chargyLib.asJSONObject(LiveLink["chargingStation"]);
        const evse            = chargyLib.asJSONObject(chargingStation?.["EVSE"]);

        collectFrom(chargyLib.asJSONObject(LiveLink["chargingStationOperator"])?.["publicKeys"]);
        collectFrom(chargyLib.asJSONObject(evse?.["energyMeter"])?.["publicKeys"]);

        return publicKeys;

    }

    //#endregion

    //#region (private) reportUnusableKeys(CTR, UnusableKeys)

    // Say which of the document's keys could not be read, and what that means
    // for the readings none of the other keys verified.
    //
    // Such a reading cannot be called invalid: the key that could have verified
    // it is right there, just not in a form this library reads. So it takes the
    // verdict of that key - the format is unknown, or the key is invalid - and
    // the reason, next to whatever the other keys found. A reading that failed
    // for reasons of its own, an unknown algorithm or a malformed signature,
    // keeps its verdict: no key would have changed it.
    //
    // The record carries the keys as well, so that an unreadable key is not only
    // visible where it happened to matter.
    private reportUnusableKeys(CTR:           chargeTransparencyRecord.IChargeTransparencyRecord,
                               UnusableKeys:  Array<liveLinkPublicKeys.ILiveLinkPublicKey>): void
    {

        const errorsOf = (level: chargyInterfaces.ErrorLevel): Array<chargyInterfaces.IError> =>
                             UnusableKeys.flatMap(unusableKey =>
                                 unusableKey.reasonKey !== undefined
                                     ? [ chargyInterfaces.CreateError(
                                             this.GetMultilanguageText(unusableKey.reasonKey),
                                             level,
                                             unusableKey.reasonKey,
                                             unusableKey.details
                                         ) ]
                                     : []
                             );

        const status   = UnusableKeys[0]?.status;

        if (status === undefined)
            return;

        CTR.errors = [ ...(CTR.errors ?? []), ...errorsOf(chargyInterfaces.ErrorLevel.medium) ];

        for (const chargingSession of CTR.chargingSessions ?? [])
        {
            for (const measurement of chargingSession.measurements ?? [])
            {
                for (const measurementValue of measurement.values)
                {

                    const result = measurementValue.result;

                    if (result === undefined ||
                        (result.status !== chargyInterfaces.VerificationResult.PublicKeyNotFound      &&
                         result.status !== chargyInterfaces.VerificationResult.UnknownPublicKeyFormat &&
                         result.status !== chargyInterfaces.VerificationResult.InvalidPublicKey       &&
                         result.status !== chargyInterfaces.VerificationResult.InvalidSignature)      ||
                        (result.errors ?? []).some(error => error.code === "Verification_SignatureMalformed"))
                    {
                        continue;
                    }

                    // A new result rather than a changed one: the readings of one
                    // document share their list of errors.
                    measurementValue.result = {
                        ...result,
                        status,
                        errors: [ ...(result.errors ?? []), ...errorsOf(chargyInterfaces.ErrorLevel.high) ]
                    };

                }
            }
        }

    }

    //#endregion

    //#region (private) processChargeTransparencyRecord(CTR)

    private async processChargeTransparencyRecord(CTR: chargeTransparencyRecord.IChargeTransparencyRecord,
                                                  keyPolicy?: MeterKeyPolicy, proofIndex?: ProofIndex,
                                                  aggregate?: { index: RecordIndex; detachedKeys: publicKeyInfo.IPublicKey[]; ambiguous: boolean },
                                                  dccTrust?: IDCCTrustPolicy
    ): Promise<chargeTransparencyRecord.IChargeTransparencyRecord|chargyInterfaces.ISessionCryptoResult>
    {

        //#region Initial checks

        if (!chargeTransparencyRecord.IsAChargeTransparencyRecord(CTR))
            return {
                status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                message:   this.GetMultilanguageText("UnknownOrInvalidJSONChargeTransparencyFormat"),
                certainty: 0
            }

        //#endregion

        try
        {

            const record = chargeTransparencyRecord.CloneCTR(CTR);
            const index  = new RecordIndex();

            //#region Process operators (pools, stations, evses, tariffs, ...)

            if (record.chargingStationOperators)
            {

                for (const chargingStationOperator of record.chargingStationOperators)
                {

                    if (chargingStationOperator.chargingPools) {

                        for (const chargingPool of chargingStationOperator.chargingPools)
                        {

                            index.chargingPools.push(chargingPool);

                            if (chargingPool.chargingStations)
                            {

                                for (const chargingStation of chargingPool.chargingStations)
                                {

                                    index.chargingStations.push(chargingStation);

                                    for (const EVSE of chargingStation.EVSEs ?? [])
                                    {

                                        chargyLib.setInternalReference(EVSE, "chargingStation", chargingStation);
                                        EVSE.chargingStationId  = chargingStation["@id"];

                                        index.EVSEs.push(EVSE);

                                        for (const meter of EVSE.energyMeters ?? [])
                                        {

                                            chargyLib.setInternalReference(meter, "EVSE", EVSE);
                                            meter.EVSEId             = EVSE["@id"];

                                            chargyLib.setInternalReference(meter, "chargingStation", chargingStation);
                                            meter.chargingStationId  = chargingStation["@id"];

                                            index.addMeter(meter);

                                        }

                                    }

                                }

                            }

                        }

                    }

                    if (chargingStationOperator.chargingStations)
                    {

                        for (const chargingStation of chargingStationOperator.chargingStations)
                        {

                            index.chargingStations.push(chargingStation);

                            for (const EVSE of chargingStation.EVSEs ?? [])
                            {

                                chargyLib.setInternalReference(EVSE, "chargingStation", chargingStation);
                                EVSE.chargingStationId  = chargingStation["@id"];

                                index.EVSEs.push(EVSE);

                                for (const meter of EVSE.energyMeters ?? [])
                                {

                                    chargyLib.setInternalReference(meter, "EVSE", EVSE);
                                    meter.EVSEId             = EVSE["@id"];

                                    chargyLib.setInternalReference(meter, "chargingStation", chargingStation);
                                    meter.chargingStationId  = chargingStation["@id"];

                                    index.addMeter(meter);

                                }

                            }

                        }

                    }

                    if (chargingStationOperator.EVSEs) {

                        for (const EVSE of chargingStationOperator.EVSEs)
                        {

                            // EVSE.chargingStation    = chargingStation;
                            // EVSE.chargingStationId  = chargingStation["@id"];

                            index.EVSEs.push(EVSE);

                            for (const meter of EVSE.energyMeters ?? [])
                            {

                                chargyLib.setInternalReference(meter, "EVSE", EVSE);
                                meter.EVSEId             = EVSE["@id"];

                                // meter.chargingStation    = chargingStation;
                                // meter.chargingStationId  = chargingStation["@id"];

                                index.addMeter(meter);

                            }

                        }

                    }

                }

            }

            //#endregion

            //#region Process pools     (       stations, evses, tariffs, ...)

            if (record.chargingPools) {

                for (const chargingPool of record.chargingPools)
                {

                    index.chargingPools.push(chargingPool);

                    if (chargingPool.chargingStations)
                    {

                        for (const chargingStation of chargingPool.chargingStations)
                        {

                            index.chargingStations.push(chargingStation);

                            for (const EVSE of chargingStation.EVSEs ?? [])
                            {

                                chargyLib.setInternalReference(EVSE, "chargingStation", chargingStation);
                                EVSE.chargingStationId  = chargingStation["@id"];

                                index.EVSEs.push(EVSE);

                                for (const meter of EVSE.energyMeters ?? [])
                                {

                                    chargyLib.setInternalReference(meter, "EVSE", EVSE);
                                    meter.EVSEId             = EVSE["@id"];

                                    chargyLib.setInternalReference(meter, "chargingStation", chargingStation);
                                    meter.chargingStationId  = chargingStation["@id"];

                                    index.addMeter(meter);

                                }

                            }

                        }

                    }

                }

            }

            //#endregion

            //#region Process stations  (                 evses, tariffs, ...)

            if (record.chargingStations) {

                for (const chargingStation of record.chargingStations)
                {

                    index.chargingStations.push(chargingStation);

                    for (const EVSE of chargingStation.EVSEs ?? [])
                    {

                        chargyLib.setInternalReference(EVSE, "chargingStation", chargingStation);
                        EVSE.chargingStationId  = chargingStation["@id"];

                        index.EVSEs.push(EVSE);

                        for (const meter of EVSE.energyMeters ?? [])
                        {

                            chargyLib.setInternalReference(meter, "EVSE", EVSE);
                            meter.EVSEId             = EVSE["@id"];

                            chargyLib.setInternalReference(meter, "chargingStation", chargingStation);
                            meter.chargingStationId  = chargingStation["@id"];

                            index.addMeter(meter);

                        }

                    }

                    if (chargingStation.energyMeters) {

                        for (const meter of chargingStation.energyMeters ?? [])
                        {

                            chargyLib.setInternalReference(meter, "chargingStation", chargingStation);
                            meter.chargingStationId  = chargingStation["@id"];

                            index.addMeter(meter);

                        }

                    }

                }

            }

            //#endregion

            if (index.conflictingMeterIds.size > 0)
            {
                record.errors ??= [];
                for (const meterId of index.conflictingMeterIds)
                {
                    record.errors.push(
                        chargyInterfaces.CreateError(
                            this.GetMultilanguageText(
                                `Conflicting public keys for energy meter '${meterId}' within the same charge transparency record!`
                            )
                        )
                    );
                }
            }

            const getMeter = this.GetMeter === this.getIndexedMeter ? index.getMeter : this.GetMeter;
            if (record.chargingSessions)
            {
                for (const [sessionIndex, chargingSession] of record.chargingSessions.entries())
                {
                    const original = CTR.chargingSessions?.[sessionIndex];
                    chargyLib.setInternalReference(chargingSession, "ctr", record);
                    const station = await this.processChargingSession(chargingSession, getMeter, aggregate?.detachedKeys);
                    if (aggregate?.ambiguous === true) {
                        station.errors ??= [];
                        station.errors.push(chargyInterfaces.CreateError(
                            this.GetMultilanguageText("Conflicting detached public keys"),
                            chargyInterfaces.ErrorLevel.high, "AMBIGUOUS_EXTERNAL_KEY"));
                    }
                    const energyIssues = new Set<EnergyIssue>();
                    const energy = station.status === chargyInterfaces.SessionVerificationResult.ValidSignature
                        ? this.assessTotalEnergy(chargingSession, energyIssues)
                        : "not-evaluated";
                    if (energy === "implausible")
                        this.addChargeTransparencyRecordWarning(record, {
                            level:   this.getChargingSessionTotalEnergyWarningLevel(),
                            message: this.GetMultilanguageText("InplausibleTotalEnergyMeasurementWarning")
                        });

                    chargingSession.verificationResult = {
                        ...station,
                        ...(energyIssues.size ? { energyIssues: [...energyIssues] } : {}),
                        totalEnergyPlausibility: energy,
                        status: energy === "implausible"
                            ? chargyInterfaces.SessionVerificationResult.InplausibleMeasurement
                            : station.status
                    };

                    const dccVerification = dccTrust !== undefined
                        ? await verifySessionDCCs(chargingSession, record, dccTrust, {
                              energyBalance: this.validationRules.chargingSession?.energyBalance
                          })
                        : undefined;

                    const evResult = verifySessionEVData(chargingSession, record, {
                        publicKeys: this.evPublicKeys,
                        energyBalance: this.validationRules.chargingSession?.energyBalance,
                        dccVerification
                    });
                    const dimensions = sessionVerificationDimensions(
                        chargingSession, station.status, energy, index.conflictingMeterIds, evResult
                    );
                    if (keyPolicy) {
                        const proofs = original ? proofIndex?.get(original) ?? [] : [];
                        const resolved = "verifiers" in keyPolicy
                            ? await resolveEmbeddedProofs(chargingSession, proofs, keyPolicy)
                            : { policy: keyPolicy, checks: undefined };
                        const keyEvidence = await evaluateMeterKeyTrust(this, chargingSession, resolved.policy, dimensions.publicKey === "conflict");
                        chargingSession.verificationResult.dimensions = {
                            ...dimensions, keyTrust: evidenceFailure(resolved.checks ?? []) ?? summarizeMeterKeyTrust(keyEvidence), keyEvidence,
                            ...(resolved.checks === undefined ? {} : { proofChecks: resolved.checks })
                        };
                    }
                    else
                        chargingSession.verificationResult.dimensions = dimensions;
                    if (evResult !== undefined)
                        chargingSession.evVerificationResult = evResult;
                    else
                        delete chargingSession.evVerificationResult;

                    // Signatures above see the original EV fields. Drop stored results
                    // for which this verifier publishes no fresh inline result.
                    for (const series of chargingSession.evMeasurements ?? []) {
                        delete series.verificationResult;
                        for (const value of series.values)
                            delete value.result;
                    }
                    for (const series of chargingSession.clockComparisons ?? []) {
                        for (const sample of series.values)
                            delete sample.result;
                    }
                    for (const confirmation of chargingSession.evConfirmations ?? [])
                        delete confirmation.verificationResult;
                }
            }

            if (aggregate) {
                for (const meter of index.meters) aggregate.index.addMeter(meter);
                for (const pool of index.chargingPools) aggregate.index.chargingPools.push(pool);
                for (const station of index.chargingStations) aggregate.index.chargingStations.push(station);
                for (const evse of index.EVSEs) aggregate.index.EVSEs.push(evse);
                return record;
            }
            // Publish the completed record and its lookups together.
            this.currentCTR  = CTR;
            this.internalCTR = record;
            this.index       = index;
            return record;

        }
        catch (exception)
        {
            return {
                status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                message:   this.GetMultilanguageText("Exception occured: " + (exception instanceof Error ? exception.message : String(exception))),
                certainty:  0
            }
        }

    }

    //#endregion

    //#region (private) assessTotalEnergy(chargingSession)

    private assessTotalEnergy(chargingSession: chargeTransparencyRecord.IChargingSession,
                              issues: Set<EnergyIssue>): chargyInterfaces.TotalEnergyPlausibility
    {

        let evaluated = false;
        let incomplete = false;
        for (const measurement of chargingSession.measurements ?? [])
        {
            if (stationEnergyDirection(measurement) !== "charge")
                continue;

            const result = stationDeltaEnergy(chargingSession, measurement);
            if (result.joules === null) {
                issues.add(result.issue);
                incomplete = true;
                continue;
            }

            // A decreasing import counter is implausible even without an upper limit.
            const assessment = assessImportLimit(result.joules, this.validationRules.chargingSession?.totalEnergy?.rule);
            if (assessment.result === "implausible") return "implausible";
            if (assessment.result === "not-evaluated") {
                issues.add("ENERGY_RULE_UNAVAILABLE");
                incomplete = true;
            }
            evaluated = true;
        }

        return evaluated && !incomplete ? "plausible" : "not-evaluated";

    }

    private getChargingSessionTotalEnergyWarningLevel(): chargyInterfaces.WarningLevel
    {

        return this.validationRules.chargingSession?.totalEnergy?.level ??
               chargyInterfaces.WarningLevel.low;

    }

    private addChargeTransparencyRecordWarning(CTR:     chargeTransparencyRecord.IChargeTransparencyRecord | undefined,
                                               warning: chargyInterfaces.IWarning): void
    {

        if (CTR == null)
            return;

        CTR.warnings ??= [];

        if (!CTR.warnings.some(existingWarning => this.isSameWarning(existingWarning, warning)))
            CTR.warnings.push(warning);

    }

    private isSameWarning(left:  chargyInterfaces.IWarning,
                          right: chargyInterfaces.IWarning): boolean
    {

        return left.level   === right.level &&
               left.message === right.message;

    }

    //#endregion

    //#region (private) processChargingSession(chargingSession)

    private async processChargingSession(chargingSession: chargeTransparencyRecord.IChargingSession,
                                         getMeter: chargyInterfaces.GetMeterFunc,
                                         detachedKeys?: publicKeyInfo.IPublicKey[]): Promise<chargyInterfaces.ISessionCryptoResult>
    {

        //ToDo: Verify @id exists
        //ToDo: Verify @context
        //ToDo: Verify begin & end
        //ToDo: Verify chargingStationOperatorId  => set chargingStationOperator
        //ToDo: Verify chargingPoolId             => set chargingPool
        //ToDo: Verify chargingStationId          => set chargingStation
        //ToDo: Verify EVSEId                     => set EVSE
        //ToDo: Verify meterId                    => set meter
        //ToDo: Verify tariffId                   => set tariff
        //ToDo: Verify measurements exists & count >= 1

        let verificationResult: chargyInterfaces.ISessionCryptoResult;

        switch (chargingSession["@context"])
        {

            case "https://open.charging.cloud/contexts/SessionSignatureFormats/GDFCrypt01+json":
                {
                    const method = new GDFCrypt01(this, getMeter);
                    chargyLib.setInternalReference(chargingSession, "method", method);
                    verificationResult = await method.VerifyChargingSession(chargingSession);
                }
                break;

            case edlXMLSessionContext:
            case "https://open.charging.cloud/contexts/SessionSignatureFormats/EMHCrypt01+json":
                {
                    const method = new EMHCrypt01(this, getMeter);
                    chargyLib.setInternalReference(chargingSession, "method", method);
                    verificationResult = await method.VerifyChargingSession(chargingSession);
                }
                break;

            case ocmfSessionContext:
                {
                    const method = new OCMFv1_x(this);
                    chargyLib.setInternalReference(chargingSession, "method", method);
                    verificationResult = await method.VerifyChargingSession(chargingSession);
                }
                break;

            case chargePointSessionContext:
                {
                    const method = new ChargePointCrypt01(this);
                    chargyLib.setInternalReference(chargingSession, "method", method);
                    verificationResult = await method.VerifyChargingSession(chargingSession, detachedKeys);
                }
                break;

            case "https://open.charging.cloud/contexts/SessionSignatureFormats/AlfenCrypt01+json":
                {
                    const method = new AlfenCrypt01(this, getMeter);
                    chargyLib.setInternalReference(chargingSession, "method", method);
                    verificationResult = await method.VerifyChargingSession(chargingSession);
                }
                break;

            case "https://open.charging.cloud/contexts/SessionSignatureFormats/MennekesCrypt01+json":
                {
                    const method = new MennekesCrypt01(this, getMeter);
                    chargyLib.setInternalReference(chargingSession, "method", method);
                    verificationResult = await method.VerifyChargingSession(chargingSession);
                }
                break;

            case "https://open.charging.cloud/contexts/SessionSignatureFormats/PCDF+json":
                {
                    const method = new PCDFCrypt01(this);
                    chargyLib.setInternalReference(chargingSession, "method", method);
                    verificationResult = await method.VerifyChargingSession(chargingSession);
                }
                break;

            case "https://open.charging.cloud/contexts/SessionSignatureFormats/EDL40+json":
                {
                    const method = new EDL40Crypt01(this);
                    chargyLib.setInternalReference(chargingSession, "method", method);
                    verificationResult = await method.VerifyChargingSession(chargingSession);
                }
                break;

            case "https://open.charging.cloud/contexts/SessionSignatureFormats/bsm-ws36a-v0+json":
                {
                    const method = new BSMCrypt01(this, getMeter);
                    chargyLib.setInternalReference(chargingSession, "method", method);
                    verificationResult = await method.VerifyChargingSession(chargingSession);
                }
                break;

            default:
                verificationResult = {
                    status:    chargyInterfaces.SessionVerificationResult.UnknownSessionFormat,
                    message:   this.GetMultilanguageText("UnknownOrInvalidChargingSessionFormat"),
                    certainty: 0
                }
                break;

        }

        return verificationResult;

    }

    //#endregion




    /**
     * Keep the first record ID and context, and the first description per language.
     * Lists retain input order and duplicate claims. The result owns its arrays
     * and references the original list elements. Each session retains its context.
     */
    public MergeChargeTransparencyRecords(CTRs: Array<chargeTransparencyRecord.IChargeTransparencyRecord>): chargeTransparencyRecord.IChargeTransparencyRecord
    {

        const mergedCTR:chargeTransparencyRecord.IChargeTransparencyRecord = {
            "@id":       "",
            "@context":  "",
            certainty:    0
        };

        for (const [index, ctr] of CTRs.entries())
            this.mergeRecordInto(mergedCTR, ctr, index === 0);

        return mergedCTR;
    }

    private mergeRecordInto(merged: chargeTransparencyRecord.IChargeTransparencyRecord,
                            source: chargeTransparencyRecord.IChargeTransparencyRecord,
                            first: boolean): void
    {
        // A shared pipeline is meaningful only if every contributing CTR declares it.
        if (first && Array.isArray(source.keyIdGeneration))
            merged.keyIdGeneration = [...source.keyIdGeneration];
        else if (JSON.stringify(merged.keyIdGeneration) !== JSON.stringify(source.keyIdGeneration))
            delete merged.keyIdGeneration;
        for (const session of source.chargingSessions ?? [])
            bindSource(merged, session, source);
        if (merged["@id"] === "")
            merged["@id"] = source["@id"];
        if (merged["@context"] === "" || merged["@context"] === undefined)
            merged["@context"] = Array.isArray(source["@context"]) ? [...source["@context"]] : source["@context"];
        if (source.description !== undefined)
            merged.description = { ...source.description, ...merged.description };

        for (const key of ["begin", "end"] as const) {
            const incoming = source[key];
            if (incoming === undefined || incoming === "") continue;
            const current = merged[key];
            if (current === undefined || current === "") {
                merged[key] = incoming;
                continue;
            }

            const next = timestampForMerge(incoming);
            const previous = timestampForMerge(current);
            if (Number.isFinite(next) &&
                (!Number.isFinite(previous) || (key === "begin" ? next < previous : next > previous)))
                merged[key] = incoming;
        }

        // Preserve all contributions, including conflicting contracts or key claims.
        for (const key of ["contracts", "chargingStationOperators", "chargingPools", "chargingStations",
                           "electricVehicles", "chargingTariffs", "publicKeys", "chargingSessions", "eMobilityProviders",
                           "gridOperators", "mediationServices", "warnings", "errors", "invalidDataSets"] as const) {
            const items = source[key];
            if (items === undefined) continue;
            const destination: unknown[] = merged[key] ??= [];
            for (const item of items)
                destination.push(item);
        }
    }

}

function timestampForMerge(timestamp: string): number {
    const iso = timestamp.trim().replace(",", ".");
    // Bare local timestamps use UTC on every host.
    return Date.parse(/^\d{4}-\d\d-\d\dT[\d:.]+$/i.test(iso) ? iso + "Z" : iso);
}
