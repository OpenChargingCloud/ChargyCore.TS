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

import * as chargyInterfaces from "./interfaces/chargyInterfaces";
import * as chargeTransparencyRecord from "./interfaces/IChargeTransparencyRecord";
import type * as chargeTransparencyLiveLink from "./interfaces/IChargeTransparencyLiveLink";
import type * as simpleURL from "./interfaces/IURL";
import type * as publicKeyInfo from "./interfaces/IPublicKeyInfo";
import * as chargyLib from "./interfaces/chargyLib";
import defaultValidationRules from "../validationRules.json";
export { MAX_ARCHIVE_NESTING_DEPTH, MAX_ARCHIVE_ENTRIES, MAX_DECOMPRESSED_BYTES, MAX_KEY_ATTEMPTS } from "./ResourceLimits";
import type * as documentSignatures from "./DocumentSignatures";
import { snapshotKeyPolicy, type MeterKeyPolicy, type ProofIndex } from "./EmbeddedEvidence";
import type { IDCCTrustPolicy } from "./DCCTypes";
import { CompanionScopes } from "./ImportScopes";
import { checkMeterPublicKeySignature, tryToCreatePublicKeyLookup } from "./ImportKeys";
import { expandPdfAttachments, expandQRCodeImageFiles } from "./ImportMedia";
import { decompressFiles } from "./ArchiveExtraction";
import { detectInputs } from "./FormatDetection";
import { parseLiveLinkMeterValues } from "./LiveLinkImport";
import { RecordIndex } from "./RecordIndex";
import { mergeImports, MergeChargeTransparencyRecords, type VerifiedRecord } from "./CTRMerge";
import { RecordVerifier } from "./RecordVerification";

export interface IMeterPublicKeySignatureCheckResult {
    readonly valid:  boolean;
    readonly signer: string;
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

        return checkMeterPublicKeySignature(chargingStation, evse, meter, publicKey, signature);
    }

    //#endregion

    private verifier(keyPolicy?: MeterKeyPolicy, proofIndex?: ProofIndex, dccTrust?: IDCCTrustPolicy): RecordVerifier {
        return new RecordVerifier(this, this.evPublicKeys,
                                  this.GetMeter === this.getIndexedMeter ? undefined : this.GetMeter,
                                  keyPolicy, proofIndex, dccTrust);
    }

    // Only publish a completed import. Intermediate records must never be
    // exposed through the legacy lookups, including during concurrent imports.
    private publish(checked: VerifiedRecord): chargeTransparencyRecord.IChargeTransparencyRecord {
        this.currentCTR  = checked.original;
        this.internalCTR = checked.record;
        this.index       = checked.index;
        return checked.record;
    }

    //#region DetectAndConvertContentFormat(FileInfos)

    public async DetectAndConvertContentFormat(FileInfos: Array<chargyInterfaces.IFileInfo>, meterKeyTrust?: MeterKeyPolicy, dccTrust?: IDCCTrustPolicy | null)

        : Promise<chargeTransparencyRecord.  IChargeTransparencyRecord   |
                  chargeTransparencyLiveLink.IChargeTransparencyLiveLink |
                  simpleURL.                    IURL                       |
                  publicKeyInfo.             IPublicKey                  |
                  publicKeyInfo.             IPublicKeyLookup            |
                  chargyInterfaces.          ISessionCryptoResult> {

        const keyPolicy = meterKeyTrust === undefined ? undefined : snapshotKeyPolicy(meterKeyTrust);
        const proofIndex: ProofIndex = new WeakMap();
        const scopes = new CompanionScopes();
        if (FileInfos.length === 0)
            return {
                status:    chargyInterfaces.SessionVerificationResult.NoChargeTransparencyRecordsFound,
                message:   this.GetMultilanguageText("No charge transparency records found!"),
                certainty: 0
            }

        const activeDccTrust = dccTrust !== undefined ? dccTrust : this.dccTrust;
        const attachments = await expandPdfAttachments(FileInfos, scopes);
        const files = await decompressFiles(attachments, scopes);
        const expanded = await expandQRCodeImageFiles(files, scopes);
        const { processedFiles, companionDCCs } =
            await detectInputs(this, expanded, scopes, keyPolicy, proofIndex);

        const publicKeyLookup = tryToCreatePublicKeyLookup(processedFiles);

        if (publicKeyLookup != null)
            return publicKeyLookup;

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

        const verifier = this.verifier(keyPolicy, proofIndex, effectiveDccTrust);
        if (processedFiles.length === 1) {
            const { result } = chargyLib.getFirstArrayElement(processedFiles, "Missing processed file");
            if (!chargeTransparencyRecord.IsAChargeTransparencyRecord(result))
                return result;

            const checked = await verifier.verify(result);
            return "status" in checked ? checked : this.publish(checked);
        }

        if (processedFiles.length > 1) {
            const combined = await mergeImports(this, processedFiles, scopes,
                                                async (record, keys) => verifier.verify(record, keys));
            if (combined) return this.publish(combined);
        }

        // A key file next to the only refused file must not hide why it was refused.
        const reasons = processedFiles.flatMap(({ result }) =>
            chargyInterfaces.isISessionCryptoResult1(result) && result.message !== undefined ? [result.message] : []);

        return {
            status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
            message:   (reasons.length === 1 ? reasons[0] : undefined) ??
                       this.GetMultilanguageText("No charge transparency records found!"),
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
        const ctr = await parseLiveLinkMeterValues(this, LiveLink);
        if (!ctr) return undefined;

        const checked = await this.verifier().verify(ctr);
        return "status" in checked ? undefined : this.publish(checked);
    }

    //#endregion

    /**
     * Keep the first record ID and context, and the first description per language.
     * Lists retain input order and duplicate claims. The result owns its arrays
     * and references the original list elements. Each session retains its context.
     */
    public MergeChargeTransparencyRecords(CTRs: Array<chargeTransparencyRecord.IChargeTransparencyRecord>): chargeTransparencyRecord.IChargeTransparencyRecord
    {
        return MergeChargeTransparencyRecords(CTRs);
    }
}
