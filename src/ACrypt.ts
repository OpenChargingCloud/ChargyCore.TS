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

import      * as chargyInterfaces          from './interfaces/chargyInterfaces'
import type * as chargeTransparencyRecord  from './interfaces/IChargeTransparencyRecord'
import type { IMeasurementDetailField,
              IMeasurementDetailModel,
              IMeasurementVerificationBadge } from './MeasurementDetails'
import type { Chargy }                     from './chargy'
import      { secp224k1 }                  from './interfaces/secp224k1'
import      { createCompatibleCurve }      from './SignatureCrypto'
import type { CompatibleCurve }            from './SignatureCrypto'


export abstract class ACrypt {

    //#region Data

    readonly description:  string;
    readonly chargy:       Chargy;

    protected readonly getMeter: chargyInterfaces.GetMeterFunc;

    readonly curve192r1:   CompatibleCurve;
    readonly curve224k1:   secp224k1;
    readonly curve256r1:   CompatibleCurve;
    readonly curve384r1:   CompatibleCurve;
    readonly curve521r1:   CompatibleCurve;

    //#endregion

    constructor(description:  string,
                chargy:       Chargy,
                getMeter:     chargyInterfaces.GetMeterFunc = id => chargy.GetMeter(id)) {

        this.description  = description;
        this.chargy       = chargy;
        this.getMeter     = getMeter;

        // NIST/ANSI X9.62 named 192-bit elliptic curve: secp192r1
        // https://www.secg.org/sec2-v2.pdf
        this.curve192r1   = createCompatibleCurve('p192');

        // Koblitz 224-bit curve: secp224k1
        // https://www.secg.org/sec2-v2.pdf
        this.curve224k1   = new secp224k1();

        // NIST/ANSI X9.62 named 256-bit elliptic curve: secp256r1
        // https://www.secg.org/sec2-v2.pdf
        this.curve256r1   = createCompatibleCurve('p256');

        // NIST/ANSI X9.62 named 384-bit elliptic curve: secp384r1
        // https://www.secg.org/sec2-v2.pdf
        this.curve384r1   = createCompatibleCurve('p384');

        // NIST/ANSI X9.62 named 521-bit elliptic curve: secp521r1
        // https://www.secg.org/sec2-v2.pdf
        this.curve521r1   = createCompatibleCurve('p521');

    }

    //#region Protected methods

    protected BuildIntro(methodName:      string,
                         cryptoAlgorithm: string): IMeasurementDetailModel["intro"]
    {

        return {
            methodName,
            cryptoAlgorithm,
            template: this.chargy.GetLocalizedMessage("The following data of the charging session is relevant for metrological and legal metrological purposes and therefore part of the digital signature")
        };

    }

    protected CreateLocalizedField(id:       string,
                                   value:    string | number,
                                   hexSlice: string): IMeasurementDetailField
    {

        return {
            label:    this.chargy.GetLocalizedMessage(id),
            value:    typeof value === "string" ? value : value.toString(),
            hexSlice
        };

    }

    protected CreateField(id:       string,
                          value:    string | number,
                          hexSlice: string): IMeasurementDetailField
    {

        return {
            label:    id,
            value:    typeof value === "string" ? value : value.toString(),
            hexSlice
        };

    }

    protected CreateStatusField(id:          string,
                                localized:   boolean,
                                headline:    string,
                                statusItems: readonly string[],
                                hexSlice:    string): IMeasurementDetailField
    {

        return {
            label:    localized ? this.chargy.GetLocalizedMessage(id) : id,
            value:    headline,
            statusItems,
            hexSlice
        };

    }

    protected CreateLinesField(id:        string,
                               localized: boolean,
                               items:     readonly string[],
                               hexSlice:  string): IMeasurementDetailField
    {

        return {
            label:    localized ? this.chargy.GetLocalizedMessage(id) : id,
            lines:    items,
            hexSlice
        };

    }

    protected BuildVerificationBadge(valid: boolean,
                                     text:  string): IMeasurementVerificationBadge
    {

        return { valid, text };

    }

    protected static CombineSessionStatus(current: chargyInterfaces.SessionVerificationResult | undefined,
                                          next:    chargyInterfaces.SessionVerificationResult): chargyInterfaces.SessionVerificationResult
    {

        if (current === undefined ||
            current === chargyInterfaces.SessionVerificationResult.ValidSignature)
        {
            return next;
        }

        return current;

    }

    /** The result when the signature is valid, but does not cover the reading shown:
      * its unit and scale are named first, then any other signed field. */
    protected notTheSignedReading(sameUnit: boolean): chargyInterfaces.ICryptoResult
    {
        const result: chargyInterfaces.ICryptoResult = { status: chargyInterfaces.VerificationResult.InvalidMeasurement };
        this.AddVerificationError(result, sameUnit ? "Verification_SignatureMismatch" : "Verification_UnitDescriptorMismatch");
        return result;
    }

    // Records why a verification step failed as structured data: a stable reason
    // key (localized via i18n.json and machine-switchable by the GUI) plus an
    // optional, language-neutral technical detail. Presentation is left to the GUI.
    protected AddVerificationError(cryptoResult:  chargyInterfaces.ICryptoResult,
                                   reasonKey:     string,
                                   detail?:       unknown): void
    {

        const details = detail instanceof Error
                            ? detail.message
                            : typeof detail === "string"
                                ? detail
                                : undefined;

        (cryptoResult.errors ??= []).push(
            chargyInterfaces.CreateError(
                this.chargy.GetMultilanguageText(reasonKey),
                chargyInterfaces.ErrorLevel.high,
                reasonKey,
                details
            )
        );

    }

    //#endregion


    abstract VerifyChargingSession(chargingSession:  chargeTransparencyRecord.IChargingSession):  Promise<chargyInterfaces.ISessionCryptoResult>;

    abstract VerifyMeasurement    (measurementValue: chargeTransparencyRecord.IMeasurementValue): Promise<chargyInterfaces.ICryptoResult>;

    // Builds a pure, DOM-free representation of the metrological verification
    // details for a single measurement value. Rendering is handled by ChargyGUI.
    abstract BuildMeasurementDetails(measurementValue: chargeTransparencyRecord.IMeasurementValue): Promise<IMeasurementDetailModel | Error>;

}
