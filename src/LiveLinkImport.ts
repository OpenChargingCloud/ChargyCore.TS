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

import type { Chargy } from "./chargy";
import { OCMF } from "./OCMF";
import * as chargyInterfaces from "./interfaces/chargyInterfaces";
import * as chargeTransparencyRecord from "./interfaces/IChargeTransparencyRecord";
import type * as chargeTransparencyLiveLink from "./interfaces/IChargeTransparencyLiveLink";
import * as chargyLib from "./interfaces/chargyLib";
import * as documentSignatures from "./DocumentSignatures";
import * as liveLinkPublicKeys from "./LiveLinkPublicKeys";

export async function parseLiveLinkMeterValues(
    chargy: Chargy, LiveLink: chargeTransparencyLiveLink.IChargeTransparencyLiveLink
): Promise<chargeTransparencyRecord.IChargeTransparencyRecord | undefined> {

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

    const publicKeys = collectLiveLinkMeterValueKeys(LiveLink);
    const usableKeys = publicKeys.flatMap(publicKey => publicKey.keyHex !== undefined ? [ publicKey.keyHex ] : []);

    const ctr        = await new OCMF(chargy).TryToParseOCMFDocuments(
                                 values as string[],
                                 usableKeys.length > 0 ? usableKeys : undefined,
                                 "hex"
                             );

    // A meter value section that cannot be parsed must not cost us the live
    // link itself: the transports still work, there is just nothing to show.
    if (!chargeTransparencyRecord.IsAChargeTransparencyRecord(ctr))
        return undefined;

    reportUnusableKeys(chargy, ctr, publicKeys.filter(publicKey => publicKey.keyHex === undefined));
    return ctr;
}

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
export function verifyLiveLinkSignatures(chargy: Chargy, LiveLink: chargeTransparencyLiveLink.IChargeTransparencyLiveLink): void
{

    const result   = documentSignatures.verifyDocumentSignatures(LiveLink);
    const warnings = new Array<chargyInterfaces.IWarning>();
    const reported = new Set<string>();

    // Two signatures that fail the same way are one thing worth saying, not
    // two. Deduplicated by the message key: chargy.GetMultilanguageText() builds a
    // fresh object on every call, so comparing the messages themselves would
    // compare object identity and never match.
    const warn     = (messageKey: string,
                      level:      chargyInterfaces.WarningLevel): void => {

        if (reported.has(messageKey))
            return;

        reported.add(messageKey);
        warnings.push({ level, message: chargy.GetMultilanguageText(messageKey) });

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
    verifyLiveLinkLogMessages(LiveLink, warn);

    LiveLink.signatureVerification = result;

    if (warnings.length > 0)
        LiveLink.warnings = [ ...(LiveLink.warnings ?? []), ...warnings ];

}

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
function verifyLiveLinkLogMessages(LiveLink: chargeTransparencyLiveLink.IChargeTransparencyLiveLink,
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

// Every public key of the document that is allowed to sign meter values,
// including the ones that cannot be read. A charging session is regularly
// signed by more than one of them: the meter signs its start and end
// values, the operator the intermediate ones.
//
// A key whose encoding cannot be read is kept, with the reason, rather than
// left out: it is still a key that may have signed some of the readings,
// and leaving it out would make those readings look as if they did not
// match rather than as if they could not be checked.
function collectLiveLinkMeterValueKeys(LiveLink: chargeTransparencyLiveLink.IChargeTransparencyLiveLink): Array<liveLinkPublicKeys.ILiveLinkPublicKey>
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
function reportUnusableKeys(chargy: Chargy, CTR:           chargeTransparencyRecord.IChargeTransparencyRecord,
                           UnusableKeys:  Array<liveLinkPublicKeys.ILiveLinkPublicKey>): void
{

    const errorsOf = (level: chargyInterfaces.ErrorLevel): Array<chargyInterfaces.IError> =>
                         UnusableKeys.flatMap(unusableKey =>
                             unusableKey.reasonKey !== undefined
                                 ? [ chargyInterfaces.CreateError(
                                         chargy.GetMultilanguageText(unusableKey.reasonKey),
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
