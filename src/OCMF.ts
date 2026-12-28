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

// Note: More information about implementation details and limitations
//       can be found within ~/documentation/OCMF/README.md!

import type { Chargy } from './chargy';
import * as chargyInterfaces from './interfaces/chargyInterfaces';
import type * as chargeTransparencyRecord from './interfaces/IChargeTransparencyRecord';
import { IsAChargeTransparencyRecord } from './interfaces/IChargeTransparencyRecord';
import { parseOCMFJSONDocuments } from './OCMFDocuments';
import { combineOCMFRecords, hasUnreadOCMFData, tryToParseOCMFv1_0 } from './OCMFRecords';
import { validateOCMFSignatureWithAnyOf } from './OCMFSignatureValidation';
import { splitOCMFTransactions } from './OCMFTransactions';
import type { IOCMFChargeTransparencyRecord, IOCMFJSONDocument, OCMFPublicKeys } from './OCMFTypes';

export class OCMF {

    private readonly chargy: Chargy;

    constructor(chargy: Chargy) {
        this.chargy  = chargy;
    }

    //#region TryToParseOCMFDocument (OCMFDocument,  PublicKey?, PublicKeyEncoding?, ContainerInfos?)

    public async TryToParseOCMFDocument(OCMFDocument:        string,
                                        PublicKey?:          OCMFPublicKeys,
                                        PublicKeyEncoding?:  string,
                                        ContainerInfos?:     chargyInterfaces.IContainerInfos)

        : Promise<chargeTransparencyRecord.IChargeTransparencyRecord |
                  chargyInterfaces.        ISessionCryptoResult>

    {

        return this.TryToParseOCMFDocuments(
                   [ OCMFDocument ],
                   PublicKey,
                   PublicKeyEncoding,
                   ContainerInfos
               );

    }

    //#endregion

    //#region TryToParseOCMFDocuments(OCMFDocuments, PublicKey?, PublicKeyEncoding?, ContainerInfos?)

    public async TryToParseOCMFDocuments(OCMFDocuments:       string[],
                                         PublicKey?:          OCMFPublicKeys,
                                         PublicKeyEncoding?:  string,
                                         ContainerInfos?:     chargyInterfaces.IContainerInfos,
                                         exactEnvelope = false)

        : Promise<chargeTransparencyRecord.IChargeTransparencyRecord |
                  chargyInterfaces.        ISessionCryptoResult>

    {

        //#region Data

        if (OCMFDocuments.length == 0) return {
             status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
             message:   this.chargy.GetMultilanguageText(this.chargy.GetLocalizedMessage("The given OCMF data could not be parsed") + "!"),
             certainty: 0
         }

        const ocmfJSONDocumentGroups  = new Map<string, Array<IOCMFJSONDocument>>();
        const ocmfCTRs                = new Array<IOCMFChargeTransparencyRecord|chargyInterfaces.ISessionCryptoResult>();

        //#endregion

        const ocmfJSONDocuments = await parseOCMFJSONDocuments(
                                            this.chargy,
                                            OCMFDocuments,
                                            PublicKey,
                                            PublicKeyEncoding
                                        );

        if (typeof ocmfJSONDocuments !== 'string')
        {

            //#region Group OCMF data

            for (const ocmfJSONDocument of ocmfJSONDocuments)
            {
                try
                {

                    // A delimiter can occur in an identifier. Keep field boundaries
                    // unambiguous. TT may change within one session (TX = T).
                    const p = ocmfJSONDocument.payload;
                    const groupingKey = JSON.stringify([
                        p.FV ?? "", p.GI ?? "", p.GS ?? "", p.GV ?? "",
                        p.MV ?? "", p.MM ?? "", p.MS ?? "", p.MF ?? "",
                        p.IS, p.IL ?? "", p.IT ?? "", p.ID ?? "",
                        p.CF ?? "", p.CT ?? "", p.CI ?? ""
                    ]);

                    if (!ocmfJSONDocumentGroups.has(groupingKey))
                        ocmfJSONDocumentGroups.set(groupingKey, new Array<IOCMFJSONDocument>());

                    ocmfJSONDocumentGroups.get(groupingKey)?.push(ocmfJSONDocument);

                }
                catch (exception)
                {
                    return {
                        status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                        message:   this.chargy.GetMultilanguageText(this.chargy.GetLocalizedMessage("The given OCMF data could not be parsed") + ": " + (exception instanceof Error ? exception.message : String(exception))),
                        certainty: 0
                    }
                }
            }

            //#endregion

            // A file can hold several charging sessions, also of the same user
            // at the same meter. Each becomes a session of its own.
            const order        = new Map(ocmfJSONDocuments.map((document, index) => [document, index]));
            const transactions = [...ocmfJSONDocumentGroups.values()].
                                     flatMap(group => splitOCMFTransactions(group)).
                                     flatMap(documents => documents[0] !== undefined
                                                              ? [{ documents, first: order.get(documents[0]) ?? 0 }]
                                                              : []).
                                     sort((a, b) => a.first - b.first).
                                     map(({ documents }) => documents);

            // In an OCPI envelope every entry must contribute one complete
            // document to the same session. Never silently return a prefix.
            if (exactEnvelope && (transactions.length !== 1 ||
                ocmfJSONDocuments.length !== OCMFDocuments.length ||
                ocmfJSONDocuments.some((document, i) => document.raw !== OCMFDocuments[i]?.trim())))
                return {
                    status: chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                    message: this.chargy.GetMultilanguageText("MissingOrInvalidSignedValues"),
                    certainty: 0
                };

            for (const ocmfJSONDocumentGroup of transactions)
            {

                if (PublicKey != null)
                    for (const ocmfJSONDocument of ocmfJSONDocumentGroup)
                        if (ocmfJSONDocument.validationStatus === chargyInterfaces.VerificationResult.Unvalidated)
                            await validateOCMFSignatureWithAnyOf(this.chargy, ocmfJSONDocument, PublicKey);

                // Switch over the Format Version of the first OCMF document within the group
                if (ocmfJSONDocumentGroup[0])
                {
                    switch (ocmfJSONDocumentGroup[0].payload.FV)
                    {

                        // FV has cardinality 0..1 in OCMF. All supported 1.x
                        // versions use the same parser, so an omitted version
                        // is parsed as generic OCMF without changing the
                        // signed payload or inventing a concrete version.
                        case undefined:
                        case "0.1":
                            // OCMF 0.1 SAFE reference data uses a few legacy field names/forms (VI/VV,
                            // string based IS values), but the compact signed document structure is close
                            // enough to the 1.x parser once those compatibility aliases are normalized.
                            // falls through
                        case "1.0":
                        case "1.1":
                        case "1.2":
                        case "1.3":
                        case "1.4":
                            ocmfCTRs.push(tryToParseOCMFv1_0(this.chargy, ocmfJSONDocumentGroup, ContainerInfos));
                            break;

                        default:
                            ocmfCTRs.push({
                                status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
                                message:   this.chargy.GetMultilanguageText("Unknown OCMF version!"),
                                certainty: 0
                            });
                            break;

                    }
                }

            }

            const records = ocmfCTRs.filter(result => IsAChargeTransparencyRecord(result));

            if (records[0] !== undefined)
            {

                const record = records.length > 1
                                   ? combineOCMFRecords(records)
                                   : records[0];

                if (records.length < ocmfCTRs.length ||
                    hasUnreadOCMFData(OCMFDocuments, ocmfJSONDocuments))
                    (record.errors ??= []).push(
                        chargyInterfaces.CreateError(
                            this.chargy.GetMultilanguageText("Verification_OCMFRecordsUnreadable"),
                            chargyInterfaces.ErrorLevel.high,
                            "OCMF_RECORDS_UNREADABLE"
                        )
                    );

                return record;

            }

            if (ocmfCTRs[0])
                return ocmfCTRs[0];

        }

        return {
            status:    chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
            message:   this.chargy.GetMultilanguageText(this.chargy.GetLocalizedMessage("The given OCMF data could not be parsed") +
                           (typeof ocmfJSONDocuments === 'string' ? ": " + ocmfJSONDocuments : "!")),
            certainty: 0
        }

    }

    //#endregion

}
