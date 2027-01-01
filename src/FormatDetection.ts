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

import type { Chargy } from "./chargy";
import { Alfen } from "./Alfen";
import { ChargeIT } from "./chargeIT";
import { ChargePoint } from "./chargePoint";
import { Mennekes } from "./Mennekes";
import { OCMF } from "./OCMF";
import { PCDF, isPCDFText } from "./PCDF";
import { PTB } from "./PTBContainer";
import { SAFEXML } from "./SAFE_XML";
import { XMLContainer } from "./XMLContainer";
import { OCPI } from "./OCPI";
import * as chargyInterfaces from "./interfaces/chargyInterfaces";
import * as chargeTransparencyRecord from "./interfaces/IChargeTransparencyRecord";
import * as chargeTransparencyLiveLink from "./interfaces/IChargeTransparencyLiveLink";
import * as simpleURL from "./interfaces/IURL";
import * as publicKeyInfo from "./interfaces/IPublicKeyInfo";
import * as chargyLib from "./interfaces/chargyLib";
import { resolveURL } from "./Network";
import { checkXMLLimits } from "./ResourceLimits";
import { indexEmbeddedProofs, type MeterKeyPolicy, type ProofIndex } from "./EmbeddedEvidence";
import { rememberSourceFile } from "./CTRSource";
import { isDigitalCalibrationCertificateMcbor, isDigitalCalibrationCertificateXml } from "./DCCDocuments";
import type { IDCCDocumentInput } from "./DCCTypes";
import type { CompanionScopes } from "./ImportScopes";
import { publicKeyIdFromFileName, parseKeyInput, type KeyInput } from "./ImportKeys";
import { verifyLiveLinkSignatures } from "./LiveLinkImport";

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

export interface DetectedInputs {
    readonly processedFiles: chargeTransparencyRecord.IExtendedFileInfo[];
    readonly companionDCCs:  IDCCDocumentInput[];
    readonly ambiguousKeys:  WeakSet<object>;
}

function decodeText(file: chargyInterfaces.IFileInfo): string {
    // The UTF-8 decoder consumes the leading BOM. trim also removes U+FEFF.
    return new TextDecoder("utf-8").decode(file.data).trim();
}

async function resolveInputURL(chargy: Chargy, url: simpleURL.IURL): Promise<simpleURL.IURL> {
    return chargy.resolveURLs ? resolveURL(url, chargy.urlResolver) : url;
}

async function parseXML(chargy: Chargy, processedFile: chargeTransparencyRecord.IExtendedFileInfo,
                        textContent: string): Promise<void> {
    try
    {

        checkXMLLimits(textContent);

        const XMLDocument = new DOMParser().parseFromString(textContent, "text/xml");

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
                    processedFile.result = await new Mennekes(chargy).tryToParseMennekesXML(XMLDocument);
                    break;

                case "http://transparenz.software/schema/2018/07":
                case "https://open.charging.cloud/CTR/2020/01":
                    processedFile.result = await new SAFEXML(chargy).tryToParseSAFEXML(XMLDocument);
                    break;

            }

        }

        else
        {

            // The SAFE transparency software v1.0 does not understand its own
            // XML namespace. Therefore we have to guess the format.
            if (XMLDocument.documentElement.localName === "signedMeterValues")
                processedFile.result = new XMLContainer(chargy).tryToParseXMLContainer(XMLDocument);
            else if (XMLDocument.documentElement.localName === "ChargingProcess" ||
                     XMLDocument.documentElement.localName === "Billing")
                processedFile.result = await new Mennekes(chargy).tryToParseMennekesXML(XMLDocument);
            else
                processedFile.result = await new SAFEXML(chargy).tryToParseSAFEXML(XMLDocument);

        }

    } catch (exception)
    {
        processedFile.result = {
            status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
            message:    chargy.GetMultilanguageText("UnknownOrInvalidXMLChargeTransparencyFormat"),
            exception:  exception,
            certainty:  0
        }
    }
}

async function parseJSON(chargy: Chargy, processedFile: chargeTransparencyRecord.IExtendedFileInfo,
                         textContent: string, keyPolicy: MeterKeyPolicy | undefined, proofIndex: ProofIndex): Promise<void> {
    const embedded = keyPolicy && "verifiers" in keyPolicy ? keyPolicy : undefined;
    try
    {

        const originals = new WeakMap<object, string>();
        const JSONContent: unknown = embedded
            ? chargyLib.parseJSONWithoutDuplicateKeys(new TextDecoder("utf-8", { fatal: true }).decode(processedFile.data).trim(), originals)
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
            verifyLiveLinkSignatures(chargy, JSONContent);

            processedFile.result = JSONContent;

        }

        else if (JSONContent["format"] === "ptb") {
            processedFile.result = await new PTB(chargy).TryToParsePTBContainer(JSONContent);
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
            processedFile.result = await new OCPI(chargy).tryToParseOCPIFormat(JSONContent);

        else if (chargyLib.isMandatoryString(JSONContext))
        {

            if (JSONContext.startsWith("https://open.charging.cloud/contexts/publicKey+json"))
                processedFile.result = JSONContent as publicKeyInfo.IPublicKey;

            else if (JSONContext === "https://open.charging.cloud/contexts/ocpi-2.1")
                processedFile.result = await new OCPI(chargy).tryToParseOCPIFormat(JSONContent);

            else if (JSONContext.startsWith("https://www.lichtblick.de/contexts/charging-station-json") ||
                     JSONContext.startsWith("https://www.eneco.com/contexts/charging-station-json")     ||
                     JSONContext.startsWith("https://www.chargeit-mobility.com/contexts/charging-station-json"))
            {
                processedFile.result = new ChargeIT(chargy).TryToParseChargeITContainerFormat(JSONContent);
            }

        }

        // Some formats do not provide any context or format identifiers...
        else
        {

            const results = [
                new ChargeIT(chargy).   TryToParseChargeITContainerFormat(JSONContent),
                new ChargePoint(chargy).TryToParseChargepointFormat      (JSONContent),
                await new OCPI(chargy). tryToParseOCPIFormat             (JSONContent)
            ];
            // Certainty ranks format recognition only. Signature checks run later.
            const best = results.filter(ctr => chargyInterfaces.isISessionCryptoResult1(ctr))
                                .sort((a, b) => b.certainty - a.certainty)[0];
            if (best) processedFile.result = best;
        }

    }
    catch (exception) {
        processedFile.result = {
            status:     chargyInterfaces.SessionVerificationResult.InvalidSessionFormat,
            message:    chargy.GetMultilanguageText("UnknownOrInvalidJSONChargeTransparencyFormat"),
            exception:  exception,
            certainty:  0
        }
    }
}

export async function detectInputs(chargy: Chargy, expandedFiles: readonly chargyInterfaces.IFileInfo[],
                                   scopes: CompanionScopes, keyPolicy: MeterKeyPolicy | undefined,
                                   proofIndex: ProofIndex): Promise<DetectedInputs> {
    const processedFiles = new Array<chargeTransparencyRecord.IExtendedFileInfo>();
    const companionDCCs  = new Array<IDCCDocumentInput>();
    const ambiguousKeys  = new WeakSet();
    const inputs = new WeakMap<chargyInterfaces.IFileInfo, KeyInput>();

    // Collect all companion keys first, independent of the order of the files.
    for (const expandedFile of expandedFiles)
    {
        const textContent = decodeText(expandedFile);
        const input = parseKeyInput(expandedFile.name, textContent);
        if (input) inputs.set(expandedFile, input);
        const publicKeyHEX = input && "hex" in input ? input.hex : undefined;
        const scope = scopes.of(expandedFile);

        if (publicKeyHEX != null) {
            const id = publicKeyIdFromFileName(expandedFile.name);
            const keys = scope.raw.get(id) ?? new Set<string>();
            keys.add(publicKeyHEX.toLowerCase());
            scope.raw.set(id, keys);
        }
        else if (/^"?OCMF/.test(textContent) || isPCDFText(textContent))
            scope.documents++;

    }

    for (const expandedFile of expandedFiles)
    {

        const processedFile  = { ...expandedFile } as chargeTransparencyRecord.IExtendedFileInfo;
        const scope = scopes.of(expandedFile);
        const candidates = scope.raw.get(publicKeyIdFromFileName(processedFile.name))
            ?? (scope.documents === 1 && scope.raw.size === 1 ? scope.raw.get("") : undefined);
        const publicKeyHEX = candidates?.size === 1 ? candidates.values().next().value : undefined;
        const textContent = decodeText(expandedFile);
        const input = inputs.get(expandedFile);
        const rawBytes = expandedFile.data !== undefined ? chargyLib.toUint8Array(expandedFile.data) : undefined;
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
                    xml:  rawBytes ?? textContent
                });
                continue;
            }
            await parseXML(chargy, processedFile, textContent);
        }

        else if (textContent.startsWith("OCMF"))
        {

            processedFile.result = await new OCMF(chargy).TryToParseOCMFDocument(
                                             textContent,
                                             publicKeyHEX,
                                             publicKeyHEX != null ? "hex" : undefined
                                         );

        }

        else if (textContent.startsWith("\"OCMF") && textContent.endsWith("\""))
        {

            processedFile.result = await new OCMF(chargy).TryToParseOCMFDocument(
                                             textContent.substring(1, textContent.length - 1),
                                             publicKeyHEX,
                                             publicKeyHEX != null ? "hex" : undefined
                                         );

        }

        else if (isPCDFText(textContent))
        {

            processedFile.result = await new PCDF(chargy).TryToParsePCDFDocument(
                                             textContent,
                                             publicKeyHEX
                                         );

        }

        else if (textContent.startsWith("AP;"))
            processedFile.result = new Alfen(chargy).TryToParseALFENFormat(textContent, {});

        else if (textContent.startsWith("\"AP;") && textContent.endsWith("\""))
            processedFile.result = new Alfen(chargy).TryToParseALFENFormat(textContent.substring(1, textContent.length - 1), {});

        else if (input) {
            processedFile.result = "lookup" in input ? input.lookup : {
                status:    chargyInterfaces.SessionVerificationResult.InvalidPublicKey,
                message:   chargy.GetMultilanguageText("UnknownOrInvalidPublicKeyFormat"),
                exception: input.exception,
                certainty: 0
            };
        }

        else if (textContent.startsWith("{") && textContent.endsWith("}"))
        {
            await parseJSON(chargy, processedFile, textContent, keyPolicy, proofIndex);
        }

        else if (simpleURL.IsValidURL(textContent))
            processedFile.result = await resolveInputURL(chargy,
                {
                    "@context": simpleURL.URLContext,
                    "url":      textContent
                }
            );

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

    return { processedFiles, companionDCCs, ambiguousKeys };
}
