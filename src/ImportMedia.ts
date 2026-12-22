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

import type * as chargyInterfaces from "./interfaces/chargyInterfaces";
import * as chargyLib from "./interfaces/chargyLib";
import { readQRCodeTextFromImage } from "./qrCodeReader";
import { importPdfJs } from "#pdfjs-runtime";
import { CompanionKeys, type CompanionScopes } from "./ImportScopes";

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

function fileNameWithoutExtension(fileName: string): string {

    const lastSeparator = Math.max(fileName.lastIndexOf('/'), fileName.lastIndexOf('\\'));
    const lastDot       = fileName.lastIndexOf('.');

    if (lastDot > lastSeparator)
        return fileName.substring(0, lastDot);

    return fileName;

}

function normalizeMIMEType(mimeType?: string): string | undefined {

    return mimeType?.
               split(";")[0]?.
               trim().
               toLowerCase();

}

function getQRCodeImageMIMETypeFromFileName(fileName: string): string | undefined {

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

export function getQRCodeImageMIMEType(fileInfo:   chargyInterfaces.IFileInfo,
                               mimeType?:  string): string | undefined {

    const detectedMIMEType  = normalizeMIMEType(mimeType);
    const declaredMIMEType  = normalizeMIMEType(fileInfo.type);
    const fileNameMIMEType  = getQRCodeImageMIMETypeFromFileName(fileInfo.name);

    if (isSupportedQRCodeImageFileType(detectedMIMEType))
        return detectedMIMEType;

    if (isSupportedQRCodeImageFileType(declaredMIMEType))
        return declaredMIMEType;

    if (fileNameMIMEType !== undefined)
        return fileNameMIMEType;

    return detectedMIMEType ?? declaredMIMEType;

}

export function isSupportedQRCodeImageFileType(MIMEType?: string): boolean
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

export async function expandQRCodeImageFiles(FileInfos: Array<chargyInterfaces.IFileInfo>, scopes: CompanionScopes)

    : Promise<Array<chargyInterfaces.IFileInfo>>

{

    const expandedFileInfos = new Array<chargyInterfaces.IFileInfo>();

    for (const fileInfo of FileInfos)
    {

        const mimeType = getQRCodeImageMIMEType(fileInfo);

        if (fileInfo.data !=  null &&
            isSupportedQRCodeImageFileType(mimeType))
        {

            const qrText = await readQRCodeTextFromImage(
                                     fileInfo.data,
                                     mimeType
                                 );

            if (qrText != null)
            {

                expandedFileInfos.push({
                    name:  textFileNameForQRCodeContent(fileInfo.name, qrText),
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

function textFileNameForQRCodeContent(fileName:  string,
                                     qrText:    string): string
{

    const trimmedQRCodeText = qrText.trimStart();
    const baseFileName      = fileNameWithoutExtension(fileName);

    if (trimmedQRCodeText.startsWith("<?xml") || trimmedQRCodeText.startsWith("<"))
        return baseFileName + ".xml";

    if (trimmedQRCodeText.startsWith("{")     || trimmedQRCodeText.startsWith("["))
        return baseFileName + ".json";

    if (trimmedQRCodeText.startsWith("OCMF|"))
        return baseFileName + ".ocmf";

    return baseFileName + ".txt";

}

export async function expandPdfAttachments(files: readonly chargyInterfaces.IFileInfo[],
                                           scopes: CompanionScopes): Promise<chargyInterfaces.IFileInfo[]> {
    const expandedFiles: chargyInterfaces.IFileInfo[] = [];
    for (const fileInfo of files)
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
    return expandedFiles;
}
