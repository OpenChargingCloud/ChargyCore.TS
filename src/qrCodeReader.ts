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

import jsQR                  from "jsqr";
import { decodeQRImageData } from "#qrcode-runtime";
import type { QRImageData }  from "./qrcode/types";

export async function readQRCodeTextFromImage(data:       ArrayBuffer | Uint8Array,
                                              mimeType?:  string): Promise<string | undefined>
{

    const imageData = await decodeQRImageData(data, mimeType);

    if (imageData == null)
        return undefined;

    return readQRCodeTextFromImageData(imageData);

}

export function readQRCodeTextFromImageData(imageData: QRImageData): string | undefined
{

    const qrCode = jsQR(
        imageData.data,
        imageData.width,
        imageData.height,
        { inversionAttempts: "attemptBoth" }
    );

    const qrText = qrCode?.data.trim();

    return qrText != null && qrText.length > 0
               ? qrText
               : undefined;

}
