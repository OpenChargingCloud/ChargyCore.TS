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

import * as chargyLib       from "../interfaces/chargyLib";
import type { QRImageData } from "./types";

async function imageDataFromBrowserCanvas(data:       ArrayBuffer | Uint8Array,
                                          mimeType?:  string): Promise<QRImageData | undefined>
{

    if (typeof Blob              === "undefined" ||
        typeof createImageBitmap !== "function")
    {
        return undefined;
    }

    const imageBlob = new Blob([ chargyLib.toArrayBuffer(data) ], { type: mimeType ?? "application/octet-stream" });

    try
    {
        const bitmap = await createImageBitmap(imageBlob);

        try
        {
            const canvas = typeof OffscreenCanvas !== "undefined"
                               ? new OffscreenCanvas(bitmap.width, bitmap.height)
                               : typeof document !== "undefined"
                                     ? document.createElement("canvas")
                                     : undefined;

            if (canvas == null)
                return undefined;

            canvas.width  = bitmap.width;
            canvas.height = bitmap.height;

            const context = canvas.getContext("2d", { willReadFrequently: true });
            if (context == null)
                return undefined;

            context.drawImage(bitmap, 0, 0);

            const imageData = context.getImageData(0, 0, bitmap.width, bitmap.height);

            return {
                data:   imageData.data,
                width:  imageData.width,
                height: imageData.height
            };
        }
        finally
        {
            bitmap.close();
        }
    }
    catch
    {
        return undefined;
    }

}

async function imageDataFromBrowserImageElement(data:       ArrayBuffer | Uint8Array,
                                                mimeType?:  string): Promise<QRImageData | undefined>
{

    if (typeof Blob     === "undefined" ||
        typeof URL      === "undefined" ||
        typeof Image    === "undefined" ||
        typeof document === "undefined")
    {
        return undefined;
    }

    const imageBlob = new Blob([ chargyLib.toArrayBuffer(data) ], { type: mimeType ?? "application/octet-stream" });
    const imageUrl  = URL.createObjectURL(imageBlob);

    try
    {
        const image = new Image();

        await new Promise<void>((resolve, reject) => {
            image.onload  = (): void => {
                resolve();
            };
            image.onerror = (): void => {
                reject(new Error("Could not decode image."));
            };
            image.src     = imageUrl;
        });

        const canvas  = document.createElement("canvas");
        canvas.width  = image.naturalWidth  || image.width;
        canvas.height = image.naturalHeight || image.height;

        const context = canvas.getContext("2d", { willReadFrequently: true });
        if (context == null || canvas.width <= 0 || canvas.height <= 0)
            return undefined;

        context.drawImage(image, 0, 0);

        const imageData = context.getImageData(0, 0, canvas.width, canvas.height);

        return {
            data:   imageData.data,
            width:  imageData.width,
            height: imageData.height
        };
    }
    catch
    {
        return undefined;
    }
    finally
    {
        URL.revokeObjectURL(imageUrl);
    }

}

export async function decodeQRImageData(data:       ArrayBuffer | Uint8Array,
                                        mimeType?:  string): Promise<QRImageData | undefined>
{

    return (await imageDataFromBrowserCanvas(data, mimeType)) ??
           (await imageDataFromBrowserImageElement(data, mimeType));

}
