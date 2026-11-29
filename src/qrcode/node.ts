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

import { Buffer }           from "node:buffer";
import { createRequire }    from "node:module";
import * as chargyLib       from "../interfaces/chargyLib";
import type { QRImageData } from "./types";

type RasterImageData = {
    data:   Uint8Array | Uint8ClampedArray;
    width:  number;
    height: number;
};

type CanvasImage = {
    naturalWidth?:  number;
    naturalHeight?: number;
    width:          number;
    height:         number;
};

type CanvasRenderingContext = {
    drawImage(image: CanvasImage, dx: number, dy: number, dw: number, dh: number): void;
    getImageData(sx: number, sy: number, sw: number, sh: number): RasterImageData;
};

type CanvasSurface = {
    getContext(contextId: "2d"): CanvasRenderingContext | null;
};

type CanvasModule = {
    loadImage(data: Buffer): Promise<CanvasImage>;
    createCanvas(width: number, height: number): CanvasSurface;
};

type PNGModule = {
    PNG: {
        sync: {
            read(data: Buffer): RasterImageData;
        };
    };
};

type JPEGModule = {
    decode(data: Buffer, options: { useTArray: boolean; formatAsRGBA: boolean }): RasterImageData;
};

const nodeRequire = createRequire(import.meta.url);

function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === "object" && value !== null;
}

function moduleDefault(value: unknown): unknown {
    return isRecord(value) && "default" in value
               ? value["default"]
               : value;
}

function isCanvasModule(value: unknown): value is CanvasModule {
    return isRecord(value) &&
           typeof value["loadImage"]    === "function" &&
           typeof value["createCanvas"] === "function";
}

function isPNGModule(value: unknown): value is PNGModule {

    if (!isRecord(value))
        return false;

    const png = value["PNG"];
    if (!isRecord(png))
        return false;

    const sync = png["sync"];

    return isRecord(sync) &&
           typeof sync["read"] === "function";

}

function isJPEGModule(value: unknown): value is JPEGModule {
    return isRecord(value) &&
           typeof value["decode"] === "function";
}

function loadOptionalNodeModule(moduleName: "@napi-rs/canvas" | "pngjs" | "jpeg-js"): unknown {

    try
    {
        return nodeRequire(moduleName);
    }
    catch
    {
        return undefined;
    }

}

async function imageDataFromNodeCanvas(data:       ArrayBuffer | Uint8Array,
                                       mimeType?:  string): Promise<QRImageData | undefined>
{

    try
    {
        const canvasLib = moduleDefault(loadOptionalNodeModule("@napi-rs/canvas"));

        if (!isCanvasModule(canvasLib))
            return undefined;

        const image         = await canvasLib.loadImage(Buffer.from(chargyLib.toUint8Array(data)));
        const naturalWidth  = image.naturalWidth  ?? 0;
        const naturalHeight = image.naturalHeight ?? 0;
        let width           = naturalWidth  > 0 ? naturalWidth  : image.width;
        let height          = naturalHeight > 0 ? naturalHeight : image.height;

        if (width <= 0 || height <= 0)
            return undefined;

        // SVGs without explicit dimensions can default to a small viewport.
        // Rasterize at sufficient resolution for dense QR codes, including
        // callers that leave format detection to loadImage without a MIME type.
        if (mimeType == null || mimeType === "image/svg+xml" || mimeType === "image/svg")
        {
            const scale = Math.max(1, 1024 / Math.max(width, height));
            width       = Math.ceil(width  * scale);
            height      = Math.ceil(height * scale);
        }

        const canvas  = canvasLib.createCanvas(width, height);
        const context = canvas.getContext("2d");

        if (context == null)
            return undefined;

        context.drawImage(image, 0, 0, width, height);

        const imageData = context.getImageData(0, 0, width, height);

        return {
            data: new Uint8ClampedArray(imageData.data),
            width,
            height
        };
    }
    catch
    {
        return undefined;
    }

}

function imageDataFromPNGOrJPEG(data:       ArrayBuffer | Uint8Array,
                                mimeType?:  string): QRImageData | undefined
{

    try
    {

        const imageBytes = Buffer.from(chargyLib.toUint8Array(data));

        if (mimeType === "image/png")
        {
            const pngJS = moduleDefault(loadOptionalNodeModule("pngjs"));

            if (!isPNGModule(pngJS))
                return undefined;

            const png = pngJS.PNG.sync.read(imageBytes);

            return {
                data:   new Uint8ClampedArray(png.data),
                width:  png.width,
                height: png.height
            };
        }

        if (mimeType === "image/jpeg")
        {
            const jpegJS = moduleDefault(loadOptionalNodeModule("jpeg-js"));

            if (!isJPEGModule(jpegJS))
                return undefined;

            const jpeg = jpegJS.decode(imageBytes, { useTArray: true, formatAsRGBA: true });

            return {
                data:   new Uint8ClampedArray(jpeg.data),
                width:  jpeg.width,
                height: jpeg.height
            };
        }

    }
    catch (exception)
    {
        console.error("Error decoding image with PNG or JPEG module:", exception);
    }

    return undefined;

}

export async function decodeQRImageData(data:       ArrayBuffer | Uint8Array,
                                        mimeType?:  string): Promise<QRImageData | undefined>
{

    return (await imageDataFromNodeCanvas(data, mimeType)) ??
           imageDataFromPNGOrJPEG(data, mimeType);

}
