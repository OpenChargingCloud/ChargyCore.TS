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


//#region SVG

// An SVG is a drawing, not a bitmap: how many pixels it becomes is decided by
// whoever rasterises it. QR codes are usually exported with nothing but a
// viewBox (e.g. "0 0 101 101", one unit per module), which leaves the size to
// the browser's defaults for images without an intrinsic size. Drawn "as is",
// a large QR code ends up with too few pixels per module for jsQR - in
// Chromium, Firefox and WebKit alike. The Node adapter (./node.ts) rasterises
// SVGs at no less than 1024 pixels, and this does the same, so a QR code that
// verifies in one runtime verifies in the other.

const SVG_MIN_RASTER_SIZE = 1024;

// A cap for SVGs that declare an absurd size of their own: a canvas of that
// size costs memory without making a QR code any more readable.
const SVG_MAX_RASTER_SIZE = 4096;

const SVG_ROOT_TAG = /<svg\b[^>]*>/i;

function isSVG(data:       ArrayBuffer | Uint8Array,
               mimeType?:  string): boolean
{

    if (mimeType === "image/svg+xml" || mimeType === "image/svg")
        return true;

    // Without a usable MIME type the content decides, as it does for loadImage
    // in Node. Anything else that was declared is not an SVG.
    if (mimeType != null && mimeType !== "" &&
        mimeType !== "application/octet-stream" && mimeType !== "binary/octet-stream")
        return false;

    const head = new TextDecoder("utf-8").decode(chargyLib.toUint8Array(data).subarray(0, 1024)).trimStart();

    return head.startsWith("<svg") ||
           ((head.startsWith("<?xml") || head.startsWith("<!--") || head.startsWith("<!DOCTYPE svg")) && /<svg\b/i.test(head));

}

// The size the SVG asks for: absolute width and height when it has both,
// otherwise the viewBox, scaled to whichever of the two it does have.
function svgIntrinsicSize(rootTag: string): { width: number; height: number } | undefined
{

    const attribute = (name: string): string | undefined =>
        new RegExp(`\\s${name}\\s*=\\s*(["'])([^"']*)\\1`, "i").exec(rootTag)?.[2]?.trim();

    const absolute = (value: string | undefined): number | undefined => {
        const match = value === undefined ? null : /^([0-9]*\.?[0-9]+)(px)?$/i.exec(value);
        const size  = match?.[1] === undefined ? Number.NaN : Number.parseFloat(match[1]);
        return Number.isFinite(size) && size > 0 ? size : undefined;
    };

    const width   = absolute(attribute("width"));
    const height  = absolute(attribute("height"));

    if (width !== undefined && height !== undefined)
        return { width, height };

    const viewBox = attribute("viewBox")?.split(/[\s,]+/).map(Number.parseFloat);

    if (viewBox?.length === 4 &&
        viewBox.every(Number.isFinite) &&
        viewBox[2] !== undefined && viewBox[2] > 0 &&
        viewBox[3] !== undefined && viewBox[3] > 0)
    {

        const aspect = viewBox[3] / viewBox[2];

        if (width  !== undefined)
            return { width,                   height: width  * aspect };

        if (height !== undefined)
            return { width: height / aspect,  height };

        return { width: viewBox[2], height: viewBox[3] };

    }

    return undefined;

}

async function imageDataFromSVG(data: ArrayBuffer | Uint8Array): Promise<QRImageData | undefined>
{

    if (typeof Blob     === "undefined" ||
        typeof URL      === "undefined" ||
        typeof Image    === "undefined" ||
        typeof document === "undefined")
    {
        return undefined;
    }

    const svgText = new TextDecoder("utf-8").decode(chargyLib.toUint8Array(data));
    const rootTag = SVG_ROOT_TAG.exec(svgText)?.[0];

    if (rootTag === undefined)
        return undefined;

    const size    = svgIntrinsicSize(rootTag) ?? { width: SVG_MIN_RASTER_SIZE, height: SVG_MIN_RASTER_SIZE };
    let   scale   = Math.max(1, SVG_MIN_RASTER_SIZE / Math.max(size.width, size.height));

    if (Math.max(size.width, size.height) * scale > SVG_MAX_RASTER_SIZE)
        scale = SVG_MAX_RASTER_SIZE / Math.max(size.width, size.height);

    const width   = Math.max(1, Math.ceil(size.width  * scale));
    const height  = Math.max(1, Math.ceil(size.height * scale));

    // The raster size is written into the root element rather than only passed
    // to drawImage(): how an image without an intrinsic size is scaled by
    // drawImage() differs between engines, an SVG that has one is rendered at
    // exactly that size everywhere. Only this copy, which exists to be
    // rasterised, is changed - the QR code's content is unaffected.
    const sizedRootTag = rootTag.replace(/\s(width|height)\s*=\s*(["'])[^"']*\2/gi, "")
                                .replace(/^<svg\b/i, `<svg width="${width.toString()}" height="${height.toString()}"`);

    const imageBlob = new Blob([ svgText.replace(rootTag, sizedRootTag) ], { type: "image/svg+xml" });
    const imageUrl  = URL.createObjectURL(imageBlob);

    try
    {

        const image = new Image();

        await new Promise<void>((resolve, reject) => {
            image.onload  = (): void => {
                resolve();
            };
            image.onerror = (): void => {
                reject(new Error("Could not decode SVG image."));
            };
            image.src     = imageUrl;
        });

        const canvas  = document.createElement("canvas");
        canvas.width  = width;
        canvas.height = height;

        const context = canvas.getContext("2d", { willReadFrequently: true });

        if (context == null)
            return undefined;

        // An SVG is transparent where it draws nothing, and jsQR reads only the
        // colour channels: transparent black would turn the quiet zone into a
        // dark border.
        context.fillStyle = "#ffffff";
        context.fillRect(0, 0, width, height);
        context.drawImage(image, 0, 0, width, height);

        const imageData = context.getImageData(0, 0, width, height);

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

//#endregion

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

    if (isSVG(data, mimeType))
        return imageDataFromSVG(data);

    return (await imageDataFromBrowserCanvas(data, mimeType)) ??
           (await imageDataFromBrowserImageElement(data, mimeType));

}
