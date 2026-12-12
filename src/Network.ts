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

import type * as simpleURL from "./interfaces/IURL";
import * as chargyLib from "./interfaces/chargyLib";

export async function hashFile(url: string): Promise<ArrayBuffer>
{
    try
    {

        const response = await fetch(url);

        if (!response.ok)
            throw new Error(`Failed to fetch ${url}: ${response.statusText}`);

        return await crypto.subtle.digest('SHA-512', await response.arrayBuffer());

    } catch (error) {
        console.error(`Error fetching or hashing ${url}: ${String(error)}`);
        return new ArrayBuffer(0);
    }
}

export async function resolveURL(url: simpleURL.IURL, resolver?: simpleURL.URLResolver): Promise<simpleURL.IURL> {

    try
    {

        if (resolver != null)
            return await resolver(url);

        const response = await fetch(url.url, {
            method:  "GET",
            headers: {
                "Accept": "application/chargy"
            }
        });

        if (!response.ok)
            return url;

        const resolvedURL: simpleURL.IURL = { ...url };
        const contentType = response.headers.get("Content-Type")?.split(';')[0]?.trim().toLowerCase();

        if (contentType === "application/chargy")
            resolvedURL.serviceTypes = [ "chargy" ];

        const responseBody = await response.text();

        try
        {
            const serviceData: unknown = JSON.parse(responseBody);

            if (chargyLib.isMandatoryJSONObject(serviceData))
                resolvedURL.serviceData = serviceData;
        }
        catch
        {
            // A non-JSON response body is valid and needs no service data.
        }

        return resolvedURL;

    }
    catch
    {
        return url;
    }

}
