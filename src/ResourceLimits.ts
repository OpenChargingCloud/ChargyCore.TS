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

export const MAX_ARCHIVE_NESTING_DEPTH: number = 5;
export const MAX_ARCHIVE_ENTRIES:       number = 1000;
export const MAX_DECOMPRESSED_BYTES:    number = 50 * 1024 * 1024; // 50 MiB
/** Signature checks with separate key files: the keys times the documents they are tried on. */
export const MAX_KEY_ATTEMPTS:          number = 2_000;
export const MAX_XML_NESTING_DEPTH:     number = 100;
export const MAX_XML_ATTRIBUTES:        number = 128;

// Only these four characters separate markup in XML, unlike \s. A name has no space of any kind.
const XML_ELEMENT   = /<[^\s<>/"'=!?][^\s<>/"'=]*/y;
const XML_ATTRIBUTE = /[ \t\r\n]*[^\s<>/"'=?]+[ \t\r\n]*=[ \t\r\n]*(?:"[^"<]*"|'[^'<]*')/y;
const XML_TAG_END   = /[ \t\r\n]*(\/?)>/y;
const XML_CLOSE_TAG = /<\/[^\s<>/"'=]+[ \t\r\n]*>/y;
const XML_DECL_END  = /[ \t\r\n]*\?>/y;
const XML_DOCTYPE   = /<!DOCTYPE[ \t\r\n]*[^\s<>[\]"']*[ \t\r\n]*(?:PUBLIC[ \t\r\n]*(?:"[^"]*"|'[^']*')[ \t\r\n]*(?:"[^"]*"|'[^']*')|SYSTEM[ \t\r\n]*(?:"[^"]*"|'[^']*'))?[ \t\r\n]*/y;

/**
 * Refuses an XML text that is nested too deeply or has too many attributes
 * before a DOM is built from it. The effort is linear in the length of the text.
 *
 * It reads the same tokens as an XML parser. Where a text is not well-formed,
 * the two could disagree about what is markup, so it is refused here as well.
 */
export function checkXMLLimits(text: string): void {

    let position = 0;
    let depth    = 0;

    const fail = (reason: string): never => { throw new Error(reason); };

    const take = (pattern: RegExp): RegExpExecArray | null => {
        pattern.lastIndex = position;
        const match = pattern.exec(text);
        if (match) position = pattern.lastIndex;
        return match;
    };

    const skipBehind = (end: string, from: number): void => {
        const index = text.indexOf(end, from);
        if (index < 0) fail("Invalid XML: missing '" + end + "'.");
        position = index + end.length;
    };

    const attributes = (): void => {
        for (let count = 1; take(XML_ATTRIBUTE); count++)
            if (count > MAX_XML_ATTRIBUTES)
                fail("XML attribute count exceeded limit (" + String(MAX_XML_ATTRIBUTES) + ").");
    };

    while ((position = text.indexOf("<", position)) >= 0)
    {

        if      (text.startsWith("<!--",      position)) skipBehind("-->", position + 4);
        else if (text.startsWith("<![CDATA[", position)) skipBehind("]]>", position + 9);

        else if (/^<\?xml[ \t\r\n]/.test(text.slice(position, position + 6)))
        {
            position += 5;
            attributes();
            if (!take(XML_DECL_END)) fail("Invalid XML declaration.");
        }

        else if (text.startsWith("<?", position)) skipBehind("?>", position + 2);

        else if (text.startsWith("<!", position))
        {
            if (!take(XML_DOCTYPE)) fail("Invalid XML markup declaration.");
            if (text.startsWith("[", position))
            {
                // Brackets in literals, comments and processing instructions do not end the subset.
                const delimiter = /[\]"']|<!--|<\?/g;
                for (position++; ; )
                {
                    delimiter.lastIndex = position;
                    const match = delimiter.exec(text) ?? fail("Invalid XML document type.");
                    const start = match[0];
                    position = delimiter.lastIndex;
                    if (start === "]") break;
                    skipBehind(start === "<!--" ? "-->" : start === "<?" ? "?>" : start, position);
                }
            }
            if (take(XML_TAG_END)?.[1] !== "") fail("Invalid XML document type.");
        }

        else if (text.startsWith("</", position))
        {
            if (!take(XML_CLOSE_TAG)) fail("Invalid XML end tag.");
            depth = Math.max(0, depth - 1);
        }

        else
        {
            if (!take(XML_ELEMENT)) fail("Invalid XML start tag.");
            attributes();
            const end = take(XML_TAG_END) ?? fail("Invalid XML start tag.");
            if (end[1] === "" && ++depth > MAX_XML_NESTING_DEPTH)
                fail("XML nesting depth exceeded limit (" + String(MAX_XML_NESTING_DEPTH) + ").");
        }

    }

}
