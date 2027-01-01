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

import type { IOCMFJSONDocument, IOCMFReading } from "./OCMFTypes";
import { ocmfStopCodes } from "./SessionVerification";

type Instant = number | string;

interface IDocumentFacts {
    readonly index:   number;
    readonly pg:      number;
    readonly first:   number;
    readonly marked:  boolean;
    readonly begin:   Instant | undefined;
    readonly stop:    Instant | undefined;
}

interface ITransaction {
    readonly documents: IDocumentFacts[];
    readonly counters:  Set<number>;
    begin:              Instant | undefined;
    stop:               Instant | undefined;
    // One document states both the begin and the end.
    whole:              boolean;
}

function instant(timestamp: unknown): Instant | undefined {
    if (typeof timestamp !== "string") return undefined;
    const text = timestamp.split(" ")[0] ?? "";
    const time = Date.parse(text.replace(",", ".").replace(/([+-]\d\d)(\d\d)$/, "$1:$2"));
    return Number.isNaN(time) ? text : time;
}

function counterOf(document: IOCMFJSONDocument, context: "t" | "f"): number | undefined {
    const paging: unknown = document.payload.PG;
    if (typeof paging !== "string" || paging.charAt(0).toLowerCase() !== context || !/^\d+$/.test(paging.slice(1)))
        return undefined;
    const counter = Number(paging.slice(1));
    return Number.isSafeInteger(counter) ? counter : undefined;
}

function factsOf(document: IOCMFJSONDocument, index: number, pg: number): IDocumentFacts {
    let begin: Instant | undefined;
    let stop:  Instant | undefined;
    let first: number  | undefined;
    let marked = false;
    let reading: Partial<IOCMFReading> = {};
    for (const next of document.payload.RD) {
        // A field equal to the one of the previous reading may be omitted.
        reading = { ...reading, ...next };
        const at = instant(reading.TM);
        const tx = reading.TX;
        if (first === undefined && typeof at === "number") first = at;
        if (tx === undefined) continue;
        marked = true;
        if (tx === "B")                 begin ??= at;
        else if (ocmfStopCodes.has(tx)) stop    = at;
    }
    return { index, pg, first: first ?? 0, marked, begin, stop };
}

function belongsTo(transaction: ITransaction, document: IDocumentFacts): boolean {
    if (!document.marked)
        return true;
    // Some vendors use the counter as the number of the transaction.
    if (transaction.counters.has(document.pg))
        return document.begin === undefined || transaction.begin === undefined || document.begin === transaction.begin;
    // The start reading may be signed again together with the end. Two documents
    // which state a whole transaction each are two transactions, even when a
    // clock that was never set gives both the same instants.
    if (document.begin !== undefined)
        return transaction.begin === document.begin &&
               (transaction.stop === undefined || (!transaction.whole && transaction.stop === document.stop));
    return transaction.stop === undefined || transaction.stop === document.stop;
}

/**
 * Splits the documents of one gateway, meter and user into charging transactions.
 *
 * The signed pagination counter (PG) gives the order, since it rises with every
 * document while a clock may be unset. A transaction starts with its begin
 * reading (TX "B"), or with a document after the end of the previous one, whose
 * begin is then missing. A signed document is never divided. The documents of a
 * transaction keep their given order, and transactions follow their first document.
 */
export function splitOCMFTransactions(documents: readonly IOCMFJSONDocument[]): IOCMFJSONDocument[][] {
    const facts:  IDocumentFacts[]    = [];
    const fiscal: IOCMFJSONDocument[] = [];
    for (const [index, document] of documents.entries()) {
        const pg = counterOf(document, "t");
        if (pg !== undefined && Array.isArray(document.payload.RD))
            facts.push(factsOf(document, index, pg));
        else if (counterOf(document, "f") !== undefined)
            fiscal.push(document);
        // Without a readable counter there is no order. The session parser names the fault.
        else return [[...documents]];
    }
    facts.sort((a, b) => a.pg - b.pg || a.first - b.first || a.index - b.index);

    const transactions: ITransaction[] = [];
    for (const document of facts) {
        let transaction = transactions.at(-1);
        if (transaction === undefined || !belongsTo(transaction, document)) {
            transaction = { documents: [], counters: new Set(), begin: undefined, stop: undefined, whole: false };
            transactions.push(transaction);
        }
        transaction.documents.push(document);
        transaction.counters.add(document.pg);
        transaction.begin ??= document.begin;
        transaction.stop    = document.stop ?? transaction.stop;
        transaction.whole ||= document.begin !== undefined && document.stop !== undefined;
    }
    // Fiscal readings refer to no transaction. Next to several they stay on their own.
    if (transactions.length < 2)
        return [[...documents]];

    const position = new Map(documents.map((document, index) => [document, index]));
    const groups = transactions.map(({ documents: members }) => members.
        map(({ index }) => index).sort((a, b) => a - b).
        flatMap(index => documents[index] ?? []));
    if (fiscal.length > 0) groups.push(fiscal);
    const start = (group: readonly IOCMFJSONDocument[]): number =>
        group[0] === undefined ? documents.length : position.get(group[0]) ?? documents.length;
    return groups.sort((a, b) => start(a) - start(b));
}
