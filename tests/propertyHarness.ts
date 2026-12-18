import { mkdirSync, writeFileSync } from "node:fs";
import * as fc from "fast-check";
import { test } from "vitest";
import profile from "../documentation/invariants.json";

type ID = keyof typeof profile.properties;
const selected = process.env["CHARGY_INVARIANT"];
const path = process.env["CHARGY_PROPERTY_PATH"];
const customSeed = process.env["CHARGY_PROPERTY_SEED"];
const customRuns = process.env["CHARGY_PROPERTY_RUNS"];
if (selected !== undefined && !Object.hasOwn(profile.properties, selected))
    throw new Error("Unknown CHARGY_INVARIANT");
if (path !== undefined && (selected === undefined || customSeed === undefined || !/^\d+(:\d+)*$/.test(path)))
    throw new Error("A replay path requires one invariant and its recorded seed");

function integer(value: string | undefined, fallback: number, min: number, max: number): number {
    if (value === undefined) return fallback;
    const parsed = Number(value);
    if (!/^-?\d+$/.test(value) || !Number.isInteger(parsed) || parsed < min || parsed > max)
        throw new Error("Invalid property test parameter " + value);
    return parsed;
}

// Every generated input is JSON data. Regressions run independently of the generator
// so adding a case never changes the seed sequence or a recorded shrink path.
export function invariant<T>(id: ID, generator: fc.Arbitrary<T>, check: (input: T) => void | Promise<void>): void {
    const { runs, examples } = profile.properties[id];
    const seed = integer(customSeed, profile.seed, -2147483648, 2147483647);
    const numRuns = path === undefined ? integer(customRuns, runs, 1, 100000) : 1;
    test.skipIf(selected !== undefined && id !== selected)(id, async ({ task }) => {
        for (const [index, example] of examples.entries()) {
            try {
                await check(structuredClone(example) as T);
            } catch (error) {
                throw new Error(id + " fixed example " + String(index) + " failed " + JSON.stringify(example), {cause: error});
            }
        }
        const property = fc.property(generator, async value => { await check(value); });
        // fast-check 5 reports run details only to plugins; assert's own failure is reported from them below.
        let details: fc.RunDetails<[T]> | undefined;
        const capture: fc.Plugin<[T]> = (): fc.PluginInstance<[T]> => ({ onAllRunsComplete: (result): void => { details = result; } });
        try {
            await fc.assert(property, {seed, numRuns, plugins: [capture], ...(path !== undefined ? {path, endOnFailure: true} : {})});
        } catch {
            // Evaluated from the captured details.
        }
        if (details === undefined) throw new Error("No run details for " + id);
        const outcome = details;
        const evidence = { id, seed: outcome.seed, runs: outcome.numRuns, regressions: examples.length,
            version: fc.__version, replay: path !== undefined, skips: outcome.numSkips };
        Object.assign(task.meta, { invariant: evidence });
        if (outcome.failed) {
            const failure = { ...evidence, path: outcome.counterexamplePath, shrinks: outcome.numShrinks,
                example: outcome.counterexample?.[0] };
            mkdirSync("artifacts/counterexamples", { recursive: true });
            const suffix = path === undefined ? ".json" : ".replay.json";
            writeFileSync("artifacts/counterexamples/" + id + suffix, JSON.stringify(failure, null, 2) + "\n");
            throw new Error("Invariant failed " + JSON.stringify(failure), {cause: outcome.errorInstance});
        }
        if (outcome.interrupted || outcome.numRuns !== numRuns || outcome.numSkips !== 0)
            throw new Error("Incomplete generated run " + id);
    }, customRuns === undefined ? 60000 : 600000);
}
