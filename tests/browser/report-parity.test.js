import { test } from "vitest";
import { commands } from "vitest/browser";
import { compareOutputs, evaluateVector, verifyEnvelope } from "./report-parity.js";

const directory = import.meta.env.VITE_CHARGY_PARITY_DIR;
const cases = JSON.parse(await commands.readFile(directory + "/node-reports.json"));

for (const {vector, expected} of cases) {
    test("matches the packed Node report in Chromium for " + vector.id, async () => {
        const actual = await evaluateVector(vector, "chromium");
        compareOutputs(vector.id, expected, actual);
        verifyEnvelope(vector.id, expected.coseHex, "node", actual.reportJson);
        await commands.writeFile(directory + "/" + vector.id + ".cose.hex", actual.coseHex);
    }, 30000);
}
