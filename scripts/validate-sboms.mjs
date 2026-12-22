import Ajv from "ajv";
import addFormats from "ajv-formats";
import addDraft2019Formats from "ajv-formats-draft2019";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const defaultSchemaDir = path.join(rootDir, "schemas");

// The official CycloneDX 1.6 and SPDX 2.3 release commits and their pinned SHA-256 digests.
const cdx  = "https://raw.githubusercontent.com/CycloneDX/specification/55343ba19dee1785acf1ce9191540d5fd7b590db/schema/";
const spdx = "https://raw.githubusercontent.com/spdx/spdx-spec/aadf3b0b8dbbabdb4d880b0fc714255fea436ff7/schemas/";
const schemas = {
    "bom-1.6.schema.json": {
        url:    cdx + "bom-1.6.schema.json",
        sha256: "3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93"
    },
    "spdx.schema.json": {
        url:    cdx + "spdx.schema.json",
        sha256: "baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e"
    },
    "jsf-0.82.schema.json": {
        url:    cdx + "jsf-0.82.schema.json",
        sha256: "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae"
    },
    "spdx-2.3.schema.json": {
        url:    spdx + "spdx-schema.json",
        sha256: "239208b7ac287b3cf5d9a9af23f9d69863971102a5e1587a27a398b43490b89b"
    }
};

// Ajv 8 in strict mode: an unknown keyword stops the validation, except
// CycloneDX's own annotation "meta:enum" (descriptions of enum values).
const ajv = new Ajv({ allErrors: true });
ajv.addVocabulary(["meta:enum"]);
addFormats(ajv);
// ajv-formats does not know these two, both used by the CycloneDX schema.
addDraft2019Formats(ajv, { formats: ["iri-reference", "idn-email"] });

const arg       = process.argv[2];
const useRemote = arg === "--remote";
const localDir  = useRemote ? undefined : (arg ?? defaultSchemaDir);

for (const [filename, spec] of Object.entries(schemas)) {
    let rawBytes;
    if (localDir !== undefined) {
        rawBytes = await readFile(path.join(localDir, filename));
    } else {
        const response = await fetch(spec.url, { signal: AbortSignal.timeout(30000) });
        if (!response.ok) throw new Error(`Cannot load ${spec.url} (HTTP ${response.status})`);
        rawBytes = Buffer.from(await response.arrayBuffer());
    }
    const actualHash = createHash("sha256").update(rawBytes).digest("hex");
    if (actualHash !== spec.sha256)
        throw new Error(`Schema integrity mismatch for ${filename}: expected ${spec.sha256}, got ${actualHash}`);
    ajv.addSchema(JSON.parse(rawBytes.toString("utf8")), filename);
}

for (const [filename, schema] of [["sbom.cdx.json", "bom-1.6.schema.json"], ["sbom.spdx.json", "spdx-2.3.schema.json"]]) {
    const bom = JSON.parse(await readFile(new URL("../artifacts/" + filename, import.meta.url), "utf8"));
    if (!ajv.validate(schema, bom))
        throw new Error(filename + " — " + ajv.errorsText(ajv.errors, { separator: "\n" }));
    if (filename === "sbom.cdx.json") {
        const {componentInventory} = await import("./component-inventory.mjs");
        for (const {purl, integrity} of componentInventory().dependencies) {
            const expected = Buffer.from(integrity.slice(7), "base64").toString("hex");
            const matches = bom.components.filter(component => component.purl === purl);
            if (matches.length !== 1 || !matches[0].hashes?.some(h => h.alg === "SHA-512" && h.content === expected))
                throw new Error("Verifier dependency missing or inconsistent in SBOM: " + purl);
        }
    }
    console.log(filename + " passed " + schema + " (SHA-256 verified)");
}
