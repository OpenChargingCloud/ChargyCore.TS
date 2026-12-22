import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

// Same input list and raw LF bytes in the build, source tests and audit manifest.
// External packages are lockfile resolutions, not assertions about a consumer's install.
export function componentInventory() {
    const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
    const layers = JSON.parse(readFileSync("documentation/software-boundaries.json", "utf8"));
    const paths = Object.values(layers).flatMap(layer => layer.files).concat(
        "package.json", "validationRules.json", "i18n.json", "tsup.config.ts", "scripts/component-inventory.mjs"
    ).sort((a, b) => a < b ? -1 : a > b ? 1 : 0);
    const sources = paths.map(path => ({path, sha256: sha256(readFileSync(path))}));
    const lock = readFileSync("package-lock.json");
    const dependencies = new Map();
    for (const [path, entry] of Object.entries(JSON.parse(lock).packages)) {
        const name = path.split("node_modules/").at(-1);
        if (!/^(?:@noble\/|@vanaheimr\/|@open-charging-cloud\/wwcp-poi$|decimal\.js$)/.test(name) || entry.dev)
            continue;
        const purl = "pkg:npm/" + name.replace(/^@/, "%40") + "@" + entry.version;
        if (!/^sha512-[A-Za-z0-9+/]{86}==$/.test(entry.integrity) ||
            (dependencies.has(purl) && dependencies.get(purl) !== entry.integrity))
            throw new Error("Missing or conflicting package integrity for " + purl);
        dependencies.set(purl, entry.integrity);
    }
    return {
        sourceTreeSha256: sha256(JSON.stringify(sources)),
        packageLockSha256: sha256(lock),
        sources, dependencies: [...dependencies].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
            .map(([purl, integrity]) => ({purl, integrity}))
    };
}
