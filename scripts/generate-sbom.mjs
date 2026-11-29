import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir      = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const artifactsDir = path.join(rootDir, "artifacts");

const pkg  = JSON.parse(readFileSync(path.join(rootDir, "package.json"), "utf8"));
const lock = JSON.parse(readFileSync(path.join(rootDir, "package-lock.json"), "utf8"));

function encodePurlName(name) {
    if (name.startsWith("@")) {
        const [scope, pkgName] = name.split("/");
        return `%40${scope.slice(1)}/${pkgName}`;
    }
    return name;
}

function toPurl(name, version) {
    return `pkg:npm/${encodePurlName(name)}@${version}`;
}

function parseIntegrity(integrity) {
    if (typeof integrity !== "string") return [];
    const match = /^(sha512|sha384|sha256)-([A-Za-z0-9+/=]+)$/.exec(integrity.trim());
    if (!match) return [];
    const alg = match[1].toUpperCase().replace("SHA", "SHA-");
    const hex = Buffer.from(match[2], "base64").toString("hex");
    return [{ alg, spdxAlg: alg, content: hex }];
}

function deterministicUuid(seed) {
    const bytes = createHash("sha256").update(seed).digest().subarray(0, 16);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = bytes.toString("hex");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function spdxId(name, version) {
    const clean = `${name}-${version}`.replace(/[^A-Za-z0-9.-]/g, "-");
    return `SPDXRef-Package-${clean}`;
}

const packagesMap = lock.packages ?? {};
const runtimeEntries = [];

for (const [pkgPath, meta] of Object.entries(packagesMap)) {
    if (pkgPath === "" || !pkgPath.startsWith("node_modules/")) continue;
    if (meta.dev === true && meta.devOptional !== true) continue;
    if (meta.devOptional === true) continue;
    if (typeof meta.version !== "string") continue;

    const name = meta.name ?? pkgPath.replace(/^.*node_modules\//, "");
    runtimeEntries.push({
        pkgPath,
        name,
        version:  meta.version,
        license:  typeof meta.license === "string" ? meta.license : "NOASSERTION",
        optional: meta.optional === true,
        resolved: typeof meta.resolved === "string" ? meta.resolved : "NOASSERTION",
        hashes:   parseIntegrity(meta.integrity),
        deps:     Object.keys(meta.dependencies ?? {}).sort(),
        optDeps:  Object.keys(meta.optionalDependencies ?? {}).sort()
    });
}

// Deduplicate by name@version, preferring non-optional and shortest path
const deduped = new Map();
for (const entry of runtimeEntries.sort((a, b) => a.pkgPath.localeCompare(b.pkgPath))) {
    const key = `${entry.name}@${entry.version}`;
    const existing = deduped.get(key);
    if (!existing || (existing.optional && !entry.optional)) {
        deduped.set(key, entry);
    }
}

const components = [...deduped.values()].sort((a, b) =>
    a.name.localeCompare(b.name) || a.version.localeCompare(b.version)
);

const rootPurl = toPurl(pkg.name, pkg.version);
const rootBomRef = rootPurl;

const epochSeconds = process.env.SOURCE_DATE_EPOCH !== undefined && /^\d+$/.test(process.env.SOURCE_DATE_EPOCH)
    ? Number(process.env.SOURCE_DATE_EPOCH)
    : null;
const timestamp = epochSeconds !== null
    ? new Date(epochSeconds * 1000).toISOString()
    : "1970-01-01T00:00:00.000Z";

// Lookup map from package name -> primary bom-ref (shortest path / first version)
const nameToRef = new Map();
for (const comp of components) {
    if (!nameToRef.has(comp.name)) {
        nameToRef.set(comp.name, toPurl(comp.name, comp.version));
    }
}

const cdxComponents = components.map(comp => {
    const bomRef = toPurl(comp.name, comp.version);
    const out = {
        type:      "library",
        "bom-ref": bomRef,
        name:      comp.name,
        version:   comp.version,
        scope:     comp.optional ? "optional" : "required",
        purl:      bomRef
    };
    if (comp.license !== "NOASSERTION") {
        out.licenses = [{ license: { id: comp.license } }];
    }
    if (comp.hashes.length > 0) {
        out.hashes = comp.hashes.map(h => ({ alg: h.alg, content: h.content }));
    }
    if (comp.resolved !== "NOASSERTION") {
        out.externalReferences = [{ type: "distribution", url: comp.resolved }];
    }
    return out;
});

const rootDirectDeps = [
    ...Object.keys(pkg.dependencies ?? {}),
    ...Object.keys(pkg.optionalDependencies ?? {})
].sort().map(name => nameToRef.get(name)).filter(Boolean);

const cdxDependencies = [
    { ref: rootBomRef, dependsOn: rootDirectDeps },
    ...components.map(comp => ({
        ref:       toPurl(comp.name, comp.version),
        dependsOn: [...new Set([...comp.deps, ...comp.optDeps])]
            .sort()
            .map(dep => nameToRef.get(dep))
            .filter(Boolean)
    }))
];

const contentSeed = JSON.stringify({ rootPurl, components: cdxComponents.map(c => c["bom-ref"]) });

const cyclonedx = {
    $schema:      "http://cyclonedx.org/schema/bom-1.6.schema.json",
    bomFormat:    "CycloneDX",
    specVersion:  "1.6",
    serialNumber: `urn:uuid:${deterministicUuid(`cdx:${contentSeed}`)}`,
    version:      1,
    metadata: {
        timestamp,
        tools: {
            components: [{
                type:    "application",
                name:    "chargy-core-sbom-generator",
                version: pkg.version
            }]
        },
        component: {
            type:        "library",
            "bom-ref":   rootBomRef,
            name:        pkg.name,
            version:     pkg.version,
            description: pkg.description,
            purl:        rootPurl,
            licenses:    [{ license: { id: pkg.license } }],
            supplier:    { name: typeof pkg.author === "string" ? pkg.author : "GraphDefined GmbH" }
        }
    },
    components:   cdxComponents,
    dependencies: cdxDependencies
};

const rootSpdxId = spdxId(pkg.name, pkg.version);
const spdxPackages = [
    {
        SPDXID:           rootSpdxId,
        name:             pkg.name,
        versionInfo:      pkg.version,
        downloadLocation: pkg.repository?.url ?? "NOASSERTION",
        filesAnalyzed:    false,
        supplier:         `Organization: ${typeof pkg.author === "string" ? pkg.author : "GraphDefined GmbH"}`,
        licenseConcluded: pkg.license ?? "NOASSERTION",
        licenseDeclared:  pkg.license ?? "NOASSERTION",
        copyrightText:    "Copyright (c) 2018-2026 GraphDefined GmbH",
        externalRefs: [{
            referenceCategory: "PACKAGE-MANAGER",
            referenceType:     "purl",
            referenceLocator:  rootPurl
        }]
    },
    ...components.map(comp => {
        const entry = {
            SPDXID:           spdxId(comp.name, comp.version),
            name:             comp.name,
            versionInfo:      comp.version,
            downloadLocation: comp.resolved,
            filesAnalyzed:    false,
            licenseConcluded: comp.license,
            licenseDeclared:  comp.license,
            copyrightText:    "NOASSERTION",
            externalRefs: [{
                referenceCategory: "PACKAGE-MANAGER",
                referenceType:     "purl",
                referenceLocator:  toPurl(comp.name, comp.version)
            }]
        };
        if (comp.hashes.length > 0) {
            entry.checksums = comp.hashes.map(h => ({
                algorithm:     h.spdxAlg,
                checksumValue: h.content
            }));
        }
        return entry;
    })
];

const nameToSpdxId = new Map();
for (const comp of components) {
    if (!nameToSpdxId.has(comp.name)) {
        nameToSpdxId.set(comp.name, spdxId(comp.name, comp.version));
    }
}

const spdxRelationships = [
    {
        spdxElementId:      "SPDXRef-DOCUMENT",
        relationshipType:   "DESCRIBES",
        relatedSpdxElement: rootSpdxId
    }
];

for (const dep of Object.keys(pkg.dependencies ?? {}).sort()) {
    const target = nameToSpdxId.get(dep);
    if (target) {
        spdxRelationships.push({
            spdxElementId:      rootSpdxId,
            relationshipType:   "DEPENDS_ON",
            relatedSpdxElement: target
        });
    }
}

for (const dep of Object.keys(pkg.optionalDependencies ?? {}).sort()) {
    const target = nameToSpdxId.get(dep);
    if (target) {
        spdxRelationships.push({
            spdxElementId:      target,
            relationshipType:   "OPTIONAL_DEPENDENCY_OF",
            relatedSpdxElement: rootSpdxId
        });
    }
}

for (const comp of components) {
    const source = spdxId(comp.name, comp.version);
    for (const dep of comp.deps) {
        const target = nameToSpdxId.get(dep);
        if (target && target !== source) {
            spdxRelationships.push({
                spdxElementId:      source,
                relationshipType:   "DEPENDS_ON",
                relatedSpdxElement: target
            });
        }
    }
}

const spdx = {
    spdxVersion:       "SPDX-2.3",
    dataLicense:       "CC0-1.0",
    SPDXID:            "SPDXRef-DOCUMENT",
    name:              `${pkg.name}-${pkg.version}`,
    documentNamespace: `https://open.charging.cloud/spdx/${encodePurlName(pkg.name)}-${pkg.version}-${deterministicUuid(`spdx:${contentSeed}`)}`,
    creationInfo: {
        created:  timestamp,
        creators: [
            `Organization: ${typeof pkg.author === "string" ? pkg.author : "GraphDefined GmbH"}`,
            `Tool: chargy-core-sbom-generator-${pkg.version}`
        ]
    },
    packages:      spdxPackages,
    relationships: spdxRelationships
};

mkdirSync(artifactsDir, { recursive: true });
const cdxPath  = path.join(artifactsDir, "sbom.cdx.json");
const spdxPath = path.join(artifactsDir, "sbom.spdx.json");

writeFileSync(cdxPath,  JSON.stringify(cyclonedx, null, 2) + "\n", "utf8");
writeFileSync(spdxPath, JSON.stringify(spdx,      null, 2) + "\n", "utf8");

console.log(`Generated deterministic SBOMs for ${pkg.name}@${pkg.version} (${components.length} runtime/optional components):`);
console.log(`  - ${path.relative(rootDir, cdxPath)}`);
console.log(`  - ${path.relative(rootDir, spdxPath)}`);
