import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

let outDirArg = null;
for (let i = 2; i < process.argv.length; i++) {
    if (process.argv[i] === "--out-dir" && process.argv[i + 1]) {
        outDirArg = path.resolve(process.argv[i + 1]);
        i++;
    }
}
const artifactsDir = outDirArg ?? path.join(rootDir, "artifacts");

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
    const spdxAlg = match[1].toUpperCase();
    const cdxAlg  = spdxAlg.replace("SHA", "SHA-");
    const hex     = Buffer.from(match[2], "base64").toString("hex");
    return [{ alg: cdxAlg, spdxAlg, content: hex }];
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

/**
 * Resolves `depName` from `parentPath` using Node's `node_modules` directory
 * lookup rules against `package-lock.json`'s `packages` map.
 */
function resolveLockPackagePath(parentPath, depName) {
    let cursor = parentPath;
    while (true) {
        const candidate = cursor === ""
            ? `node_modules/${depName}`
            : `${cursor}/node_modules/${depName}`;
        if (Object.prototype.hasOwnProperty.call(packagesMap, candidate)) {
            return candidate;
        }
        if (cursor === "") {
            return null;
        }
        const idx = cursor.lastIndexOf("/node_modules/");
        cursor = idx === -1 ? "" : cursor.slice(0, idx);
    }
}

// Walk the runtime + optional dependency graph starting from the root package.json.
// This ensures optional runtime dependencies (e.g. `pngjs`) are never dropped even
// when npm marks them `devOptional: true` because a devDependency also references them.
const reachable = new Map(); // pkgPath -> { optional: boolean }
const queue = [];

function enqueue(pkgPath, optional) {
    if (!pkgPath) return;
    const meta = packagesMap[pkgPath];
    if (!meta || typeof meta.version !== "string") return;

    const existing = reachable.get(pkgPath);
    if (existing) {
        // Upgrade optional -> required if a required path reaches this package.
        if (existing.optional && !optional) {
            existing.optional = false;
            queue.push({ pkgPath, optional: false });
        }
        return;
    }

    reachable.set(pkgPath, { optional });
    queue.push({ pkgPath, optional });
}

for (const dep of Object.keys(pkg.dependencies ?? {}).sort()) {
    enqueue(resolveLockPackagePath("", dep), false);
}
for (const dep of Object.keys(pkg.optionalDependencies ?? {}).sort()) {
    enqueue(resolveLockPackagePath("", dep), true);
}

while (queue.length > 0) {
    const { pkgPath, optional } = queue.shift();
    const meta = packagesMap[pkgPath];
    for (const dep of Object.keys(meta.dependencies ?? {}).sort()) {
        enqueue(resolveLockPackagePath(pkgPath, dep), optional);
    }
    for (const dep of Object.keys(meta.optionalDependencies ?? {}).sort()) {
        enqueue(resolveLockPackagePath(pkgPath, dep), true);
    }
}

const runtimeEntries = [];
for (const [pkgPath, state] of reachable.entries()) {
    const meta = packagesMap[pkgPath];
    const name = meta.name ?? pkgPath.replace(/^.*node_modules\//, "");

    const resolvedDeps = [];
    for (const dep of Object.keys(meta.dependencies ?? {}).sort()) {
        const depPath = resolveLockPackagePath(pkgPath, dep);
        if (depPath && reachable.has(depPath)) {
            const depMeta = packagesMap[depPath];
            const depName = depMeta.name ?? depPath.replace(/^.*node_modules\//, "");
            resolvedDeps.push({ name: depName, version: depMeta.version, optional: false });
        }
    }
    const resolvedOptDeps = [];
    for (const dep of Object.keys(meta.optionalDependencies ?? {}).sort()) {
        const depPath = resolveLockPackagePath(pkgPath, dep);
        if (depPath && reachable.has(depPath)) {
            const depMeta = packagesMap[depPath];
            const depName = depMeta.name ?? depPath.replace(/^.*node_modules\//, "");
            resolvedOptDeps.push({ name: depName, version: depMeta.version, optional: true });
        }
    }

    runtimeEntries.push({
        pkgPath,
        name,
        version:         meta.version,
        license:         typeof meta.license === "string" ? meta.license : "NOASSERTION",
        optional:        state.optional,
        resolved:        typeof meta.resolved === "string" ? meta.resolved : "NOASSERTION",
        hashes:          parseIntegrity(meta.integrity),
        resolvedDeps,
        resolvedOptDeps
    });
}

// Deduplicate by name@version, preferring non-optional and shortest path
const deduped = new Map();
for (const entry of runtimeEntries.sort((a, b) => a.pkgPath.localeCompare(b.pkgPath))) {
    const key = `${entry.name}@${entry.version}`;
    const existing = deduped.get(key);
    if (!existing) {
        deduped.set(key, entry);
    } else {
        if (existing.optional && !entry.optional) {
            existing.optional = false;
        }
        // Merge resolved dependency edges
        const depKeys = new Set(existing.resolvedDeps.map(d => `${d.name}@${d.version}`));
        for (const d of entry.resolvedDeps) {
            const dk = `${d.name}@${d.version}`;
            if (!depKeys.has(dk)) {
                existing.resolvedDeps.push(d);
                depKeys.add(dk);
            }
        }
        const optKeys = new Set(existing.resolvedOptDeps.map(d => `${d.name}@${d.version}`));
        for (const d of entry.resolvedOptDeps) {
            const dk = `${d.name}@${d.version}`;
            if (!optKeys.has(dk)) {
                existing.resolvedOptDeps.push(d);
                optKeys.add(dk);
            }
        }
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

function resolveRootRef(depName) {
    const depPath = resolveLockPackagePath("", depName);
    if (!depPath || !reachable.has(depPath)) return null;
    const depMeta = packagesMap[depPath];
    const resolvedName = depMeta.name ?? depPath.replace(/^.*node_modules\//, "");
    return { name: resolvedName, version: depMeta.version };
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

const rootDirectRefs = [
    ...Object.keys(pkg.dependencies ?? {}),
    ...Object.keys(pkg.optionalDependencies ?? {})
]
    .sort()
    .map(name => resolveRootRef(name))
    .filter(Boolean)
    .map(ref => toPurl(ref.name, ref.version));

const cdxDependencies = [
    { ref: rootBomRef, dependsOn: [...new Set(rootDirectRefs)].sort() },
    ...components.map(comp => ({
        ref:       toPurl(comp.name, comp.version),
        dependsOn: [...new Set([
            ...comp.resolvedDeps.map(d => toPurl(d.name, d.version)),
            ...comp.resolvedOptDeps.map(d => toPurl(d.name, d.version))
        ])].sort()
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

const spdxRelationships = [
    {
        spdxElementId:      "SPDXRef-DOCUMENT",
        relationshipType:   "DESCRIBES",
        relatedSpdxElement: rootSpdxId
    }
];
const seenRelationships = new Set([`SPDXRef-DOCUMENT|DESCRIBES|${rootSpdxId}`]);
function addSpdxRelationship(spdxElementId, relationshipType, relatedSpdxElement) {
    const key = `${spdxElementId}|${relationshipType}|${relatedSpdxElement}`;
    if (seenRelationships.has(key)) return;
    seenRelationships.add(key);
    spdxRelationships.push({ spdxElementId, relationshipType, relatedSpdxElement });
}

for (const dep of Object.keys(pkg.dependencies ?? {}).sort()) {
    const ref = resolveRootRef(dep);
    if (ref) {
        addSpdxRelationship(rootSpdxId, "DEPENDS_ON", spdxId(ref.name, ref.version));
    }
}

for (const dep of Object.keys(pkg.optionalDependencies ?? {}).sort()) {
    const ref = resolveRootRef(dep);
    if (ref) {
        addSpdxRelationship(spdxId(ref.name, ref.version), "OPTIONAL_DEPENDENCY_OF", rootSpdxId);
    }
}

for (const comp of components) {
    const source = spdxId(comp.name, comp.version);
    for (const dep of [...comp.resolvedDeps].sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version))) {
        const target = spdxId(dep.name, dep.version);
        if (target !== source) {
            addSpdxRelationship(source, "DEPENDS_ON", target);
        }
    }
    for (const dep of [...comp.resolvedOptDeps].sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version))) {
        const target = spdxId(dep.name, dep.version);
        if (target !== source) {
            addSpdxRelationship(target, "OPTIONAL_DEPENDENCY_OF", source);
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
