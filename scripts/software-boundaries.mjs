import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { posix, relative } from "node:path";
import ts from "typescript";

const root = new URL("../", import.meta.url);
const files = (dir, regex) => readdirSync(new URL(dir + "/", root), {recursive: true, withFileTypes: true})
    .filter(entry => entry.isFile() && regex.test(entry.name))
    .map(entry => posix.join(relative(fileURLToPath(root), entry.parentPath).replaceAll("\\", "/"), entry.name)).sort();

export function sourceTree() {
    return new Map(files("src", /\.[cm]?[jt]sx?$/).map(file => [file, readFileSync(new URL(file, root), "utf8")]));
}

// Match the runtime graph for the project's verbatimModuleSyntax setting.
// The TypeScript parser handles re-exports, side effects and lazy imports.
// Retain a cache of unchanged files for the mutation tests.
const cache = new Map();
function inspect(file, text) {
    if (file.endsWith(".d.ts")) return [];
    if (!file.endsWith(".ts")) throw new Error("Unreviewed source kind " + file);
    const previous = cache.get(file);
    if (previous?.text === text) return previous.imports;
    const js = ts.transpileModule(text, { fileName: file, compilerOptions: {
        target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext, verbatimModuleSyntax: true
    } }).outputText;
    const tree = ts.createSourceFile(file + ".js", js, ts.ScriptTarget.ES2022, true, ts.ScriptKind.JS);
    const imports = new Set();
    function visit(node) {
        let target;
        if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) target = node.moduleSpecifier;
        if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
            target = node.arguments[0];
            if (!target || !ts.isStringLiteralLike(target)) throw new Error("Computed import in " + file);
        }
        if (target) imports.add(target.text);
        const name = ts.isIdentifier(node) ? node.text :
            ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression) ? node.argumentExpression.text : null;
        if (["fetch", "WebSocket", "XMLHttpRequest", "EventSource", "sendBeacon"].includes(name) && file !== "src/Network.ts")
            throw new Error("Network access outside adapter in " + file);
        if (["require", "eval", "Function"].includes(name) || (name === "createRequire" && file !== "src/qrcode/node.ts"))
            throw new Error("Unexpected runtime loader in " + file);
        ts.forEachChild(node, visit);
    }
    visit(tree);
    const result = [...imports].sort();
    cache.set(file, {text, imports: result});
    return result;
}

const aliases = {
    "#pdfjs-runtime": ["src/pdfjs/node.ts", "src/pdfjs/browser.ts"],
    "#qrcode-runtime": ["src/qrcode/node.ts", "src/qrcode/browser.ts"]
};

function targets(file, specifier) {
    if (Object.hasOwn(aliases, specifier)) return aliases[specifier];
    if (!specifier.startsWith(".")) return [];
    const path = posix.normalize(posix.join(posix.dirname(file), specifier));
    if (["package.json", "validationRules.json"].includes(path)) return [path];
    return [path.replace(/\.[jt]s$/, "") + ".ts"];
}

function checkCycles(graph) {
    const done = new Set(), active = new Set();
    function visit(name) {
        if (active.has(name)) throw new Error("Dependency cycle: " + [...active, name].join(" -> "));
        if (done.has(name)) return;
        active.add(name);
        for (const target of graph.get(name) ?? []) visit(target);
        active.delete(name);
        done.add(name);
    }
    for (const name of graph.keys()) visit(name);
}

export function checkBoundaries(rules, matrix, sources = sourceTree(), suites = files("tests", /\.tests?\.ts$/)) {
    const owners = new Map();
    for (const [layer, rule] of Object.entries(rules)) {
        for (const target of rule.allows)
            if (!Object.hasOwn(rules, target)) throw new Error("Unknown layer " + target);
        for (const file of rule.files) {
            if (owners.has(file) || !sources.has(file)) throw new Error("Duplicate or missing source " + file);
            owners.set(file, layer);
        }
    }
    checkCycles(new Map(Object.entries(rules).map(([name, rule]) => [name, rule.allows])));
    const modules = [];
    for (const [file, code] of sources) {
        const layer = owners.get(file);
        if (!layer) throw new Error("Unreviewed source " + file);
        const requirements = matrix.requirements.filter(row => row.implementation.includes(file)).map(row => row.id);
        const specifiers = inspect(file, code);
        if (layer === "definitions") {
            if (!file.endsWith(".d.ts") && ts.transpileModule(code, {compilerOptions: {module: ts.ModuleKind.ESNext,
                removeComments: true}}).outputText.trim() !== "export {};") throw new Error("Executable definition " + file);
        } else if (!requirements.length) throw new Error("Missing requirement for " + file);
        const imports = new Set(), external = [];
        for (const specifier of specifiers) {
            const destinations = targets(file, specifier);
            if (!destinations.length) {
                if (!rules[layer].packages.some(name => specifier === name || specifier.startsWith(name + "/")))
                    throw new Error("Unapproved package " + file + " -> " + specifier);
                external.push(specifier);
            }
            for (const destination of destinations) {
                const owner = owners.get(destination);
                const asset = destination === "package.json" ? layer === "reports" :
                    destination === "validationRules.json" && ["importer", "replay"].includes(layer);
                if (!asset && (!owner || (owner !== layer && !rules[layer].allows.includes(owner))))
                    throw new Error("Forbidden import " + file + " -> " + destination);
                imports.add(destination);
            }
        }
        modules.push({file, layer, requirements, imports: [...imports].sort(), external});
    }
    checkCycles(new Map(modules.map(m => [m.file, m.imports])));
    const tests = suites.map(file => {
        const requirements = matrix.requirements.filter(r => r.tests.some(t => t.file === file)).map(r => r.id);
        if (!requirements.length) throw new Error("Unmapped Node suite " + file);
        return {file, requirements};
    });
    return { modules, tests };
}

export function dependants(report, changed) {
    const seen = new Set(changed);
    for (const path of seen)
        for (const row of report.modules)
            if (row.imports.includes(path)) seen.add(row.file);
    return [...seen].filter(file => !changed.includes(file)).sort();
}
