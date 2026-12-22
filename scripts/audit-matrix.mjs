import { execFileSync } from "node:child_process";
import { readFileSync, statSync, writeFileSync } from "node:fs";
import { relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import Ajv from "ajv";
import { checkBoundaries, dependants } from "./software-boundaries.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const read = file => readFileSync(resolve(root, file), "utf8");
const profile = JSON.parse(read("documentation/invariants.json"));
const generatorVersion = JSON.parse(read("package.json")).devDependencies["fast-check"];
const suite = "tests/Invariants.tests.ts";
const ajv = new Ajv({ allErrors: true });
const validate = ajv.compile(JSON.parse(read("schemas/audit-matrix-v1.schema.json")));
const paths = row => [...row.implementation, ...row.tests.map(test => test.file), ...(row.fixtures ?? [])];

function unique(ids) {
    const seen = new Set();
    for (const id of ids) {
        if (seen.has(id)) throw new Error("Duplicate ID or reference: " + id);
        seen.add(id);
    }
    return seen;
}

function checkLinks(targets, links) {
    const unused = unique(targets.map(entry => entry.id));
    const known = new Set(unused);
    for (const id of links) {
        if (!known.has(id)) throw new Error("Unknown reference: " + id);
        unused.delete(id);
    }
    if (unused.size) throw new Error("Unmapped: " + [...unused].join(", "));
}

export function checkMatrix(matrix, plan = profile) {
    if (!validate(matrix)) throw new Error(ajv.errorsText(validate.errors));
    const { boundaries, threats, requirements } = matrix;
    unique(requirements.map(row => row.id));
    checkLinks(boundaries, threats.map(t => t.boundary));
    checkLinks(threats, requirements.flatMap(row => row.threats));
    if (!Number.isInteger(plan.seed) || plan.seed < -2147483648 || plan.seed > 2147483647)
        throw new Error("Invalid invariant seed");
    const pending = new Set(Object.keys(plan.properties));
    if (!pending.size) throw new Error("Empty invariant profile");
    for (const row of requirements) {
        if (row.id.startsWith("CHARGY-INV-")) {
            const property = plan.properties[row.id];
            const [test] = row.tests;
            if (!pending.delete(row.id) || !property || typeof property.predicate !== "string" ||
                !property.predicate.trim() || !Number.isInteger(property.runs) || property.runs < 1 ||
                property.runs > 100000 || !Array.isArray(property.examples) || !property.examples.length ||
                row.tests.length !== 1 || test.file !== suite || test.cases.length !== 1 || test.cases[0] !== row.id)
                throw new Error("Invalid invariant mapping " + row.id);
        }
        for (const file of unique(paths(row))) {
            const entry = statSync(resolve(root, file), { throwIfNoEntry: false });
            if (!entry?.isFile() || !entry.size) throw new Error(row.id + " missing file " + file);
        }
    }
    if (pending.size) throw new Error("Unmapped invariants " + [...pending].join(", "));
}

// Use actual test outcomes, including expanded parameterized cases. A suite
// name, skipped case, duplicate title or a similarly named test cannot pass.
export function checkResults(matrix, report) {
    return evaluateResults(matrix, report).evidence;
}

export function evaluateResults(matrix, report) {
    if (report.success !== true) throw new Error("Unsuccessful test run");
    const suites = new Map();
    for (const suite of report.testResults) {
        const path = relative(root, resolve(root, suite.name)).split(sep).join("/");
        if (suites.has(path)) throw new Error("Duplicate suite " + path);
        suites.set(path, suite.assertionResults);
    }
    const evidence = [];
    const linked = new Set();
    for (const row of matrix.requirements) {
        for (const {file, cases} of row.tests) {
            for (const title of cases) {
                const matches = suites.get(file)?.filter(test => test.title === title) ?? [];
                if (matches.length !== 1 || matches[0].status !== "passed")
                    throw new Error([row.id, file, title, "expected exactly one passing test"].join(" / "));
                const link = { requirement: row.id, file, title, status: "passed" };
                const property = profile.properties[row.id];
                if (property) {
                    const actual = matches[0].meta?.invariant;
                    const expected = {id: row.id, seed: profile.seed, runs: property.runs,
                        regressions: property.examples.length, version: generatorVersion, replay: false, skips: 0};
                    if (Object.entries(expected).some(([field, value]) => actual?.[field] !== value))
                        throw new Error("Incomplete or non-standard property run " + row.id);
                    link.invariant = expected;
                }
                evidence.push(link);
                linked.add(matches[0]);
            }
        }
    }
    // Multiple requirements may cite the same outcome. Count it once and retain
    // the actual status of every unselected test, including skipped helpers.
    const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
    const inventory = [...suites.keys()].sort().map(file => {
        const tests = suites.get(file);
        const unmapped = tests.filter(test => !linked.has(test)).map(({title, status}) => ({title, status}))
            .sort((a, b) => compare(a.title, b.title) || compare(a.status, b.status));
        return {file, total: tests.length, linked: tests.length - unmapped.length, unmapped};
    });
    const total = inventory.reduce((count, suite) => count + suite.total, 0);
    if (report.numTotalTests !== undefined && total !== report.numTotalTests)
        throw new Error("Incomplete Node test inventory");
    return {evidence, selection: {total, linked: linked.size, suites: inventory}};
}

// A test is either linked to a requirement or individually reviewed as a
// technical helper. Neither a changed title nor an obsolete waiver is silent.
export function classifySelection(selection, exclusions) {
    const key = (file, title) => JSON.stringify([file, title]);
    const pending = new Map();
    for (const {file, title, reason} of exclusions) {
        const id = key(file, title);
        if (typeof reason !== "string" || !reason.trim()) throw new Error("Missing exclusion reason " + id);
        if (pending.has(id)) throw new Error("Duplicate exclusion " + id);
        pending.set(id, reason);
    }
    const suites = selection.suites.map(suite => ({
        ...suite, unmapped: suite.unmapped.map(test => {
            const id = key(suite.file, test.title);
            const reason = pending.get(id);
            if (!reason || test.status !== "passed") throw new Error("Unclassified or skipped test " + id);
            pending.delete(id);
            return {...test, reason};
        })
    }));
    if (pending.size) throw new Error("Stale test exclusion " + [...pending.keys()].join(", "));
    return {...selection, excluded: exclusions.length, suites};
}

export function impact(matrix, changed) {
    const unmapped = new Set(changed);
    const affected = [];
    for (const row of matrix.requirements) {
        const inputs = paths(row);
        if (profile.properties[row.id]) inputs.push("documentation/invariants.json", "tests/propertyHarness.ts");
        if (inputs.includes("tests/MeterKeyTrust.tests.ts") || inputs.includes(suite)) inputs.push("tests/meterTrustFixture.ts");
        const files = inputs.filter(path => changed.includes(path));
        if (!files.length) continue;
        files.forEach(file => unmapped.delete(file));
        affected.push({ id: row.id, files, threats: row.threats, tests: row.tests });
    }
    return { affected, unmapped: [...unmapped] };
}

const escape = text => text.replaceAll("|", "\\|").replace(/[\r\n]+/gu, " ");
const links = files => files.map(file => "[" + file.split("/").at(-1) + "](../" + file + ")").join(", ");

export function render(matrix, lang, graph = checkBoundaries(JSON.parse(read("documentation/software-boundaries.json")), matrix)) {
    const local = (en, de) => lang === "en" ? en : de;
    const table = (headers, rows) => ["", "| " + headers.join(" | ") + " |",
        "| " + headers.map(() => "---").join(" | ") + " |",
        ...rows.map(row => "| " + row.map(escape).join(" | ") + " |"), ""];
    const { boundaries, threats, requirements } = matrix;
    const lines = [
        "<!-- Generated by npm run audit:generate -->", "",
        "# " + local("Requirements, format support and trust model", "Anforderungen, Formatunterstützung und Vertrauensmodell"), "",
        local("Each row describes a tested property of the named profile. It does not certify a product or guarantee full protocol coverage.",
              "Jede Zeile beschreibt eine geprüfte Eigenschaft des genannten Profils. Sie bescheinigt weder eine Produktzulassung noch die vollständige Abdeckung eines Protokolls."), "",
        local("Run `npm run audit:verify` to check the [matrix](audit-matrix.json) against the [schema](../schemas/audit-matrix-v1.schema.json), the generated pages, branch thresholds and actual Node test results.",
              "Mit `npm run audit:verify` werden die [Matrix](audit-matrix.json), das [Schema](../schemas/audit-matrix-v1.schema.json), beide generierten Seiten, die Zweigabdeckung und die tatsächlichen Node-Testergebnisse geprüft."), "",
        local("Use `npm run audit:impact -- src/OCPI.ts` for direct links and transitive runtime dependants. Without arguments the command compares the working tree with HEAD. Review unmapped changes manually.",
              "Mit `npm run audit:impact -- src/OCPI.ts` erhältst du direkte Zuordnungen und transitiv abhängige Laufzeitmodule. Ohne Argumente vergleicht der Befehl die Arbeitskopie mit HEAD. Nicht zugeordnete Änderungen erfordern eine manuelle Prüfung."), "",
        local("The inventory covers " + graph.modules.length + " source files and " + graph.tests.length + " Node test suites. See [module rules](software-boundaries.json) and [audit procedure](SoftwareAudit.md). A link to a suite covers only the named cases in the matrix.",
              "Das Inventar erfasst " + graph.modules.length + " Quelldateien und " + graph.tests.length + " Node-Testsuiten. Siehe [Modulregeln](software-boundaries.json) und [Prüfverfahren](SoftwareAudit.md). Die Zuordnung einer Suite gilt nur für die in der Matrix benannten Testfälle."), "",
        local("In `artifacts/audit-evidence.json`, `selection.suites` counts each Node test once and lists the titles, statuses and reasons for [reviewed exceptions](test-exclusions.json) under `unmapped`. The `evidence` array retains every confirmed requirement link.",
              "In `artifacts/audit-evidence.json` zählt `selection.suites` jeden Node-Test einmal. Unter `unmapped` stehen die [geprüften Ausnahmen](test-exclusions.json) mit Titel, Status und Begründung. Das Array `evidence` enthält alle bestätigten Anforderungsverknüpfungen."), "",
        "## " + local("Trust boundaries", "Vertrauensgrenzen"),
        ...table(["ID", local("Flow","Datenfluss"),local("Assumption","Annahme")],
            boundaries.map(b => [b.id, b.flow[lang], b.assumption[lang]])),
        "## " + local("Threats and residual risks","Bedrohungen und Restrisiken"),
        ...table(["ID", local("Boundary","Grenze"),local("Scenario","Szenario"),local("Control","Maßnahme"),
            local("Residual risk","Restrisiko"),local("Requirements","Anforderungen")],
            threats.map(t => [t.id, t.boundary, t.scenario[lang], t.control[lang], t.residual[lang],
                requirements.filter(r => r.threats.includes(t.id)).map(r => r.id).join(", ")])),
        "## " + local("Support and verification matrix","Unterstützung und Prüfnachweise"),
        ...table(["ID",local("Scope","Bereich"),local("Requirement","Anforderung"),local("Threat","Bedrohung"),
            local("Implementation","Implementierung"),local("Tests and vectors","Tests und Vektoren")],
            requirements.map(r => [r.id, local(r.category, {
                container: "Hülle", signature: "Signatur", transport: "Transport",
                metrology: "Metrologie", trust: "Vertrauen", audit: "Audit"
            }[r.category]), r.requirement[lang], r.threats.join(", "), links(r.implementation),
                links([...r.tests.map(test => test.file), ...(r.fixtures ?? [])])])),
        "## " + local("Executable invariants", "Ausführbare Invarianten"), "",
        local("The [profile](invariants.json) supplies fixed examples and run counts. These bounded tests can find counterexamples. They do not prove universal validity.",
              "Das [Profil](invariants.json) legt Beispiele und Fallzahlen fest. Diese begrenzten Tests können Gegenbeispiele finden. Sie beweisen keine Allgemeingültigkeit."), "",
        local("Default seed", "Standard-Seed") + " `" + profile.seed + "`. " +
            local("See [replay instructions](SoftwareAudit.md#property-tests).", "Siehe [Anleitung zur Wiederholung](SoftwareAudit.md#property-tests)."),
        ...table(["ID", local("Predicate", "Prädikat"), local("Generated", "Generiert"), local("Fixed", "Fest")],
            Object.entries(profile.properties).map(([id, p]) => [id, "`" + p.predicate + "`", String(p.runs), String(p.examples.length)])),
        "## " + local("Reverse source inventory", "Rückverfolgung ab Quelldatei"),
        ...table([local("Source", "Quelle"),local("Layer","Schicht"),local("Requirements","Anforderungen")],
            graph.modules.map(m => [links([m.file]), m.layer, m.requirements.join(", ") ||
                local("Type declarations only, no verification claim", "Nur Typdeklarationen, keine Prüfaussage")])),
        "## " + local("Reverse test inventory", "Rückverfolgung ab Testsuite"),
        ...table([local("Suite","Testsuite"),local("Requirements","Anforderungen")],
            graph.tests.map(t => [links([t.file]), t.requirements.join(", ")]))
    ];
    return lines.join("\n");
}

function main(args) {
    const matrix = JSON.parse(read("documentation/audit-matrix.json"));
    checkMatrix(matrix);
    const graph = checkBoundaries(JSON.parse(read("documentation/software-boundaries.json")), matrix);
    if (args[0] === "--impact") {
        const git = (...params) => execFileSync("git", params, {cwd: root, encoding: "utf8"}).split("\0").filter(Boolean);
        const changed = args.length > 1 ? args.slice(1).map(path => relative(root, resolve(root, path)).split(sep).join("/"))
            : [...git("diff", "--no-renames", "--name-only", "-z", "HEAD"), ...git("ls-files", "-z", "--others", "--exclude-standard")];
        const indirect = dependants(graph, changed);
        console.log(JSON.stringify({...impact(matrix, changed), indirect, downstream: impact(matrix, indirect).affected}, null, 2));
        return;
    }
    if (args.length > 1 || ![undefined, "--write", "--results"].includes(args[0])) throw new Error("Unknown audit command");
    for (const [lang, file] of [["en","documentation/Traceability.md"], ["de","documentation/Traceability.de.md"]]) {
        const markdown = render(matrix, lang, graph);
        if (args[0] === "--write") writeFileSync(resolve(root, file), markdown);
        else if (read(file) !== markdown) throw new Error(file + " is stale. Run npm run audit:generate");
    }
    console.log("Validated", matrix.requirements.length, "requirements and", matrix.threats.length, "threats.");
    if (args[0] === "--results") {
        writeFileSync(resolve(root, "artifacts/module-graph.json"), JSON.stringify(graph, null, 2) + "\n");
        const {evidence, selection: inventory} = evaluateResults(matrix, JSON.parse(read("artifacts/audit-tests.json")));
        const selection = classifySelection(inventory, JSON.parse(read("documentation/test-exclusions.json")));
        const revision = execFileSync("git", ["rev-parse", "HEAD"], {cwd: root, encoding: "utf8"}).trim();
        const modified = execFileSync("git", ["status", "--porcelain"], {cwd: root, encoding: "utf8"}).length > 0;
        writeFileSync(resolve(root, "artifacts/audit-evidence.json"), JSON.stringify({revision, modified, evidence, selection}, null, 2) + "\n");
        console.log("Confirmed", evidence.length, "test links covering", selection.linked, "of", selection.total, "Node tests.");
    }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main(process.argv.slice(2));
