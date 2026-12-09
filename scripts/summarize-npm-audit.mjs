import { readFileSync } from "node:fs";

const severities = ["critical", "high", "moderate", "low", "info"];

function summarize(file, title, status) {
    console.log(`### ${title}\n`);
    try {
        const report = JSON.parse(readFileSync(file, "utf8"));
        if (report?.error || report?.message)
            throw new Error(report.message || report.error.summary || report.error.code || "npm returned an error");

        const counts = report?.metadata?.vulnerabilities;
        if (report?.auditReportVersion !== 2 || !counts ||
            ![...severities, "total"].every(key => Number.isSafeInteger(counts[key]) && counts[key] >= 0) ||
            !report.vulnerabilities || typeof report.vulnerabilities !== "object" || Array.isArray(report.vulnerabilities))
            throw new Error("Incomplete or unsupported npm audit report");

        const findings = Object.values(report.vulnerabilities);
        if (findings.length !== counts.total || severities.reduce((sum, key) => sum + counts[key], 0) !== counts.total ||
            findings.some(v => typeof v?.name !== "string" || !severities.includes(v.severity)))
            throw new Error("Inconsistent vulnerability data");

        // npm exits with 1 for findings at or above its configured audit level.
        if (status !== "0" && !(status === "1" && counts.total > 0))
            throw new Error("npm did not complete successfully");

        console.log(severities.map(key => `${key} ${counts[key]}`).join(" · ") + "\n");
        if (findings.length) {
            console.log("| Package | Severity | Fix available |\n| --- | --- | --- |");
            for (const v of findings)
                console.log(`| \`${v.name}\` | ${v.severity} | ${v.fixAvailable ? "yes" : "**no**"} |`);
        } else {
            console.log("Nothing reported.");
        }
    } catch (error) {
        const reason = error.message.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
        console.log(`**Audit unavailable** (npm exit ${status})\n\n<pre>${reason}</pre>`);
        process.exitCode = 1;
    }
    console.log();
}

console.log("## npm audit\n");
summarize("audit-prod.json", "Runtime dependencies", process.argv[2]);
summarize("audit-all.json", "Including build-time dependencies", process.argv[3]);
