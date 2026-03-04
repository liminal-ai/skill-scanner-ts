import { describe, expect, test } from "vitest";

import { formatJsonReport } from "../../src/output/json-formatter.js";
import { formatMarkdownReport } from "../../src/output/markdown-formatter.js";
import { formatSarifReport } from "../../src/output/sarif-formatter.js";
import { formatTableReport } from "../../src/output/table-formatter.js";
import { Finding, Report, ScanResult } from "../../src/types/models.js";

function createSampleFindings(): Finding[] {
	const longTitle = "Command injection in deployment helper script executes untrusted input";
	const longPath = "scripts/deeply/nested/path/deploy_helper_script_with_long_name.sh";

	return [
		new Finding({
			id: "FIND-001",
			ruleId: "COMMAND_INJECTION_001",
			category: "command_injection",
			severity: "CRITICAL",
			title: longTitle,
			description: "Unsanitized input flows into shell execution.",
			filePath: longPath,
			lineNumber: 42,
			snippet: "subprocess.run(user_input, shell=True)",
			remediation: "Avoid shell=True and sanitize user-controlled inputs.",
			analyzer: "static",
			metadata: { confidence: 0.97 },
		}),
		new Finding({
			id: "FIND-002",
			ruleId: "OBFUSCATION_001",
			category: "obfuscation",
			severity: "HIGH",
			title: "Encoded payload is decoded before runtime execution",
			description: "Code decodes and executes a base64 payload.",
			filePath: "scripts/decoder.py",
			lineNumber: 11,
			snippet: "```python\nexec(base64.b64decode(payload))\n```",
			remediation: "Remove dynamic execution and decode paths.",
			analyzer: "behavioral",
			metadata: { confidence: 0.91 },
		}),
		new Finding({
			id: "FIND-003",
			ruleId: "SOCIAL_ENGINEERING_001",
			category: "social_engineering",
			severity: "LOW",
			title: "Misleading skill description",
			description: "Manifest description does not match behavior.",
			filePath: "SKILL.md",
			analyzer: "static",
			metadata: { confidence: 0.63 },
		}),
	];
}

function createScanResult(): ScanResult {
	return new ScanResult({
		skillName: "dangerous-helper",
		skillDirectory: "/tmp/dangerous-helper",
		findings: createSampleFindings(),
		scanDurationSeconds: 1.234,
		analyzersUsed: ["static", "behavioral"],
		timestamp: "2026-01-02T03:04:05.000Z",
	});
}

function createReport(): Report {
	const scanResult = createScanResult();
	const safeResult = new ScanResult({
		skillName: "safe-helper",
		skillDirectory: "/tmp/safe-helper",
		findings: [],
		scanDurationSeconds: 0.456,
		analyzersUsed: ["static"],
		timestamp: "2026-01-02T03:05:00.000Z",
	});

	const report = new Report({ timestamp: "2026-01-02T03:06:00.000Z" });
	report.addScanResult(scanResult);
	report.addScanResult(safeResult);
	return report;
}

describe("JSON formatter", () => {
	test("pretty and compact output are semantically equal", () => {
		const scanResult = createScanResult();
		const prettyJson = formatJsonReport(scanResult, { pretty: true });
		const compactJson = formatJsonReport(scanResult, { pretty: false });

		const prettyPayload = JSON.parse(prettyJson) as Record<string, unknown>;
		const compactPayload = JSON.parse(compactJson) as Record<string, unknown>;

		expect(prettyPayload).toEqual(compactPayload);
		expect(prettyPayload.skill_name).toBe("dangerous-helper");
		expect(prettyPayload.findings_count).toBe(3);
		expect(prettyPayload.max_severity).toBe("CRITICAL");
		expect(prettyPayload.duration_ms).toBe(1234);

		const findings = prettyPayload.findings as Array<Record<string, unknown>>;
		expect(findings[0]?.analyzer).toBe("static");
	});

	test("multi-skill summary is correct", () => {
		const report = createReport();
		const output = formatJsonReport(report, { pretty: true });
		const payload = JSON.parse(output) as Record<string, unknown>;
		const summary = payload.summary as Record<string, unknown>;

		expect(summary.total_skills_scanned).toBe(2);
		expect(summary.safe_skills).toBe(1);
		expect(summary.total_findings).toBe(3);
		expect(summary.findings_by_severity).toEqual({
			critical: 1,
			high: 1,
			medium: 0,
			low: 1,
			info: 0,
		});
	});
});

describe("Markdown formatter", () => {
	test("single scan has grouping and location details", () => {
		const output = formatMarkdownReport(createScanResult(), { detailed: true });

		expect(output).toContain("# Agent Skill Security Scan Report");
		expect(output).toContain("### CRITICAL Severity");
		expect(output).toContain("**Location:** scripts/deeply/nested/path/deploy_helper_script_with_long_name.sh:42");
		expect(output).toContain("**Remediation:** Avoid shell=True and sanitize user-controlled inputs.");
		expect(output.match(/```/g)?.length ?? 0).toBe(4);
	});

	test("multi-skill report contains statuses and counts", () => {
		const output = formatMarkdownReport(createReport(), { detailed: false });

		expect(output).toContain("- **Total Skills Scanned:** 2");
		expect(output).toContain("- **Safe Skills:** 1");
		expect(output).toContain("### [FAIL] dangerous-helper");
		expect(output).toContain("### [OK] safe-helper");
	});
});

describe("Table formatter", () => {
	test("single scan truncates long fields and shows snippets", () => {
		const output = formatTableReport(createScanResult(), {
			formatStyle: "plain",
			showSnippets: true,
		});

		expect(output).toContain("Detailed Findings:");
		expect(output).toContain("Command injection in deployment helper s...");
		expect(output).toContain("scripts/deeply/nested/path/dep...");
		expect(output).toContain("CODE EVIDENCE");
		expect(output).toContain("subprocess.run(user_input, shell=True)");
	});

	test("multi-skill report includes overview table", () => {
		const output = formatTableReport(createReport(), { formatStyle: "simple" });

		expect(output).toContain("Skills Overview:");
		expect(output).toContain("dangerous-helper");
		expect(output).toContain("safe-helper");
		expect(output).toContain("[FAIL] ISSUES");
		expect(output).toContain("[OK] SAFE");
	});
});

describe("SARIF formatter", () => {
	test("results always include locations", () => {
		const output = formatSarifReport(createScanResult());
		const data = JSON.parse(output) as Record<string, unknown>;
		const runs = data.runs as Array<Record<string, unknown>>;
		const results = runs[0]?.results as Array<Record<string, unknown>>;

		expect(results.length).toBeGreaterThan(0);
		for (const result of results) {
			expect(result).toHaveProperty("locations");
			const locations = result.locations as Array<Record<string, unknown>>;
			expect(locations.length).toBeGreaterThan(0);
			const firstLocation = locations[0];
			const physical = firstLocation?.physicalLocation as Record<string, unknown>;
			expect(physical).toHaveProperty("artifactLocation");
			const artifact = physical.artifactLocation as Record<string, unknown>;
			expect(typeof artifact.uri).toBe("string");
		}
	});

	test("results do not include fixes property", () => {
		const output = formatSarifReport(createScanResult());
		const data = JSON.parse(output) as Record<string, unknown>;
		const runs = data.runs as Array<Record<string, unknown>>;
		const results = runs[0]?.results as Array<Record<string, unknown>>;

		for (const result of results) {
			expect(result).not.toHaveProperty("fixes");
		}
	});

	test("result properties preserve finding-level remediation", () => {
		const output = formatSarifReport(createScanResult());
		const data = JSON.parse(output) as Record<string, unknown>;
		const runs = data.runs as Array<Record<string, unknown>>;
		const results = runs[0]?.results as Array<Record<string, unknown>>;
		const withRemediation = results.filter((result) => {
			const properties = result.properties as Record<string, unknown> | undefined;
			return properties?.remediation !== undefined;
		});

		expect(withRemediation.length).toBeGreaterThan(0);
	});

	test("multi-skill output is github-compatible", () => {
		const output = formatSarifReport(createReport());
		const data = JSON.parse(output) as Record<string, unknown>;
		const runs = data.runs as Array<Record<string, unknown>>;
		const results = runs[0]?.results as Array<Record<string, unknown>>;

		expect(data.version).toBe("2.1.0");
		for (const result of results) {
			expect(result).toHaveProperty("locations");
			expect(result).not.toHaveProperty("fixes");
		}
	});
});
