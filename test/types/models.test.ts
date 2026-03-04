import { describe, expect, test } from "vitest";

import { Finding, Report, ScanResult, type Severity, type ThreatCategory } from "../../src/types/models.js";

function asRecord(value: unknown): Record<string, unknown> {
	return value as Record<string, unknown>;
}

function mkFinding(findingId: string, severity: Severity, category: ThreatCategory): Finding {
	return new Finding({
		id: findingId,
		ruleId: `RULE_${findingId}`,
		category,
		severity,
		title: `Finding ${findingId}`,
		description: `Description for ${findingId}`,
		analyzer: "static",
	});
}

describe("Finding model", () => {
	test("can be created with analyzer field", () => {
		const finding = new Finding({
			id: "test_001",
			ruleId: "TEST_RULE",
			category: "command_injection",
			severity: "HIGH",
			title: "Test Finding",
			description: "A test finding",
			analyzer: "static",
		});

		expect(finding.analyzer).toBe("static");
	});

	test("analyzer defaults to null when omitted", () => {
		const finding = new Finding({
			id: "test_002",
			ruleId: "TEST_RULE",
			category: "command_injection",
			severity: "HIGH",
			title: "Test Finding",
			description: "A test finding",
		});

		expect(finding.analyzer).toBeNull();
	});

	test("toDict includes analyzer", () => {
		const finding = new Finding({
			id: "test_003",
			ruleId: "TEST_RULE",
			category: "data_exfiltration",
			severity: "CRITICAL",
			title: "Test Finding",
			description: "A test finding",
			analyzer: "behavioral",
		});

		const findingDict = asRecord(finding.toDict());
		expect(findingDict).toHaveProperty("analyzer", "behavioral");
	});

	test("toDict returns analyzer null when not set", () => {
		const finding = new Finding({
			id: "test_004",
			ruleId: "TEST_RULE",
			category: "prompt_injection",
			severity: "MEDIUM",
			title: "Test Finding",
			description: "A test finding",
		});

		const findingDict = asRecord(finding.toDict());
		expect(findingDict).toHaveProperty("analyzer", null);
	});

	test.each([
		"static",
		"llm",
		"behavioral",
		"aidefense",
		"virustotal",
		"cross_skill",
		"trigger",
	])("accepts analyzer value %s", (analyzerValue) => {
		const finding = new Finding({
			id: `test_${analyzerValue}`,
			ruleId: "TEST_RULE",
			category: "policy_violation",
			severity: "LOW",
			title: "Test Finding",
			description: "A test finding",
			analyzer: analyzerValue,
		});

		expect(finding.analyzer).toBe(analyzerValue);

		const findingDict = asRecord(finding.toDict());
		expect(findingDict).toHaveProperty("analyzer", analyzerValue);
	});

	test("toDict contains expected keys", () => {
		const finding = new Finding({
			id: "test_keys",
			ruleId: "TEST_RULE",
			category: "malware",
			severity: "CRITICAL",
			title: "Test Finding",
			description: "A test finding",
			filePath: "test.py",
			lineNumber: 42,
			snippet: "dangerous_code()",
			remediation: "Fix the code",
			analyzer: "static",
			metadata: { key: "value" },
		});

		const findingDict = asRecord(finding.toDict());
		expect(Object.keys(findingDict)).toEqual([
			"id",
			"rule_id",
			"category",
			"severity",
			"title",
			"description",
			"file_path",
			"line_number",
			"snippet",
			"remediation",
			"analyzer",
			"metadata",
		]);
	});

	test("toDict output is JSON serializable", () => {
		const finding = new Finding({
			id: "test_json",
			ruleId: "TEST_RULE",
			category: "command_injection",
			severity: "HIGH",
			title: "Test Finding",
			description: "A test finding",
			analyzer: "llm",
			metadata: { confidence: 0.95 },
		});

		const findingDict = finding.toDict();
		const jsonText = JSON.stringify(findingDict);
		expect(typeof jsonText).toBe("string");

		const parsed = JSON.parse(jsonText) as Record<string, unknown>;
		expect(parsed.analyzer).toBe("llm");
	});
});

describe("ScanResult model", () => {
	test("default timestamp is UTC ISO-8601", () => {
		const result = new ScanResult({
			skillName: "utc-skill",
			skillDirectory: "/tmp/utc-skill",
		});

		expect(result.timestamp.endsWith("Z")).toBe(true);
	});

	test("toDict includes analyzers_failed when populated", () => {
		const result = new ScanResult({
			skillName: "analyzer-failure",
			skillDirectory: "/tmp/analyzer-failure",
			analyzersFailed: [{ analyzer: "llm_analyzer", error: "connection refused" }],
		});

		const payload = asRecord(result.toDict());
		expect(payload).toHaveProperty("analyzers_failed");
		expect(payload.analyzers_failed).toEqual([{ analyzer: "llm_analyzer", error: "connection refused" }]);
	});

	test("toDict omits analyzers_failed when empty", () => {
		const result = new ScanResult({
			skillName: "no-failures",
			skillDirectory: "/tmp/no-failures",
		});

		const payload = asRecord(result.toDict());
		expect(payload).not.toHaveProperty("analyzers_failed");
	});

	test("isSafe false when high or critical exists", () => {
		const result = new ScanResult({
			skillName: "unsafe-skill",
			skillDirectory: "/tmp/unsafe-skill",
			findings: [mkFinding("1", "LOW", "social_engineering"), mkFinding("2", "HIGH", "command_injection")],
		});

		expect(result.isSafe).toBe(false);
	});

	test("maxSeverity uses priority order", () => {
		const result = new ScanResult({
			skillName: "mixed-skill",
			skillDirectory: "/tmp/mixed-skill",
			findings: [
				mkFinding("1", "INFO", "policy_violation"),
				mkFinding("2", "MEDIUM", "obfuscation"),
				mkFinding("3", "CRITICAL", "malware"),
				mkFinding("4", "HIGH", "data_exfiltration"),
			],
		});

		expect(result.maxSeverity).toBe("CRITICAL");
	});

	test("toDict has duration_ms and serialized findings", () => {
		const result = new ScanResult({
			skillName: "serialize-skill",
			skillDirectory: "/tmp/serialize-skill",
			findings: [mkFinding("1", "MEDIUM", "resource_abuse")],
			scanDurationSeconds: 2.789,
			analyzersUsed: ["static", "behavioral"],
			timestamp: "2026-01-05T09:30:00",
		});

		const payload = asRecord(result.toDict());
		const findings = payload.findings as Array<Record<string, unknown>>;

		expect(payload.skill_name).toBe("serialize-skill");
		expect(payload.is_safe).toBe(true);
		expect(payload.max_severity).toBe("MEDIUM");
		expect(payload.duration_ms).toBe(2789);
		expect(findings[0]?.analyzer).toBe("static");
		expect(payload.timestamp).toBe("2026-01-05T09:30:00");
	});

	test("getFindingsByCategory filters exactly", () => {
		const result = new ScanResult({
			skillName: "category-skill",
			skillDirectory: "/tmp/category-skill",
			findings: [
				mkFinding("1", "MEDIUM", "obfuscation"),
				mkFinding("2", "HIGH", "command_injection"),
				mkFinding("3", "LOW", "obfuscation"),
			],
		});

		const obfuscationFindings = result.getFindingsByCategory("obfuscation");
		expect(obfuscationFindings.map((finding) => finding.id)).toEqual(["1", "3"]);
	});
});

describe("Report model", () => {
	test("default timestamp is UTC ISO-8601", () => {
		const report = new Report();
		expect(report.timestamp.endsWith("Z")).toBe(true);
	});

	test("addScanResult updates all counters", () => {
		const safeResult = new ScanResult({
			skillName: "safe",
			skillDirectory: "/tmp/safe",
			findings: [],
		});

		const unsafeResult = new ScanResult({
			skillName: "unsafe",
			skillDirectory: "/tmp/unsafe",
			findings: [
				mkFinding("1", "CRITICAL", "malware"),
				mkFinding("2", "HIGH", "command_injection"),
				mkFinding("3", "LOW", "social_engineering"),
			],
		});

		const report = new Report({ timestamp: "2026-01-05T10:00:00" });
		report.addScanResult(safeResult);
		report.addScanResult(unsafeResult);

		expect(report.totalSkillsScanned).toBe(2);
		expect(report.totalFindings).toBe(3);
		expect(report.safeCount).toBe(1);
		expect(report.criticalCount).toBe(1);
		expect(report.highCount).toBe(1);
		expect(report.mediumCount).toBe(0);
		expect(report.lowCount).toBe(1);
		expect(report.infoCount).toBe(0);
	});

	test("toDict summary matches runtime counts", () => {
		const result = new ScanResult({
			skillName: "summary-skill",
			skillDirectory: "/tmp/summary-skill",
			findings: [mkFinding("1", "INFO", "policy_violation")],
		});
		const report = new Report({ timestamp: "2026-01-05T11:00:00" });
		report.addScanResult(result);

		const payload = asRecord(report.toDict());
		const summary = asRecord(payload.summary);

		expect(summary.total_skills_scanned).toBe(1);
		expect(summary.total_findings).toBe(1);
		expect(summary.safe_skills).toBe(1);
		expect(summary.findings_by_severity).toEqual({
			critical: 0,
			high: 0,
			medium: 0,
			low: 0,
			info: 1,
		});
		expect(summary.timestamp).toBe("2026-01-05T11:00:00");
	});

	test("cross-skill findings are tracked separately from per-skill results", () => {
		const report = new Report();
		const safeResult = new ScanResult({
			skillName: "safe",
			skillDirectory: "/tmp/safe",
			findings: [],
		});
		report.addScanResult(safeResult);
		report.addCrossSkillFindings([mkFinding("cross_1", "HIGH", "transitive_trust_abuse")]);

		const payload = asRecord(report.toDict());
		expect(payload).toHaveProperty("cross_skill_findings");
		expect((payload.cross_skill_findings as unknown[]).length).toBe(1);
		expect(report.scanResults[0]?.findings.length).toBe(0);
	});
});
