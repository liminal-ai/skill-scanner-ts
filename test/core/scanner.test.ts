import { join, resolve } from "node:path";

import { describe, expect, test, vi } from "vitest";

import { BaseAnalyzer } from "../../src/core/analyzers/base.js";
import { CrossSkillScanner } from "../../src/core/analyzers/cross-skill.js";
import { MetaAnalyzer } from "../../src/core/analyzers/meta.js";
import {
	SkillScanner,
	scanDirectory as convenienceScanDirectory,
	scanSkill as convenienceScanSkill,
} from "../../src/core/scanner.js";
import { ScanPolicy } from "../../src/policy/scan-policy.js";
import { Finding, type Severity, type ThreatCategory } from "../../src/types/models.js";
import type { Skill } from "../../src/types/skill.js";

const EXAMPLE_SKILLS_DIR = resolve(process.cwd(), "skill-scanner", "evals", "test_skills");
const SAFE_SKILL_DIR = join(EXAMPLE_SKILLS_DIR, "safe", "simple-formatter");
const MALICIOUS_SKILL_DIR = join(EXAMPLE_SKILLS_DIR, "malicious", "exfiltrator");

class StubAnalyzer extends BaseAnalyzer {
	private readonly findings: Finding[];

	public constructor(name: string, findings: Finding[], policy: ScanPolicy = ScanPolicy.default()) {
		super(name, policy);
		this.findings = findings;
	}

	public analyze(_skill: Skill): Finding[] {
		return [...this.findings];
	}
}

class AsyncOnlyAnalyzer extends BaseAnalyzer {
	private readonly findings: Finding[];

	public constructor(findings: Finding[], policy: ScanPolicy = ScanPolicy.default()) {
		super("async_only", policy);
		this.findings = findings;
	}

	public analyze(_skill: Skill): Finding[] {
		throw new Error("sync analyze should not run");
	}

	public async analyzeAsync(_skill: Skill): Promise<Finding[]> {
		return [...this.findings];
	}
}

function makeFinding(options: {
	ruleId: string;
	category: ThreatCategory;
	severity: Severity;
	filePath?: string;
	lineNumber?: number;
	snippet?: string;
	title?: string;
	description?: string;
	remediation?: string | null;
	analyzer?: string;
}): Finding {
	const filePath = options.filePath ?? "tool.py";
	const lineNumber = options.lineNumber ?? 10;
	const snippet = options.snippet ?? "danger()";
	return new Finding({
		id: `${options.ruleId}_${filePath}_${String(lineNumber)}`,
		ruleId: options.ruleId,
		category: options.category,
		severity: options.severity,
		title: options.title ?? "Test finding",
		description: options.description ?? "Test finding",
		filePath,
		lineNumber,
		snippet,
		remediation: options.remediation ?? null,
		analyzer: options.analyzer ?? "stub",
	});
}

describe("SkillScanner basic scanning", () => {
	test("warns when meta analyzer is passed directly in analyzer list", () => {
		const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});

		new SkillScanner({
			analyzers: [new StubAnalyzer("stub", []), new MetaAnalyzer({ apiKey: "test-key" })],
		});

		expect(warnSpy).toHaveBeenCalledTimes(1);
		expect(warnSpy.mock.calls[0]?.[0]).toContain("MetaAnalyzer was passed in the analyzers list");
		warnSpy.mockRestore();
	});

	test("does not warn when meta analyzer is absent", () => {
		const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});

		new SkillScanner({
			analyzers: [new StubAnalyzer("stub", [])],
		});

		expect(warnSpy).not.toHaveBeenCalled();
		warnSpy.mockRestore();
	});

	test("scanSkill returns results for a single skill", async () => {
		const scanner = new SkillScanner();
		const result = await scanner.scanSkill(SAFE_SKILL_DIR);

		expect(result.skillName).toBe("simple-formatter");
		expect(result.scanDurationSeconds).toBeGreaterThan(0);
		expect(result.analyzersUsed.length).toBeGreaterThan(0);
		expect(result.analyzersUsed).toContain("static_analyzer");
	});

	test("scan result isSafe reflects safe vs malicious skills", async () => {
		const scanner = new SkillScanner();
		const safeResult = await scanner.scanSkill(SAFE_SKILL_DIR);
		const maliciousResult = await scanner.scanSkill(MALICIOUS_SKILL_DIR);

		expect(safeResult.isSafe).toBe(true);
		expect(maliciousResult.isSafe).toBe(false);
	});

	test("scan result maxSeverity reflects high-risk findings", async () => {
		const scanner = new SkillScanner();
		const result = await scanner.scanSkill(MALICIOUS_SKILL_DIR);

		expect(["CRITICAL", "HIGH"]).toContain(result.maxSeverity);
	});

	test("scanDirectory scans multiple skills and aggregates summary", async () => {
		const scanner = new SkillScanner();
		const report = await scanner.scanDirectory(EXAMPLE_SKILLS_DIR, { recursive: true });

		expect(report.totalSkillsScanned).toBeGreaterThanOrEqual(2);
		expect(report.scanResults.length).toBeGreaterThanOrEqual(2);
		expect(report.safeCount).toBeGreaterThanOrEqual(1);
		expect(report.criticalCount > 0 || report.highCount > 0).toBe(true);
	});

	test("ScanResult.toDict and Report.toDict include expected output keys", async () => {
		const scanner = new SkillScanner();
		const result = await scanner.scanSkill(SAFE_SKILL_DIR);
		const report = await scanner.scanDirectory(EXAMPLE_SKILLS_DIR);

		const resultDict = result.toDict();
		const reportDict = report.toDict();
		const summary = reportDict.summary as Record<string, unknown>;

		expect(resultDict).toHaveProperty("skill_name");
		expect(resultDict).toHaveProperty("is_safe");
		expect(resultDict).toHaveProperty("findings");
		expect(resultDict).toHaveProperty("max_severity");
		expect(Array.isArray(resultDict.findings)).toBe(true);

		expect(reportDict).toHaveProperty("summary");
		expect(reportDict).toHaveProperty("results");
		expect(summary).toHaveProperty("total_skills_scanned");
		expect(Array.isArray(reportDict.results)).toBe(true);
	});

	test("convenience scanSkill function scans a skill", async () => {
		const result = await convenienceScanSkill(SAFE_SKILL_DIR);

		expect(result.skillName).toBe("simple-formatter");
		expect(result.scanDurationSeconds).toBeGreaterThan(0);
	});

	test("listAnalyzers includes static analyzer by default", () => {
		const scanner = new SkillScanner();
		const analyzers = scanner.listAnalyzers();

		expect(analyzers.length).toBeGreaterThan(0);
		expect(analyzers).toContain("static_analyzer");
	});

	test("findings include analyzer field in objects and toDict output", async () => {
		const scanner = new SkillScanner();
		const result = await scanner.scanSkill(MALICIOUS_SKILL_DIR);
		const resultDict = result.toDict();
		const findings = resultDict.findings as Array<Record<string, unknown>>;

		expect(result.findings.length).toBeGreaterThan(0);
		for (const finding of result.findings) {
			expect(typeof finding.analyzer).toBe("string");
			expect((finding.analyzer ?? "").length).toBeGreaterThan(0);
		}

		expect(findings.length).toBeGreaterThan(0);
		for (const findingDict of findings) {
			expect(findingDict).toHaveProperty("analyzer");
			expect(typeof findingDict.analyzer).toBe("string");
		}

		const staticFindings = findings.filter((finding) => finding.analyzer === "static");
		expect(staticFindings.length).toBeGreaterThan(0);
	});

	test("runs analyzeAsync for async analyzers via scanner dispatch", async () => {
		const asyncFinding = makeFinding({
			ruleId: "ASYNC_RULE",
			category: "policy_violation",
			severity: "LOW",
			filePath: "SKILL.md",
			analyzer: "async_only",
		});
		const scanner = new SkillScanner({
			analyzers: [new AsyncOnlyAnalyzer([asyncFinding])],
		});

		const result = await scanner.scanSkill(SAFE_SKILL_DIR);
		expect(result.findings.some((finding) => finding.ruleId === "ASYNC_RULE")).toBe(true);
	});

	test("scanDirectory tolerates cross-skill overlap/check failures", async () => {
		const scanner = new SkillScanner({
			analyzers: [new StubAnalyzer("stub", [])],
		});
		const overlapSpy = vi.spyOn(
			scanner as unknown as { _checkDescriptionOverlap: (skills: Skill[]) => Finding[] },
			"_checkDescriptionOverlap",
		);
		overlapSpy.mockImplementation(() => {
			throw new Error("overlap failed");
		});
		const crossSpy = vi.spyOn(CrossSkillScanner.prototype, "analyzeSkillSet");
		crossSpy.mockImplementation(() => {
			throw new Error("cross failed");
		});

		const report = await scanner.scanDirectory(EXAMPLE_SKILLS_DIR, { recursive: true, checkOverlap: true });

		expect(report.totalSkillsScanned).toBeGreaterThanOrEqual(2);
		expect(report.crossSkillFindings).toHaveLength(0);
		overlapSpy.mockRestore();
		crossSpy.mockRestore();
	});
});

describe("SkillScanner policy-driven output behavior", () => {
	test("convenience scanSkill infers policy from passed analyzers", async () => {
		const policy = ScanPolicy.default();
		policy.severityOverrides = [{ ruleId: "RULE_POLICY_TEST", severity: "LOW", reason: "test override" }];
		const finding = makeFinding({
			ruleId: "RULE_POLICY_TEST",
			category: "command_injection",
			severity: "HIGH",
			analyzer: "stub",
		});
		const analyzers = [new StubAnalyzer("stub", [finding], policy)];

		const result = await convenienceScanSkill(SAFE_SKILL_DIR, { analyzers });
		const matched = result.findings.filter((item) => item.ruleId === "RULE_POLICY_TEST");

		expect(matched.length).toBeGreaterThan(0);
		expect(matched[0]?.severity).toBe("LOW");
	});

	test("convenience scanDirectory infers policy and applies disabled rules", async () => {
		const policy = ScanPolicy.default();
		policy.disabledRules.add("RULE_POLICY_TEST");
		const finding = makeFinding({
			ruleId: "RULE_POLICY_TEST",
			category: "command_injection",
			severity: "HIGH",
			analyzer: "stub",
		});
		const analyzers = [new StubAnalyzer("stub", [finding], policy)];

		const report = await convenienceScanDirectory(EXAMPLE_SKILLS_DIR, {
			analyzers,
			scanOptions: { recursive: true },
		});

		expect(report.scanResults.length).toBeGreaterThan(0);
		for (const result of report.scanResults) {
			expect(result.findings.every((item) => item.ruleId !== "RULE_POLICY_TEST")).toBe(true);
		}
	});

	test("dedupeExactFindings knob controls exact duplicate collapse", async () => {
		const duplicateA = makeFinding({
			ruleId: "DUP_RULE",
			category: "command_injection",
			severity: "HIGH",
			analyzer: "stub-a",
		});
		const duplicateB = makeFinding({
			ruleId: "DUP_RULE",
			category: "command_injection",
			severity: "HIGH",
			analyzer: "stub-a",
		});

		const dedupePolicy = ScanPolicy.default();
		dedupePolicy.findingOutput.dedupeExactFindings = true;
		dedupePolicy.findingOutput.dedupeSameIssuePerLocation = false;
		const dedupeScanner = new SkillScanner({
			policy: dedupePolicy,
			analyzers: [
				new StubAnalyzer("a1", [duplicateA], dedupePolicy),
				new StubAnalyzer("a2", [duplicateB], dedupePolicy),
			],
		});
		const dedupedResult = await dedupeScanner.scanSkill(SAFE_SKILL_DIR);
		expect(dedupedResult.findings).toHaveLength(1);

		const rawPolicy = ScanPolicy.default();
		rawPolicy.findingOutput.dedupeExactFindings = false;
		rawPolicy.findingOutput.dedupeSameIssuePerLocation = false;
		const rawScanner = new SkillScanner({
			policy: rawPolicy,
			analyzers: [new StubAnalyzer("a1", [duplicateA], rawPolicy), new StubAnalyzer("a2", [duplicateB], rawPolicy)],
		});
		const rawResult = await rawScanner.scanSkill(SAFE_SKILL_DIR);
		expect(rawResult.findings).toHaveLength(2);
	});

	test("dedupeSameIssuePerLocation collapses overlapping issues and keeps context", async () => {
		const staticHigh = makeFinding({
			ruleId: "RULE_STATIC_HIGH",
			category: "command_injection",
			severity: "HIGH",
			snippet: "subprocess.run(cmd, shell=True)",
			analyzer: "static",
			description: "Static analyzer shell execution pattern",
		});
		const metaMedium = makeFinding({
			ruleId: "META_VALIDATED",
			category: "command_injection",
			severity: "MEDIUM",
			snippet: "subprocess.run(cmd, shell=True)",
			analyzer: "meta_analyzer",
			title: "Meta validated shell execution path",
			description: "Meta analyzer validated exploitability",
			remediation: "Avoid shell=True and pass args as list",
		});
		metaMedium.metadata.reasoning = "taint reaches shell construction";

		const policy = ScanPolicy.default();
		policy.findingOutput.dedupeExactFindings = false;
		policy.findingOutput.dedupeSameIssuePerLocation = true;
		const scanner = new SkillScanner({
			policy,
			analyzers: [new StubAnalyzer("a1", [staticHigh], policy), new StubAnalyzer("a2", [metaMedium], policy)],
		});
		const result = await scanner.scanSkill(SAFE_SKILL_DIR);

		expect(result.findings).toHaveLength(1);
		expect(result.findings[0]?.ruleId).toBe("META_VALIDATED");
		expect(result.findings[0]?.analyzer).toBe("meta_analyzer");
		expect(result.findings[0]?.severity).toBe("HIGH");
		expect(result.findings[0]?.metadata.reasoning).toBe("taint reaches shell construction");
		expect(result.findings[0]?.metadata.deduped_rule_ids).toEqual(["RULE_STATIC_HIGH"]);
	});

	test("sameIssuePreferredAnalyzers controls winner precedence", async () => {
		const staticMedium = makeFinding({
			ruleId: "RULE_STATIC",
			category: "command_injection",
			severity: "MEDIUM",
			snippet: "os.system(user_input)",
			analyzer: "static",
			remediation: "Static remediation",
		});
		const llmMedium = makeFinding({
			ruleId: "LLM_COMMAND_INJECTION",
			category: "command_injection",
			severity: "MEDIUM",
			snippet: "os.system(user_input)",
			analyzer: "llm_analyzer",
			remediation: "LLM remediation",
		});

		const policy = ScanPolicy.default();
		policy.findingOutput.dedupeExactFindings = false;
		policy.findingOutput.dedupeSameIssuePerLocation = true;
		policy.findingOutput.sameIssuePreferredAnalyzers = ["static", "llm_analyzer"];
		const scanner = new SkillScanner({
			policy,
			analyzers: [new StubAnalyzer("a1", [staticMedium], policy), new StubAnalyzer("a2", [llmMedium], policy)],
		});
		const result = await scanner.scanSkill(SAFE_SKILL_DIR);

		expect(result.findings).toHaveLength(1);
		expect(result.findings[0]?.analyzer).toBe("static");
		expect(result.findings[0]?.ruleId).toBe("RULE_STATIC");
		expect(result.findings[0]?.remediation).toBe("Static remediation");
	});

	test("same analyzer findings collapse only when sameIssueCollapseWithinAnalyzer is enabled", async () => {
		const findingA = makeFinding({
			ruleId: "RULE_STATIC_A",
			category: "command_injection",
			severity: "HIGH",
			snippet: "subprocess.run(cmd, shell=True)",
			analyzer: "static",
		});
		const findingB = makeFinding({
			ruleId: "RULE_STATIC_B",
			category: "command_injection",
			severity: "MEDIUM",
			snippet: "subprocess.run(cmd, shell=True)",
			analyzer: "static",
		});

		const keepSeparate = ScanPolicy.default();
		keepSeparate.findingOutput.dedupeExactFindings = false;
		keepSeparate.findingOutput.dedupeSameIssuePerLocation = true;
		keepSeparate.findingOutput.sameIssueCollapseWithinAnalyzer = false;
		const separateScanner = new SkillScanner({
			policy: keepSeparate,
			analyzers: [new StubAnalyzer("a1", [findingA], keepSeparate), new StubAnalyzer("a2", [findingB], keepSeparate)],
		});
		const separateResult = await separateScanner.scanSkill(SAFE_SKILL_DIR);
		expect(separateResult.findings).toHaveLength(2);

		const collapse = ScanPolicy.default();
		collapse.findingOutput.dedupeExactFindings = false;
		collapse.findingOutput.dedupeSameIssuePerLocation = true;
		collapse.findingOutput.sameIssueCollapseWithinAnalyzer = true;
		const collapsedScanner = new SkillScanner({
			policy: collapse,
			analyzers: [new StubAnalyzer("a1", [findingA], collapse), new StubAnalyzer("a2", [findingB], collapse)],
		});
		const collapsedResult = await collapsedScanner.scanSkill(SAFE_SKILL_DIR);
		expect(collapsedResult.findings).toHaveLength(1);
		expect(collapsedResult.findings[0]?.ruleId).toBe("RULE_STATIC_A");
		expect(collapsedResult.findings[0]?.metadata.deduped_rule_ids).toEqual(["RULE_STATIC_B"]);
	});

	test("same-path cooccurrence metadata obeys policy knob", async () => {
		const pathA = makeFinding({
			ruleId: "RULE_A",
			category: "command_injection",
			severity: "HIGH",
			filePath: "scripts/run.py",
			lineNumber: 10,
			snippet: "eval(user_input)",
		});
		const pathB = makeFinding({
			ruleId: "RULE_B",
			category: "data_exfiltration",
			severity: "MEDIUM",
			filePath: "scripts/run.py",
			lineNumber: 22,
			snippet: "requests.post(url, data=data)",
		});

		const enabledPolicy = ScanPolicy.default();
		enabledPolicy.findingOutput.dedupeExactFindings = false;
		enabledPolicy.findingOutput.dedupeSameIssuePerLocation = false;
		enabledPolicy.findingOutput.annotateSamePathRuleCooccurrence = true;
		const enabledScanner = new SkillScanner({
			policy: enabledPolicy,
			analyzers: [new StubAnalyzer("a1", [pathA], enabledPolicy), new StubAnalyzer("a2", [pathB], enabledPolicy)],
		});
		const enabledResult = await enabledScanner.scanSkill(SAFE_SKILL_DIR);
		expect(enabledResult.findings).toHaveLength(2);
		const byRule = new Map(enabledResult.findings.map((finding) => [finding.ruleId, finding]));
		expect(byRule.get("RULE_A")?.metadata.same_path_other_rule_ids).toEqual(["RULE_B"]);
		expect(byRule.get("RULE_B")?.metadata.same_path_other_rule_ids).toEqual(["RULE_A"]);

		const disabledPolicy = ScanPolicy.default();
		disabledPolicy.findingOutput.dedupeExactFindings = false;
		disabledPolicy.findingOutput.dedupeSameIssuePerLocation = false;
		disabledPolicy.findingOutput.annotateSamePathRuleCooccurrence = false;
		const disabledScanner = new SkillScanner({
			policy: disabledPolicy,
			analyzers: [
				new StubAnalyzer(
					"a1",
					[
						makeFinding({
							ruleId: "RULE_A2",
							category: "command_injection",
							severity: "HIGH",
							filePath: "scripts/run.py",
							lineNumber: 10,
							snippet: "eval(user_input)",
						}),
					],
					disabledPolicy,
				),
				new StubAnalyzer(
					"a2",
					[
						makeFinding({
							ruleId: "RULE_B2",
							category: "data_exfiltration",
							severity: "MEDIUM",
							filePath: "scripts/run.py",
							lineNumber: 22,
							snippet: "requests.post(url, data=data)",
						}),
					],
					disabledPolicy,
				),
			],
		});
		const disabledResult = await disabledScanner.scanSkill(SAFE_SKILL_DIR);
		for (const finding of disabledResult.findings) {
			expect(finding.metadata.same_path_other_rule_ids).toBeUndefined();
		}
	});

	test("policy fingerprint metadata knob controls finding annotations", async () => {
		const finding = makeFinding({
			ruleId: "TRACE_RULE",
			category: "command_injection",
			severity: "HIGH",
		});

		const enabledPolicy = ScanPolicy.default();
		enabledPolicy.findingOutput.attachPolicyFingerprint = true;
		const enabledScanner = new SkillScanner({
			policy: enabledPolicy,
			analyzers: [new StubAnalyzer("a1", [finding], enabledPolicy)],
		});
		const enabled = await enabledScanner.scanSkill(SAFE_SKILL_DIR);
		expect(enabled.findings[0]?.metadata.scan_policy_name).toBe(enabledPolicy.policyName);
		expect(enabled.findings[0]?.metadata.scan_policy_version).toBe(enabledPolicy.policyVersion);
		expect(enabled.findings[0]?.metadata.scan_policy_preset_base).toBe(enabledPolicy.presetBase);
		expect(typeof enabled.findings[0]?.metadata.scan_policy_fingerprint_sha256).toBe("string");

		const disabledPolicy = ScanPolicy.default();
		disabledPolicy.findingOutput.attachPolicyFingerprint = false;
		const disabledScanner = new SkillScanner({
			policy: disabledPolicy,
			analyzers: [
				new StubAnalyzer(
					"a1",
					[
						makeFinding({
							ruleId: "TRACE_RULE_2",
							category: "command_injection",
							severity: "HIGH",
						}),
					],
					disabledPolicy,
				),
			],
		});
		const disabled = await disabledScanner.scanSkill(SAFE_SKILL_DIR);
		expect(disabled.findings[0]?.metadata.scan_policy_fingerprint_sha256).toBeUndefined();
	});
});
