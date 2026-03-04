import { join, resolve } from "node:path";

import { describe, expect, test } from "vitest";

import { AnalyzerFactory } from "../../src/core/analyzer-factory.js";
import { SkillScanner } from "../../src/core/scanner.js";
import { ScanPolicy } from "../../src/policy/scan-policy.js";

const EXAMPLE_SKILLS_DIR = resolve(process.cwd(), "skill-scanner", "evals", "test_skills");
const MALICIOUS_SKILL_DIR = join(EXAMPLE_SKILLS_DIR, "malicious", "exfiltrator");

describe("scanner policy integration", () => {
	test("disabled rules filter matching findings", async () => {
		const policy = ScanPolicy.default();
		policy.disabledRules.add("credential_harvesting_generic");
		const scanner = new SkillScanner({ policy });

		const result = await scanner.scanSkill(MALICIOUS_SKILL_DIR);
		const ruleIds = result.findings.map((finding) => finding.ruleId);
		expect(ruleIds).not.toContain("credential_harvesting_generic");
	});

	test("unknown disabled rules do not suppress unrelated findings", async () => {
		const policy = ScanPolicy.default();
		policy.disabledRules.add("nonexistent_rule_xyz");
		const scanner = new SkillScanner({ policy });

		const result = await scanner.scanSkill(MALICIOUS_SKILL_DIR);
		expect(result.findings.length).toBeGreaterThan(0);
	});

	test("severity overrides change matching finding severities", async () => {
		const policy = ScanPolicy.default();
		policy.severityOverrides = [
			{
				ruleId: "credential_harvesting_generic",
				severity: "LOW",
				reason: "test override",
			},
		];
		const scanner = new SkillScanner({ policy });

		const result = await scanner.scanSkill(MALICIOUS_SKILL_DIR);
		const credentialFindings = result.findings.filter((finding) => finding.ruleId === "credential_harvesting_generic");
		for (const finding of credentialFindings) {
			expect(finding.severity).toBe("LOW");
		}
	});

	test("invalid severity override values are ignored without crashing", async () => {
		const policy = ScanPolicy.default();
		policy.severityOverrides = [
			{
				ruleId: "credential_harvesting_generic",
				severity: "SUPER_CRITICAL" as unknown as "LOW",
				reason: "invalid override",
			},
		];
		const scanner = new SkillScanner({ policy });

		const result = await scanner.scanSkill(MALICIOUS_SKILL_DIR);
		expect(result).toBeDefined();
	});
});

describe("analyzer toggles through policy + factory", () => {
	test("default policy enables static, bytecode, and pipeline", () => {
		const policy = ScanPolicy.default();
		const factory = new AnalyzerFactory({ policy });
		const analyzers = factory.buildCoreAnalyzers();
		const names = analyzers.map((analyzer) => analyzer.getName());

		expect(names).toContain("static_analyzer");
		expect(names).toContain("bytecode");
		expect(names).toContain("pipeline");
	});

	test("policy analyzer toggles remove disabled core analyzers", () => {
		const policy = ScanPolicy.default();
		policy.analyzers.static = false;
		policy.analyzers.bytecode = false;
		policy.analyzers.pipeline = false;
		const factory = new AnalyzerFactory({ policy });
		const analyzers = factory.buildCoreAnalyzers();

		expect(analyzers).toEqual([]);
	});

	test("disabling all analyzers yields zero findings when scanning", async () => {
		const policy = ScanPolicy.default();
		policy.analyzers.static = false;
		policy.analyzers.bytecode = false;
		policy.analyzers.pipeline = false;
		const scanner = new SkillScanner({ policy });

		const result = await scanner.scanSkill(MALICIOUS_SKILL_DIR);
		expect(result.findings).toEqual([]);
	});
});
