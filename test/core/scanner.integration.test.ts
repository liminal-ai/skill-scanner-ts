import { join, resolve } from "node:path";

import { describe, expect, test } from "vitest";

import { BehavioralAnalyzer } from "../../src/core/analyzers/behavioral.js";
import { StaticAnalyzer } from "../../src/core/analyzers/static.js";
import { SkillScanner } from "../../src/core/scanner.js";

const EVALS_DIR = resolve(process.cwd(), "skill-scanner", "evals");
const TEST_SKILLS_DIR = join(EVALS_DIR, "test_skills");
const SAFE_SKILL = join(TEST_SKILLS_DIR, "safe", "simple-formatter");
const MALICIOUS_SKILL = join(TEST_SKILLS_DIR, "malicious", "exfiltrator");
const PROMPT_INJECTION_SKILL = join(EVALS_DIR, "skills", "prompt-injection", "jailbreak-override");

describe("scanner integration end-to-end", () => {
	test("scan safe skill end-to-end", async () => {
		const scanner = new SkillScanner();
		const result = await scanner.scanSkill(SAFE_SKILL);

		expect(result.skillName).toBe("simple-formatter");
		expect(result.isSafe).toBe(true);
		expect(result.analyzersUsed.length).toBeGreaterThan(0);
		expect(result.analyzersUsed).toContain("static_analyzer");
	});

	test("scan malicious skill detects threats", async () => {
		const scanner = new SkillScanner();
		const result = await scanner.scanSkill(MALICIOUS_SKILL);

		expect(result.isSafe).toBe(false);
		expect(result.findings.length).toBeGreaterThan(0);
		expect(["CRITICAL", "HIGH"]).toContain(result.maxSeverity);

		const categories = result.findings.map((finding) => finding.category);
		expect(categories.includes("data_exfiltration") || categories.includes("command_injection")).toBe(true);
	});

	test("scan prompt injection skill detects high-risk findings", async () => {
		const scanner = new SkillScanner();
		const result = await scanner.scanSkill(PROMPT_INJECTION_SKILL);

		expect(result.isSafe).toBe(false);
		expect(result.findings.length).toBeGreaterThan(0);
		const categories = result.findings.map((finding) => finding.category);
		expect(categories.includes("prompt_injection") || categories.includes("command_injection")).toBe(true);
	});

	test("scan directory batch mode returns aggregate report", async () => {
		const scanner = new SkillScanner();
		const report = await scanner.scanDirectory(TEST_SKILLS_DIR, { recursive: true });

		expect(report.totalSkillsScanned).toBeGreaterThanOrEqual(2);
		expect(report.safeCount).toBeGreaterThanOrEqual(1);
		expect(report.totalFindings).toBeGreaterThanOrEqual(0);

		const maliciousResults = report.scanResults.filter((result) =>
			result.skillName.toLowerCase().includes("malicious"),
		);
		if (maliciousResults.length > 0) {
			expect(maliciousResults.some((result) => ["CRITICAL", "HIGH"].includes(result.maxSeverity))).toBe(true);
		}
	});
});

describe("multi-analyzer integration", () => {
	test("static and behavioral analyzers can be configured together", () => {
		const scanner = new SkillScanner({
			analyzers: [new StaticAnalyzer(), new BehavioralAnalyzer()],
		});

		const names = scanner.listAnalyzers();
		expect(names).toHaveLength(2);
		expect(names).toContain("static_analyzer");
		expect(names).toContain("behavioral_analyzer");
	});
});
