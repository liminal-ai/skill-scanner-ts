import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join } from "node:path";

import { describe, expect, test, vi } from "vitest";

import { applyMetaAnalysisToResults, MetaAnalysisResult, MetaAnalyzer } from "../../../src/core/analyzers/meta.js";
import { ScanPolicy } from "../../../src/policy/scan-policy.js";
import { Finding } from "../../../src/types/models.js";
import { Skill, SkillFile, SkillManifest, type SkillFileType } from "../../../src/types/skill.js";

function inferFileType(relativePath: string): SkillFileType {
	const extension = extname(relativePath).toLowerCase();
	if (extension === ".py") {
		return "python";
	}
	if (extension === ".sh" || extension === ".bash") {
		return "bash";
	}
	if (extension === ".md") {
		return "markdown";
	}
	return "other";
}

function createSkill(tempRoot: string, instructionBody = "short", files: Record<string, string> = {}): Skill {
	const skillDirectory = join(tempRoot, "meta-test-skill");
	mkdirSync(skillDirectory, { recursive: true });

	const skillMdPath = join(skillDirectory, "SKILL.md");
	writeFileSync(skillMdPath, instructionBody, "utf-8");

	const skillFiles = Object.entries(files).map(([relativePath, content]) => {
		const fullPath = join(skillDirectory, relativePath);
		mkdirSync(join(fullPath, ".."), { recursive: true });
		writeFileSync(fullPath, content, "utf-8");
		return new SkillFile({
			path: fullPath,
			relativePath,
			fileType: inferFileType(relativePath),
			content,
			sizeBytes: Buffer.byteLength(content, "utf-8"),
		});
	});

	return new Skill({
		directory: skillDirectory,
		manifest: new SkillManifest({ name: "test-skill", description: "Meta analyzer test skill" }),
		skillMdPath,
		instructionBody,
		files: skillFiles,
		referencedFiles: [],
	});
}

describe("MetaAnalysisResult", () => {
	test("initializes with empty collections by default", () => {
		const result = new MetaAnalysisResult();

		expect(result.validatedFindings).toEqual([]);
		expect(result.falsePositives).toEqual([]);
		expect(result.missedThreats).toEqual([]);
		expect(result.priorityOrder).toEqual([]);
		expect(result.correlations).toEqual([]);
		expect(result.recommendations).toEqual([]);
		expect(result.overallRiskAssessment).toEqual({});
	});

	test("toDict includes summary counters", () => {
		const result = new MetaAnalysisResult({
			validatedFindings: [{ id: "1", severity: "HIGH" }],
			falsePositives: [{ id: "2", reason: "benign context" }],
			missedThreats: [{ title: "new threat" }],
			overallRiskAssessment: { risk_level: "HIGH", summary: "Test" },
		});

		const asDict = result.toDict();
		const summary = asDict.summary as Record<string, unknown>;

		expect(asDict.validated_findings).toEqual([{ id: "1", severity: "HIGH" }]);
		expect(asDict.false_positives).toEqual([{ id: "2", reason: "benign context" }]);
		expect(asDict.missed_threats).toEqual([{ title: "new threat" }]);
		expect(summary.validated_count).toBe(1);
		expect(summary.false_positive_count).toBe(1);
		expect(summary.missed_threats_count).toBe(1);
	});

	test("getValidatedFindings converts enriched entries into findings", () => {
		const skill = new Skill({
			directory: "/tmp/meta-result",
			manifest: new SkillManifest({ name: "test-skill", description: "Meta test" }),
			skillMdPath: "/tmp/meta-result/SKILL.md",
			instructionBody: "test",
			files: [],
			referencedFiles: [],
		});
		const result = new MetaAnalysisResult({
			validatedFindings: [
				{
					id: "test_1",
					rule_id: "TEST_RULE",
					category: "prompt_injection",
					severity: "HIGH",
					title: "Test Finding",
					description: "Test description",
					confidence: "HIGH",
					confidence_reason: "Multiple signals",
				},
			],
		});

		const findings = result.getValidatedFindings(skill);

		expect(findings).toHaveLength(1);
		expect(findings[0]?.severity).toBe("HIGH");
		expect(findings[0]?.category).toBe("prompt_injection");
		expect(findings[0]?.title).toBe("Test Finding");
		expect(findings[0]?.metadata.meta_validated).toBe(true);
		expect(findings[0]?.metadata.meta_confidence).toBe("HIGH");
	});

	test("getMissedThreats converts missed threats into findings", () => {
		const skill = new Skill({
			directory: "/tmp/meta-missed",
			manifest: new SkillManifest({ name: "test-skill", description: "Meta test" }),
			skillMdPath: "/tmp/meta-missed/SKILL.md",
			instructionBody: "test",
			files: [],
			referencedFiles: [],
		});
		const result = new MetaAnalysisResult({
			missedThreats: [
				{
					aitech: "AITech-1.1",
					severity: "HIGH",
					title: "Missed Prompt Injection",
					description: "Detected by meta-analysis",
					detection_reason: "Semantic analysis",
				},
			],
		});

		const findings = result.getMissedThreats(skill);

		expect(findings).toHaveLength(1);
		expect(findings[0]?.severity).toBe("HIGH");
		expect(findings[0]?.title).toBe("Missed Prompt Injection");
		expect(findings[0]?.analyzer).toBe("meta");
		expect(findings[0]?.metadata.meta_detected).toBe(true);
	});
});

describe("applyMetaAnalysisToResults", () => {
	test("marks false positives with metadata while retaining findings", () => {
		const skill = new Skill({
			directory: "/tmp/meta-apply",
			manifest: new SkillManifest({ name: "test-skill", description: "Meta test" }),
			skillMdPath: "/tmp/meta-apply/SKILL.md",
			instructionBody: "test",
			files: [],
			referencedFiles: [],
		});
		const originalFindings = [
			new Finding({
				id: "finding_0",
				ruleId: "RULE_1",
				category: "prompt_injection",
				severity: "HIGH",
				title: "Real Finding",
				description: "This is a real threat",
				analyzer: "static",
			}),
			new Finding({
				id: "finding_1",
				ruleId: "RULE_2",
				category: "obfuscation",
				severity: "MEDIUM",
				title: "False Positive",
				description: "This is a false positive",
				analyzer: "static",
			}),
		];
		const metaResult = new MetaAnalysisResult({
			validatedFindings: [{ _index: 0, id: "finding_0", confidence: "HIGH" }],
			falsePositives: [
				{
					_index: 1,
					id: "finding_1",
					false_positive_reason: "Pattern match without malicious context",
				},
			],
			priorityOrder: [0],
		});

		const result = applyMetaAnalysisToResults(originalFindings, metaResult, skill);

		expect(result).toHaveLength(2);
		expect(result[0]?.id).toBe("finding_0");
		expect(result[0]?.metadata.meta_false_positive).toBe(false);
		expect(result[0]?.metadata.meta_confidence).toBe("HIGH");
		expect(result[0]?.metadata.meta_priority).toBe(1);
		expect(result[1]?.id).toBe("finding_1");
		expect(result[1]?.metadata.meta_false_positive).toBe(true);
		expect(result[1]?.metadata.meta_reason).toBe("Pattern match without malicious context");
	});
});

describe("MetaAnalyzer budget policy behavior", () => {
	test("uses default llm policy values when no policy is provided", () => {
		const analyzer = new MetaAnalyzer({ apiKey: "test-key" });
		expect(analyzer.llmPolicy.maxInstructionBodyChars).toBe(20_000);
		expect(analyzer.llmPolicy.metaBudgetMultiplier).toBe(3.0);
	});

	test("uses provided llm policy values", () => {
		const policy = ScanPolicy.default();
		policy.llmAnalysis.maxInstructionBodyChars = 5_000;
		policy.llmAnalysis.metaBudgetMultiplier = 2.0;

		const analyzer = new MetaAnalyzer({ apiKey: "test-key", policy });

		expect(analyzer.llmPolicy.maxInstructionBodyChars).toBe(5_000);
		expect(analyzer.llmPolicy.metaBudgetMultiplier).toBe(2.0);
	});

	test("buildSkillContext includes small instruction body", () => {
		const tempRoot = mkdtempSync(join(tmpdir(), "meta-context-small-"));
		try {
			const policy = ScanPolicy.default();
			policy.llmAnalysis.maxInstructionBodyChars = 100;
			policy.llmAnalysis.metaBudgetMultiplier = 2.0;
			const analyzer = new MetaAnalyzer({ apiKey: "test-key", policy });
			const skill = createSkill(tempRoot, "Hello world");

			const [context, skipped] = analyzer._buildSkillContext(skill);

			expect(context).toContain("Hello world");
			expect(skipped).toEqual([]);
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});

	test("buildSkillContext skips oversized code file", () => {
		const tempRoot = mkdtempSync(join(tmpdir(), "meta-context-large-file-"));
		try {
			const policy = ScanPolicy.default();
			policy.llmAnalysis.maxCodeFileChars = 10;
			policy.llmAnalysis.metaBudgetMultiplier = 1.0;
			const analyzer = new MetaAnalyzer({ apiKey: "test-key", policy });
			const skill = createSkill(tempRoot, "test", { "big.py": "x".repeat(50) });

			const [context, skipped] = analyzer._buildSkillContext(skill);

			expect(context).not.toContain("x".repeat(50));
			expect(skipped).toHaveLength(1);
			expect(skipped[0]?.path).toBe("big.py");
			expect(skipped[0]?.threshold_name).toBe("llm_analysis.max_code_file_chars");
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});
});

describe("MetaAnalyzer runtime orchestration", () => {
	test("analyze() warns and returns [] when called directly", () => {
		const analyzer = new MetaAnalyzer({ apiKey: "test-key" });
		const skill = new Skill({
			directory: "/tmp/meta-direct",
			manifest: new SkillManifest({ name: "meta-direct", description: "Direct analyze call" }),
			skillMdPath: "/tmp/meta-direct/SKILL.md",
			instructionBody: "test",
			files: [],
			referencedFiles: [],
		});
		const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});

		const result = analyzer.analyze(skill);

		expect(result).toEqual([]);
		expect(warnSpy).toHaveBeenCalledTimes(1);
		expect(warnSpy.mock.calls[0]?.[0]).toContain("MetaAnalyzer.analyze() was called directly");
		expect(warnSpy.mock.calls[0]?.[0]).toContain("meta-direct");
		warnSpy.mockRestore();
	});

	test("returns SAFE assessment when there are no findings", async () => {
		const analyzer = new MetaAnalyzer({ apiKey: "test-key" });
		const skill = new Skill({
			directory: "/tmp/meta-empty",
			manifest: new SkillManifest({ name: "empty-skill", description: "No findings skill" }),
			skillMdPath: "/tmp/meta-empty/SKILL.md",
			instructionBody: "test",
			files: [],
			referencedFiles: [],
		});

		const result = await analyzer.analyzeWithFindings(skill, [], ["static"]);

		expect(result.validatedFindings).toEqual([]);
		expect(result.overallRiskAssessment.risk_level).toBe("SAFE");
	});

	test("runs follow-up classification for uncovered findings", async () => {
		const policy = ScanPolicy.default();
		policy.llmAnalysis.maxInstructionBodyChars = 5;
		policy.llmAnalysis.metaBudgetMultiplier = 1.0;
		const analyzer = new MetaAnalyzer({ apiKey: "test-key", model: "gpt-4o", policy });
		const tempRoot = mkdtempSync(join(tmpdir(), "meta-followup-"));
		const skill = createSkill(tempRoot, "This instruction is over budget");
		const findings = [
			new Finding({
				id: "finding_0",
				ruleId: "RULE_0",
				category: "prompt_injection",
				severity: "HIGH",
				title: "Finding 0",
				description: "desc 0",
				filePath: "SKILL.md",
				analyzer: "static",
			}),
			new Finding({
				id: "finding_1",
				ruleId: "RULE_1",
				category: "obfuscation",
				severity: "MEDIUM",
				title: "Finding 1",
				description: "desc 1",
				filePath: "scripts/main.py",
				analyzer: "static",
			}),
		];

		const requestSpy = vi
			.spyOn(analyzer, "_makeLlmRequest")
			.mockResolvedValueOnce(
				JSON.stringify({
					validated_findings: [
						{
							_index: 0,
							confidence: "HIGH",
							confidence_reason: "confirmed",
							exploitability: "high",
							impact: "high",
						},
					],
					false_positives: [],
					missed_threats: [],
					priority_order: [0],
					correlations: [],
					recommendations: [],
					overall_risk_assessment: { risk_level: "HIGH", summary: "reviewed" },
				}),
			)
			.mockResolvedValueOnce(
				JSON.stringify({
					validated_findings: [
						{
							_index: 1,
							confidence: "MEDIUM",
							confidence_reason: "follow-up",
							exploitability: "medium",
							impact: "medium",
						},
						{
							_index: 2,
							confidence: "LOW",
							confidence_reason: "budget finding",
							exploitability: "low",
							impact: "low",
						},
					],
					false_positives: [],
					missed_threats: [],
				}),
			);

		try {
			const result = await analyzer.analyzeWithFindings(skill, findings, ["static"]);
			const validatedIndices = result.validatedFindings
				.map((item) => item._index)
				.filter((item): item is number => typeof item === "number")
				.sort((left, right) => left - right);

			expect(requestSpy).toHaveBeenCalledTimes(2);
			expect(validatedIndices).toEqual([0, 1, 2]);
			expect(result.overallRiskAssessment.risk_level).toBe("HIGH");
			expect(result.validatedFindings.some((item) => item.rule_id === "LLM_CONTEXT_BUDGET_EXCEEDED")).toBe(true);
		} finally {
			requestSpy.mockRestore();
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});

	test("preserves findings when meta request fails", async () => {
		const analyzer = new MetaAnalyzer({ apiKey: "test-key", model: "gpt-4o" });
		const skill = new Skill({
			directory: "/tmp/meta-fail",
			manifest: new SkillManifest({ name: "fail-skill", description: "Failure path skill" }),
			skillMdPath: "/tmp/meta-fail/SKILL.md",
			instructionBody: "test",
			files: [],
			referencedFiles: [],
		});
		const findings = [
			new Finding({
				id: "finding_0",
				ruleId: "RULE_0",
				category: "prompt_injection",
				severity: "HIGH",
				title: "Finding 0",
				description: "desc 0",
				analyzer: "static",
			}),
		];
		const requestSpy = vi.spyOn(analyzer, "_makeLlmRequest").mockRejectedValue(new Error("network failed"));

		try {
			const result = await analyzer.analyzeWithFindings(skill, findings, ["static"]);
			expect(result.validatedFindings).toHaveLength(1);
			expect(String(result.overallRiskAssessment.summary)).toContain("network failed");
		} finally {
			requestSpy.mockRestore();
		}
	});

	test("extractJsonFromResponse recovers truncated JSON", () => {
		const analyzer = new MetaAnalyzer({ apiKey: "test-key" });
		const truncated =
			'{"validated_findings":[{"_index":0,"confidence":"HIGH"}],"false_positives":[],"missed_threats":[]';

		const data = analyzer._extractJsonFromResponse(truncated);
		const validated = data.validated_findings as Array<Record<string, unknown>>;

		expect(validated).toHaveLength(1);
		expect(validated[0]?._index).toBe(0);
	});
});
