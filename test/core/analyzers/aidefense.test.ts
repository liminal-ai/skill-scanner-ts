import { describe, expect, test, vi } from "vitest";

import { AI_DEFENSE_API_URL, AIDefenseAnalyzer } from "../../../src/core/analyzers/aidefense.js";
import { Skill, SkillFile, SkillManifest } from "../../../src/types/skill.js";

function createSkill(): Skill {
	return new Skill({
		directory: "/tmp/aidefense",
		manifest: new SkillManifest({ name: "test-skill", description: "test" }),
		skillMdPath: "/tmp/aidefense/SKILL.md",
		instructionBody: "safe instructions",
		files: [
			new SkillFile({
				path: "/tmp/aidefense/notes.md",
				relativePath: "notes.md",
				fileType: "markdown",
				content: "some markdown",
				sizeBytes: 13,
			}),
			new SkillFile({
				path: "/tmp/aidefense/main.py",
				relativePath: "main.py",
				fileType: "python",
				content: "print('ok')",
				sizeBytes: 11,
			}),
		],
		referencedFiles: [],
	});
}

describe("AIDefenseAnalyzer initialization", () => {
	test("uses explicit API key and default URL", () => {
		const analyzer = new AIDefenseAnalyzer({ apiKey: "test-key" });

		expect(analyzer.apiKey).toBe("test-key");
		expect(analyzer.apiUrl).toBe(AI_DEFENSE_API_URL);
		expect(analyzer.name).toBe("aidefense_analyzer");
	});

	test("falls back to API key from environment", () => {
		vi.stubEnv("AI_DEFENSE_API_KEY", "env-key");
		const analyzer = new AIDefenseAnalyzer();
		expect(analyzer.apiKey).toBe("env-key");
		vi.unstubAllEnvs();
	});

	test("throws when API key is missing", () => {
		vi.stubEnv("AI_DEFENSE_API_KEY", undefined);
		expect(() => new AIDefenseAnalyzer({ apiKey: null })).toThrow(/API key required/i);
		vi.unstubAllEnvs();
	});

	test("client headers match Python behavior and instance is reused", () => {
		const analyzer = new AIDefenseAnalyzer({ apiKey: "test-key" });
		const clientA = analyzer._getClient() as { headers: Record<string, string> };
		const clientB = analyzer._getClient();

		expect(clientA.headers["X-Cisco-AI-Defense-API-Key"]).toBe("test-key");
		expect(clientA.headers["Content-Type"]).toBe("application/json");
		expect(clientA.headers.Accept).toBe("application/json");
		expect(clientA).toBe(clientB);
	});
});

describe("AIDefenseAnalyzer payload and rules", () => {
	test("excludes Code Detection for code content", () => {
		const analyzer = new AIDefenseAnalyzer({ apiKey: "test-key" });
		const rules = analyzer._getRulesForContentType("code");
		expect(rules.some((rule) => rule.ruleName === "Code Detection")).toBe(false);
	});

	test("includes rules config in payload by default", () => {
		const analyzer = new AIDefenseAnalyzer({ apiKey: "test-key" });
		const payload = analyzer._getPayload([{ role: "user", content: "hello" }], { source: "skill_scanner" });
		const config = payload.config as { enabled_rules: Array<{ rule_name: string }> };

		expect(payload).toHaveProperty("messages");
		expect(payload).toHaveProperty("metadata");
		expect(config.enabled_rules.length).toBeGreaterThan(0);
	});
});

describe("AIDefenseAnalyzer request and finding flow", () => {
	test("returns empty findings for empty prompt/code content", async () => {
		const analyzer = new AIDefenseAnalyzer({ apiKey: "test-key" });
		expect(await analyzer._analyzePromptContent("", "skill", "SKILL.md", "skill_instructions")).toEqual([]);
		expect(await analyzer._analyzeCodeContent(" \n\t ", "skill", "main.py", "python")).toEqual([]);
	});

	test("analyzes prompt content and maps classifications/rules", async () => {
		const analyzer = new AIDefenseAnalyzer({ apiKey: "test-key" });
		vi.spyOn(analyzer, "_makeApiRequest").mockResolvedValue({
			classifications: ["SECURITY_VIOLATION", "PRIVACY_VIOLATION"],
			is_safe: false,
			action: "Block",
			rules: [
				{ rule_name: "Prompt Injection", rule_id: 1, classification: "SECURITY_VIOLATION" },
				{ rule_name: "PII", rule_id: 2, classification: "PRIVACY_VIOLATION" },
			],
		});

		const findings = await analyzer._analyzePromptContent("malicious", "skill", "SKILL.md", "skill_instructions");

		expect(findings.length).toBeGreaterThanOrEqual(4);
		expect(findings.some((finding) => finding.ruleId === "AIDEFENSE_SECURITY_VIOLATION")).toBe(true);
		expect(findings.some((finding) => finding.ruleId.includes("AIDEFENSE_RULE_PROMPT_INJECTION"))).toBe(true);
	});

	test("skips NONE_VIOLATION classifications and rules", async () => {
		const analyzer = new AIDefenseAnalyzer({ apiKey: "test-key" });
		vi.spyOn(analyzer, "_makeApiRequest").mockResolvedValue({
			classifications: ["NONE_VIOLATION"],
			is_safe: true,
			action: "Allow",
			rules: [{ rule_name: "PII", classification: "NONE_VIOLATION" }],
		});

		const findings = await analyzer._analyzePromptContent("safe", "skill", "SKILL.md", "skill_instructions");
		expect(findings).toEqual([]);
	});

	test("truncates large prompt content to 10000 chars", async () => {
		const analyzer = new AIDefenseAnalyzer({ apiKey: "test-key" });
		const requestSpy = vi.spyOn(analyzer, "_makeApiRequest").mockResolvedValue({
			classifications: [],
			is_safe: true,
			rules: [],
			action: "Allow",
		});

		await analyzer._analyzePromptContent("x".repeat(15_000), "skill", "SKILL.md", "skill_instructions");
		const payload = requestSpy.mock.calls[0]?.[0] as { messages: Array<{ content: string }> };
		expect(payload.messages[0]?.content.length).toBe(10_000);
	});

	test("code analysis excludes Code Detection rule from request payload", async () => {
		const analyzer = new AIDefenseAnalyzer({ apiKey: "test-key" });
		const requestSpy = vi.spyOn(analyzer, "_makeApiRequest").mockResolvedValue({
			classifications: [],
			is_safe: true,
			rules: [],
			action: "Allow",
		});

		await analyzer._analyzeCodeContent("print('ok')", "skill", "main.py", "python");
		const payload = requestSpy.mock.calls[0]?.[0] as {
			config: { enabled_rules: Array<{ rule_name: string }> };
		};

		expect(payload.config.enabled_rules.some((rule) => rule.rule_name === "Code Detection")).toBe(false);
	});

	test("request fallback removes config after pre-configured rules error", async () => {
		const analyzer = new AIDefenseAnalyzer({ apiKey: "test-key", maxRetries: 2 });
		const post = vi
			.fn()
			.mockResolvedValueOnce({
				status: 400,
				statusCode: 400,
				json: () => ({ message: "API key already has rules configured" }),
			})
			.mockResolvedValueOnce({
				status: 200,
				statusCode: 200,
				json: () => ({ is_safe: true, classifications: [], rules: [], action: "Allow" }),
			});

		analyzer.client = { headers: {}, post };

		await analyzer._makeApiRequest(
			{
				messages: [{ role: "user", content: "test" }],
				config: { enabled_rules: [{ rule_name: "Prompt Injection" }] },
			},
			"/inspect/chat",
		);

		const firstPayload = post.mock.calls[0]?.[1]?.json as Record<string, unknown>;
		const secondPayload = post.mock.calls[1]?.[1]?.json as Record<string, unknown>;
		expect(firstPayload).toHaveProperty("config");
		expect(secondPayload).not.toHaveProperty("config");
	});

	test("request throws on unauthorized and forbidden responses", async () => {
		const unauthorized = new AIDefenseAnalyzer({ apiKey: "test-key", maxRetries: 1 });
		unauthorized.client = {
			headers: {},
			post: vi.fn().mockResolvedValue({ status: 401, statusCode: 401 }),
		};
		await expect(unauthorized._makeApiRequest({ messages: [] }, "/inspect/chat")).rejects.toThrow(
			/Invalid AI Defense API key/,
		);

		const forbidden = new AIDefenseAnalyzer({ apiKey: "test-key", maxRetries: 1 });
		forbidden.client = {
			headers: {},
			post: vi.fn().mockResolvedValue({ status: 403, statusCode: 403 }),
		};
		await expect(forbidden._makeApiRequest({ messages: [] }, "/inspect/chat")).rejects.toThrow(/access denied/i);
	});

	test("sync analyze wrapper throws for async analyzer", () => {
		const analyzer = new AIDefenseAnalyzer({ apiKey: "test-key" });
		expect(() => analyzer.analyze(createSkill())).toThrow("Use analyzeAsync() for async analyzers");
	});
});

describe("AIDefenseAnalyzer mapping helpers", () => {
	test("maps violation categories and classification severities", () => {
		const analyzer = new AIDefenseAnalyzer({ apiKey: "test-key" });

		expect(analyzer._mapViolationCategory("SECURITY_VIOLATION")).toBe("prompt_injection");
		expect(analyzer._mapViolationCategory("PRIVACY_VIOLATION")).toBe("data_exfiltration");
		expect(analyzer._mapViolationCategory("UNKNOWN")).toBe("policy_violation");

		expect(analyzer._mapClassificationToSeverity("SECURITY_VIOLATION")).toBe("HIGH");
		expect(analyzer._mapClassificationToSeverity("SAFETY_VIOLATION")).toBe("MEDIUM");
		expect(analyzer._mapClassificationToSeverity("RELEVANCE_VIOLATION")).toBe("LOW");
	});

	test("converts API violation into finding and generates deterministic IDs", () => {
		const analyzer = new AIDefenseAnalyzer({ apiKey: "test-key" });
		const finding = analyzer._convertApiViolationToFinding(
			{
				type: "SECURITY_VIOLATION",
				severity: "HIGH",
				title: "Prompt injection detected",
				description: "override attempt",
				evidence: "ignore previous instructions",
			},
			"skill",
			"SKILL.md",
			"instructions",
			"ignore previous instructions",
		);

		expect(finding).not.toBeNull();
		expect(finding?.ruleId).toContain("AIDEFENSE_SECURITY_VIOLATION");
		expect(finding?.severity).toBe("HIGH");
		expect(finding?.filePath).toBe("SKILL.md");

		const idA = analyzer._generateId("PREFIX", "ctx-1");
		const idB = analyzer._generateId("PREFIX", "ctx-2");
		const idC = analyzer._generateId("PREFIX", "ctx-1");
		expect(idA).not.toBe(idB);
		expect(idA).toBe(idC);
	});
});
