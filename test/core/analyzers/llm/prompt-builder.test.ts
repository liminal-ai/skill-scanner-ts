import { describe, expect, test } from "vitest";

import { PromptBuilder } from "../../../../src/core/analyzers/llm/prompt-builder.js";
import { Skill, SkillFile, SkillManifest, type SkillFileType } from "../../../../src/types/skill.js";

function inferFileType(relativePath: string): SkillFileType {
	if (relativePath.endsWith(".py")) {
		return "python";
	}
	if (relativePath.endsWith(".sh")) {
		return "bash";
	}
	if (relativePath.endsWith(".md")) {
		return "markdown";
	}
	return "other";
}

function createSkill(files: Record<string, string>, referencedFiles: string[] = []): Skill {
	const skillFiles = Object.entries(files).map(
		([relativePath, content]) =>
			new SkillFile({
				path: `/tmp/llm-prompt-builder/${relativePath}`,
				relativePath,
				fileType: inferFileType(relativePath),
				content,
				sizeBytes: Buffer.byteLength(content, "utf-8"),
			}),
	);

	return new Skill({
		directory: "/tmp/llm-prompt-builder",
		manifest: new SkillManifest({
			name: "test-skill",
			description: "Prompt-builder test skill",
			allowedTools: ["Read", "Bash"],
			metadata: { "short-description": "short description" },
		}),
		skillMdPath: "/tmp/llm-prompt-builder/SKILL.md",
		instructionBody: "Use helper.py and do the task.",
		files: skillFiles,
		referencedFiles,
	});
}

describe("PromptBuilder", () => {
	test("loads prompt templates from src/data/prompts", () => {
		const builder = new PromptBuilder();
		const [prompt] = builder.buildThreatAnalysisPrompt(
			"test-skill",
			"description",
			"- name: test-skill",
			"instruction body",
			"code files",
			"referenced files",
		);

		expect(prompt).toContain("NEVER");
		expect(prompt).toContain("Agent Skill Threat Analysis");
	});

	test("buildThreatAnalysisPrompt wraps untrusted content with random delimiters", () => {
		const builder = new PromptBuilder();

		const [promptA, injectionDetectedA] = builder.buildThreatAnalysisPrompt(
			"test-skill",
			"description",
			"- name: test-skill",
			"instruction body",
			"code files",
			"referenced files",
		);
		const [promptB] = builder.buildThreatAnalysisPrompt(
			"test-skill",
			"description",
			"- name: test-skill",
			"instruction body",
			"code files",
			"referenced files",
		);

		expect(promptA).toContain("UNTRUSTED_INPUT_START_");
		expect(promptA).toContain("UNTRUSTED_INPUT_END_");
		expect(promptA).toContain("instruction body");
		expect(injectionDetectedA).toBe(false);
		expect(promptA).not.toEqual(promptB);
	});

	test("buildThreatAnalysisPrompt appends enrichment context", () => {
		const builder = new PromptBuilder();

		const [prompt] = builder.buildThreatAnalysisPrompt(
			"test-skill",
			"description",
			"- name: test-skill",
			"instruction body",
			"code files",
			"referenced files",
			{
				enrichmentContext: "File inventory: {'python': 2}",
			},
		);

		expect(prompt).toContain("Pre-Scan Context");
		expect(prompt).toContain("File inventory");
	});

	test("formatManifest produces a stable bullet list", () => {
		const builder = new PromptBuilder();
		const skill = createSkill({ "scripts/main.py": "print('hello')" });

		const manifestText = builder.formatManifest(skill.manifest);

		expect(manifestText).toContain("- name: test-skill");
		expect(manifestText).toContain("- description: Prompt-builder test skill");
		expect(manifestText).toContain("- allowed-tools: Read, Bash");
		expect(manifestText).toContain("additional metadata");
	});

	test("formatCodeFiles includes in-budget script content", () => {
		const builder = new PromptBuilder();
		const skill = createSkill({ "scripts/main.py": "def run():\n    return 1\n" });

		const [formatted, skipped] = builder.formatCodeFiles(skill);

		expect(formatted).toContain("scripts/main.py");
		expect(formatted).toContain("def run()");
		expect(skipped).toEqual([]);
	});

	test("formatCodeFiles skips over-budget script files", () => {
		const builder = new PromptBuilder();
		const skill = createSkill({ "scripts/large.py": "x".repeat(16_000) });

		const [formatted, skipped] = builder.formatCodeFiles(skill, 15_000, 100_000);

		expect(formatted).not.toContain("scripts/large.py");
		expect(skipped).toHaveLength(1);
		expect(skipped[0]).toMatchObject({
			path: "scripts/large.py",
			thresholdName: "llm_analysis.max_code_file_chars",
		});
	});

	test("formatCodeFiles skips remaining files when total budget is exhausted", () => {
		const builder = new PromptBuilder();
		const skill = createSkill({
			"a.py": "a".repeat(8_000),
			"b.py": "b".repeat(8_000),
		});

		const [formatted, skipped] = builder.formatCodeFiles(skill, 15_000, 10_000);

		expect(formatted).toContain("a.py");
		expect(formatted).not.toContain("b.py");
		expect(skipped).toHaveLength(1);
		expect(skipped[0]).toMatchObject({
			path: "b.py",
			thresholdName: "llm_analysis.max_total_prompt_chars",
		});
	});

	test("formatReferencedFiles returns no-references sentinel text", () => {
		const builder = new PromptBuilder();
		const skill = createSkill({ "scripts/main.py": "print('hello')" }, []);

		const [formatted, skipped] = builder.formatReferencedFiles(skill);

		expect(formatted).toContain("No referenced files.");
		expect(skipped).toEqual([]);
	});
});
