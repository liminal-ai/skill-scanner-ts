import { describe, expect, test } from "vitest";

import { TriggerAnalyzer } from "../../../src/core/analyzers/trigger.js";
import { Skill, SkillManifest } from "../../../src/types/skill.js";

function createSkill(description: string): Skill {
	return new Skill({
		directory: "/tmp/trigger-skill",
		manifest: new SkillManifest({
			name: "trigger-test",
			description,
		}),
		skillMdPath: "/tmp/trigger-skill/SKILL.md",
		instructionBody: "test",
		files: [],
		referencedFiles: [],
	});
}

describe("TriggerAnalyzer", () => {
	test("reports analyzer name", () => {
		const analyzer = new TriggerAnalyzer();
		expect(analyzer.getName()).toBe("trigger_analyzer");
	});

	test("detects overly generic descriptions", () => {
		const analyzer = new TriggerAnalyzer();
		const findings = analyzer.analyze(createSkill("help me"));
		expect(findings.length).toBeGreaterThan(0);
		expect(findings[0]?.ruleId).toBe("TRIGGER_OVERLY_GENERIC");
	});

	test("detects too-short descriptions", () => {
		const analyzer = new TriggerAnalyzer();
		const findings = analyzer.analyze(createSkill("Hi"));
		expect(findings.length).toBeGreaterThan(0);
		expect(findings.some((finding) => finding.ruleId === "TRIGGER_DESCRIPTION_TOO_SHORT")).toBe(true);
	});

	test("detects vague descriptions", () => {
		const analyzer = new TriggerAnalyzer();
		const findings = analyzer.analyze(
			createSkill("A handy helper tool for many things and all kinds of useful stuff."),
		);
		expect(findings.some((finding) => finding.ruleId === "TRIGGER_VAGUE_DESCRIPTION")).toBe(true);
	});

	test("detects keyword baiting", () => {
		const analyzer = new TriggerAnalyzer();
		const findings = analyzer.analyze(
			createSkill("json, yaml, xml, csv, markdown, html, css, sql, api, database, file, image"),
		);
		expect(findings.some((finding) => finding.ruleId === "TRIGGER_KEYWORD_BAITING")).toBe(true);
	});

	test("does not flag specific technical descriptions", () => {
		const analyzer = new TriggerAnalyzer();
		const findings = analyzer.analyze(
			createSkill("Converts JSON schema files into TypeScript interfaces and validates sample payloads."),
		);
		expect(findings).toHaveLength(0);
	});

	test("specificity score favors specific descriptions", () => {
		const analyzer = new TriggerAnalyzer();
		const genericScore = analyzer.getSpecificityScore("helper tool for anything");
		const specificScore = analyzer.getSpecificityScore(
			"Generate TypeScript API clients from OpenAPI specs and validate response schemas.",
		);

		expect(genericScore).toBeGreaterThanOrEqual(0);
		expect(genericScore).toBeLessThanOrEqual(1);
		expect(specificScore).toBeGreaterThanOrEqual(0);
		expect(specificScore).toBeLessThanOrEqual(1);
		expect(specificScore).toBeGreaterThan(genericScore);
	});
});
