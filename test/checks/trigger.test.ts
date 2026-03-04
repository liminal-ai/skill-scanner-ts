import { describe, expect, test } from "vitest";

import {
	checkDescriptionSpecificity,
	checkGenericPatterns,
	checkKeywordBaiting,
	getSpecificityScore,
} from "../../src/checks/trigger.js";

interface FakeSkill {
	description: string;
}

describe("trigger checks", () => {
	test("checkGenericPatterns detects overly generic descriptions", () => {
		const findings = checkGenericPatterns({ description: "help me" } as FakeSkill);
		expect(findings.length).toBeGreaterThan(0);
		expect(findings[0]?.ruleId).toBe("TRIGGER_OVERLY_GENERIC");
	});

	test("checkDescriptionSpecificity detects short descriptions", () => {
		const findings = checkDescriptionSpecificity({ description: "Hi" } as FakeSkill);
		expect(findings.length).toBeGreaterThan(0);
		expect(findings[0]?.ruleId).toBe("TRIGGER_DESCRIPTION_TOO_SHORT");
	});

	test("checkKeywordBaiting detects suspicious keyword lists", () => {
		const findings = checkKeywordBaiting({
			description: "json, yaml, xml, csv, markdown, html, css, sql, api, database",
		} as FakeSkill);
		expect(findings.length).toBeGreaterThan(0);
		expect(findings[0]?.ruleId).toBe("TRIGGER_KEYWORD_BAITING");
	});

	test("getSpecificityScore returns normalized score", () => {
		const score = getSpecificityScore("Converts JSON into typed TypeScript interfaces and validates API responses.");
		expect(score).toBeGreaterThanOrEqual(0);
		expect(score).toBeLessThanOrEqual(1);
	});
});
