import { describe, expect, test } from "vitest";

import { generateFindingId } from "../../src/checks/helpers.js";

describe("generateFindingId", () => {
	test("is deterministic for identical inputs", () => {
		const ruleId = "TEST_RULE";
		const context = "file.py:1:snippet";
		const id1 = generateFindingId(ruleId, context);
		const id2 = generateFindingId(ruleId, context);

		expect(id1).toBe(id2);
		expect(id1).toMatch(/^TEST_RULE_[a-f0-9]{10}$/u);
	});

	test("changes when context changes", () => {
		const id1 = generateFindingId("TEST_RULE", "file.py:1");
		const id2 = generateFindingId("TEST_RULE", "file.py:2");

		expect(id1).not.toBe(id2);
	});
});
