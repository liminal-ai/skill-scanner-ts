import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, test } from "vitest";

import { compareScanResults, normalizeFindingTuple } from "../../src/parity/compare-scan-results.js";
import type { NormalizedTuple } from "../../src/parity/compare-scan-results.js";

interface BaselinePayload {
	findings: Record<string, unknown>[];
}

describe("parity baseline harness", () => {
	test("loads python-style baseline JSON and compares normalized tuples", () => {
		const baselinePath = resolve(process.cwd(), "test", "fixtures", "parity", "python-baselines", "sample-scan.json");
		const baseline = JSON.parse(readFileSync(baselinePath, "utf-8")) as BaselinePayload;

		const pythonTuples = baseline.findings.map((finding) => normalizeFindingTuple(finding));
		const typescriptTuples: NormalizedTuple[] = [
			{
				ruleId: "RULE_B",
				severity: "LOW",
				category: "social_engineering",
				filePath: null,
				lineNumber: null,
			},
			{
				ruleId: "RULE_A",
				severity: "HIGH",
				category: "command_injection",
				filePath: "scripts/main.py",
				lineNumber: 12,
			},
		];

		const result = compareScanResults(pythonTuples, typescriptTuples);
		expect(result.isEquivalent).toBe(true);
		expect(result.matches).toHaveLength(2);
	});
});
