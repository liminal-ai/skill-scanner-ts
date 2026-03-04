import { resolve } from "node:path";

import { describe, expect, test } from "vitest";

import {
	compareScanResults,
	normalizeFindingTuple,
	normalizePathForParity,
	sortNormalizedTuples,
} from "../../src/parity/compare-scan-results.js";
import type { NormalizedTuple } from "../../src/parity/compare-scan-results.js";

describe("normalizePathForParity", () => {
	test("returns null for empty path values", () => {
		expect(normalizePathForParity(null)).toBeNull();
		expect(normalizePathForParity(undefined)).toBeNull();
		expect(normalizePathForParity("")).toBeNull();
	});

	test("normalizes absolute path to relative forward-slash path when base directory is provided", () => {
		const baseDirectory = resolve("/tmp", "skill-root");
		const absoluteFilePath = resolve(baseDirectory, "scripts", "main.py");

		expect(normalizePathForParity(absoluteFilePath, baseDirectory)).toBe("scripts/main.py");
	});

	test("normalizes leading dot slash and windows separators", () => {
		expect(normalizePathForParity("./scripts\\run.py")).toBe("scripts/run.py");
	});
});

describe("normalizeFindingTuple", () => {
	test("supports snake_case finding shape", () => {
		const tuple = normalizeFindingTuple({
			rule_id: "RULE_A",
			severity: "HIGH",
			category: "command_injection",
			file_path: "./scripts/main.py",
			line_number: 12,
		});

		expect(tuple).toEqual({
			ruleId: "RULE_A",
			severity: "HIGH",
			category: "command_injection",
			filePath: "scripts/main.py",
			lineNumber: 12,
		});
	});

	test("supports camelCase finding shape and base directory normalization", () => {
		const baseDirectory = resolve("/tmp", "skill-root");
		const tuple = normalizeFindingTuple(
			{
				ruleId: "RULE_B",
				severity: "MEDIUM",
				category: "obfuscation",
				filePath: resolve(baseDirectory, "nested", "script.py"),
				lineNumber: null,
			},
			{ baseDirectory },
		);

		expect(tuple).toEqual({
			ruleId: "RULE_B",
			severity: "MEDIUM",
			category: "obfuscation",
			filePath: "nested/script.py",
			lineNumber: null,
		});
	});
});

describe("sortNormalizedTuples", () => {
	test("sorts using parity contract ordering", () => {
		const tuples: NormalizedTuple[] = [
			{
				ruleId: "B_RULE",
				severity: "LOW",
				category: "obfuscation",
				filePath: "b.py",
				lineNumber: 5,
			},
			{
				ruleId: "A_RULE",
				severity: "HIGH",
				category: "command_injection",
				filePath: "a.py",
				lineNumber: 30,
			},
			{
				ruleId: "A_RULE",
				severity: "CRITICAL",
				category: "command_injection",
				filePath: "a.py",
				lineNumber: 5,
			},
		];

		const sorted = sortNormalizedTuples(tuples);
		expect(sorted.map((tuple) => tuple.lineNumber)).toEqual([5, 30, 5]);
		expect(sorted[0]?.ruleId).toBe("A_RULE");
		expect(sorted[1]?.ruleId).toBe("A_RULE");
		expect(sorted[2]?.ruleId).toBe("B_RULE");
	});
});

describe("compareScanResults", () => {
	test("reports equivalent tuple sets as matching", () => {
		const python: NormalizedTuple[] = [
			{
				ruleId: "R1",
				severity: "HIGH",
				category: "command_injection",
				filePath: "main.py",
				lineNumber: 10,
			},
			{
				ruleId: "R2",
				severity: "LOW",
				category: "social_engineering",
				filePath: null,
				lineNumber: null,
			},
		];
		const typescript: NormalizedTuple[] = [python[1] as NormalizedTuple, python[0] as NormalizedTuple];

		const result = compareScanResults(python, typescript);
		expect(result.isEquivalent).toBe(true);
		expect(result.missingFromTypescript).toEqual([]);
		expect(result.extraInTypescript).toEqual([]);
		expect(result.matches).toHaveLength(2);
	});

	test("reports missing and extra tuples", () => {
		const python: NormalizedTuple[] = [
			{
				ruleId: "R1",
				severity: "HIGH",
				category: "command_injection",
				filePath: "main.py",
				lineNumber: 10,
			},
		];
		const typescript: NormalizedTuple[] = [
			{
				ruleId: "R2",
				severity: "MEDIUM",
				category: "obfuscation",
				filePath: "other.py",
				lineNumber: 4,
			},
		];

		const result = compareScanResults(python, typescript);
		expect(result.isEquivalent).toBe(false);
		expect(result.matches).toEqual([]);
		expect(result.missingFromTypescript).toEqual([python[0]]);
		expect(result.extraInTypescript).toEqual([typescript[0]]);
	});
});
