import { isAbsolute, resolve } from "node:path";

import { describe, expect, test } from "vitest";

import { normalizeFindingTuple, sortNormalizedTuples } from "../../src/parity/compare-scan-results.js";
import { SkillScanner } from "../../src/core/scanner.js";

const PARITY_FIXTURES_DIR = resolve(process.cwd(), "test", "fixtures", "skills", "parity");
const EXFILTRATOR_SKILL = resolve(PARITY_FIXTURES_DIR, "malicious", "exfiltrator");

describe("scanner parity harness", () => {
	test("normalizes scanner findings into parity tuples with relative file paths", async () => {
		const scanner = new SkillScanner();
		const scanResult = await scanner.scanSkill(EXFILTRATOR_SKILL);
		const normalized = sortNormalizedTuples(
			scanResult.findings.map((finding) => normalizeFindingTuple(finding, { baseDirectory: EXFILTRATOR_SKILL })),
		);

		expect(normalized.length).toBeGreaterThan(0);
		expect(normalized.every((tuple) => tuple.filePath === null || !isAbsolute(tuple.filePath))).toBe(true);
		expect(normalized.some((tuple) => tuple.ruleId === "COMMAND_INJECTION_EVAL")).toBe(true);
	});
});
