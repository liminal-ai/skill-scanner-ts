import { readFileSync } from "node:fs";
import { existsSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, test } from "vitest";

import {
	getAisubtechName,
	getAitechName,
	isValidAisubtech,
	isValidAitech,
	VALID_AISUBTECH_CODES,
	VALID_AITECH_CODES,
} from "../../src/threats/taxonomy.js";
import { ThreatMapping } from "../../src/threats/threat-mapping.js";

type ThreatEntry = Record<string, unknown>;
type ThreatCollection = Record<string, ThreatEntry>;

const PLACEHOLDER_CODE = "99.9";
const AITECH_PATTERN = /AITech-\d+\.\d+/g;
const AISUBTECH_PATTERN = /AISubtech-\d+\.\d+\.\d+/g;

function asThreatCollection(value: unknown): ThreatCollection {
	return value as ThreatCollection;
}

function getAllCodesFromThreats(): Array<[string, string, string | null, string | null]> {
	const results: Array<[string, string, string | null, string | null]> = [];
	const threatDicts: Array<[string, ThreatCollection]> = [
		["LLM_THREATS", asThreatCollection(ThreatMapping.LLM_THREATS)],
		["YARA_THREATS", asThreatCollection(ThreatMapping.YARA_THREATS)],
		["BEHAVIORAL_THREATS", asThreatCollection(ThreatMapping.BEHAVIORAL_THREATS)],
	];

	for (const [dictName, threats] of threatDicts) {
		for (const [threatName, info] of Object.entries(threats)) {
			results.push([
				dictName,
				threatName,
				typeof info.aitech === "string" ? info.aitech : null,
				typeof info.aisubtech === "string" ? info.aisubtech : null,
			]);
		}
	}

	return results;
}

function extractCodesFromFile(filepath: string): Array<[string, number, string]> {
	if (!existsSync(filepath)) {
		return [];
	}

	const content = readFileSync(filepath, "utf-8");
	const results: Array<[string, number, string]> = [];
	const lines = content.split(/\r?\n/);

	for (let index = 0; index < lines.length; index += 1) {
		const line = lines[index] ?? "";
		const lineNumber = index + 1;
		const preview = line.trim().slice(0, 80);

		for (const match of line.matchAll(AITECH_PATTERN)) {
			const code = match[0];
			if (code) {
				results.push([code, lineNumber, preview]);
			}
		}

		for (const match of line.matchAll(AISUBTECH_PATTERN)) {
			const code = match[0];
			if (code) {
				results.push([code, lineNumber, preview]);
			}
		}
	}

	return results;
}

describe("Taxonomy validation", () => {
	test("all AITech codes in threat mappings exist in taxonomy", () => {
		const invalidCodes: string[] = [];

		for (const [dictName, threatName, aitech] of getAllCodesFromThreats()) {
			if (aitech && !aitech.includes(PLACEHOLDER_CODE) && !VALID_AITECH_CODES.has(aitech)) {
				invalidCodes.push(`${dictName}['${threatName}']: '${aitech}' not in taxonomy`);
			}
		}

		expect(invalidCodes).toEqual([]);
	});

	test("all AISubtech codes in threat mappings exist in taxonomy", () => {
		const invalidCodes: string[] = [];

		for (const [dictName, threatName, , aisubtech] of getAllCodesFromThreats()) {
			if (aisubtech && !aisubtech.includes(PLACEHOLDER_CODE) && !VALID_AISUBTECH_CODES.has(aisubtech)) {
				invalidCodes.push(`${dictName}['${threatName}']: '${aisubtech}' not in taxonomy`);
			}
		}

		expect(invalidCodes).toEqual([]);
	});

	test("taxonomy names match codes", () => {
		const mismatches: string[] = [];

		for (const [dictName, threatName, aitech, aisubtech] of getAllCodesFromThreats()) {
			const threatMappingClass = ThreatMapping as unknown as Record<string, unknown>;
			const threatDict = asThreatCollection(threatMappingClass[dictName]);
			const info = threatDict[threatName] ?? {};

			const aitechName = info.aitech_name;
			const aisubtechName = info.aisubtech_name;

			if (aitech && !aitech.includes(PLACEHOLDER_CODE)) {
				const expectedAitechName = getAitechName(aitech);
				if (expectedAitechName && aitechName !== expectedAitechName) {
					mismatches.push(
						`${dictName}['${threatName}']: aitech_name '${String(aitechName)}' != '${expectedAitechName}'`,
					);
				}
			}

			if (aisubtech && !aisubtech.includes(PLACEHOLDER_CODE)) {
				const expectedAisubtechName = getAisubtechName(aisubtech);
				if (expectedAisubtechName && aisubtechName !== expectedAisubtechName) {
					mismatches.push(
						`${dictName}['${threatName}']: aisubtech_name '${String(aisubtechName)}' != '${expectedAisubtechName}'`,
					);
				}
			}
		}

		expect(mismatches).toEqual([]);
	});

	test("AITech codes match format", () => {
		const pattern = /^AITech-\d+\.\d+$/;
		const invalidFormat: string[] = [];

		for (const [dictName, threatName, aitech] of getAllCodesFromThreats()) {
			if (aitech && !pattern.test(aitech)) {
				invalidFormat.push(`${dictName}['${threatName}']: '${aitech}' invalid format`);
			}
		}

		expect(invalidFormat).toEqual([]);
	});

	test("AISubtech codes match format", () => {
		const pattern = /^AISubtech-\d+\.\d+\.\d+$/;
		const invalidFormat: string[] = [];

		for (const [dictName, threatName, , aisubtech] of getAllCodesFromThreats()) {
			if (aisubtech && !pattern.test(aisubtech)) {
				invalidFormat.push(`${dictName}['${threatName}']: '${aisubtech}' invalid format`);
			}
		}

		expect(invalidFormat).toEqual([]);
	});

	test("AISubtech parent matches AITech", () => {
		const mismatches: string[] = [];

		for (const [dictName, threatName, aitech, aisubtech] of getAllCodesFromThreats()) {
			if (!aitech || !aisubtech || aitech.includes(PLACEHOLDER_CODE) || aisubtech.includes(PLACEHOLDER_CODE)) {
				continue;
			}

			const aisubtechParent = aisubtech.replace("AISubtech-", "").split(".").slice(0, 2).join(".");
			const aitechSuffix = aitech.replace("AITech-", "");

			if (aisubtechParent !== aitechSuffix) {
				mismatches.push(`${dictName}['${threatName}']: AITech=${aitech} but AISubtech=${aisubtech}`);
			}
		}

		expect(mismatches).toEqual([]);
	});
});

describe("Taxonomy completeness", () => {
	test("taxonomy has AITech codes", () => {
		expect(VALID_AITECH_CODES.size).toBeGreaterThan(0);
		expect(VALID_AITECH_CODES.size).toBeGreaterThanOrEqual(40);
	});

	test("taxonomy has AISubtech codes", () => {
		expect(VALID_AISUBTECH_CODES.size).toBeGreaterThan(0);
		expect(VALID_AISUBTECH_CODES.size).toBeGreaterThanOrEqual(100);
	});

	test("known codes are present", () => {
		expect(VALID_AITECH_CODES.has("AITech-1.1")).toBe(true);
		expect(VALID_AITECH_CODES.has("AITech-8.2")).toBe(true);
		expect(VALID_AITECH_CODES.has("AITech-9.1")).toBe(true);
		expect(VALID_AITECH_CODES.has("AITech-12.1")).toBe(true);
		expect(VALID_AITECH_CODES.has("AITech-13.1")).toBe(true);
		expect(VALID_AISUBTECH_CODES.has("AISubtech-1.1.1")).toBe(true);
		expect(VALID_AISUBTECH_CODES.has("AISubtech-8.2.3")).toBe(true);
	});
});

describe("Taxonomy helpers", () => {
	test("isValidAitech", () => {
		expect(isValidAitech("AITech-1.1")).toBe(true);
		expect(isValidAitech("AITech-99.99")).toBe(false);
		expect(isValidAitech("invalid")).toBe(false);
	});

	test("isValidAisubtech", () => {
		expect(isValidAisubtech("AISubtech-1.1.1")).toBe(true);
		expect(isValidAisubtech("AISubtech-99.99.99")).toBe(false);
		expect(isValidAisubtech("invalid")).toBe(false);
	});

	test("getAitechName", () => {
		expect(getAitechName("AITech-1.1")).toBe("Direct Prompt Injection");
		expect(getAitechName("AITech-8.2")).toBe("Data Exfiltration / Exposure");
		expect(getAitechName("AITech-99.99")).toBeNull();
	});

	test("getAisubtechName", () => {
		expect(getAisubtechName("AISubtech-1.1.1")).toBe("Instruction Manipulation (Direct Prompt Injection)");
		expect(getAisubtechName("AISubtech-99.99.99")).toBeNull();
	});
});

describe("LLM analyzer taxonomy references", () => {
	const filesToScan = [
		"src/core/analyzers/llm.ts",
		"src/data/prompts/llm_response_schema.json",
		"src/data/prompts/skill_meta_analysis_prompt.md",
		"src/data/prompts/skill_threat_analysis_prompt.md",
	];

	test("AITech codes in LLM-related files are valid", () => {
		const root = resolve(process.cwd());
		const invalidCodes: string[] = [];
		let filesScanned = 0;

		for (const relativePath of filesToScan) {
			const fullPath = resolve(root, relativePath);
			if (!existsSync(fullPath)) {
				continue;
			}

			filesScanned += 1;
			const codes = extractCodesFromFile(fullPath);

			for (const [code, lineNumber] of codes) {
				if (code.startsWith("AITech-") && !VALID_AITECH_CODES.has(code)) {
					invalidCodes.push(`${relativePath}:${lineNumber}: '${code}' not in taxonomy`);
				}
				if (code.startsWith("AISubtech-") && !VALID_AISUBTECH_CODES.has(code)) {
					invalidCodes.push(`${relativePath}:${lineNumber}: '${code}' not in taxonomy`);
				}
			}
		}

		if (filesScanned === 0) {
			return;
		}

		expect(invalidCodes).toEqual([]);
	});

	test("llm_response_schema aitech enum only includes valid codes", () => {
		const schemaPath = resolve(process.cwd(), "src/data/prompts/llm_response_schema.json");
		if (!existsSync(schemaPath)) {
			return;
		}

		const schema = JSON.parse(readFileSync(schemaPath, "utf-8")) as Record<string, unknown>;
		const invalidCodes: string[] = [];
		const schemaProperties = schema.properties as Record<string, unknown> | undefined;
		const findings = schemaProperties?.findings as Record<string, unknown> | undefined;
		const items = findings?.items as Record<string, unknown> | undefined;
		const itemProperties = items?.properties as Record<string, unknown> | undefined;
		const aitech = itemProperties?.aitech as Record<string, unknown> | undefined;
		const aitechEnum = aitech?.enum;

		if (Array.isArray(aitechEnum)) {
			for (const code of aitechEnum) {
				if (typeof code === "string" && !VALID_AITECH_CODES.has(code)) {
					invalidCodes.push(`'${code}' in schema enum not in taxonomy`);
				}
			}
		}

		expect(invalidCodes).toEqual([]);
	});
});
