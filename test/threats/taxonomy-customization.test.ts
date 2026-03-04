import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, describe, expect, test } from "vitest";

import {
	AISUBTECH_TAXONOMY,
	AITECH_TAXONOMY,
	getAisubtechFrameworkMappings,
	getAitechFrameworkMappings,
	getFrameworkMappings,
	getTaxonomySource,
	reloadTaxonomy,
	VALID_AITECH_CODES,
} from "../../src/threats/taxonomy.js";
import { configureThreatMappings, ThreatMapping } from "../../src/threats/threat-mapping.js";

function createTempDir(prefix: string): string {
	return mkdtempSync(join(tmpdir(), `${prefix}-`));
}

function writeJson(path: string, payload: Record<string, unknown>): void {
	writeFileSync(path, JSON.stringify(payload), "utf-8");
}

afterEach(() => {
	delete process.env.SKILL_SCANNER_TAXONOMY_PATH;
	delete process.env.SKILL_SCANNER_THREAT_MAPPING_PATH;
	reloadTaxonomy();
	configureThreatMappings();
});

describe("taxonomy customization", () => {
	test("custom taxonomy in OB-* framework format", () => {
		const tempDir = createTempDir("taxonomy-ob");
		const taxonomyPath = join(tempDir, "custom_framework_taxonomy.json");
		writeJson(taxonomyPath, {
			version: "1.0.0",
			"OB-001": {
				ai_tech: [
					{
						code: "AITech-77.1",
						description: "Custom Goal Hijack",
						mappings: ["OWASP: LLM01:2025: Prompt Injection", "MITRE ATLAS: AML.T0051: LLM Prompt Injection"],
						ai_subtech: [
							{
								code: "AISubtech-77.1.1",
								description: "Custom Subtech",
								mappings: ["NIST AML: NISTAML.018: Prompt Injection"],
							},
						],
					},
				],
			},
		});

		try {
			process.env.SKILL_SCANNER_TAXONOMY_PATH = taxonomyPath;
			reloadTaxonomy();

			expect(getTaxonomySource().endsWith("custom_framework_taxonomy.json")).toBe(true);
			expect(AITECH_TAXONOMY["AITech-77.1"]).toBe("Custom Goal Hijack");
			expect(AISUBTECH_TAXONOMY["AISubtech-77.1.1"]).toBe("Custom Subtech");
			expect(getAitechFrameworkMappings("AITech-77.1")).toEqual([
				"OWASP: LLM01:2025: Prompt Injection",
				"MITRE ATLAS: AML.T0051: LLM Prompt Injection",
			]);
			expect(getAisubtechFrameworkMappings("AISubtech-77.1.1")).toEqual(["NIST AML: NISTAML.018: Prompt Injection"]);
		} finally {
			rmSync(tempDir, { recursive: true, force: true });
		}
	});

	test("custom taxonomy in flattened format", () => {
		const tempDir = createTempDir("taxonomy-flat");
		const taxonomyPath = join(tempDir, "custom_flat_taxonomy.json");
		writeJson(taxonomyPath, {
			AITECH_TAXONOMY: {
				"AITech-50.1": "Custom Tech",
			},
			AISUBTECH_TAXONOMY: {
				"AISubtech-50.1.1": "Custom Subtech",
			},
			AITECH_FRAMEWORK_MAPPINGS: {
				"AITech-50.1": ["OWASP: LLM10:2025: Unbounded Consumption"],
			},
			AISUBTECH_FRAMEWORK_MAPPINGS: {
				"AISubtech-50.1.1": ["MITRE ATLAS: AML.T0034: Cost Harvesting"],
			},
		});

		try {
			process.env.SKILL_SCANNER_TAXONOMY_PATH = taxonomyPath;
			reloadTaxonomy();

			expect(AITECH_TAXONOMY).toEqual({ "AITech-50.1": "Custom Tech" });
			expect(AISUBTECH_TAXONOMY).toEqual({ "AISubtech-50.1.1": "Custom Subtech" });
			expect(getFrameworkMappings("AITech-50.1", "AISubtech-50.1.1")).toEqual([
				"OWASP: LLM10:2025: Unbounded Consumption",
				"MITRE ATLAS: AML.T0034: Cost Harvesting",
			]);
		} finally {
			rmSync(tempDir, { recursive: true, force: true });
		}
	});
});

describe("threat mapping customization", () => {
	test("custom threat mapping override", () => {
		const tempDir = createTempDir("threat-map");
		const mappingPath = join(tempDir, "custom_threat_mapping.json");
		writeJson(mappingPath, {
			llm_threats: {
				"PROMPT INJECTION": {
					aitech: "AITech-1.2",
					aitech_name: "Indirect Prompt Injection",
					aisubtech: "AISubtech-1.2.1",
					aisubtech_name: "Instruction Manipulation (Indirect Prompt Injection)",
				},
			},
			aitech_to_category: {
				"AITech-1.2": "transitive_trust_abuse",
			},
		});

		try {
			process.env.SKILL_SCANNER_THREAT_MAPPING_PATH = mappingPath;
			configureThreatMappings();

			expect(ThreatMapping.LLM_THREATS["PROMPT INJECTION"]?.aitech).toBe("AITech-1.2");
			expect(ThreatMapping.getThreatCategoryFromAitech("AITech-1.2")).toBe("transitive_trust_abuse");
		} finally {
			rmSync(tempDir, { recursive: true, force: true });
		}
	});

	test("threat mappings resolve cross-framework taxonomy links", () => {
		const tempDir = createTempDir("taxonomy-mappings");
		const taxonomyPath = join(tempDir, "framework_mapping_taxonomy.json");
		writeJson(taxonomyPath, {
			AITECH_TAXONOMY: {
				"AITech-1.1": "Direct Prompt Injection",
			},
			AISUBTECH_TAXONOMY: {
				"AISubtech-1.1.1": "Instruction Manipulation (Direct Prompt Injection)",
			},
			AITECH_FRAMEWORK_MAPPINGS: {
				"AITech-1.1": [
					"OWASP: LLM01:2025: Prompt Injection",
					"MITRE ATLAS: AML.T0051.000: LLM Prompt Injection (Direct)",
				],
			},
			AISUBTECH_FRAMEWORK_MAPPINGS: {
				"AISubtech-1.1.1": ["NIST AML: NISTAML.018: Prompt Injection"],
			},
		});

		try {
			process.env.SKILL_SCANNER_TAXONOMY_PATH = taxonomyPath;
			reloadTaxonomy();

			const mappings = ThreatMapping.getFrameworkMappingsForThreat("llm", "prompt injection");
			expect(mappings).toEqual([
				"OWASP: LLM01:2025: Prompt Injection",
				"MITRE ATLAS: AML.T0051.000: LLM Prompt Injection (Direct)",
				"NIST AML: NISTAML.018: Prompt Injection",
			]);
		} finally {
			rmSync(tempDir, { recursive: true, force: true });
		}
	});

	test("active taxonomy changes valid AITech code set", () => {
		const tempDir = createTempDir("taxonomy-schema");
		const taxonomyPath = join(tempDir, "schema_taxonomy.json");
		writeJson(taxonomyPath, {
			AITECH_TAXONOMY: {
				"AITech-42.1": "Custom LLM Code",
			},
			AISUBTECH_TAXONOMY: {
				"AISubtech-42.1.1": "Custom LLM Subtech",
			},
		});

		try {
			process.env.SKILL_SCANNER_TAXONOMY_PATH = taxonomyPath;
			reloadTaxonomy();
			expect([...VALID_AITECH_CODES]).toEqual(["AITech-42.1"]);
		} finally {
			rmSync(tempDir, { recursive: true, force: true });
		}
	});
});
