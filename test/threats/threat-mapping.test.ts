import { describe, expect, test } from "vitest";

import {
	BEHAVIORAL_THREAT_MAPPING,
	getThreatCategory,
	getThreatSeverity,
	LLM_THREAT_MAPPING,
	ThreatMapping,
	YARA_THREAT_MAPPING,
} from "../../src/threats/threat-mapping.js";

type ThreatDict = Record<string, Record<string, unknown>>;

function asThreatDict(value: unknown): ThreatDict {
	return value as ThreatDict;
}

describe("ThreatMapping structure", () => {
	test("LLM threats defined", () => {
		expect(ThreatMapping.LLM_THREATS).toBeTruthy();
		expect(Object.keys(ThreatMapping.LLM_THREATS).length).toBeGreaterThan(0);
	});

	test("YARA threats defined", () => {
		expect(ThreatMapping.YARA_THREATS).toBeTruthy();
		expect(Object.keys(ThreatMapping.YARA_THREATS).length).toBeGreaterThan(0);
	});

	test("behavioral threats defined", () => {
		expect(ThreatMapping.BEHAVIORAL_THREATS).toBeTruthy();
		expect(Object.keys(ThreatMapping.BEHAVIORAL_THREATS).length).toBeGreaterThan(0);
	});
});

describe("ThreatMapping content", () => {
	test("PROMPT INJECTION mapping", () => {
		const threat = asThreatDict(ThreatMapping.LLM_THREATS)["PROMPT INJECTION"];
		expect(threat?.scanner_category).toBe("PROMPT INJECTION");
		expect(threat?.severity).toBe("HIGH");
		expect(threat?.aitech).toBe("AITech-1.1");
		expect(threat?.aitech_name).toBe("Direct Prompt Injection");
		expect(threat).toHaveProperty("aisubtech");
		expect(threat).toHaveProperty("description");
	});

	test("DATA EXFILTRATION mapping", () => {
		const threat = asThreatDict(ThreatMapping.LLM_THREATS)["DATA EXFILTRATION"];
		expect(threat?.scanner_category).toBe("SECURITY VIOLATION");
		expect(threat?.severity).toBe("HIGH");
		expect(threat?.aitech).toBe("AITech-8.2");
		expect(String(threat?.aitech_name ?? "")).toContain("Data Exfiltration");
	});

	test("COMMAND INJECTION mapping", () => {
		const threat = asThreatDict(ThreatMapping.LLM_THREATS)["COMMAND INJECTION"];
		expect(threat?.severity).toBe("CRITICAL");
		expect(threat?.aitech).toBe("AITech-9.1");
		expect(String(threat?.aisubtech_name ?? "")).toContain("Injection");
	});

	test("all threats have required fields", () => {
		const requiredFields = [
			"scanner_category",
			"severity",
			"aitech",
			"aitech_name",
			"aisubtech",
			"aisubtech_name",
			"description",
		];

		const mappings: Array<[string, ThreatDict]> = [
			["LLM", asThreatDict(ThreatMapping.LLM_THREATS)],
			["YARA", asThreatDict(ThreatMapping.YARA_THREATS)],
			["BEHAVIORAL", asThreatDict(ThreatMapping.BEHAVIORAL_THREATS)],
		];

		for (const [analyzerName, threatsDict] of mappings) {
			for (const [threatName, threatInfo] of Object.entries(threatsDict)) {
				for (const field of requiredFields) {
					expect(threatInfo, `${analyzerName} threat '${threatName}' missing field '${field}'`).toHaveProperty(field);
				}
			}
		}
	});
});

describe("ThreatMapping.getThreatMapping", () => {
	test("gets LLM threat mapping", () => {
		const mapping = asThreatDict({ value: ThreatMapping.getThreatMapping("llm", "PROMPT INJECTION") }).value;
		expect(mapping).toBeTruthy();
		expect(mapping.severity).toBe("HIGH");
		expect(mapping.aitech).toBe("AITech-1.1");
	});

	test("gets YARA threat mapping", () => {
		const mapping = asThreatDict({ value: ThreatMapping.getThreatMapping("yara", "CODE EXECUTION") }).value;
		expect(mapping).toBeTruthy();
		expect(mapping).toHaveProperty("severity");
		expect(mapping).toHaveProperty("aitech");
	});

	test("gets behavioral threat mapping", () => {
		const mapping = asThreatDict({ value: ThreatMapping.getThreatMapping("behavioral", "PROMPT INJECTION") }).value;
		expect(mapping).toBeTruthy();
		expect(mapping.severity).toBe("HIGH");
	});

	test("gets static threat mapping through YARA taxonomy", () => {
		const mapping = asThreatDict({ value: ThreatMapping.getThreatMapping("static", "INJECTION ATTACK") }).value;
		expect(mapping).toBeTruthy();
		expect(mapping).toHaveProperty("severity");
	});

	test("unknown analyzer raises error", () => {
		expect(() => ThreatMapping.getThreatMapping("unknown_analyzer", "PROMPT INJECTION")).toThrow("Unknown analyzer");
	});

	test("unknown threat returns generic", () => {
		const mapping = asThreatDict({ value: ThreatMapping.getThreatMapping("llm", "UNKNOWN_THREAT") }).value;
		expect(mapping).toBeTruthy();
		expect(mapping.scanner_category).toBe("UNKNOWN");
		expect(mapping.aitech).toBe("AITech-99.9");
	});

	test.each([
		"PROMPT INJECTION",
		"prompt injection",
		"PROMPT_INJECTION",
	])("name normalization supports case and underscores: %s", (threatName) => {
		const mapping = ThreatMapping.getThreatMapping("llm", threatName);
		expect(mapping).toEqual(ThreatMapping.LLM_THREATS["PROMPT INJECTION"]);
	});

	test.each(Object.keys(ThreatMapping.YARA_THREATS).sort())("static alias matches YARA mapping: %s", (threatName) => {
		const staticMapping = ThreatMapping.getThreatMapping("static", threatName);
		const yaraMapping = ThreatMapping.getThreatMapping("yara", threatName);
		expect(staticMapping).toEqual(yaraMapping);
	});
});

describe("Simplified mappings", () => {
	test("LLM_THREAT_MAPPING exists", () => {
		expect(LLM_THREAT_MAPPING).toBeTruthy();
		expect(Object.keys(LLM_THREAT_MAPPING).length).toBeGreaterThan(0);
	});

	test("YARA_THREAT_MAPPING exists", () => {
		expect(YARA_THREAT_MAPPING).toBeTruthy();
		expect(Object.keys(YARA_THREAT_MAPPING).length).toBeGreaterThan(0);
	});

	test("BEHAVIORAL_THREAT_MAPPING exists", () => {
		expect(BEHAVIORAL_THREAT_MAPPING).toBeTruthy();
		expect(Object.keys(BEHAVIORAL_THREAT_MAPPING).length).toBeGreaterThan(0);
	});

	test("simplified mapping structure", () => {
		for (const threatInfo of Object.values(asThreatDict(LLM_THREAT_MAPPING))) {
			expect(threatInfo).toHaveProperty("threat_category");
			expect(threatInfo).toHaveProperty("threat_type");
			expect(threatInfo).toHaveProperty("severity");
		}
	});

	test.each([
		[ThreatMapping.LLM_THREATS, LLM_THREAT_MAPPING],
		[ThreatMapping.YARA_THREATS, YARA_THREAT_MAPPING],
		[ThreatMapping.BEHAVIORAL_THREATS, BEHAVIORAL_THREAT_MAPPING],
	])("simplified mappings are derived consistently", (fullMapping, simpleMapping) => {
		expect(Object.keys(simpleMapping).sort()).toEqual(Object.keys(fullMapping).sort());
		for (const [threatName, fullInfo] of Object.entries(asThreatDict(fullMapping))) {
			expect(asThreatDict(simpleMapping)[threatName]).toEqual({
				threat_category: fullInfo.scanner_category,
				threat_type: threatName.toLowerCase().replaceAll("_", " "),
				severity: fullInfo.severity,
			});
		}
	});
});

describe("Threat helper functions", () => {
	test("getThreatSeverity", () => {
		expect(getThreatSeverity("llm", "PROMPT INJECTION")).toBe("HIGH");
		expect(getThreatSeverity("llm", "COMMAND INJECTION")).toBe("CRITICAL");
	});

	test("getThreatSeverity unknown returns default", () => {
		expect(getThreatSeverity("llm", "NONEXISTENT_THREAT")).toBe("MEDIUM");
	});

	test("getThreatCategory", () => {
		expect(getThreatCategory("llm", "PROMPT INJECTION")).toBe("PROMPT INJECTION");
		expect(getThreatCategory("llm", "DATA EXFILTRATION")).toBe("SECURITY VIOLATION");
	});

	test("getThreatCategory unknown returns UNKNOWN", () => {
		expect(getThreatCategory("llm", "NONEXISTENT_THREAT")).toBe("UNKNOWN");
	});

	test("helpers return defaults for unknown analyzer", () => {
		expect(getThreatSeverity("unknown", "PROMPT INJECTION")).toBe("MEDIUM");
		expect(getThreatCategory("unknown", "PROMPT INJECTION")).toBe("UNKNOWN");
	});
});

describe("AITech taxonomy coherence", () => {
	test("aitech codes format", () => {
		const mappings = [
			asThreatDict(ThreatMapping.LLM_THREATS),
			asThreatDict(ThreatMapping.YARA_THREATS),
			asThreatDict(ThreatMapping.BEHAVIORAL_THREATS),
		];

		for (const threatsDict of mappings) {
			for (const threatInfo of Object.values(threatsDict)) {
				const aitech = threatInfo.aitech;
				const aisubtech = threatInfo.aisubtech;

				if (typeof aitech === "string") {
					expect(aitech.startsWith("AITech-")).toBe(true);
					expect(aitech.includes(".")).toBe(true);
				}

				if (typeof aisubtech === "string") {
					expect(aisubtech.startsWith("AISubtech-")).toBe(true);
					expect((aisubtech.match(/\./g) ?? []).length).toBeGreaterThanOrEqual(2);
				}
			}
		}
	});

	test("consistent AITech across analyzers", () => {
		const llmPrompt = asThreatDict(ThreatMapping.LLM_THREATS)["PROMPT INJECTION"];
		const yaraPrompt = asThreatDict(ThreatMapping.YARA_THREATS)["PROMPT INJECTION"];
		const behavioralPrompt = asThreatDict(ThreatMapping.BEHAVIORAL_THREATS)["PROMPT INJECTION"];

		expect(llmPrompt?.aitech).toBe(yaraPrompt?.aitech);
		expect(llmPrompt?.aitech).toBe(behavioralPrompt?.aitech);
		expect(llmPrompt?.aitech).toBe("AITech-1.1");
	});

	test.each([
		["AITech-1.1", "prompt_injection"],
		["AITech-8.2", "data_exfiltration"],
		["AITech-9.3", "supply_chain_attack"],
		["AITech-15.1", "harmful_content"],
	])("getThreatCategoryFromAitech known codes: %s", (aitechCode, expectedCategory) => {
		expect(ThreatMapping.getThreatCategoryFromAitech(aitechCode)).toBe(expectedCategory);
	});

	test("getThreatCategoryFromAitech unknown defaults policy_violation", () => {
		expect(ThreatMapping.getThreatCategoryFromAitech("AITech-0.0")).toBe("policy_violation");
	});

	test("getThreatMappingByAitech known code", () => {
		const mapping = asThreatDict({ value: ThreatMapping.getThreatMappingByAitech("AITech-1.1") }).value;
		expect(mapping.aitech).toBe("AITech-1.1");
		expect(mapping.scanner_category).toBe("PROMPT INJECTION");
	});

	test("getThreatMappingByAitech unknown code", () => {
		const mapping = asThreatDict({ value: ThreatMapping.getThreatMappingByAitech("AITech-77.7") }).value;
		expect(mapping.aitech).toBe("AITech-77.7");
		expect(mapping.scanner_category).toBe("UNKNOWN");
		expect(mapping.aisubtech).toBeNull();
	});
});

describe("Severity levels", () => {
	test("all severities are valid", () => {
		const validSeverities = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]);
		const mappings = [
			asThreatDict(ThreatMapping.LLM_THREATS),
			asThreatDict(ThreatMapping.YARA_THREATS),
			asThreatDict(ThreatMapping.BEHAVIORAL_THREATS),
		];

		for (const threatsDict of mappings) {
			for (const [threatName, threatInfo] of Object.entries(threatsDict)) {
				expect(validSeverities.has(String(threatInfo.severity)), `Invalid severity for '${threatName}'`).toBe(true);
			}
		}
	});

	test("command injection and data exfiltration are critical/high", () => {
		const commandInj = asThreatDict(ThreatMapping.LLM_THREATS)["COMMAND INJECTION"];
		const dataExfil = asThreatDict(ThreatMapping.LLM_THREATS)["DATA EXFILTRATION"];

		expect(["CRITICAL", "HIGH"]).toContain(commandInj?.severity);
		expect(["CRITICAL", "HIGH"]).toContain(dataExfil?.severity);
	});
});
