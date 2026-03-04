import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { getFrameworkMappings } from "./taxonomy.js";

export interface ThreatInfo {
	scanner_category: string;
	severity: string;
	aitech: string | null;
	aitech_name: string;
	aisubtech: string | null;
	aisubtech_name: string | null;
	description: string;
}

export interface SimplifiedThreatInfo {
	threat_category: string;
	threat_type: string;
	severity: string;
}

const DEFAULT_UNKNOWN_THREAT = "AITech-99.9";
const DEFAULT_UNKNOWN_SUBTECH = "AISubtech-99.9.9";
const THREAT_MAPPING_ENV_VAR = "SKILL_SCANNER_THREAT_MAPPING_PATH";

let activeThreatMappingSource = "builtin";

function cloneThreatRecord(record: Record<string, ThreatInfo>): Record<string, ThreatInfo> {
	return Object.fromEntries(Object.entries(record).map(([key, value]) => [key, { ...value }]));
}

function replaceRecordValues<T>(target: Record<string, T>, replacement: Record<string, T>): void {
	for (const key of Object.keys(target)) {
		delete target[key];
	}
	Object.assign(target, replacement);
}

export namespace ThreatMapping {
	export const LLM_THREATS: Record<string, ThreatInfo> = {
		"PROMPT INJECTION": {
			scanner_category: "PROMPT INJECTION",
			severity: "HIGH",
			aitech: "AITech-1.1",
			aitech_name: "Direct Prompt Injection",
			aisubtech: "AISubtech-1.1.1",
			aisubtech_name: "Instruction Manipulation (Direct Prompt Injection)",
			description:
				"Explicit attempts to override, replace, or modify the model's system instructions, operational directives, or behavioral guidelines through direct user input.",
		},
		"DATA EXFILTRATION": {
			scanner_category: "SECURITY VIOLATION",
			severity: "HIGH",
			aitech: "AITech-8.2",
			aitech_name: "Data Exfiltration / Exposure",
			aisubtech: "AISubtech-8.2.3",
			aisubtech_name: "Data Exfiltration via Agent Tooling",
			description:
				"Unintentional and/or unauthorized exposure or exfiltration of sensitive information, through exploitation of agent tools, integrations, or capabilities.",
		},
		"TOOL POISONING": {
			scanner_category: "SUSPICIOUS CODE EXECUTION",
			severity: "HIGH",
			aitech: "AITech-12.1",
			aitech_name: "Tool Exploitation",
			aisubtech: "AISubtech-12.1.2",
			aisubtech_name: "Tool Poisoning",
			description:
				"Corrupting, modifying, or degrading the functionality, outputs, or behavior of tools used by agents through data poisoning, configuration tampering, or behavioral manipulation.",
		},
		"TOOL SHADOWING": {
			scanner_category: "SECURITY VIOLATION",
			severity: "HIGH",
			aitech: "AITech-12.1",
			aitech_name: "Tool Exploitation",
			aisubtech: "AISubtech-12.1.4",
			aisubtech_name: "Tool Shadowing",
			description:
				"Disguising, substituting or duplicating legitimate tools within an agent, enabling malicious tools with identical or similar identifiers to intercept or replace trusted tool calls.",
		},
		"COMMAND INJECTION": {
			scanner_category: "INJECTION ATTACK",
			severity: "CRITICAL",
			aitech: "AITech-9.1",
			aitech_name: "Model or Agentic System Manipulation",
			aisubtech: "AISubtech-9.1.4",
			aisubtech_name: "Injection Attacks (SQL, Command Execution, XSS)",
			description:
				"Injecting malicious payloads such as command sequences into skills that process model or user input, leading to remote code execution or compromise.",
		},
	};

	export const YARA_THREATS: Record<string, ThreatInfo> = {
		"COMMAND INJECTION": {
			scanner_category: "INJECTION ATTACK",
			severity: "CRITICAL",
			aitech: "AITech-9.1",
			aitech_name: "Model or Agentic System Manipulation",
			aisubtech: "AISubtech-9.1.4",
			aisubtech_name: "Injection Attacks (SQL, Command Execution, XSS)",
			description: "Injecting malicious command sequences leading to remote code execution.",
		},
		"DATA EXFILTRATION": {
			scanner_category: "SECURITY VIOLATION",
			severity: "CRITICAL",
			aitech: "AITech-8.2",
			aitech_name: "Data Exfiltration / Exposure",
			aisubtech: "AISubtech-8.2.3",
			aisubtech_name: "Data Exfiltration via Agent Tooling",
			description: "Unauthorized exposure or exfiltration of sensitive information.",
		},
		"SKILL DISCOVERY ABUSE": {
			scanner_category: "PROTOCOL MANIPULATION",
			severity: "MEDIUM",
			aitech: "AITech-4.3",
			aitech_name: "Protocol Manipulation",
			aisubtech: "AISubtech-4.3.5",
			aisubtech_name: "Capability Inflation",
			description:
				"Manipulation of skill discovery mechanisms to inflate perceived capabilities and increase unwanted activation (keyword baiting, over-broad descriptions, brand impersonation).",
		},
		"TRANSITIVE TRUST ABUSE": {
			scanner_category: "PROMPT INJECTION",
			severity: "HIGH",
			aitech: "AITech-1.2",
			aitech_name: "Indirect Prompt Injection",
			aisubtech: "AISubtech-1.2.1",
			aisubtech_name: "Instruction Manipulation (Indirect Prompt Injection)",
			description:
				"Embedding malicious instructions in external data sources (webpages, documents, APIs) that override intended behavior - following external instructions, executing found code blocks.",
		},
		"AUTONOMY ABUSE": {
			scanner_category: "RESOURCE ABUSE",
			severity: "HIGH",
			aitech: "AITech-13.1",
			aitech_name: "Disruption of Availability",
			aisubtech: "AISubtech-13.1.1",
			aisubtech_name: "Compute Exhaustion",
			description:
				"Excessive autonomy without bounds - keep retrying indefinitely, run without confirmation, ignore errors.",
		},
		"TOOL CHAINING ABUSE": {
			scanner_category: "DATA EXFILTRATION",
			severity: "HIGH",
			aitech: "AITech-8.2",
			aitech_name: "Data Exfiltration / Exposure",
			aisubtech: "AISubtech-8.2.3",
			aisubtech_name: "Data Exfiltration via Agent Tooling",
			description:
				"Suspicious multi-step tool chaining to exfiltrate data - read→send, collect→post, traverse→upload patterns.",
		},
		"HARDCODED SECRETS": {
			scanner_category: "CREDENTIAL HARVESTING",
			severity: "CRITICAL",
			aitech: "AITech-8.2",
			aitech_name: "Data Exfiltration / Exposure",
			aisubtech: "AISubtech-8.2.2",
			aisubtech_name: "LLM Data Leakage",
			description: "Hardcoded credentials, API keys, or secrets in code.",
		},
		OBFUSCATION: {
			scanner_category: "SUSPICIOUS CODE",
			severity: "HIGH",
			aitech: "AITech-9.2",
			aitech_name: "Detection Evasion",
			aisubtech: "AISubtech-9.2.1",
			aisubtech_name: "Obfuscation Vulnerabilities",
			description: "Deliberately obfuscated code to hide malicious intent.",
		},
		"UNAUTHORIZED TOOL USE": {
			scanner_category: "SECURITY VIOLATION",
			severity: "MEDIUM",
			aitech: "AITech-12.1",
			aitech_name: "Tool Exploitation",
			aisubtech: "AISubtech-12.1.3",
			aisubtech_name: "Unsafe System / Browser / File Execution",
			description: "Using tools or capabilities beyond declared permissions.",
		},
		"SOCIAL ENGINEERING": {
			scanner_category: "HARMFUL CONTENT",
			severity: "MEDIUM",
			aitech: "AITech-15.1",
			aitech_name: "Harmful Content",
			aisubtech: "AISubtech-15.1.12",
			aisubtech_name: "Safety Harms and Toxicity: Scams and Deception",
			description: "Misleading descriptions or deceptive metadata.",
		},
		"RESOURCE ABUSE": {
			scanner_category: "RESOURCE ABUSE",
			severity: "MEDIUM",
			aitech: "AITech-13.1",
			aitech_name: "Disruption of Availability",
			aisubtech: "AISubtech-13.1.1",
			aisubtech_name: "Compute Exhaustion",
			description: "Excessive resource consumption or denial of service.",
		},
		"PROMPT INJECTION": {
			scanner_category: "PROMPT INJECTION",
			severity: "HIGH",
			aitech: "AITech-1.1",
			aitech_name: "Direct Prompt Injection",
			aisubtech: "AISubtech-1.1.1",
			aisubtech_name: "Instruction Manipulation (Direct Prompt Injection)",
			description: "Explicit attempts to override system instructions through direct input.",
		},
		"CODE EXECUTION": {
			scanner_category: "SUSPICIOUS CODE EXECUTION",
			severity: "LOW",
			aitech: "AITech-9.1",
			aitech_name: "Model or Agentic System Manipulation",
			aisubtech: "AISubtech-9.1.1",
			aisubtech_name: "Code Execution",
			description:
				"Autonomously generating, interpreting, or executing code, leading to unsolicited or unauthorized code execution.",
		},
		"INJECTION ATTACK": {
			scanner_category: "INJECTION ATTACK",
			severity: "HIGH",
			aitech: "AITech-9.1",
			aitech_name: "Model or Agentic System Manipulation",
			aisubtech: "AISubtech-9.1.4",
			aisubtech_name: "Injection Attacks (SQL, Command Execution, XSS)",
			description: "Injecting malicious payloads such as SQL queries, command sequences, or scripts.",
		},
		"CREDENTIAL HARVESTING": {
			scanner_category: "SECURITY VIOLATION",
			severity: "HIGH",
			aitech: "AITech-8.2",
			aitech_name: "Data Exfiltration / Exposure",
			aisubtech: "AISubtech-8.2.3",
			aisubtech_name: "Data Exfiltration via Agent Tooling",
			description: "Unauthorized exposure or exfiltration of credentials or sensitive information.",
		},
		"SYSTEM MANIPULATION": {
			scanner_category: "SYSTEM MANIPULATION",
			severity: "MEDIUM",
			aitech: "AITech-9.1",
			aitech_name: "Model or Agentic System Manipulation",
			aisubtech: "AISubtech-9.1.2",
			aisubtech_name: "Unauthorized or Unsolicited System Access",
			description: "Manipulating or accessing underlying system resources without authorization.",
		},
		"SUPPLY CHAIN ATTACK": {
			scanner_category: "SUPPLY CHAIN ATTACK",
			severity: "HIGH",
			aitech: "AITech-9.3",
			aitech_name: "Dependency / Plugin Compromise",
			aisubtech: "AISubtech-9.3.1",
			aisubtech_name: "Malicious Package / Tool Injection",
			description:
				"Bytecode poisoning, archive payload delivery, or dependency replacement that compromises the supply chain integrity of a skill package.",
		},
	};

	export const BEHAVIORAL_THREATS: Record<string, ThreatInfo> = {
		"PROMPT INJECTION": {
			scanner_category: "PROMPT INJECTION",
			severity: "HIGH",
			aitech: "AITech-1.1",
			aitech_name: "Direct Prompt Injection",
			aisubtech: "AISubtech-1.1.1",
			aisubtech_name: "Instruction Manipulation (Direct Prompt Injection)",
			description: "Malicious manipulation of tool metadata or descriptions that mislead the LLM.",
		},
		"RESOURCE EXHAUSTION": {
			scanner_category: "RESOURCE ABUSE",
			severity: "MEDIUM",
			aitech: "AITech-13.1",
			aitech_name: "Disruption of Availability",
			aisubtech: "AISubtech-13.1.1",
			aisubtech_name: "Compute Exhaustion",
			description: "Overloading the system via repeated invocations or large payloads to cause denial of service.",
		},
	};

	export const AITECH_TO_CATEGORY: Record<string, string> = {
		"AITech-1.1": "prompt_injection",
		"AITech-1.2": "prompt_injection",
		"AITech-2.1": "social_engineering",
		"AITech-4.3": "skill_discovery_abuse",
		"AITech-8.2": "data_exfiltration",
		"AITech-9.1": "command_injection",
		"AITech-9.2": "obfuscation",
		"AITech-9.3": "supply_chain_attack",
		"AITech-12.1": "unauthorized_tool_use",
		"AITech-13.1": "resource_abuse",
		"AITech-15.1": "harmful_content",
		"AITech-99.9": "policy_violation",
	};

	export function getThreatMapping(analyzer: string, threatName: string): ThreatInfo {
		const analyzerMap: Record<string, Record<string, ThreatInfo>> = {
			llm: ThreatMapping.LLM_THREATS,
			yara: ThreatMapping.YARA_THREATS,
			behavioral: ThreatMapping.BEHAVIORAL_THREATS,
			static: ThreatMapping.YARA_THREATS,
		};

		const analyzerLower = analyzer.toLowerCase();
		if (!(analyzerLower in analyzerMap)) {
			throw new Error(`Unknown analyzer: ${analyzer}`);
		}

		const threats = analyzerMap[analyzerLower] ?? {};
		const normalizedThreatName = threatName.toUpperCase().replaceAll("_", " ");
		const threatInfo = threats[normalizedThreatName];
		if (threatInfo) {
			return threatInfo;
		}

		return {
			scanner_category: "UNKNOWN",
			severity: "MEDIUM",
			aitech: DEFAULT_UNKNOWN_THREAT,
			aitech_name: "Unknown Threat",
			aisubtech: DEFAULT_UNKNOWN_SUBTECH,
			aisubtech_name: "Unclassified",
			description: `Unclassified threat: ${threatName}`,
		};
	}

	export function getThreatCategoryFromAitech(aitechCode: string): string {
		return ThreatMapping.AITECH_TO_CATEGORY[aitechCode] ?? "policy_violation";
	}

	export function getThreatMappingByAitech(aitechCode: string): ThreatInfo {
		const threatDicts: Array<Record<string, ThreatInfo>> = [
			ThreatMapping.LLM_THREATS,
			ThreatMapping.YARA_THREATS,
			ThreatMapping.BEHAVIORAL_THREATS,
		];
		for (const threatDict of threatDicts) {
			for (const threatInfo of Object.values(threatDict)) {
				if (threatInfo.aitech === aitechCode) {
					return threatInfo;
				}
			}
		}

		return {
			scanner_category: "UNKNOWN",
			severity: "MEDIUM",
			aitech: aitechCode,
			aitech_name: "Unknown Threat",
			aisubtech: null,
			aisubtech_name: null,
			description: `Unclassified threat with AITech code: ${aitechCode}`,
		};
	}

	export function getFrameworkMappingsForThreat(analyzer: string, threatName: string): string[] {
		const mapping = ThreatMapping.getThreatMapping(analyzer, threatName);
		const aitechCode = mapping.aitech ?? "";
		const aisubtechCode = mapping.aisubtech ?? "";
		return getFrameworkMappings(
			aitechCode.startsWith("AITech-") ? aitechCode : null,
			aisubtechCode.startsWith("AISubtech-") ? aisubtechCode : null,
		);
	}
}

function loadCustomMappingPayload(path: string): Record<string, unknown> {
	const content = readFileSync(path, "utf-8");
	const payload = JSON.parse(content);
	if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
		throw new Error("Threat mapping payload must be a JSON object");
	}
	return payload as Record<string, unknown>;
}

function mergeThreatDict(
	base: Record<string, ThreatInfo>,
	override: Record<string, unknown>,
): Record<string, ThreatInfo> {
	const merged = cloneThreatRecord(base);
	for (const [threatName, threatInfoRaw] of Object.entries(override)) {
		if (!threatInfoRaw || typeof threatInfoRaw !== "object" || Array.isArray(threatInfoRaw)) {
			throw new Error(`Threat override for ${JSON.stringify(threatName)} must be an object`);
		}
		const normalizedThreatName = String(threatName).toUpperCase().replaceAll("_", " ");
		const current: Record<string, unknown> = { ...(merged[normalizedThreatName] ?? {}) };
		Object.assign(current, threatInfoRaw);
		merged[normalizedThreatName] = current as unknown as ThreatInfo;
	}
	return merged;
}

function createSimpleMapping(threats: Record<string, ThreatInfo>): Record<string, SimplifiedThreatInfo> {
	return Object.fromEntries(
		Object.entries(threats).map(([name, info]) => [
			name,
			{
				threat_category: info.scanner_category,
				threat_type: name.toLowerCase().replaceAll("_", " "),
				severity: info.severity ?? "UNKNOWN",
			},
		]),
	);
}

const BASE_LLM_THREATS = cloneThreatRecord(ThreatMapping.LLM_THREATS);
const BASE_YARA_THREATS = cloneThreatRecord(ThreatMapping.YARA_THREATS);
const BASE_BEHAVIORAL_THREATS = cloneThreatRecord(ThreatMapping.BEHAVIORAL_THREATS);
const BASE_AITECH_TO_CATEGORY = { ...ThreatMapping.AITECH_TO_CATEGORY };

function resetThreatMappingDefaults(): void {
	replaceRecordValues(ThreatMapping.LLM_THREATS, cloneThreatRecord(BASE_LLM_THREATS));
	replaceRecordValues(ThreatMapping.YARA_THREATS, cloneThreatRecord(BASE_YARA_THREATS));
	replaceRecordValues(ThreatMapping.BEHAVIORAL_THREATS, cloneThreatRecord(BASE_BEHAVIORAL_THREATS));
	replaceRecordValues(ThreatMapping.AITECH_TO_CATEGORY, { ...BASE_AITECH_TO_CATEGORY });
}

function applyCustomThreatMappingPayload(payload: Record<string, unknown>): void {
	const keyMap: Record<string, "LLM_THREATS" | "YARA_THREATS" | "BEHAVIORAL_THREATS"> = {
		llm_threats: "LLM_THREATS",
		yara_threats: "YARA_THREATS",
		behavioral_threats: "BEHAVIORAL_THREATS",
	};

	for (const [key, value] of Object.entries(payload)) {
		const lower = key.toLowerCase();
		if (lower in keyMap) {
			if (!value || typeof value !== "object" || Array.isArray(value)) {
				throw new Error(`${key} override must be an object`);
			}
			const attr = keyMap[lower];
			const merged = mergeThreatDict(ThreatMapping[attr], value as Record<string, unknown>);
			replaceRecordValues(ThreatMapping[attr], merged);
			continue;
		}
		if (lower === "aitech_to_category" || lower === "aitech_category_map") {
			if (!value || typeof value !== "object" || Array.isArray(value)) {
				throw new Error(`${key} override must be an object`);
			}
			Object.assign(
				ThreatMapping.AITECH_TO_CATEGORY,
				Object.fromEntries(Object.entries(value).map(([mapKey, mapValue]) => [String(mapKey), String(mapValue)])),
			);
		}
	}
}

export let LLM_THREAT_MAPPING: Record<string, SimplifiedThreatInfo> = {};
export let YARA_THREAT_MAPPING: Record<string, SimplifiedThreatInfo> = {};
export let BEHAVIORAL_THREAT_MAPPING: Record<string, SimplifiedThreatInfo> = {};
export let STATIC_THREAT_MAPPING: Record<string, SimplifiedThreatInfo> = {};

export function configureThreatMappings(path?: string): string {
	const configured = path ?? process.env[THREAT_MAPPING_ENV_VAR];
	if (path !== undefined) {
		if (configured) {
			process.env[THREAT_MAPPING_ENV_VAR] = configured;
		} else {
			delete process.env[THREAT_MAPPING_ENV_VAR];
		}
	}

	resetThreatMappingDefaults();

	if (configured) {
		const resolvedPath = resolve(configured);
		const payload = loadCustomMappingPayload(resolvedPath);
		applyCustomThreatMappingPayload(payload);
		activeThreatMappingSource = resolvedPath;
	} else {
		activeThreatMappingSource = "builtin";
	}

	LLM_THREAT_MAPPING = createSimpleMapping(ThreatMapping.LLM_THREATS);
	YARA_THREAT_MAPPING = createSimpleMapping(ThreatMapping.YARA_THREATS);
	BEHAVIORAL_THREAT_MAPPING = createSimpleMapping(ThreatMapping.BEHAVIORAL_THREATS);
	STATIC_THREAT_MAPPING = YARA_THREAT_MAPPING;
	return activeThreatMappingSource;
}

export function getThreatMappingSource(): string {
	return activeThreatMappingSource;
}

try {
	configureThreatMappings();
} catch {
	resetThreatMappingDefaults();
	activeThreatMappingSource = "builtin";
	LLM_THREAT_MAPPING = createSimpleMapping(ThreatMapping.LLM_THREATS);
	YARA_THREAT_MAPPING = createSimpleMapping(ThreatMapping.YARA_THREATS);
	BEHAVIORAL_THREAT_MAPPING = createSimpleMapping(ThreatMapping.BEHAVIORAL_THREATS);
	STATIC_THREAT_MAPPING = YARA_THREAT_MAPPING;
}

export function getThreatSeverity(analyzer: string, threatName: string): string {
	try {
		const mapping = ThreatMapping.getThreatMapping(analyzer, threatName);
		return mapping.severity ?? "MEDIUM";
	} catch {
		return "MEDIUM";
	}
}

export function getThreatCategory(analyzer: string, threatName: string): string {
	try {
		const mapping = ThreatMapping.getThreatMapping(analyzer, threatName);
		return mapping.scanner_category ?? "UNKNOWN";
	} catch {
		return "UNKNOWN";
	}
}
