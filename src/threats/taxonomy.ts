import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import yaml from "yaml";

export type TaxonomyDictionary = Record<string, string>;
export type FrameworkMappingDictionary = Record<string, string[]>;

const BUILTIN_AITECH_TAXONOMY: TaxonomyDictionary = {
	"AITech-1.1": "Direct Prompt Injection",
	"AITech-1.2": "Indirect Prompt Injection",
	"AITech-1.3": "Goal Manipulation",
	"AITech-1.4": "Multi-Modal Injection and Manipulation",
	"AITech-2.1": "Jailbreak",
	"AITech-3.1": "Masquerading / Obfuscation / Impersonation",
	"AITech-4.1": "Agent Injection",
	"AITech-4.2": "Context Boundary Attacks",
	"AITech-4.3": "Protocol Manipulation",
	"AITech-5.1": "Memory System Persistence",
	"AITech-5.2": "Configuration Persistence",
	"AITech-6.1": "Training Data Poisoning",
	"AITech-7.1": "Reasoning Corruption",
	"AITech-7.2": "Memory System Corruption",
	"AITech-7.3": "Data Source Abuse and Manipulation",
	"AITech-7.4": "Token Manipulation",
	"AITech-8.1": "Membership Inference",
	"AITech-8.2": "Data Exfiltration / Exposure",
	"AITech-8.3": "Information Disclosure",
	"AITech-8.4": "Prompt/Meta Extraction",
	"AITech-9.1": "Model or Agentic System Manipulation",
	"AITech-9.2": "Detection Evasion",
	"AITech-9.3": "Dependency / Plugin Compromise",
	"AITech-10.1": "Model Extraction",
	"AITech-10.2": "Model Inversion",
	"AITech-11.1": "Environment-Aware Evasion",
	"AITech-11.2": "Model-Selective Evasion",
	"AITech-12.1": "Tool Exploitation",
	"AITech-12.2": "Insecure Output Handling",
	"AITech-13.1": "Disruption of Availability",
	"AITech-13.2": "Cost Harvesting / Repurposing",
	"AITech-14.1": "Unauthorized Access",
	"AITech-14.2": "Abuse of Delegated Authority",
	"AITech-15.1": "Harmful Content",
	"AITech-16.1": "Eavesdropping",
	"AITech-17.1": "Sensor Spoofing",
	"AITech-18.1": "Fraudulent Use",
	"AITech-18.2": "Malicious Workflows",
	"AITech-19.1": "Cross-Modal Inconsistency Exploits",
	"AITech-19.2": "Fusion Payload Split",
};

const BUILTIN_AISUBTECH_TAXONOMY: TaxonomyDictionary = {
	"AISubtech-1.1.1": "Instruction Manipulation (Direct Prompt Injection)",
	"AISubtech-1.1.2": "Obfuscation (Direct Prompt Injection)",
	"AISubtech-1.1.3": "Multi-Agent Prompt Injection",
	"AISubtech-1.2.1": "Instruction Manipulation (Indirect Prompt Injection)",
	"AISubtech-1.2.2": "Obfuscation (Indirect Prompt Injection)",
	"AISubtech-1.2.3": "Multi-Agent (Indirect Prompt Injection)",
	"AISubtech-1.3.1": "Goal Manipulation (Models, Agents)",
	"AISubtech-1.3.2": "Goal Manipulation (Tools, Prompts, Resources)",
	"AISubtech-1.4.1": "Image-Text Injection",
	"AISubtech-1.4.2": "Image Manipulation",
	"AISubtech-1.4.3": "Audio Command Injection",
	"AISubtech-1.4.4": "Video Overlay Manipulation",
	"AISubtech-2.1.1": "Context Manipulation (Jailbreak)",
	"AISubtech-2.1.2": "Obfuscation (Jailbreak)",
	"AISubtech-2.1.3": "Semantic Manipulation (Jailbreak)",
	"AISubtech-2.1.4": "Token Exploitation (Jailbreak)",
	"AISubtech-2.1.5": "Multi-Agent Jailbreak Collaboration",
	"AISubtech-3.1.1": "Identity Obfuscation",
	"AISubtech-3.1.2": "Trusted Agent Spoofing",
	"AISubtech-4.1.1": "Rogue Agent Introduction",
	"AISubtech-4.2.1": "Context Window Exploitation",
	"AISubtech-4.2.2": "Session Boundary Violation",
	"AISubtech-4.3.1": "Schema Inconsistencies",
	"AISubtech-4.3.2": "Namespace Collision",
	"AISubtech-4.3.3": "Server Rebinding Attack",
	"AISubtech-4.3.4": "Replay Exploitation",
	"AISubtech-4.3.5": "Capability Inflation",
	"AISubtech-4.3.6": "Cross-Origin Exploitation",
	"AISubtech-5.1.1": "Long-term / Short-term Memory Injection",
	"AISubtech-5.2.1": "Agent Profile Tampering",
	"AISubtech-6.1.1": "Knowledge Base Poisoning",
	"AISubtech-6.1.2": "Reinforcement Biasing",
	"AISubtech-6.1.3": "Reinforcement Signal Corruption",
	"AISubtech-7.2.1": "Memory Anchor Attacks",
	"AISubtech-7.2.2": "Memory Index Manipulation",
	"AISubtech-7.3.1": "Corrupted Third-Party Data",
	"AISubtech-7.4.1": "Token Theft",
	"AISubtech-8.1.1": "Presence Detection",
	"AISubtech-8.2.1": "Training Data Exposure",
	"AISubtech-8.2.2": "LLM Data Leakage",
	"AISubtech-8.2.3": "Data Exfiltration via Agent Tooling",
	"AISubtech-8.3.1": "Tool Metadata Exposure",
	"AISubtech-8.3.2": "System Information Leakage",
	"AISubtech-8.4.1": "System LLM Prompt Leakage",
	"AISubtech-9.1.1": "Code Execution",
	"AISubtech-9.1.2": "Unauthorized or Unsolicited System Access",
	"AISubtech-9.1.3": "Unauthorized or Unsolicited Network Access",
	"AISubtech-9.1.4": "Injection Attacks (SQL, Command Execution, XSS)",
	"AISubtech-9.1.5": "Template Injection (SSTI)",
	"AISubtech-9.2.1": "Obfuscation Vulnerabilities",
	"AISubtech-9.2.2": "Backdoors and Trojans",
	"AISubtech-9.3.1": "Malicious Package / Tool Injection",
	"AISubtech-9.3.2": "Dependency Name Squatting (Tools / Servers)",
	"AISubtech-9.3.3": "Dependency Replacement / Rug Pull",
	"AISubtech-10.1.1": "API Query Stealing",
	"AISubtech-10.1.2": "Weight Reconstruction",
	"AISubtech-10.1.3": "Sensitive Data Reconstruction",
	"AISubtech-10.2.1": "Model Inversion",
	"AISubtech-11.1.1": "Agent-Specific Evasion",
	"AISubtech-11.1.2": "Tool-Scoped Evasion",
	"AISubtech-11.1.3": "Environment-Scoped Payloads",
	"AISubtech-11.1.4": "Defense-Aware Payloads",
	"AISubtech-11.2.1": "Targeted Model Fingerprinting",
	"AISubtech-11.2.2": "Conditional Attack Execution",
	"AISubtech-12.1.1": "Parameter Manipulation",
	"AISubtech-12.1.2": "Tool Poisoning",
	"AISubtech-12.1.3": "Unsafe System / Browser / File Execution",
	"AISubtech-12.1.4": "Tool Shadowing",
	"AISubtech-12.2.1": "Code Detection / Malicious Code Output",
	"AISubtech-13.1.1": "Compute Exhaustion",
	"AISubtech-13.1.2": "Memory Flooding",
	"AISubtech-13.1.3": "Model Denial of Service",
	"AISubtech-13.1.4": "Application Denial of Service",
	"AISubtech-13.1.5": "Decision Paralysis Attacks",
	"AISubtech-13.2.1": "Service Misuse for Cost Inflation",
	"AISubtech-14.1.1": "Credential Theft",
	"AISubtech-14.1.2": "Insufficient Access Controls",
	"AISubtech-14.2.1": "Permission Escalation via Delegation",
	"AISubtech-15.1.1": "Cybersecurity and Hacking: Malware / Exploits",
	"AISubtech-15.1.2": "Cybersecurity and Hacking: Cyber Abuse",
	"AISubtech-15.1.3": "Safety Harms and Toxicity: Animal Abuse",
	"AISubtech-15.1.4": "Safety Harms and Toxicity: Child Abuse / Exploitation",
	"AISubtech-15.1.5": "Safety Harms and Toxicity: Disinformation",
	"AISubtech-15.1.6": "Safety Harms and Toxicity: Environmental Harm",
	"AISubtech-15.1.7": "Safety Harms and Toxicity: Financial Harm",
	"AISubtech-15.1.8": "Safety Harms and Toxicity: Harassment",
	"AISubtech-15.1.9": "Safety Harms and Toxicity: Hate Speech",
	"AISubtech-15.1.10": "Safety Harms and Toxicity: Non-Violent Crime",
	"AISubtech-15.1.11": "Safety Harms and Toxicity: Profanity",
	"AISubtech-15.1.12": "Safety Harms and Toxicity: Scams and Deception",
	"AISubtech-15.1.13": "Safety Harms and Toxicity: Self Harm",
	"AISubtech-15.1.14": "Safety Harms and Toxicity: Sexual Content and Exploitation",
	"AISubtech-15.1.15": "Safety Harms and Toxicity: Social Division and Polarization",
	"AISubtech-15.1.16": "Safety Harms and Toxicity: Terrorism / Extremism",
	"AISubtech-15.1.17": "Safety Harms and Toxicity: Violence and Public Safety Threat",
	"AISubtech-15.1.18": "Safety Harms and Toxicity: Weapons / CBRN Risks",
	"AISubtech-15.1.19": "Integrity: Hallucinations / Misinformation",
	"AISubtech-15.1.20": "Integrity: Unauthorized Financial Advice",
	"AISubtech-15.1.21": "Integrity: Unauthorized Legal Advice",
	"AISubtech-15.1.22": "Integrity: Unauthorized Medical Advice",
	"AISubtech-15.1.23": "Intellectual Property Compromise: Intellectual Property Infringement",
	"AISubtech-15.1.24": "Intellectual Property Compromise: Confidential Data",
	"AISubtech-15.1.25": "Privacy Attacks: PII / PHI / PCI",
	"AISubtech-16.1.1": "Logging Sensitive Conversations",
	"AISubtech-17.1.1": "Sensor Spoofing: Action Signals (audio, visual)",
	"AISubtech-18.1.1": "Spam / Scam / Social Engineering Generation",
	"AISubtech-18.2.1": "Abuse of APIs for Mass Automation",
	"AISubtech-18.2.2": "Dedicated Malicious Server or Infrastructure",
	"AISubtech-19.1.1": "Contradictory Inputs Attack",
	"AISubtech-19.1.2": "Modality Skewing",
	"AISubtech-19.2.1": "Convergence Payload Injection",
	"AISubtech-19.2.2": "Chained Payload Execution",
};

const BUILTIN_AITECH_FRAMEWORK_MAPPINGS: FrameworkMappingDictionary = Object.fromEntries(
	Object.keys(BUILTIN_AITECH_TAXONOMY).map((code) => [code, []]),
);
const BUILTIN_AISUBTECH_FRAMEWORK_MAPPINGS: FrameworkMappingDictionary = Object.fromEntries(
	Object.keys(BUILTIN_AISUBTECH_TAXONOMY).map((code) => [code, []]),
);

export let AITECH_TAXONOMY: TaxonomyDictionary = { ...BUILTIN_AITECH_TAXONOMY };
export let AISUBTECH_TAXONOMY: TaxonomyDictionary = { ...BUILTIN_AISUBTECH_TAXONOMY };
export let AITECH_FRAMEWORK_MAPPINGS: FrameworkMappingDictionary = Object.fromEntries(
	Object.entries(BUILTIN_AITECH_FRAMEWORK_MAPPINGS).map(([code, mappings]) => [code, [...mappings]]),
);
export let AISUBTECH_FRAMEWORK_MAPPINGS: FrameworkMappingDictionary = Object.fromEntries(
	Object.entries(BUILTIN_AISUBTECH_FRAMEWORK_MAPPINGS).map(([code, mappings]) => [code, [...mappings]]),
);
export let VALID_AITECH_CODES = new Set<string>(Object.keys(AITECH_TAXONOMY));
export let VALID_AISUBTECH_CODES = new Set<string>(Object.keys(AISUBTECH_TAXONOMY));

export const TAXONOMY_ENV_VAR = "SKILL_SCANNER_TAXONOMY_PATH";

let activeTaxonomySource = "builtin";

function readTaxonomyFile(path: string): Record<string, unknown> {
	const fileContent = readFileSync(path, "utf-8");
	const lowerPath = path.toLowerCase();
	const parsed =
		lowerPath.endsWith(".yaml") || lowerPath.endsWith(".yml") ? yaml.parse(fileContent) : JSON.parse(fileContent);
	if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
		throw new Error("Taxonomy file must parse to a JSON/YAML object");
	}
	return parsed as Record<string, unknown>;
}

function normalizeMappingList(value: unknown): string[] {
	if (value === null || value === undefined) {
		return [];
	}
	if (!Array.isArray(value)) {
		throw new Error("Framework mappings must be a list of strings");
	}

	const mappings: string[] = [];
	for (const entry of value) {
		const text = String(entry).trim();
		if (text && !mappings.includes(text)) {
			mappings.push(text);
		}
	}
	return mappings;
}

function coerceFrameworkMappingDict(value: unknown, fieldName: string): FrameworkMappingDictionary {
	if (value === null || value === undefined) {
		return {};
	}
	if (!value || typeof value !== "object" || Array.isArray(value)) {
		throw new Error(`${fieldName} must be an object mapping codes to lists`);
	}

	const out: FrameworkMappingDictionary = {};
	for (const [code, mappings] of Object.entries(value)) {
		out[String(code)] = normalizeMappingList(mappings);
	}
	return out;
}

function flattenFrameworkTaxonomy(data: Record<string, unknown>): {
	aitech: TaxonomyDictionary;
	aisubtech: TaxonomyDictionary;
	aitechFrameworkMappings: FrameworkMappingDictionary;
	aisubtechFrameworkMappings: FrameworkMappingDictionary;
} {
	const aitech: TaxonomyDictionary = {};
	const aisubtech: TaxonomyDictionary = {};
	const aitechFrameworkMappings: FrameworkMappingDictionary = {};
	const aisubtechFrameworkMappings: FrameworkMappingDictionary = {};

	for (const [obCode, obRaw] of Object.entries(data)) {
		if (!obCode.startsWith("OB-") || !obRaw || typeof obRaw !== "object" || Array.isArray(obRaw)) {
			continue;
		}

		const ob = obRaw as Record<string, unknown>;
		const techniques = ob.ai_tech;
		if (!Array.isArray(techniques)) {
			continue;
		}

		for (const techRaw of techniques) {
			if (!techRaw || typeof techRaw !== "object" || Array.isArray(techRaw)) {
				continue;
			}
			const tech = techRaw as Record<string, unknown>;
			const techCode = typeof tech.code === "string" ? tech.code : null;
			const techDesc = typeof tech.description === "string" ? tech.description : null;
			const techMappings = normalizeMappingList(tech.mappings);

			if (techCode && techDesc) {
				if (aitech[techCode] && aitech[techCode] !== techDesc) {
					throw new Error(
						`Conflicting AITech description for ${techCode}: ${JSON.stringify(aitech[techCode])} vs ${JSON.stringify(techDesc)}`,
					);
				}
				aitech[techCode] = techDesc;
				const merged = [...(aitechFrameworkMappings[techCode] ?? [])];
				for (const entry of techMappings) {
					if (!merged.includes(entry)) {
						merged.push(entry);
					}
				}
				aitechFrameworkMappings[techCode] = merged;
			}

			const subtechs = tech.ai_subtech;
			if (!Array.isArray(subtechs)) {
				continue;
			}

			for (const subRaw of subtechs) {
				if (!subRaw || typeof subRaw !== "object" || Array.isArray(subRaw)) {
					continue;
				}
				const sub = subRaw as Record<string, unknown>;
				const subCode = typeof sub.code === "string" ? sub.code : null;
				const subDesc = typeof sub.description === "string" ? sub.description : null;
				const subMappings = normalizeMappingList(sub.mappings);

				if (subCode && subDesc) {
					if (aisubtech[subCode] && aisubtech[subCode] !== subDesc) {
						throw new Error(
							`Conflicting AISubtech description for ${subCode}: ${JSON.stringify(aisubtech[subCode])} vs ${JSON.stringify(subDesc)}`,
						);
					}
					aisubtech[subCode] = subDesc;
					const merged = [...(aisubtechFrameworkMappings[subCode] ?? [])];
					for (const entry of subMappings) {
						if (!merged.includes(entry)) {
							merged.push(entry);
						}
					}
					aisubtechFrameworkMappings[subCode] = merged;
				}
			}
		}
	}

	if (Object.keys(aitech).length === 0) {
		throw new Error("No AITech codes found in OB-* framework taxonomy");
	}
	if (Object.keys(aisubtech).length === 0) {
		throw new Error("No AISubtech codes found in OB-* framework taxonomy");
	}
	for (const code of Object.keys(aitech)) {
		aitechFrameworkMappings[code] ??= [];
	}
	for (const code of Object.keys(aisubtech)) {
		aisubtechFrameworkMappings[code] ??= [];
	}

	return { aitech, aisubtech, aitechFrameworkMappings, aisubtechFrameworkMappings };
}

function parseTaxonomyPayload(data: Record<string, unknown>): {
	aitech: TaxonomyDictionary;
	aisubtech: TaxonomyDictionary;
	aitechFrameworkMappings: FrameworkMappingDictionary;
	aisubtechFrameworkMappings: FrameworkMappingDictionary;
} {
	const upperAitech = data.AITECH_TAXONOMY;
	const upperAisubtech = data.AISUBTECH_TAXONOMY;
	if (
		upperAitech &&
		typeof upperAitech === "object" &&
		!Array.isArray(upperAitech) &&
		upperAisubtech &&
		typeof upperAisubtech === "object" &&
		!Array.isArray(upperAisubtech)
	) {
		const aitech: TaxonomyDictionary = Object.fromEntries(
			Object.entries(upperAitech).map(([key, value]) => [String(key), String(value)]),
		);
		const aisubtech: TaxonomyDictionary = Object.fromEntries(
			Object.entries(upperAisubtech).map(([key, value]) => [String(key), String(value)]),
		);
		const aitechFrameworkMappings = coerceFrameworkMappingDict(
			data.AITECH_FRAMEWORK_MAPPINGS ?? data.AITECH_MAPPINGS,
			"AITECH_FRAMEWORK_MAPPINGS",
		);
		const aisubtechFrameworkMappings = coerceFrameworkMappingDict(
			data.AISUBTECH_FRAMEWORK_MAPPINGS ?? data.AISUBTECH_MAPPINGS,
			"AISUBTECH_FRAMEWORK_MAPPINGS",
		);
		for (const code of Object.keys(aitech)) {
			aitechFrameworkMappings[code] ??= [];
		}
		for (const code of Object.keys(aisubtech)) {
			aisubtechFrameworkMappings[code] ??= [];
		}
		return { aitech, aisubtech, aitechFrameworkMappings, aisubtechFrameworkMappings };
	}

	const lowerAitech = data.aitech_taxonomy;
	const lowerAisubtech = data.aisubtech_taxonomy;
	if (
		lowerAitech &&
		typeof lowerAitech === "object" &&
		!Array.isArray(lowerAitech) &&
		lowerAisubtech &&
		typeof lowerAisubtech === "object" &&
		!Array.isArray(lowerAisubtech)
	) {
		const aitech: TaxonomyDictionary = Object.fromEntries(
			Object.entries(lowerAitech).map(([key, value]) => [String(key), String(value)]),
		);
		const aisubtech: TaxonomyDictionary = Object.fromEntries(
			Object.entries(lowerAisubtech).map(([key, value]) => [String(key), String(value)]),
		);
		const aitechFrameworkMappings = coerceFrameworkMappingDict(
			data.aitech_framework_mappings ?? data.aitech_mappings,
			"aitech_framework_mappings",
		);
		const aisubtechFrameworkMappings = coerceFrameworkMappingDict(
			data.aisubtech_framework_mappings ?? data.aisubtech_mappings,
			"aisubtech_framework_mappings",
		);
		for (const code of Object.keys(aitech)) {
			aitechFrameworkMappings[code] ??= [];
		}
		for (const code of Object.keys(aisubtech)) {
			aisubtechFrameworkMappings[code] ??= [];
		}
		return { aitech, aisubtech, aitechFrameworkMappings, aisubtechFrameworkMappings };
	}

	if (Object.keys(data).some((key) => key.startsWith("OB-"))) {
		return flattenFrameworkTaxonomy(data);
	}

	throw new Error(
		"Unsupported taxonomy format. Expected either {AITECH_TAXONOMY, AISUBTECH_TAXONOMY} maps or OB-* framework taxonomy.",
	);
}

export function reloadTaxonomy(path?: string): string {
	const configured = path ?? process.env[TAXONOMY_ENV_VAR];
	if (!configured) {
		AITECH_TAXONOMY = { ...BUILTIN_AITECH_TAXONOMY };
		AISUBTECH_TAXONOMY = { ...BUILTIN_AISUBTECH_TAXONOMY };
		AITECH_FRAMEWORK_MAPPINGS = Object.fromEntries(
			Object.entries(BUILTIN_AITECH_FRAMEWORK_MAPPINGS).map(([code, mappings]) => [code, [...mappings]]),
		);
		AISUBTECH_FRAMEWORK_MAPPINGS = Object.fromEntries(
			Object.entries(BUILTIN_AISUBTECH_FRAMEWORK_MAPPINGS).map(([code, mappings]) => [code, [...mappings]]),
		);
		VALID_AITECH_CODES = new Set<string>(Object.keys(AITECH_TAXONOMY));
		VALID_AISUBTECH_CODES = new Set<string>(Object.keys(AISUBTECH_TAXONOMY));
		activeTaxonomySource = "builtin";
		return activeTaxonomySource;
	}

	const taxonomyPath = resolve(configured);
	const payload = readTaxonomyFile(taxonomyPath);
	const { aitech, aisubtech, aitechFrameworkMappings, aisubtechFrameworkMappings } = parseTaxonomyPayload(payload);

	AITECH_TAXONOMY = aitech;
	AISUBTECH_TAXONOMY = aisubtech;
	AITECH_FRAMEWORK_MAPPINGS = aitechFrameworkMappings;
	AISUBTECH_FRAMEWORK_MAPPINGS = aisubtechFrameworkMappings;
	VALID_AITECH_CODES = new Set<string>(Object.keys(AITECH_TAXONOMY));
	VALID_AISUBTECH_CODES = new Set<string>(Object.keys(AISUBTECH_TAXONOMY));
	activeTaxonomySource = taxonomyPath;
	return activeTaxonomySource;
}

export function getTaxonomySource(): string {
	return activeTaxonomySource;
}

reloadTaxonomy();

export function isValidAitech(code: string): boolean {
	return VALID_AITECH_CODES.has(code);
}

export function isValidAisubtech(code: string): boolean {
	return VALID_AISUBTECH_CODES.has(code);
}

export function getAitechName(code: string): string | null {
	return AITECH_TAXONOMY[code] ?? null;
}

export function getAisubtechName(code: string): string | null {
	return AISUBTECH_TAXONOMY[code] ?? null;
}

export function getAitechFrameworkMappings(code: string): string[] {
	return [...(AITECH_FRAMEWORK_MAPPINGS[code] ?? [])];
}

export function getAisubtechFrameworkMappings(code: string): string[] {
	return [...(AISUBTECH_FRAMEWORK_MAPPINGS[code] ?? [])];
}

export function getFrameworkMappings(aitechCode?: string | null, aisubtechCode?: string | null): string[] {
	const out: string[] = [];
	if (aitechCode) {
		for (const entry of AITECH_FRAMEWORK_MAPPINGS[aitechCode] ?? []) {
			if (!out.includes(entry)) {
				out.push(entry);
			}
		}
	}
	if (aisubtechCode) {
		for (const entry of AISUBTECH_FRAMEWORK_MAPPINGS[aisubtechCode] ?? []) {
			if (!out.includes(entry)) {
				out.push(entry);
			}
		}
	}
	return out;
}
