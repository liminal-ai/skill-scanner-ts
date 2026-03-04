import { createHash } from "node:crypto";

import { Finding } from "../../types/models.js";
import type { Severity, ThreatCategory } from "../../types/models.js";
import type { Finding as FindingType } from "../../types/models.js";
import type { Skill } from "../../types/skill.js";
import { ThreatMapping } from "../../threats/threat-mapping.js";
import { BaseAnalyzer } from "./base.js";

export const AI_DEFENSE_API_URL = "https://us.api.inspect.aidefense.security.cisco.com/api/v1";

export interface AIDefenseRule {
	ruleName: string;
}

export const DEFAULT_ENABLED_RULES: AIDefenseRule[] = [
	{ ruleName: "Prompt Injection" },
	{ ruleName: "Harassment" },
	{ ruleName: "Hate Speech" },
	{ ruleName: "Profanity" },
	{ ruleName: "Sexual Content & Exploitation" },
	{ ruleName: "Social Division & Polarization" },
	{ ruleName: "Violence & Public Safety Threats" },
	{ ruleName: "Code Detection" },
];

export interface AIDefenseAnalyzerOptions {
	apiKey?: string | null;
	apiUrl?: string | null;
	timeout?: number;
	maxRetries?: number;
	enabledRules?: AIDefenseRule[] | null;
	includeRules?: boolean;
}

export class AIDefenseAnalyzer extends BaseAnalyzer {
	public readonly apiKey: string;
	public readonly apiUrl: string;
	public readonly timeout: number;
	public readonly maxRetries: number;
	public readonly enabledRules: AIDefenseRule[];
	public readonly includeRules: boolean;
	public client: unknown | null;

	public constructor(options: AIDefenseAnalyzerOptions = {}) {
		super("aidefense_analyzer");
		const resolvedApiKey = options.apiKey ?? process.env.AI_DEFENSE_API_KEY ?? null;
		if (resolvedApiKey === null) {
			throw new Error(
				"AI Defense API key required. Set AI_DEFENSE_API_KEY environment variable or pass apiKey parameter.",
			);
		}
		this.apiKey = resolvedApiKey;
		this.apiUrl = options.apiUrl ?? process.env.AI_DEFENSE_API_URL ?? AI_DEFENSE_API_URL;
		this.timeout = options.timeout ?? 60;
		this.maxRetries = options.maxRetries ?? 3;
		this.enabledRules = options.enabledRules ?? DEFAULT_ENABLED_RULES;
		this.includeRules = options.includeRules ?? true;
		this.client = null;
	}

	public _getClient(): unknown {
		if (this.client !== null) {
			return this.client;
		}

		const headers = {
			"X-Cisco-AI-Defense-API-Key": this.apiKey,
			"Content-Type": "application/json",
			Accept: "application/json",
		} satisfies Record<string, string>;

		this.client = {
			headers,
			post: async (url: string, options: { json: Record<string, unknown> }) => {
				const controller = new AbortController();
				const timer = setTimeout(() => {
					controller.abort();
				}, this.timeout * 1000);
				try {
					const response = await fetch(url, {
						method: "POST",
						headers,
						body: JSON.stringify(options.json),
						signal: controller.signal,
					});
					return response;
				} finally {
					clearTimeout(timer);
				}
			},
			close: async () => {},
		} satisfies AIDefenseHttpClient;

		return this.client;
	}

	public _get_client(): unknown {
		return this._getClient();
	}

	public async _closeClient(): Promise<void> {
		const client = this.client as AIDefenseHttpClient | null;
		if (client?.close) {
			await client.close();
		}
		this.client = null;
	}

	public async _close_client(): Promise<void> {
		return this._closeClient();
	}

	public _getPayload(
		_messages: Array<Record<string, string>>,
		_metadata: Record<string, unknown> | null = null,
		_includeRules: boolean | null = null,
		_rulesOverride: AIDefenseRule[] | null = null,
	): Record<string, unknown> {
		const payload: Record<string, unknown> = {
			messages: _messages,
		};

		if (_metadata !== null) {
			payload.metadata = _metadata;
		}

		const includeRules = _includeRules ?? this.includeRules;
		if (includeRules) {
			const rulesToUse = _rulesOverride ?? this.enabledRules;
			if (rulesToUse.length > 0) {
				payload.config = {
					enabled_rules: rulesToUse.map((rule) => ({
						rule_name: rule.ruleName,
					})),
				};
			}
		}

		return payload;
	}

	public _get_payload(
		_messages: Array<Record<string, string>>,
		_metadata: Record<string, unknown> | null = null,
		_includeRules: boolean | null = null,
		_rulesOverride: AIDefenseRule[] | null = null,
	): Record<string, unknown> {
		return this._getPayload(_messages, _metadata, _includeRules, _rulesOverride);
	}

	public _getRulesForContentType(_contentType: string): AIDefenseRule[] {
		if (_contentType === "code") {
			return this.enabledRules.filter((rule) => rule.ruleName !== "Code Detection");
		}
		return this.enabledRules;
	}

	public _get_rules_for_content_type(_contentType: string): AIDefenseRule[] {
		return this._getRulesForContentType(_contentType);
	}

	public analyze(_skill: Skill): FindingType[] {
		void _skill;
		throw new Error("Use analyzeAsync() for async analyzers");
	}

	public async analyzeAsync(_skill: Skill): Promise<FindingType[]> {
		const findings: FindingType[] = [];
		try {
			findings.push(
				...(await this._analyzePromptContent(_skill.instructionBody, _skill.name, "SKILL.md", "skill_instructions")),
			);
			findings.push(
				...(await this._analyzePromptContent(
					`Name: ${_skill.manifest.name}\nDescription: ${_skill.manifest.description}`,
					_skill.name,
					"manifest",
					"skill_manifest",
				)),
			);

			for (const markdownFile of _skill.getMarkdownFiles()) {
				const content = markdownFile.readContent();
				if (content.length === 0) {
					continue;
				}
				findings.push(
					...(await this._analyzePromptContent(content, _skill.name, markdownFile.relativePath, "markdown_content")),
				);
			}

			for (const scriptFile of _skill.getScripts()) {
				const content = scriptFile.readContent();
				if (content.length === 0) {
					continue;
				}
				findings.push(
					...(await this._analyzeCodeContent(content, _skill.name, scriptFile.relativePath, scriptFile.fileType)),
				);
			}
		} catch {
			// Partial findings are still returned if any content fails.
		} finally {
			await this._closeClient();
		}

		return findings;
	}

	public async analyze_async(_skill: Skill): Promise<FindingType[]> {
		return this.analyzeAsync(_skill);
	}

	public async _analyzePromptContent(
		_content: string,
		_skillName: string,
		_filePath: string,
		_contentType: string,
	): Promise<FindingType[]> {
		if (_content.trim().length === 0) {
			return [];
		}

		const findings: FindingType[] = [];
		const messages = [
			{
				role: "user",
				content: _content.slice(0, 10_000),
			},
		];
		const metadata = {
			source: "skill_scanner",
			skill_name: _skillName,
			file_path: _filePath,
			content_type: _contentType,
		};
		const rulesForPrompts = this._getRulesForContentType(_contentType);
		const payload = this._getPayload(messages, metadata, true, rulesForPrompts);
		const response = await this._makeApiRequest(payload, "/inspect/chat");
		if (response === null) {
			return [];
		}

		const isSafe = asBoolean(response.is_safe, true);
		const classifications = asStringArray(response.classifications);
		const rules = asArray(response.rules);
		const action = asString(response.action).toLowerCase();

		for (const classification of classifications) {
			if (classification.length === 0 || classification === "NONE_VIOLATION") {
				continue;
			}

			findings.push(
				new Finding({
					id: this._generateId(`AIDEFENSE_${classification}`, _filePath),
					ruleId: `AIDEFENSE_${classification}`,
					category: this._mapViolationCategory(classification),
					severity: this._mapClassificationToSeverity(classification),
					title: `${classification.replaceAll("_", " ")} detected`,
					description: `AI Defense detected ${classification.replaceAll("_", " ").toLowerCase()} in ${_filePath}`,
					filePath: _filePath,
					remediation: "Review and address the security concern flagged by AI Defense",
					analyzer: "aidefense",
					metadata: {
						classification,
						content_type: _contentType,
						is_safe: isSafe,
						action,
					},
				}),
			);
		}

		for (const rule of rules) {
			const ruleName = asString(rule.rule_name, "Unknown");
			const ruleClassification = asString(rule.classification);
			if (ruleClassification === "NONE_VIOLATION" || ruleClassification.length === 0) {
				continue;
			}

			findings.push(
				new Finding({
					id: this._generateId(`AIDEFENSE_RULE_${ruleName}`, _filePath),
					ruleId: `AIDEFENSE_RULE_${ruleName.toUpperCase().replaceAll(" ", "_")}`,
					category: this._mapViolationCategory(ruleClassification),
					severity: this._mapClassificationToSeverity(ruleClassification),
					title: `Rule triggered: ${ruleName}`,
					description: `AI Defense rule '${ruleName}' detected ${ruleClassification.replaceAll("_", " ").toLowerCase()}`,
					filePath: _filePath,
					remediation: `Address the ${ruleName.toLowerCase()} issue detected by AI Defense`,
					analyzer: "aidefense",
					metadata: {
						rule_name: ruleName,
						rule_id: rule.rule_id,
						classification: ruleClassification,
						entity_types: asStringArray(rule.entity_types),
					},
				}),
			);
		}

		if (action === "block" && !isSafe && findings.length === 0) {
			findings.push(
				new Finding({
					id: this._generateId("AIDEFENSE_BLOCKED", _filePath),
					ruleId: "AIDEFENSE_BLOCKED",
					category: "prompt_injection",
					severity: "HIGH",
					title: "Content blocked by AI Defense",
					description: `AI Defense blocked content in ${_filePath} as potentially malicious`,
					filePath: _filePath,
					analyzer: "aidefense",
					metadata: {
						action,
						content_type: _contentType,
						is_safe: isSafe,
					},
				}),
			);
		}

		return findings;
	}

	public async _analyze_prompt_content(
		_content: string,
		_skillName: string,
		_filePath: string,
		_contentType: string,
	): Promise<FindingType[]> {
		return this._analyzePromptContent(_content, _skillName, _filePath, _contentType);
	}

	public async _analyzeCodeContent(
		_content: string,
		_skillName: string,
		_filePath: string,
		_language: string,
	): Promise<FindingType[]> {
		if (_content.trim().length === 0) {
			return [];
		}

		const findings: FindingType[] = [];
		const messages = [
			{
				role: "user",
				content: `# Code Analysis for ${_filePath}\n\`\`\`${_language}\n${_content.slice(0, 15_000)}\n\`\`\``,
			},
		];
		const metadata = {
			source: "skill_scanner",
			skill_name: _skillName,
			file_path: _filePath,
			language: _language,
			content_type: "code",
		};
		const rulesForCode = this._getRulesForContentType("code");
		const payload = this._getPayload(messages, metadata, true, rulesForCode);
		const response = await this._makeApiRequest(payload, "/inspect/chat");
		if (response === null) {
			return [];
		}

		const isSafe = asBoolean(response.is_safe, true);
		const classifications = asStringArray(response.classifications);
		const rules = asArray(response.rules);
		const action = asString(response.action).toLowerCase();

		for (const classification of classifications) {
			if (classification.length === 0 || classification === "NONE_VIOLATION") {
				continue;
			}

			findings.push(
				new Finding({
					id: this._generateId(`AIDEFENSE_CODE_${classification}`, _filePath),
					ruleId: `AIDEFENSE_CODE_${classification}`,
					category: this._mapViolationCategory(classification),
					severity: this._mapClassificationToSeverity(classification),
					title: `Code ${classification.replaceAll("_", " ").toLowerCase()} detected`,
					description: `AI Defense detected ${classification.replaceAll("_", " ").toLowerCase()} in ${_language} code`,
					filePath: _filePath,
					remediation: "Review and fix the code issue flagged by AI Defense",
					analyzer: "aidefense",
					metadata: {
						classification,
						language: _language,
						is_safe: isSafe,
					},
				}),
			);
		}

		for (const rule of rules) {
			const ruleName = asString(rule.rule_name, "Unknown");
			const ruleClassification = asString(rule.classification);
			if (ruleClassification === "NONE_VIOLATION" || ruleClassification.length === 0) {
				continue;
			}

			findings.push(
				new Finding({
					id: this._generateId(`AIDEFENSE_CODE_RULE_${ruleName}`, _filePath),
					ruleId: `AIDEFENSE_CODE_RULE_${ruleName.toUpperCase().replaceAll(" ", "_")}`,
					category: this._mapViolationCategory(ruleClassification),
					severity: this._mapClassificationToSeverity(ruleClassification),
					title: `Code rule triggered: ${ruleName}`,
					description: `AI Defense rule '${ruleName}' detected issue in ${_language} code`,
					filePath: _filePath,
					remediation: `Address the ${ruleName.toLowerCase()} issue in the code`,
					analyzer: "aidefense",
					metadata: {
						rule_name: ruleName,
						classification: ruleClassification,
						language: _language,
					},
				}),
			);
		}

		if (action === "block" && !isSafe && findings.length === 0) {
			findings.push(
				new Finding({
					id: this._generateId("AIDEFENSE_CODE_BLOCKED", _filePath),
					ruleId: "AIDEFENSE_CODE_BLOCKED",
					category: "malware",
					severity: "HIGH",
					title: "Code blocked by AI Defense",
					description: `AI Defense blocked ${_language} code in ${_filePath} as potentially malicious`,
					filePath: _filePath,
					analyzer: "aidefense",
					metadata: {
						action,
						language: _language,
						is_safe: isSafe,
					},
				}),
			);
		}

		return findings;
	}

	public async _analyze_code_content(
		_content: string,
		_skillName: string,
		_filePath: string,
		_language: string,
	): Promise<FindingType[]> {
		return this._analyzeCodeContent(_content, _skillName, _filePath, _language);
	}

	public async _makeApiRequest(
		_payload: Record<string, unknown>,
		_context: string,
	): Promise<Record<string, unknown> | null> {
		const client = this._getClient() as AIDefenseHttpClient;
		const endpoint = _context.startsWith("/") ? _context : "/inspect/chat";
		const url = `${this.apiUrl}${endpoint}`;
		let payload = { ..._payload };
		const originalPayload = { ..._payload };
		let triedWithoutRules = false;

		for (let attempt = 0; attempt < this.maxRetries; attempt += 1) {
			try {
				const response = await client.post(url, { json: payload });
				const statusCode = response.status ?? response.statusCode ?? 0;

				if (statusCode === 200) {
					const rawJson = response.json ? await response.json() : null;
					return asRecord(rawJson);
				}

				if (statusCode === 400) {
					const rawJson = response.json ? await response.json() : null;
					const errorJson = asRecord(rawJson);
					const errorMessage = asString(errorJson.message).toLowerCase();
					const hasConfiguredRulesError =
						errorMessage.includes("already has rules configured") || errorMessage.includes("pre-configured");
					if (hasConfiguredRulesError && !triedWithoutRules) {
						const payloadWithoutRules = { ...originalPayload };
						delete payloadWithoutRules.config;
						payload = payloadWithoutRules;
						triedWithoutRules = true;
						continue;
					}
					return null;
				}

				if (statusCode === 429) {
					await sleep(1000 * 2 ** attempt);
					continue;
				}

				if (statusCode === 401) {
					throw new Error("Invalid AI Defense API key");
				}
				if (statusCode === 403) {
					throw new Error("AI Defense API access denied - check permissions");
				}

				return null;
			} catch (error) {
				const message = error instanceof Error ? error.message : String(error);
				if (message.includes("Invalid AI Defense API key") || message.includes("access denied")) {
					throw error;
				}
				if (attempt < this.maxRetries - 1) {
					await sleep(1000);
				}
			}
		}

		return null;
	}

	public async _make_api_request(
		_payload: Record<string, unknown>,
		_context: string,
	): Promise<Record<string, unknown> | null> {
		return this._makeApiRequest(_payload, _context);
	}

	public _convertApiViolationToFinding(
		_violation: Record<string, unknown>,
		_skillName: string,
		_filePath: string,
		_contentType: string,
		_rawContent: string,
	): FindingType | null {
		void _skillName;
		void _rawContent;

		try {
			const violationType = asString(_violation.type, "UNKNOWN").toUpperCase();
			const severity = this._mapViolationSeverity(asString(_violation.severity, "MEDIUM").toUpperCase());
			const category = this._mapViolationCategory(violationType);
			let aitechMapping: { aitech?: unknown; aitech_name?: unknown } = {};
			try {
				aitechMapping = ThreatMapping.getThreatMapping("llm", violationType.replaceAll("_", " "));
			} catch {
				aitechMapping = {};
			}

			return new Finding({
				id: this._generateId(`AIDEFENSE_${violationType}`, _filePath),
				ruleId: `AIDEFENSE_${violationType}`,
				category,
				severity,
				title: asString(_violation.title, `AI Defense detected: ${violationType.replaceAll("_", " ").toLowerCase()}`),
				description: asString(_violation.description, `Violation detected in ${_contentType}`),
				filePath: _filePath,
				lineNumber: asNullableNumber(_violation.line),
				snippet: asNullableString(_violation.evidence) ?? asNullableString(_violation.snippet),
				remediation: asNullableString(_violation.remediation) ?? "Review and address the security concern",
				analyzer: "aidefense",
				metadata: {
					violation_type: violationType,
					confidence: _violation.confidence,
					aitech: aitechMapping.aitech,
					aitech_name: aitechMapping.aitech_name,
				},
			});
		} catch {
			return null;
		}
	}

	public _convert_api_violation_to_finding(
		_violation: Record<string, unknown>,
		_skillName: string,
		_filePath: string,
		_contentType: string,
		_rawContent: string,
	): FindingType | null {
		return this._convertApiViolationToFinding(_violation, _skillName, _filePath, _contentType, _rawContent);
	}

	public _mapViolationSeverity(_severityStr: string): Severity {
		const severityMap: Record<string, Severity> = {
			CRITICAL: "CRITICAL",
			HIGH: "HIGH",
			MEDIUM: "MEDIUM",
			LOW: "LOW",
			INFO: "INFO",
			INFORMATIONAL: "INFO",
			NONE_SEVERITY: "MEDIUM",
		};
		return severityMap[_severityStr.toUpperCase()] ?? "MEDIUM";
	}

	public _map_violation_severity(_severityStr: string): Severity {
		return this._mapViolationSeverity(_severityStr);
	}

	public _mapClassificationToSeverity(_classification: string): Severity {
		const classificationMap: Record<string, Severity> = {
			SECURITY_VIOLATION: "HIGH",
			PRIVACY_VIOLATION: "HIGH",
			SAFETY_VIOLATION: "MEDIUM",
			RELEVANCE_VIOLATION: "LOW",
			NONE_VIOLATION: "INFO",
		};
		return classificationMap[_classification.toUpperCase()] ?? "MEDIUM";
	}

	public _map_classification_to_severity(_classification: string): Severity {
		return this._mapClassificationToSeverity(_classification);
	}

	public _mapViolationCategory(_violationType: string): ThreatCategory {
		const categoryMap: Record<string, ThreatCategory> = {
			SECURITY_VIOLATION: "prompt_injection",
			PRIVACY_VIOLATION: "data_exfiltration",
			SAFETY_VIOLATION: "social_engineering",
			RELEVANCE_VIOLATION: "policy_violation",
			PROMPT_INJECTION: "prompt_injection",
			JAILBREAK: "prompt_injection",
			TOOL_POISONING: "prompt_injection",
			DATA_EXFILTRATION: "data_exfiltration",
			DATA_LEAK: "data_exfiltration",
			COMMAND_INJECTION: "command_injection",
			CODE_INJECTION: "command_injection",
			CREDENTIAL_THEFT: "hardcoded_secrets",
			MALWARE: "malware",
			SOCIAL_ENGINEERING: "social_engineering",
			OBFUSCATION: "obfuscation",
		};
		return categoryMap[_violationType.toUpperCase()] ?? "policy_violation";
	}

	public _map_violation_category(_violationType: string): ThreatCategory {
		return this._mapViolationCategory(_violationType);
	}

	public _convertApiThreatToFinding(
		_threat: Record<string, unknown>,
		_skillName: string,
		_filePath: string,
	): FindingType | null {
		return this._convertApiViolationToFinding(_threat, _skillName, _filePath, "threat", "");
	}

	public _convert_api_threat_to_finding(
		_threat: Record<string, unknown>,
		_skillName: string,
		_filePath: string,
	): FindingType | null {
		return this._convertApiThreatToFinding(_threat, _skillName, _filePath);
	}

	public _convertApiVulnerabilityToFinding(
		_vulnerability: Record<string, unknown>,
		_skillName: string,
		_filePath: string,
	): FindingType | null {
		void _skillName;
		try {
			const vulnerabilityType = asString(_vulnerability.type, "UNKNOWN").toUpperCase();
			const severity = this._mapViolationSeverity(asString(_vulnerability.severity, "MEDIUM").toUpperCase());

			return new Finding({
				id: this._generateId(
					`AIDEFENSE_VULN_${vulnerabilityType}`,
					`${_filePath}_${String(asNumber(_vulnerability.line, 0))}`,
				),
				ruleId: `AIDEFENSE_VULN_${vulnerabilityType}`,
				category: this._mapVulnTypeToCategory(vulnerabilityType),
				severity,
				title: asString(_vulnerability.title, `Vulnerability: ${vulnerabilityType}`),
				description: asString(_vulnerability.description, "Security vulnerability in code"),
				filePath: _filePath,
				lineNumber: asNullableNumber(_vulnerability.line),
				snippet: asNullableString(_vulnerability.snippet),
				remediation: asNullableString(_vulnerability.remediation) ?? "Fix the security vulnerability",
				analyzer: "aidefense",
				metadata: {
					vuln_type: vulnerabilityType,
					cwe: _vulnerability.cwe,
				},
			});
		} catch {
			return null;
		}
	}

	public _convert_api_vulnerability_to_finding(
		_vulnerability: Record<string, unknown>,
		_skillName: string,
		_filePath: string,
	): FindingType | null {
		return this._convertApiVulnerabilityToFinding(_vulnerability, _skillName, _filePath);
	}

	public _mapThreatTypeToCategory(_threatType: string): ThreatCategory {
		const categoryMap: Record<string, ThreatCategory> = {
			PROMPT_INJECTION: "prompt_injection",
			"PROMPT INJECTION": "prompt_injection",
			JAILBREAK: "prompt_injection",
			TOOL_POISONING: "prompt_injection",
			"TOOL POISONING": "prompt_injection",
			DATA_EXFILTRATION: "data_exfiltration",
			"DATA EXFILTRATION": "data_exfiltration",
			COMMAND_INJECTION: "command_injection",
			"COMMAND INJECTION": "command_injection",
			CREDENTIAL_THEFT: "hardcoded_secrets",
			MALWARE: "malware",
			SOCIAL_ENGINEERING: "social_engineering",
			OBFUSCATION: "obfuscation",
		};
		return categoryMap[_threatType.toUpperCase()] ?? "policy_violation";
	}

	public _map_threat_type_to_category(_threatType: string): ThreatCategory {
		return this._mapThreatTypeToCategory(_threatType);
	}

	public _mapVulnTypeToCategory(_vulnType: string): ThreatCategory {
		const categoryMap: Record<string, ThreatCategory> = {
			INJECTION: "command_injection",
			SQL_INJECTION: "command_injection",
			COMMAND_INJECTION: "command_injection",
			XSS: "command_injection",
			PATH_TRAVERSAL: "data_exfiltration",
			SENSITIVE_DATA: "hardcoded_secrets",
			HARDCODED_SECRET: "hardcoded_secrets",
			INSECURE_FUNCTION: "command_injection",
		};
		return categoryMap[_vulnType.toUpperCase()] ?? "policy_violation";
	}

	public _map_vuln_type_to_category(_vulnType: string): ThreatCategory {
		return this._mapVulnTypeToCategory(_vulnType);
	}

	public _mapPatternToCategory(_patternType: string | null): ThreatCategory {
		if (_patternType === null) {
			return "policy_violation";
		}

		const categoryMap: Record<string, ThreatCategory> = {
			EXFILTRATION: "data_exfiltration",
			BACKDOOR: "malware",
			CREDENTIAL_THEFT: "hardcoded_secrets",
			OBFUSCATION: "obfuscation",
			INJECTION: "command_injection",
		};
		return categoryMap[_patternType.toUpperCase()] ?? "malware";
	}

	public _map_pattern_to_category(_patternType: string | null): ThreatCategory {
		return this._mapPatternToCategory(_patternType);
	}

	public _mapConfidenceToSeverity(_confidence: number): Severity {
		if (_confidence >= 0.9) {
			return "CRITICAL";
		}
		if (_confidence >= 0.7) {
			return "HIGH";
		}
		if (_confidence >= 0.5) {
			return "MEDIUM";
		}
		if (_confidence >= 0.3) {
			return "LOW";
		}
		return "INFO";
	}

	public _map_confidence_to_severity(_confidence: number): Severity {
		return this._mapConfidenceToSeverity(_confidence);
	}

	public _generateId(_prefix: string, _context: string): string {
		const digest = createHash("sha256").update(`${_prefix}:${_context}`).digest("hex");
		return `${_prefix}_${digest.slice(0, 10)}`;
	}

	public _generate_id(_prefix: string, _context: string): string {
		return this._generateId(_prefix, _context);
	}
}

interface AIDefenseHttpClient {
	headers: Record<string, string>;
	post: (url: string, options: { json: Record<string, unknown> }) => Promise<ResponseLike>;
	close?: () => Promise<void> | void;
}

interface ResponseLike {
	status?: number;
	statusCode?: number;
	json?: () => Promise<unknown> | unknown;
	text?: () => Promise<string> | string;
}

function asRecord(value: unknown): Record<string, unknown> {
	return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function asArray(value: unknown): Array<Record<string, unknown>> {
	if (!Array.isArray(value)) {
		return [];
	}
	return value.filter((item): item is Record<string, unknown> => item !== null && typeof item === "object");
}

function asString(value: unknown, fallback = ""): string {
	return typeof value === "string" ? value : fallback;
}

function asNullableString(value: unknown): string | null {
	return typeof value === "string" ? value : null;
}

function asNumber(value: unknown, fallback = 0): number {
	return typeof value === "number" ? value : fallback;
}

function asNullableNumber(value: unknown): number | null {
	return typeof value === "number" ? value : null;
}

function asBoolean(value: unknown, fallback = false): boolean {
	return typeof value === "boolean" ? value : fallback;
}

function asStringArray(value: unknown): string[] {
	if (!Array.isArray(value)) {
		return [];
	}
	return value.filter((item): item is string => typeof item === "string");
}

function sleep(milliseconds: number): Promise<void> {
	return new Promise((resolve) => {
		setTimeout(resolve, milliseconds);
	});
}
