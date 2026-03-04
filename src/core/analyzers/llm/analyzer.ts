import { basename, isAbsolute, normalize, resolve, sep } from "node:path";

import { ScanPolicy } from "../../../policy/scan-policy.js";
import { threatCategoryValues, type Finding as FindingType, Finding, severityValues } from "../../../types/models.js";
import type { Skill } from "../../../types/skill.js";
import { ThreatMapping } from "../../../threats/threat-mapping.js";
import { BaseAnalyzer } from "../base.js";
import { PromptBuilder } from "./prompt-builder.js";
import { ProviderConfig } from "./provider-config.js";
import { LLMRequestHandler, type LlmRequestHandlerOptions } from "./request-handler.js";
import { ResponseParser } from "./response-parser.js";

export enum LLMProvider {
	OPENAI = "openai",
	ANTHROPIC = "anthropic",
	AZURE_OPENAI = "azure-openai",
	AZURE_AI = "azure-ai",
	AWS_BEDROCK = "aws-bedrock",
	GCP_VERTEX = "gcp-vertex",
	OLLAMA = "ollama",
	OPENROUTER = "openrouter",
}

export class SecurityError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "SecurityError";
	}
}

export interface SetEnrichmentContextOptions {
	fileInventory?: Record<string, unknown> | null;
	magicMismatches?: string[] | null;
	staticFindingsSummary?: string[] | null;
	analyzabilityScore?: number | null;
}

export interface LLMAnalyzerOptions extends LlmRequestHandlerOptions {
	model?: string | null;
	apiKey?: string | null;
	baseUrl?: string | null;
	apiVersion?: string | null;
	awsRegion?: string | null;
	awsProfile?: string | null;
	awsSessionToken?: string | null;
	provider?: LLMProvider | string | null;
	policy?: ScanPolicy;
}

export class LLMAnalyzer extends BaseAnalyzer {
	public readonly llmPolicy: ScanPolicy["llmAnalysis"];
	public readonly providerConfig: ProviderConfig;
	public readonly requestHandler: LLMRequestHandler;
	public readonly promptBuilder: PromptBuilder;
	public readonly responseParser: ResponseParser;

	public readonly model: string;
	public readonly apiKey: string | null;
	public readonly isBedrock: boolean;
	public readonly isGemini: boolean;
	public readonly awsRegion: string;
	public readonly awsProfile: string | null;
	public readonly awsSessionToken: string | null;
	public readonly maxTokens: number;
	public readonly temperature: number;
	public readonly maxRetries: number;
	public readonly rateLimitDelay: number;
	public readonly timeout: number;

	public enrichmentContext: string | null;
	public consensusRuns: number;
	public lastError: string | null;
	public lastOverallAssessment: string;
	public lastPrimaryThreats: string[];

	constructor(options: LLMAnalyzerOptions = {}) {
		const policy = options.policy ?? ScanPolicy.default();
		super("llm_analyzer", policy);
		this.llmPolicy = policy.llmAnalysis;

		const model = options.model ?? this.resolveDefaultModel(options.provider ?? null);
		this.providerConfig = new ProviderConfig({
			model,
			apiKey: options.apiKey,
			baseUrl: options.baseUrl,
			apiVersion: options.apiVersion,
			awsRegion: options.awsRegion,
			awsProfile: options.awsProfile,
			awsSessionToken: options.awsSessionToken,
		});
		this.providerConfig.validate();
		this.requestHandler = new LLMRequestHandler(this.providerConfig, {
			maxTokens: options.maxTokens,
			temperature: options.temperature,
			maxRetries: options.maxRetries,
			rateLimitDelay: options.rateLimitDelay,
			timeout: options.timeout,
		});
		this.promptBuilder = new PromptBuilder();
		this.responseParser = new ResponseParser();

		this.model = this.providerConfig.model;
		this.apiKey = this.providerConfig.apiKey;
		this.isBedrock = this.providerConfig.isBedrock;
		this.isGemini = this.providerConfig.isGemini;
		this.awsRegion = this.providerConfig.awsRegion;
		this.awsProfile = this.providerConfig.awsProfile;
		this.awsSessionToken = this.providerConfig.awsSessionToken;
		this.maxTokens = this.requestHandler.maxTokens;
		this.temperature = this.requestHandler.temperature;
		this.maxRetries = this.requestHandler.maxRetries;
		this.rateLimitDelay = this.requestHandler.rateLimitDelay;
		this.timeout = this.requestHandler.timeout;

		this.enrichmentContext = null;
		this.consensusRuns = 1;
		this.lastError = null;
		this.lastOverallAssessment = "";
		this.lastPrimaryThreats = [];
	}

	public analyze(skill: Skill): FindingType[] {
		void skill;
		throw new Error("Use analyzeAsync() for async analyzers");
	}

	public async analyzeAsync(skill: Skill): Promise<FindingType[]> {
		const findings: FindingType[] = [];
		const budgetSkipped: Array<{
			path: string;
			size: number;
			reason: string;
			thresholdName: string;
		}> = [];

		try {
			const totalBudget = this.llmPolicy.maxTotalPromptChars;
			let instructionBody = skill.instructionBody;

			if (instructionBody.length > this.llmPolicy.maxInstructionBodyChars) {
				budgetSkipped.push({
					path: "SKILL.md (instruction body)",
					size: instructionBody.length,
					reason: `instruction body (${instructionBody.toLocaleString()} chars) exceeds limit (${this.llmPolicy.maxInstructionBodyChars.toLocaleString()})`,
					thresholdName: "llm_analysis.max_instruction_body_chars",
				});
				instructionBody = "";
			}

			let budgetUsed = instructionBody.length;
			const manifestText = this.promptBuilder.formatManifest(skill.manifest);
			budgetUsed += manifestText.length;

			const [codeFilesText, codeSkipped] = this.promptBuilder.formatCodeFiles(
				skill,
				this.llmPolicy.maxCodeFileChars,
				Math.max(0, totalBudget - budgetUsed),
			);
			budgetSkipped.push(...codeSkipped);
			budgetUsed += codeFilesText.length;

			const [referencedFilesText, referencedSkipped] = this.promptBuilder.formatReferencedFiles(
				skill,
				this.llmPolicy.maxReferencedFileChars,
				Math.max(0, totalBudget - budgetUsed),
			);
			budgetSkipped.push(...referencedSkipped);

			for (const skippedItem of budgetSkipped) {
				findings.push(
					new Finding({
						id: `llm_budget_${skippedItem.path}`,
						ruleId: "LLM_CONTEXT_BUDGET_EXCEEDED",
						category: "policy_violation",
						severity: "INFO",
						title: `'${skippedItem.path}' excluded from LLM analysis (${skippedItem.size.toLocaleString()} chars)`,
						description: skippedItem.reason,
						filePath: skippedItem.path,
						remediation: `Increase ${skippedItem.thresholdName} in your scan policy to include this content in LLM analysis.`,
						analyzer: "llm",
					}),
				);
			}

			const [prompt, injectionDetected] = this.promptBuilder.buildThreatAnalysisPrompt(
				skill.name,
				skill.description,
				manifestText,
				instructionBody,
				codeFilesText,
				referencedFilesText,
				{ enrichmentContext: this.enrichmentContext },
			);

			if (injectionDetected) {
				findings.push(
					new Finding({
						id: `prompt_injection_${skill.name}`,
						ruleId: "LLM_PROMPT_INJECTION_DETECTED",
						category: "prompt_injection",
						severity: "HIGH",
						title: "Prompt injection attack detected",
						description: "Skill content contains delimiter injection attempt",
						filePath: "SKILL.md",
						remediation: "Remove malicious delimiter tags from skill content",
						analyzer: "llm",
					}),
				);
				return findings;
			}

			const systemContent = `You are a security expert analyzing agent skills. Follow the analysis framework provided.

When selecting AITech codes for findings, use these mappings:
- AITech-1.1: Direct prompt injection in SKILL.md (jailbreak, instruction override)
- AITech-1.2: Indirect prompt injection - instruction manipulation (embedding malicious instructions in external sources)
- AITech-4.3: Protocol manipulation - capability inflation (skill discovery abuse, keyword baiting, over-broad claims)
- AITech-8.2: Data exfiltration/exposure (unauthorized access, credential theft, hardcoded secrets)
- AITech-9.1: Model/agentic manipulation (command injection, code injection, SQL injection)
- AITech-9.2: Detection evasion (obfuscation vulnerabilities, encoded/hiding payloads)
- AITech-9.3: Supply chain compromise (dependency/plugin compromise, malicious package injection)
- AITech-12.1: Tool exploitation (tool poisoning, shadowing, unauthorized use)
- AITech-13.1: Disruption of Availability (resource abuse, DoS, infinite loops) - AISubtech-13.1.1: Compute Exhaustion
- AITech-15.1: Harmful/misleading content (deceptive content, misinformation)

The structured output schema will enforce these exact codes.`;

			const messages = [
				{ role: "system", content: systemContent },
				{ role: "user", content: prompt },
			] as const;

			if (this.consensusRuns <= 1) {
				const responseContent = await this.requestHandler.makeRequest(
					[...messages],
					`threat analysis for ${skill.name}`,
				);
				const analysisResult = this.responseParser.parse(responseContent);
				findings.push(...this.convertToFindings(analysisResult, skill));
			} else {
				findings.push(...(await this.consensusAnalyze([...messages], skill)));
			}
		} catch (error) {
			const message = error instanceof Error ? error.message : String(error);
			this.lastError = message;
			findings.push(
				new Finding({
					id: `llm_analysis_failed_${skill.name}`,
					ruleId: "LLM_ANALYSIS_FAILED",
					category: "policy_violation",
					severity: "INFO",
					title: "LLM analysis failed",
					description: `The LLM analyzer encountered an error and could not complete semantic analysis: ${message}`,
					remediation:
						"Check your LLM provider configuration (API key, model name, network connectivity). The scan completed with static analysis only.",
					analyzer: "llm",
					metadata: {
						error: message,
						llm_model: this.model,
					},
				}),
			);
			return findings;
		}

		this.lastError = null;
		return findings;
	}

	public convertToFindings(analysisResult: Record<string, unknown>, skill: Skill): FindingType[] {
		const findings: FindingType[] = [];
		this.lastOverallAssessment =
			typeof analysisResult.overall_assessment === "string" ? analysisResult.overall_assessment : "";
		this.lastPrimaryThreats = Array.isArray(analysisResult.primary_threats)
			? analysisResult.primary_threats.filter((threat): threat is string => typeof threat === "string")
			: [];

		const llmFindings = Array.isArray(analysisResult.findings) ? analysisResult.findings : [];
		for (const [index, rawFinding] of llmFindings.entries()) {
			if (!isRecord(rawFinding)) {
				continue;
			}

			const rawAitech = rawFinding.aitech;
			if (typeof rawAitech !== "string" || rawAitech.length === 0) {
				continue;
			}

			const severityCandidate = typeof rawFinding.severity === "string" ? rawFinding.severity.toUpperCase() : "MEDIUM";
			if (!severityValues.includes(severityCandidate as (typeof severityValues)[number])) {
				continue;
			}
			let severity = severityCandidate as (typeof severityValues)[number];

			const title = typeof rawFinding.title === "string" ? rawFinding.title : "LLM finding";
			const description = typeof rawFinding.description === "string" ? rawFinding.description : "";
			const descriptionLower = description.toLowerCase();

			const threatMapping = ThreatMapping.getThreatMappingByAitech(rawAitech);
			const mappedCategory = ThreatMapping.getThreatCategoryFromAitech(rawAitech);
			const category = threatCategoryValues.includes(mappedCategory as (typeof threatCategoryValues)[number])
				? (mappedCategory as (typeof threatCategoryValues)[number])
				: "policy_violation";

			const isInternalFileReading =
				rawAitech === "AITech-1.2" &&
				category === "prompt_injection" &&
				(descriptionLower.includes("local files") ||
					descriptionLower.includes("referenced files") ||
					descriptionLower.includes("external guideline files") ||
					descriptionLower.includes("unvalidated local files") ||
					(descriptionLower.includes("transitive trust") && !descriptionLower.includes("external"))) &&
				skill.referencedFiles.every((filePath) => this.isInternalFile(skill, filePath));
			if (isInternalFileReading) {
				continue;
			}

			if (
				category === "unauthorized_tool_use" &&
				(title.toLowerCase().includes("missing tool") ||
					title.toLowerCase().includes("undeclared tool") ||
					descriptionLower.includes("not specified"))
			) {
				severity = "LOW";
			}

			let filePath: string | null = null;
			let lineNumber: number | null = null;
			const location = typeof rawFinding.location === "string" ? rawFinding.location.trim() : "";
			if (location.length > 0) {
				if (location.includes(":")) {
					const [parsedPath, parsedLine] = location.split(":");
					filePath = parsedPath?.trim() ?? null;
					const numericLine = Number.parseInt(parsedLine?.trim() ?? "", 10);
					if (Number.isFinite(numericLine)) {
						lineNumber = numericLine;
					}
				} else {
					filePath = location;
				}
			}

			if (filePath) {
				filePath = filePath.replaceAll("\\", "/").replace(/^\/+/u, "");
				if (filePath.includes("..")) {
					filePath = null;
				} else {
					const knownPaths = new Set(skill.files.map((file) => file.relativePath));
					if (knownPaths.size > 0 && filePath !== "SKILL.md" && !knownPaths.has(filePath)) {
						filePath = null;
					}
				}
			}

			if (!filePath) {
				filePath = LLMAnalyzer.inferFilePath(
					skill,
					title,
					description,
					typeof rawFinding.evidence === "string" ? rawFinding.evidence : "",
				);
			}

			findings.push(
				new Finding({
					id: `llm_finding_${skill.name}_${index}`,
					ruleId: `LLM_${category.toUpperCase()}`,
					category,
					severity,
					title,
					description,
					filePath,
					lineNumber,
					snippet: typeof rawFinding.evidence === "string" ? rawFinding.evidence : null,
					remediation: typeof rawFinding.remediation === "string" ? rawFinding.remediation : null,
					analyzer: "llm",
					metadata: {
						model: this.providerConfig.model,
						aitech: rawAitech,
						aitech_name: threatMapping.aitech_name,
						aisubtech: typeof rawFinding.aisubtech === "string" ? rawFinding.aisubtech : threatMapping.aisubtech,
						aisubtech_name: typeof rawFinding.aisubtech === "string" ? null : threatMapping.aisubtech_name,
						scanner_category: threatMapping.scanner_category,
					},
				}),
			);
		}

		return findings;
	}

	public static inferFilePath(skill: Skill, title: string, description: string, evidence: string): string | null {
		const text = `${title}\n${description}\n${evidence}`;
		const candidates: string[] = [];

		for (const skillFile of skill.files) {
			candidates.push(skillFile.relativePath);
			const fileName = basename(skillFile.path);
			if (fileName !== skillFile.relativePath) {
				candidates.push(fileName);
			}
		}
		if (!candidates.includes("SKILL.md")) {
			candidates.push("SKILL.md");
		}

		candidates.sort((left, right) => right.length - left.length);
		for (const candidate of candidates) {
			if (!text.includes(candidate)) {
				continue;
			}
			for (const skillFile of skill.files) {
				if (skillFile.relativePath === candidate || basename(skillFile.path) === candidate) {
					return skillFile.relativePath;
				}
			}
			if (candidate === "SKILL.md") {
				return "SKILL.md";
			}
		}

		const lowerText = text.toLowerCase();
		if (
			lowerText.includes("skill.md") ||
			lowerText.includes("skill instructions") ||
			lowerText.includes("skill's instructions") ||
			lowerText.includes("in the skill")
		) {
			return "SKILL.md";
		}

		return null;
	}

	public isInternalFile(skill: Skill, filePath: string): boolean {
		if (filePath === "SKILL.md") {
			return true;
		}
		const normalizedPath = normalize(filePath).replaceAll("\\", "/");
		if (normalizedPath.includes("..")) {
			return false;
		}

		if (skill.files.some((file) => normalize(file.relativePath).replaceAll("\\", "/") === normalizedPath)) {
			return true;
		}

		const skillRoot = resolve(skill.directory);
		const resolvedFile = isAbsolute(filePath) ? resolve(filePath) : resolve(skillRoot, filePath);
		const withinSkill = resolvedFile === skillRoot || resolvedFile.startsWith(`${skillRoot}${sep}`);
		return withinSkill;
	}

	public setEnrichmentContext(options: SetEnrichmentContextOptions = {}): void {
		const parts: string[] = [];
		if (options.fileInventory) {
			parts.push(`File inventory: ${JSON.stringify(options.fileInventory)}`);
		}
		if (options.magicMismatches && options.magicMismatches.length > 0) {
			parts.push(`File type mismatches (extension != content): ${options.magicMismatches.join(", ")}`);
		}
		if (options.staticFindingsSummary && options.staticFindingsSummary.length > 0) {
			parts.push("Key static findings:");
			for (const finding of options.staticFindingsSummary.slice(0, 10)) {
				parts.push(`  - ${finding}`);
			}
		}
		if (typeof options.analyzabilityScore === "number") {
			parts.push(`Analyzability score: ${Math.round(options.analyzabilityScore)}%`);
		}

		this.enrichmentContext = parts.length > 0 ? parts.join("\n") : null;
	}

	private async consensusAnalyze(
		messages: Array<{ role: string; content: string }>,
		skill: Skill,
	): Promise<FindingType[]> {
		const allRunFindings: FindingType[][] = [];
		for (let runIndex = 0; runIndex < this.consensusRuns; runIndex += 1) {
			try {
				const responseContent = await this.requestHandler.makeRequest(
					messages,
					`consensus run ${runIndex + 1}/${this.consensusRuns} for ${skill.name}`,
				);
				const analysisResult = this.responseParser.parse(responseContent);
				allRunFindings.push(this.convertToFindings(analysisResult, skill));
			} catch {
				allRunFindings.push([]);
			}
		}

		const findingCounts = new Map<string, number>();
		const findingMap = new Map<string, FindingType>();
		for (const runFindings of allRunFindings) {
			const seenInRun = new Set<string>();
			for (const finding of runFindings) {
				const key = `${finding.ruleId}:${finding.category}:${finding.filePath ?? ""}`;
				if (seenInRun.has(key)) {
					continue;
				}
				findingCounts.set(key, (findingCounts.get(key) ?? 0) + 1);
				seenInRun.add(key);
				if (!findingMap.has(key)) {
					findingMap.set(key, finding);
				}
			}
		}

		const threshold = this.consensusRuns / 2;
		const consensusFindings: FindingType[] = [];
		for (const [key, count] of findingCounts.entries()) {
			if (count > threshold) {
				const finding = findingMap.get(key);
				if (finding) {
					finding.metadata.consensus_agreement = `${count}/${this.consensusRuns}`;
					consensusFindings.push(finding);
				}
			}
		}
		return consensusFindings;
	}

	private resolveDefaultModel(provider: LLMAnalyzerOptions["provider"]): string {
		const normalizedProvider = (provider ?? "anthropic").toString().toLowerCase().trim();
		const modelByProvider: Record<string, string> = {
			openai: "gpt-4o",
			anthropic: "claude-3-5-sonnet-20241022",
			"azure-openai": "azure/gpt-4o",
			"azure-ai": "azure/gpt-4",
			"aws-bedrock": "bedrock/anthropic.claude-v2",
			"gcp-vertex": "vertex_ai/gemini-1.5-pro",
			ollama: "ollama/llama2",
			openrouter: "openrouter/openai/gpt-4",
		};
		return modelByProvider[normalizedProvider] ?? "claude-3-5-sonnet-20241022";
	}
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return value !== null && typeof value === "object" && !Array.isArray(value);
}
