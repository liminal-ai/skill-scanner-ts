import { randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

import { generateText } from "ai";

import { SkillScannerConstants } from "../../config/constants.js";
import { ScanPolicy } from "../../policy/scan-policy.js";
import { ThreatMapping } from "../../threats/threat-mapping.js";
import { Finding, severityValues, threatCategoryValues, type Finding as FindingType } from "../../types/models.js";
import type { Skill } from "../../types/skill.js";
import { BaseAnalyzer } from "./base.js";
import { ProviderConfig } from "./llm/provider-config.js";

function asRecord(value: unknown): Record<string, unknown> {
	if (value !== null && typeof value === "object" && !Array.isArray(value)) {
		return { ...(value as Record<string, unknown>) };
	}
	return {};
}

function asArrayOfRecords(value: unknown): Array<Record<string, unknown>> {
	if (!Array.isArray(value)) {
		return [];
	}
	return value.filter((item): item is Record<string, unknown> => item !== null && typeof item === "object");
}

function asNumberArray(value: unknown): number[] {
	if (!Array.isArray(value)) {
		return [];
	}
	return value.filter((item): item is number => typeof item === "number");
}

function asSeverity(value: unknown, fallback: FindingType["severity"] = "MEDIUM"): FindingType["severity"] {
	if (typeof value !== "string") {
		return fallback;
	}
	const normalized = value.toUpperCase();
	return severityValues.includes(normalized as FindingType["severity"])
		? (normalized as FindingType["severity"])
		: fallback;
}

function asCategory(value: unknown): FindingType["category"] {
	if (typeof value !== "string") {
		return "policy_violation";
	}
	return threatCategoryValues.includes(value as FindingType["category"])
		? (value as FindingType["category"])
		: "policy_violation";
}

function getExtension(path: string): string {
	const lastDotIndex = path.lastIndexOf(".");
	if (lastDotIndex < 0) {
		return "";
	}
	return path.slice(lastDotIndex).toLowerCase();
}

export interface MetaAnalysisResultOptions {
	validatedFindings?: Array<Record<string, unknown>>;
	falsePositives?: Array<Record<string, unknown>>;
	missedThreats?: Array<Record<string, unknown>>;
	priorityOrder?: number[];
	correlations?: Array<Record<string, unknown>>;
	recommendations?: Array<Record<string, unknown>>;
	overallRiskAssessment?: Record<string, unknown>;
}

export class MetaAnalysisResult {
	public validatedFindings: Array<Record<string, unknown>>;
	public falsePositives: Array<Record<string, unknown>>;
	public missedThreats: Array<Record<string, unknown>>;
	public priorityOrder: number[];
	public correlations: Array<Record<string, unknown>>;
	public recommendations: Array<Record<string, unknown>>;
	public overallRiskAssessment: Record<string, unknown>;

	public constructor(options: MetaAnalysisResultOptions = {}) {
		this.validatedFindings = options.validatedFindings ?? [];
		this.falsePositives = options.falsePositives ?? [];
		this.missedThreats = options.missedThreats ?? [];
		this.priorityOrder = options.priorityOrder ?? [];
		this.correlations = options.correlations ?? [];
		this.recommendations = options.recommendations ?? [];
		this.overallRiskAssessment = options.overallRiskAssessment ?? {};
	}

	public toDict(): Record<string, unknown> {
		return {
			validated_findings: this.validatedFindings,
			false_positives: this.falsePositives,
			missed_threats: this.missedThreats,
			priority_order: this.priorityOrder,
			correlations: this.correlations,
			recommendations: this.recommendations,
			overall_risk_assessment: this.overallRiskAssessment,
			summary: {
				total_original: this.validatedFindings.length + this.falsePositives.length,
				validated_count: this.validatedFindings.length,
				false_positive_count: this.falsePositives.length,
				missed_threats_count: this.missedThreats.length,
				recommendations_count: this.recommendations.length,
			},
		};
	}

	public to_dict(): Record<string, unknown> {
		return this.toDict();
	}

	public getValidatedFindings(skill: Skill): FindingType[] {
		const findings: FindingType[] = [];
		for (const findingData of this.validatedFindings) {
			try {
				const metadata = asRecord(findingData.metadata);
				if (typeof findingData.confidence === "string") {
					metadata.meta_confidence = findingData.confidence;
				}
				if (typeof findingData.confidence_reason === "string") {
					metadata.meta_confidence_reason = findingData.confidence_reason;
				}
				if (typeof findingData.exploitability === "string") {
					metadata.meta_exploitability = findingData.exploitability;
				}
				if (typeof findingData.impact === "string") {
					metadata.meta_impact = findingData.impact;
				}
				if (typeof findingData.priority_rank === "number") {
					metadata.meta_priority_rank = findingData.priority_rank;
				}
				metadata.meta_validated = true;

				findings.push(
					new Finding({
						id: typeof findingData.id === "string" ? findingData.id : `meta_${skill.name}_${String(findings.length)}`,
						ruleId: typeof findingData.rule_id === "string" ? findingData.rule_id : "META_VALIDATED",
						category: asCategory(findingData.category),
						severity: asSeverity(findingData.severity),
						title: typeof findingData.title === "string" ? findingData.title : "",
						description: typeof findingData.description === "string" ? findingData.description : "",
						filePath: typeof findingData.file_path === "string" ? findingData.file_path : null,
						lineNumber: typeof findingData.line_number === "number" ? findingData.line_number : null,
						snippet: typeof findingData.snippet === "string" ? findingData.snippet : null,
						remediation: typeof findingData.remediation === "string" ? findingData.remediation : null,
						analyzer: "meta",
						metadata,
					}),
				);
			} catch {}
		}

		return findings;
	}

	public get_validated_findings(_skill: Skill): FindingType[] {
		return this.getValidatedFindings(_skill);
	}

	public getMissedThreats(skill: Skill): FindingType[] {
		const findings: FindingType[] = [];
		for (const [index, threatData] of this.missedThreats.entries()) {
			try {
				const aitechCode = typeof threatData.aitech === "string" ? threatData.aitech : null;
				const category = asCategory(
					aitechCode !== null
						? ThreatMapping.getThreatCategoryFromAitech(aitechCode)
						: (threatData.category ?? "policy_violation"),
				);
				findings.push(
					new Finding({
						id: `meta_missed_${skill.name}_${String(index)}`,
						ruleId: "META_DETECTED",
						category,
						severity: asSeverity(threatData.severity, "HIGH"),
						title: typeof threatData.title === "string" ? threatData.title : "Threat detected by meta-analysis",
						description: typeof threatData.description === "string" ? threatData.description : "",
						filePath: typeof threatData.file_path === "string" ? threatData.file_path : null,
						lineNumber: typeof threatData.line_number === "number" ? threatData.line_number : null,
						snippet: typeof threatData.evidence === "string" ? threatData.evidence : null,
						remediation: typeof threatData.remediation === "string" ? threatData.remediation : null,
						analyzer: "meta",
						metadata: {
							meta_detected: true,
							detection_reason: typeof threatData.detection_reason === "string" ? threatData.detection_reason : "",
							meta_confidence: typeof threatData.confidence === "string" ? threatData.confidence : "MEDIUM",
							aitech: aitechCode,
						},
					}),
				);
			} catch {}
		}
		return findings;
	}

	public get_missed_threats(_skill: Skill): FindingType[] {
		return this.getMissedThreats(_skill);
	}
}

export interface MetaAnalyzerOptions {
	model?: string | null;
	apiKey?: string | null;
	maxTokens?: number;
	temperature?: number;
	maxRetries?: number;
	timeout?: number;
	baseUrl?: string | null;
	apiVersion?: string | null;
	awsRegion?: string | null;
	awsProfile?: string | null;
	awsSessionToken?: string | null;
	policy?: ScanPolicy;
}

export class MetaAnalyzer extends BaseAnalyzer {
	public readonly llmPolicy: ScanPolicy["llmAnalysis"];
	public readonly model: string;
	public readonly apiKey: string | null;
	public readonly maxTokens: number;
	public readonly temperature: number;
	public readonly maxRetries: number;
	public readonly timeout: number;
	public readonly baseUrl: string | null;
	public readonly apiVersion: string | null;
	public readonly awsRegion: string | null;
	public readonly awsProfile: string | null;
	public readonly awsSessionToken: string | null;
	public systemPrompt: string;

	public constructor(options: MetaAnalyzerOptions = {}) {
		const policy = options.policy ?? ScanPolicy.default();
		super("meta_analyzer", policy);
		this.llmPolicy = policy.llmAnalysis;
		this.apiKey =
			options.apiKey ?? process.env.SKILL_SCANNER_META_LLM_API_KEY ?? process.env.SKILL_SCANNER_LLM_API_KEY ?? null;
		this.model =
			options.model ??
			process.env.SKILL_SCANNER_META_LLM_MODEL ??
			process.env.SKILL_SCANNER_LLM_MODEL ??
			"claude-3-5-sonnet-20241022";
		this.maxTokens = options.maxTokens ?? 8_192;
		this.temperature = options.temperature ?? 0.1;
		this.maxRetries = options.maxRetries ?? 3;
		this.timeout = options.timeout ?? 180;
		this.baseUrl =
			options.baseUrl ?? process.env.SKILL_SCANNER_META_LLM_BASE_URL ?? process.env.SKILL_SCANNER_LLM_BASE_URL ?? null;
		this.apiVersion =
			options.apiVersion ??
			process.env.SKILL_SCANNER_META_LLM_API_VERSION ??
			process.env.SKILL_SCANNER_LLM_API_VERSION ??
			null;
		this.awsRegion = options.awsRegion ?? null;
		this.awsProfile = options.awsProfile ?? null;
		this.awsSessionToken = options.awsSessionToken ?? null;
		this.systemPrompt = "";
		this._loadPrompts();
	}

	public analyze(_skill: Skill): FindingType[] {
		console.warn(
			`MetaAnalyzer.analyze() was called directly for skill '${_skill.name}'. Use analyzeWithFindings() for proper meta-analysis.`,
		);
		return [];
	}

	public async analyzeWithFindings(
		_skill: Skill,
		_originalFindings: FindingType[],
		_analyzersUsed: string[] = [],
	): Promise<MetaAnalysisResult> {
		if (_originalFindings.length === 0) {
			return new MetaAnalysisResult({
				overallRiskAssessment: {
					risk_level: "SAFE",
					summary: "No security findings to analyze - skill appears safe.",
				},
			});
		}

		const findings = [..._originalFindings];
		const randomId = randomBytes(16).toString("hex");
		const startTag = `<!---SKILL_CONTENT_START_${randomId}--->`;
		const endTag = `<!---SKILL_CONTENT_END_${randomId}--->`;
		const [skillContext, budgetSkipped] = this._buildSkillContext(_skill);

		const llmPolicy = this.llmPolicy;
		for (const item of budgetSkipped) {
			const thresholdName = typeof item.threshold_name === "string" ? item.threshold_name : "";
			const thresholdLeaf = thresholdName.split(".").at(-1);
			const thresholdValue =
				thresholdLeaf !== undefined ? (llmPolicy as unknown as Record<string, unknown>)[thresholdLeaf] : undefined;
			const formattedThreshold =
				typeof thresholdValue === "number" ? thresholdValue.toLocaleString() : String(thresholdValue ?? "?");

			findings.push(
				new Finding({
					id: `meta_budget_${String(item.path ?? "unknown")}`,
					ruleId: "LLM_CONTEXT_BUDGET_EXCEEDED",
					category: "policy_violation",
					severity: "INFO",
					title: `'${String(item.path ?? "unknown")}' excluded from meta-analysis (${Number(item.size ?? 0).toLocaleString()} chars)`,
					description: String(item.reason ?? "Excluded from meta-analysis due to context budget policy."),
					filePath: String(item.path ?? "unknown"),
					remediation:
						thresholdLeaf === undefined
							? "Increase llm_analysis limits or llm_analysis.meta_budget_multiplier in your scan policy."
							: `Increase ${thresholdName} (currently ${formattedThreshold} x ${llmPolicy.metaBudgetMultiplier}) or llm_analysis.meta_budget_multiplier in your scan policy.`,
					analyzer: "meta_analyzer",
				}),
			);
		}

		const findingsData = this._serializeFindings(findings);
		const userPrompt = this._buildUserPrompt(_skill, skillContext, findingsData, _analyzersUsed, startTag, endTag);

		try {
			const response = await this._makeLlmRequest(this.systemPrompt, userPrompt);
			const result = this._parseResponse(response, findings);
			return await this._coverRemainingFindings(
				result,
				findings,
				_skill,
				skillContext,
				_analyzersUsed,
				startTag,
				endTag,
			);
		} catch (error) {
			const message = error instanceof Error ? error.message : String(error);
			return new MetaAnalysisResult({
				validatedFindings: findings.map((finding) => this._findingToDict(finding)),
				overallRiskAssessment: {
					risk_level: "UNKNOWN",
					summary: `Meta-analysis failed: ${message}. Original findings preserved.`,
				},
			});
		}
	}

	public async analyze_with_findings(
		_skill: Skill,
		_originalFindings: FindingType[],
		_analyzersUsed: string[] = [],
	): Promise<MetaAnalysisResult> {
		return this.analyzeWithFindings(_skill, _originalFindings, _analyzersUsed);
	}

	public _loadPrompts(): void {
		try {
			const promptPath = resolve(SkillScannerConstants.DATA_DIR, "prompts", "skill_meta_analysis_prompt.md");
			if (existsSync(promptPath)) {
				const prompt = readFileSync(promptPath, "utf-8");
				if (prompt.trim().length > 0) {
					this.systemPrompt = prompt;
					return;
				}
			}
		} catch {
			// Falls through to default prompt.
		}
		this.systemPrompt = this._getDefaultSystemPrompt();
	}

	public _load_prompts(): void {
		this._loadPrompts();
	}

	public _getDefaultSystemPrompt(): string {
		return "You are a senior security analyst performing meta-analysis on Agent Skill security findings. Respond with JSON containing validated_findings, false_positives, missed_threats, priority_order, correlations, recommendations, and overall_risk_assessment.";
	}

	public _get_default_system_prompt(): string {
		return this._getDefaultSystemPrompt();
	}

	public _buildSkillContext(_skill: Skill): [string, Array<Record<string, unknown>>] {
		const maxInstructionChars = this.policy.metaMaxInstructionBodyChars;
		const maxCodeFileChars = this.policy.metaMaxCodeFileChars;
		const maxTotalPromptChars = this.policy.metaMaxTotalPromptChars;
		const skipped: Array<Record<string, unknown>> = [];
		const lines: string[] = [];
		let totalSize = 0;

		lines.push(`## Skill: ${_skill.name}`);
		lines.push(`**Description:** ${String(_skill.description ?? "")}`);
		lines.push(`**Directory:** ${_skill.directory}`);
		lines.push("");

		lines.push("### Manifest");
		lines.push(`- License: ${_skill.manifest.license ?? "Not specified"}`);
		lines.push(`- Compatibility: ${_skill.manifest.compatibility ?? "Not specified"}`);
		const allowedTools = Array.isArray(_skill.manifest.allowedTools)
			? _skill.manifest.allowedTools
			: typeof _skill.manifest.allowedTools === "string"
				? [_skill.manifest.allowedTools]
				: [];
		lines.push(`- Allowed Tools: ${allowedTools.length > 0 ? allowedTools.join(", ") : "Not specified"}`);
		lines.push("");

		lines.push("### SKILL.md Instructions (Full)");
		const instructionSize = _skill.instructionBody.length;
		if (instructionSize > maxInstructionChars) {
			skipped.push({
				path: "SKILL.md (instruction body)",
				size: instructionSize,
				reason: `instruction body (${instructionSize.toLocaleString()} chars) exceeds meta limit (${maxInstructionChars.toLocaleString()} = ${this.llmPolicy.maxInstructionBodyChars.toLocaleString()} x ${this.llmPolicy.metaBudgetMultiplier})`,
				threshold_name: "llm_analysis.max_instruction_body_chars",
			});
			lines.push("*(instruction body excluded - exceeds budget)*");
		} else {
			lines.push(`\`\`\`markdown\n${_skill.instructionBody}\n\`\`\``);
			totalSize += instructionSize;
		}
		lines.push("");

		lines.push("### Files in Skill Package");
		for (const skillFile of _skill.files) {
			lines.push(`- ${skillFile.relativePath} (${skillFile.fileType}, ${skillFile.sizeBytes} bytes)`);
		}
		lines.push("");

		lines.push("### File Contents");
		const codeExtensions = new Set([
			".py",
			".sh",
			".bash",
			".js",
			".ts",
			".rb",
			".pl",
			".yaml",
			".yml",
			".json",
			".toml",
		]);
		for (const skillFile of _skill.files) {
			const extension = getExtension(skillFile.relativePath);
			const isCodeType = skillFile.fileType === "python" || skillFile.fileType === "bash";
			if (!codeExtensions.has(extension) && !isCodeType) {
				continue;
			}

			try {
				const content =
					typeof skillFile.content === "string"
						? skillFile.content
						: existsSync(skillFile.path)
							? readFileSync(skillFile.path, "utf-8")
							: "";
				if (content.length === 0) {
					continue;
				}

				const fileSize = content.length;
				if (fileSize > maxCodeFileChars) {
					skipped.push({
						path: skillFile.relativePath,
						size: fileSize,
						reason: `file size (${fileSize.toLocaleString()} chars) exceeds meta per-file limit (${maxCodeFileChars.toLocaleString()} = ${this.llmPolicy.maxCodeFileChars.toLocaleString()} x ${this.llmPolicy.metaBudgetMultiplier})`,
						threshold_name: "llm_analysis.max_code_file_chars",
					});
					continue;
				}

				if (totalSize + fileSize > maxTotalPromptChars) {
					skipped.push({
						path: skillFile.relativePath,
						size: fileSize,
						reason: `including this file would exceed the meta total prompt budget (${(totalSize + fileSize).toLocaleString()} > ${maxTotalPromptChars.toLocaleString()} = ${this.llmPolicy.maxTotalPromptChars.toLocaleString()} x ${this.llmPolicy.metaBudgetMultiplier})`,
						threshold_name: "llm_analysis.max_total_prompt_chars",
					});
					continue;
				}

				lines.push("");
				lines.push(`#### ${skillFile.relativePath}`);
				lines.push(`\`\`\`${extension.replace(".", "") || "text"}\n${content}\n\`\`\``);
				totalSize += fileSize;
			} catch {}
		}
		lines.push("");

		if (_skill.referencedFiles.length > 0) {
			lines.push("### Referenced Files");
			for (const referencedFile of _skill.referencedFiles) {
				lines.push(`- ${referencedFile}`);
			}
			lines.push("");
		}

		return [lines.join("\n"), skipped];
	}

	public _build_skill_context(_skill: Skill): [string, Array<Record<string, unknown>>] {
		return this._buildSkillContext(_skill);
	}

	public _serializeFindings(_findings: FindingType[]): string {
		const findingsList = _findings.map((finding, index) => ({
			_index: index,
			id: finding.id,
			rule_id: finding.ruleId,
			category: finding.category,
			severity: finding.severity,
			title: finding.title,
			description: finding.description,
			file_path: finding.filePath,
			line_number: finding.lineNumber,
			snippet: finding.snippet ? finding.snippet.slice(0, 200) : null,
			analyzer: finding.analyzer,
		}));
		return JSON.stringify(findingsList, null, 2);
	}

	public _serialize_findings(_findings: FindingType[]): string {
		return this._serializeFindings(_findings);
	}

	public _findingToDict(_finding: FindingType): Record<string, unknown> {
		return {
			id: _finding.id,
			rule_id: _finding.ruleId,
			category: _finding.category,
			severity: _finding.severity,
			title: _finding.title,
			description: _finding.description,
			file_path: _finding.filePath,
			line_number: _finding.lineNumber,
			snippet: _finding.snippet,
			remediation: _finding.remediation,
			analyzer: _finding.analyzer,
			metadata: _finding.metadata,
		};
	}

	public _finding_to_dict(_finding: FindingType): Record<string, unknown> {
		return this._findingToDict(_finding);
	}

	public _buildUserPrompt(
		_skill: Skill,
		_contextSummary: string,
		_serializedFindings: string,
		_analyzersUsed: string[],
		_startTag = "<!---SKILL_CONTENT_START--->",
		_endTag = "<!---SKILL_CONTENT_END--->",
	): string {
		const numFindings = _serializedFindings.match(/"_index"/gu)?.length ?? 0;
		return `## Meta-Analysis Request

You have ${String(numFindings)} findings from ${String(_analyzersUsed.length)} analyzers. Your job is to **filter the noise and prioritize what matters**.

**IMPORTANT**: You have FULL ACCESS to the skill content below - including complete SKILL.md and all code files. Use this to VERIFY findings are accurate.

### Analyzers Used
${_analyzersUsed.join(", ")}

### Skill Context (FULL CONTENT)
${_startTag}
${_contextSummary}
${_endTag}

### Findings from Analyzers (${String(numFindings)} total)
\`\`\`json
${_serializedFindings}
\`\`\`

### Your Task (IN ORDER OF IMPORTANCE)

1. **CORRELATE AND GROUP** (Most Important)
   - Group related findings into \`correlations\` (e.g., consecutive YARA hits = 1 group, pipeline + static findings about the same chain = 1 group)
   - Keep ALL grouped findings in \`validated_findings\` — correlations are for GROUPING, not removing

2. **FILTER GENUINE FALSE POSITIVES**
   - VERIFY each finding against the actual code above
   - Only mark as FP if the code is genuinely benign (keyword in comment, safe library use, internal file read)
   - Do NOT mark a finding as FP just because another analyzer already covers it

3. **PRIORITIZE BY ACTUAL RISK**
   - Put highest-priority remediation at index 0 in \`priority_order\`
   - CRITICAL: Active data exfiltration, credential theft, prompt injection
   - HIGH: Command injection, system modification
   - MEDIUM: Potential issues requiring context

4. **MAKE ACTIONABLE RECOMMENDATIONS**
   - Every recommendation needs a specific fix
   - "Don't do X" is not actionable. "Replace X with Y" is actionable.

5. **DETECT MISSED THREATS** (ONLY if obvious)
   - Leave \`missed_threats\` EMPTY unless something critical was clearly missed.

**IMPORTANT: COMPACT OUTPUT FORMAT**
- Use COMPACT format for \`validated_findings\`: only \`_index\`, \`confidence\`, \`confidence_reason\`, \`exploitability\`, \`impact\`.
- Output \`overall_risk_assessment\` and \`correlations\` FIRST in the JSON (before large arrays).
- Classify every finding (\`_index\` 0 to ${String(numFindings - 1)}) into either \`validated_findings\` or \`false_positives\`.

Respond with a JSON object containing \`validated_findings\`, \`false_positives\`, \`missed_threats\`, \`priority_order\`, \`correlations\`, \`recommendations\`, and \`overall_risk_assessment\`.`;
	}

	public _build_user_prompt(
		_skill: Skill,
		_contextSummary: string,
		_serializedFindings: string,
		_analyzersUsed: string[],
	): string {
		return this._buildUserPrompt(_skill, _contextSummary, _serializedFindings, _analyzersUsed);
	}

	public _parseResponse(_response: string, _originalFindings: FindingType[]): MetaAnalysisResult {
		try {
			const jsonData = this._extractJsonFromResponse(_response);
			const result = new MetaAnalysisResult({
				validatedFindings: asArrayOfRecords(jsonData.validated_findings),
				falsePositives: asArrayOfRecords(jsonData.false_positives),
				missedThreats: asArrayOfRecords(jsonData.missed_threats),
				priorityOrder: asNumberArray(jsonData.priority_order),
				correlations: asArrayOfRecords(jsonData.correlations),
				recommendations: asArrayOfRecords(jsonData.recommendations),
				overallRiskAssessment: asRecord(jsonData.overall_risk_assessment),
			});
			this._enrichFindings(result, _originalFindings);
			return result;
		} catch {
			return new MetaAnalysisResult({
				validatedFindings: _originalFindings.map((finding) => this._findingToDict(finding)),
				overallRiskAssessment: {
					risk_level: "UNKNOWN",
					summary: "Failed to parse meta-analysis response",
				},
			});
		}
	}

	public _parse_response(_response: string, _originalFindings: FindingType[]): MetaAnalysisResult {
		return this._parseResponse(_response, _originalFindings);
	}

	public _extractJsonFromResponse(_response: string): Record<string, unknown> {
		const response = _response.trim();
		if (response.length === 0) {
			throw new Error("Empty response from LLM");
		}

		try {
			return asRecord(JSON.parse(response));
		} catch {
			// Continue to fallback strategies.
		}

		const markdownMatch = /```json\s*([\s\S]*?)```/iu.exec(_response);
		if (markdownMatch?.[1]) {
			try {
				return asRecord(JSON.parse(markdownMatch[1].trim()));
			} catch {
				// Continue to brace scanning.
			}
		}

		const startIndex = _response.indexOf("{");
		if (startIndex >= 0) {
			let depth = 0;
			for (let index = startIndex; index < _response.length; index += 1) {
				const char = _response[index];
				if (char === "{") {
					depth += 1;
				} else if (char === "}") {
					depth -= 1;
					if (depth === 0) {
						const candidate = _response.slice(startIndex, index + 1);
						return asRecord(JSON.parse(candidate));
					}
				}
			}
		}

		try {
			if (startIndex >= 0) {
				const jsonFragment = _response.slice(startIndex);
				const openBraces = countCharacter(jsonFragment, "{") - countCharacter(jsonFragment, "}");
				const openBrackets = countCharacter(jsonFragment, "[") - countCharacter(jsonFragment, "]");

				if (openBraces > 0 || openBrackets > 0) {
					const lastGood = Math.max(
						jsonFragment.lastIndexOf("},"),
						jsonFragment.lastIndexOf("],"),
						jsonFragment.lastIndexOf("}"),
					);
					if (lastGood > 0) {
						let repaired = jsonFragment.slice(0, lastGood + 1);
						repaired += "]}".repeat(Math.max(0, openBrackets));
						const remainingOpenBraces = countCharacter(repaired, "{") - countCharacter(repaired, "}");
						if (remainingOpenBraces > 0) {
							repaired += "}".repeat(remainingOpenBraces);
						}
						return asRecord(JSON.parse(repaired));
					}
				}
			}
		} catch {
			// Continue to final error.
		}

		throw new Error("No valid JSON found in response");
	}

	public _extract_json_from_response(_response: string): Record<string, unknown> {
		return this._extractJsonFromResponse(_response);
	}

	public _enrichFindings(_result: MetaAnalysisResult, _originalFindings: FindingType[]): void {
		const originalLookup = new Map<number, Record<string, unknown>>();
		for (const [index, finding] of _originalFindings.entries()) {
			originalLookup.set(index, this._findingToDict(finding));
		}

		for (const finding of _result.validatedFindings) {
			const index = typeof finding._index === "number" ? finding._index : null;
			if (index === null) {
				continue;
			}
			const original = originalLookup.get(index);
			if (!original) {
				continue;
			}
			for (const [key, value] of Object.entries(original)) {
				if (!(key in finding)) {
					finding[key] = value;
				}
			}
		}

		for (const finding of _result.falsePositives) {
			const index = typeof finding._index === "number" ? finding._index : null;
			if (index === null) {
				continue;
			}
			const original = originalLookup.get(index);
			if (!original) {
				continue;
			}
			for (const [key, value] of Object.entries(original)) {
				if (!(key in finding)) {
					finding[key] = value;
				}
			}
		}
	}

	public _enrich_findings(_result: MetaAnalysisResult, _originalFindings: FindingType[]): void {
		this._enrichFindings(_result, _originalFindings);
	}

	public async _coverRemainingFindings(
		_result: MetaAnalysisResult,
		_originalFindings: FindingType[],
		_skill?: Skill,
		_skillContext?: string,
		_analyzersUsed: string[] = [],
		_startTag?: string,
		_endTag?: string,
	): Promise<MetaAnalysisResult> {
		const allIndices = new Set<number>(_originalFindings.map((_, index) => index));
		const covered = new Set<number>();

		for (const finding of _result.validatedFindings) {
			if (typeof finding._index === "number") {
				covered.add(finding._index);
			}
		}
		for (const finding of _result.falsePositives) {
			if (typeof finding._index === "number") {
				covered.add(finding._index);
			}
		}

		const remaining = [...allIndices].filter((index) => !covered.has(index)).sort((left, right) => left - right);
		if (remaining.length === 0) {
			return _result;
		}

		const remainingFindings = remaining
			.map((index) => _originalFindings[index])
			.filter((value): value is FindingType => value !== undefined);
		const remainingData = remainingFindings.map((finding, arrayIndex) => ({
			_index: remaining[arrayIndex],
			rule_id: finding.ruleId,
			category: finding.category,
			severity: finding.severity,
			title: finding.title,
			description: finding.description.slice(0, 200),
			file_path: finding.filePath,
			analyzer: finding.analyzer,
		}));
		const remainingJson = JSON.stringify(remainingData, null, 2);

		const skillName = _skill?.name ?? "unknown-skill";
		const skillDescription = _skill?.description ?? "";
		const startTag = _startTag ?? "<!---SKILL_CONTENT_START--->";
		const endTag = _endTag ?? "<!---SKILL_CONTENT_END--->";
		const contextSummary = _skillContext ?? "";

		const followupPrompt = `## Follow-Up: Classify Remaining Findings

The previous analysis covered ${String(covered.size)}/${String(_originalFindings.length)} findings. The following ${String(remaining.length)} findings were NOT classified.

Classify each into EITHER \`validated_findings\` or \`false_positives\`.

### Analyzers Used
${_analyzersUsed.join(", ")}

### Skill Context
${startTag}
Skill: ${skillName}
Description: ${skillDescription}

${contextSummary}
${endTag}

### Unclassified Findings
\`\`\`json
${remainingJson}
\`\`\`

Respond with a JSON object. Use COMPACT format for validated entries:
\`\`\`json
{
  "validated_findings": [
    {"_index": N, "confidence": "HIGH|MEDIUM|LOW", "confidence_reason": "brief reason", "exploitability": "brief", "impact": "brief"}
  ],
  "false_positives": [
    {"_index": N, "false_positive_reason": "brief reason"}
  ]
}
\`\`\`
Every \`_index\` above MUST appear in exactly one list.`;

		try {
			const followupResponse = await this._makeLlmRequest(this.systemPrompt, followupPrompt);
			const followupResult = this._parseResponse(followupResponse, _originalFindings);
			_result.validatedFindings.push(...followupResult.validatedFindings);
			_result.falsePositives.push(...followupResult.falsePositives);
		} catch {
			// Best-effort follow-up; pass through original result on failure.
		}

		return _result;
	}

	public async _cover_remaining_findings(
		_result: MetaAnalysisResult,
		_originalFindings: FindingType[],
		_skill?: Skill,
		_skillContext?: string,
		_analyzersUsed: string[] = [],
		_startTag?: string,
		_endTag?: string,
	): Promise<MetaAnalysisResult> {
		return this._coverRemainingFindings(
			_result,
			_originalFindings,
			_skill,
			_skillContext,
			_analyzersUsed,
			_startTag,
			_endTag,
		);
	}

	public async _makeLlmRequest(_systemPrompt: string, _userPrompt: string): Promise<string> {
		const model = ProviderConfig.getModel({
			llmModel: this.model,
			llmProviderApiKey: this.apiKey,
			llmBaseUrl: this.baseUrl,
			llmApiVersion: this.apiVersion,
			awsRegionName: this.awsRegion ?? undefined,
			awsProfileName: this.awsProfile,
			awsSessionToken: this.awsSessionToken,
		});

		let lastError: unknown = null;
		for (let attempt = 0; attempt < this.maxRetries; attempt += 1) {
			try {
				const response = await generateText({
					model: model as never,
					system: _systemPrompt,
					prompt: _userPrompt,
					temperature: this.temperature,
					maxOutputTokens: this.maxTokens,
					timeout: this.timeout * 1000,
				});

				return response.text ?? "";
			} catch (error) {
				lastError = error;
				const errorMessage = error instanceof Error ? error.message.toLowerCase() : String(error).toLowerCase();
				const isRetryable = [
					"timeout",
					"tls",
					"connection",
					"network",
					"rate limit",
					"throttle",
					"429",
					"503",
					"504",
				].some((token) => errorMessage.includes(token));
				if (attempt < this.maxRetries - 1 && isRetryable) {
					await sleep(2 ** attempt * 1000);
					continue;
				}
				throw error;
			}
		}

		if (lastError instanceof Error) {
			throw lastError;
		}
		throw new Error("All retries exhausted");
	}

	public async _make_llm_request(_systemPrompt: string, _userPrompt: string): Promise<string> {
		return this._makeLlmRequest(_systemPrompt, _userPrompt);
	}
}

export function applyMetaAnalysisToResults(
	_originalFindings: FindingType[],
	_metaResult: MetaAnalysisResult,
	_skill: Skill,
): FindingType[] {
	const falsePositiveLookup = new Map<number, { reason: string; confidence?: unknown }>();
	for (const falsePositive of _metaResult.falsePositives) {
		const index = typeof falsePositive._index === "number" ? falsePositive._index : null;
		if (index === null) {
			continue;
		}
		falsePositiveLookup.set(index, {
			reason:
				typeof falsePositive.reason === "string"
					? falsePositive.reason
					: typeof falsePositive.false_positive_reason === "string"
						? falsePositive.false_positive_reason
						: "Identified as likely false positive",
			confidence: falsePositive.confidence,
		});
	}

	const enrichmentLookup = new Map<number, Record<string, unknown>>();
	for (const validatedFinding of _metaResult.validatedFindings) {
		const index = typeof validatedFinding._index === "number" ? validatedFinding._index : null;
		if (index === null) {
			continue;
		}
		enrichmentLookup.set(index, {
			meta_validated: true,
			meta_confidence: validatedFinding.confidence,
			meta_confidence_reason: validatedFinding.confidence_reason,
			meta_exploitability: validatedFinding.exploitability,
			meta_impact: validatedFinding.impact,
		});
	}

	const priorityLookup = new Map<number, number>();
	for (const [rank, findingIndex] of _metaResult.priorityOrder.entries()) {
		priorityLookup.set(findingIndex, rank + 1);
	}

	const resultFindings: FindingType[] = [];
	for (const [index, finding] of _originalFindings.entries()) {
		if (falsePositiveLookup.has(index)) {
			const falsePositiveData = falsePositiveLookup.get(index);
			finding.metadata.meta_false_positive = true;
			finding.metadata.meta_reason = falsePositiveData?.reason;
			if (falsePositiveData?.confidence !== undefined) {
				finding.metadata.meta_confidence = falsePositiveData.confidence;
			}
		} else {
			finding.metadata.meta_false_positive = false;
			const enrichment = enrichmentLookup.get(index);
			if (enrichment) {
				for (const [key, value] of Object.entries(enrichment)) {
					if (value !== undefined) {
						finding.metadata[key] = value;
					}
				}
			} else {
				finding.metadata.meta_reviewed = true;
			}
		}

		if (priorityLookup.has(index)) {
			finding.metadata.meta_priority = priorityLookup.get(index);
		}

		resultFindings.push(finding);
	}

	for (const missedFinding of _metaResult.getMissedThreats(_skill)) {
		missedFinding.metadata.meta_false_positive = false;
		resultFindings.push(missedFinding);
	}

	return resultFindings;
}

function countCharacter(value: string, target: string): number {
	let count = 0;
	for (const character of value) {
		if (character === target) {
			count += 1;
		}
	}
	return count;
}

function sleep(milliseconds: number): Promise<void> {
	return new Promise((resolve) => {
		setTimeout(resolve, milliseconds);
	});
}

export function apply_meta_analysis_to_results(
	_originalFindings: FindingType[],
	_metaResult: MetaAnalysisResult,
	_skill: Skill,
): FindingType[] {
	return applyMetaAnalysisToResults(_originalFindings, _metaResult, _skill);
}
