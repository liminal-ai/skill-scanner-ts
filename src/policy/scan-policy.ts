import { existsSync, readFileSync, writeFileSync } from "node:fs";

import { resolve } from "pathe";
import yaml from "yaml";

import { SkillScannerConstants } from "../config/constants.js";
import type { Severity } from "../types/models.js";

const MAX_PATTERN_LENGTH = 1000;
const DEFAULT_POLICY_PATH = resolve(SkillScannerConstants.DATA_DIR, "default_policy.yaml");

const PRESET_POLICIES = {
	strict: resolve(SkillScannerConstants.DATA_DIR, "strict_policy.yaml"),
	balanced: DEFAULT_POLICY_PATH,
	permissive: resolve(SkillScannerConstants.DATA_DIR, "permissive_policy.yaml"),
} as const;

function asRecord(value: unknown): Record<string, unknown> {
	if (value !== null && typeof value === "object" && !Array.isArray(value)) {
		return value as Record<string, unknown>;
	}
	return {};
}

function asString(value: unknown, fallback = ""): string {
	return typeof value === "string" ? value : fallback;
}

function asBoolean(value: unknown, fallback: boolean): boolean {
	return typeof value === "boolean" ? value : fallback;
}

function asNumber(value: unknown, fallback: number): number {
	return typeof value === "number" ? value : fallback;
}

function asStringArray(value: unknown): string[] {
	if (!Array.isArray(value)) {
		return [];
	}
	return value.filter((item): item is string => typeof item === "string");
}

function asSet(value: unknown): Set<string> {
	return new Set(asStringArray(value));
}

function sortedSetValues(values: Set<string>): string[] {
	return [...values].sort((a, b) => a.localeCompare(b));
}

function safeCompile(pattern: string, flags = "", maxLength = MAX_PATTERN_LENGTH): RegExp | null {
	if (pattern.length > maxLength) {
		return null;
	}
	try {
		return new RegExp(pattern, flags);
	} catch {
		return null;
	}
}

export interface HiddenFilePolicy {
	benignDotfiles: Set<string>;
	benignDotdirs: Set<string>;
}

export interface PipelinePolicy {
	knownInstallerDomains: Set<string>;
	benignPipeTargets: string[];
	docPathIndicators: Set<string>;
	demoteInDocs: boolean;
	demoteInstructional: boolean;
	checkKnownInstallers: boolean;
	dedupeEquivalentPipelines: boolean;
	compoundFetchRequireDownloadIntent: boolean;
	compoundFetchFilterApiRequests: boolean;
	compoundFetchFilterShellWrappedFetch: boolean;
	compoundFetchExecPrefixes: string[];
	compoundFetchExecCommands: string[];
	exfilHints: string[];
	apiDocTokens: string[];
}

export interface RuleScopingPolicy {
	skillMdAndScriptsOnly: Set<string>;
	skipInDocs: Set<string>;
	codeOnly: Set<string>;
	docPathIndicators: Set<string>;
	docFilenamePatterns: string[];
	dedupeReferenceAliases: boolean;
	dedupeDuplicateFindings: boolean;
	assetPromptInjectionSkipInDocs: boolean;
}

export interface CredentialPolicy {
	knownTestValues: Set<string>;
	placeholderMarkers: Set<string>;
}

export interface SystemCleanupPolicy {
	safeRmTargets: Set<string>;
}

export interface FileClassificationPolicy {
	inertExtensions: Set<string>;
	structuredExtensions: Set<string>;
	archiveExtensions: Set<string>;
	codeExtensions: Set<string>;
	skipInertExtensions: boolean;
	allowScriptShebangTextExtensions: boolean;
	scriptShebangExtensions: Set<string>;
}

export interface FileLimitsPolicy {
	maxFileCount: number;
	maxFileSizeBytes: number;
	maxReferenceDepth: number;
	maxNameLength: number;
	maxDescriptionLength: number;
	minDescriptionLength: number;
	maxYaraScanFileSizeBytes: number;
	maxLoaderFileSizeBytes: number;
}

export interface AnalysisThresholdsPolicy {
	zerowidthThresholdWithDecode: number;
	zerowidthThresholdAlone: number;
	analyzabilityLowRisk: number;
	analyzabilityMediumRisk: number;
	minDangerousLines: number;
	minConfidencePct: number;
	exceptionHandlerContextLines: number;
	shortMatchMaxChars: number;
	cyrillicCjkMinChars: number;
	homoglyphFilterMathContext: boolean;
	homoglyphMathAliases: string[];
	maxRegexPatternLength: number;
}

export interface SensitiveFilesPolicy {
	patterns: string[];
}

export interface CommandSafetyPolicy {
	safeCommands: Set<string>;
	cautionCommands: Set<string>;
	riskyCommands: Set<string>;
	dangerousCommands: Set<string>;
	dangerousArgPatterns: string[];
}

export interface AnalyzersPolicy {
	static: boolean;
	bytecode: boolean;
	pipeline: boolean;
}

export interface LlmAnalysisPolicy {
	maxInstructionBodyChars: number;
	maxCodeFileChars: number;
	maxReferencedFileChars: number;
	maxTotalPromptChars: number;
	maxOutputTokens: number;
	metaBudgetMultiplier: number;
}

export interface FindingOutputPolicy {
	dedupeExactFindings: boolean;
	dedupeSameIssuePerLocation: boolean;
	sameIssuePreferredAnalyzers: string[];
	sameIssueCollapseWithinAnalyzer: boolean;
	annotateSamePathRuleCooccurrence: boolean;
	attachPolicyFingerprint: boolean;
}

export interface SeverityOverride {
	ruleId: string;
	severity: Severity;
	reason: string;
}

export interface ScanPolicyOptions {
	policyName: string;
	policyVersion: string;
	presetBase: string;
	hiddenFiles: HiddenFilePolicy;
	pipeline: PipelinePolicy;
	ruleScoping: RuleScopingPolicy;
	credentials: CredentialPolicy;
	systemCleanup: SystemCleanupPolicy;
	fileClassification: FileClassificationPolicy;
	fileLimits: FileLimitsPolicy;
	analysisThresholds: AnalysisThresholdsPolicy;
	sensitiveFiles: SensitiveFilesPolicy;
	commandSafety: CommandSafetyPolicy;
	analyzers: AnalyzersPolicy;
	llmAnalysis: LlmAnalysisPolicy;
	findingOutput: FindingOutputPolicy;
	severityOverrides: SeverityOverride[];
	disabledRules: Set<string>;
}

export class ScanPolicy {
	public policyName: string;
	public policyVersion: string;
	public presetBase: string;
	public hiddenFiles: HiddenFilePolicy;
	public pipeline: PipelinePolicy;
	public ruleScoping: RuleScopingPolicy;
	public credentials: CredentialPolicy;
	public systemCleanup: SystemCleanupPolicy;
	public fileClassification: FileClassificationPolicy;
	public fileLimits: FileLimitsPolicy;
	public analysisThresholds: AnalysisThresholdsPolicy;
	public sensitiveFiles: SensitiveFilesPolicy;
	public commandSafety: CommandSafetyPolicy;
	public analyzers: AnalyzersPolicy;
	public llmAnalysis: LlmAnalysisPolicy;
	public findingOutput: FindingOutputPolicy;
	public severityOverrides: SeverityOverride[];
	public disabledRules: Set<string>;
	private docFilenameRegexCache: RegExp | null | undefined;
	private benignPipesCache: RegExp[] | undefined;

	constructor(options: Partial<ScanPolicyOptions> = {}) {
		this.policyName = options.policyName ?? "default";
		this.policyVersion = options.policyVersion ?? "1.0";
		this.presetBase = options.presetBase ?? "balanced";
		this.hiddenFiles = options.hiddenFiles ?? { benignDotfiles: new Set(), benignDotdirs: new Set() };
		this.pipeline = options.pipeline ?? {
			knownInstallerDomains: new Set(),
			benignPipeTargets: [],
			docPathIndicators: new Set(),
			demoteInDocs: true,
			demoteInstructional: true,
			checkKnownInstallers: true,
			dedupeEquivalentPipelines: true,
			compoundFetchRequireDownloadIntent: true,
			compoundFetchFilterApiRequests: true,
			compoundFetchFilterShellWrappedFetch: true,
			compoundFetchExecPrefixes: ["sudo", "env", "command", "time", "nohup", "nice"],
			compoundFetchExecCommands: ["bash", "sh", "zsh", "source", "python", "python3", "."],
			exfilHints: ["send", "upload", "transmit", "webhook", "slack", "exfil", "forward"],
			apiDocTokens: ["@app.", "app.", "router.", "route", "endpoint"],
		};
		this.ruleScoping = options.ruleScoping ?? {
			skillMdAndScriptsOnly: new Set(),
			skipInDocs: new Set(),
			codeOnly: new Set(),
			docPathIndicators: new Set(),
			docFilenamePatterns: [],
			dedupeReferenceAliases: true,
			dedupeDuplicateFindings: true,
			assetPromptInjectionSkipInDocs: true,
		};
		this.credentials = options.credentials ?? { knownTestValues: new Set(), placeholderMarkers: new Set() };
		this.systemCleanup = options.systemCleanup ?? { safeRmTargets: new Set() };
		this.fileClassification = options.fileClassification ?? {
			inertExtensions: new Set(),
			structuredExtensions: new Set(),
			archiveExtensions: new Set(),
			codeExtensions: new Set(),
			skipInertExtensions: true,
			allowScriptShebangTextExtensions: true,
			scriptShebangExtensions: new Set(),
		};
		this.fileLimits = options.fileLimits ?? {
			maxFileCount: 100,
			maxFileSizeBytes: 5_242_880,
			maxReferenceDepth: 5,
			maxNameLength: 64,
			maxDescriptionLength: 1_024,
			minDescriptionLength: 20,
			maxYaraScanFileSizeBytes: 52_428_800,
			maxLoaderFileSizeBytes: 10_485_760,
		};
		this.analysisThresholds = options.analysisThresholds ?? {
			zerowidthThresholdWithDecode: 50,
			zerowidthThresholdAlone: 200,
			analyzabilityLowRisk: 90,
			analyzabilityMediumRisk: 70,
			minDangerousLines: 5,
			minConfidencePct: 80,
			exceptionHandlerContextLines: 20,
			shortMatchMaxChars: 2,
			cyrillicCjkMinChars: 10,
			homoglyphFilterMathContext: true,
			homoglyphMathAliases: ["COMMON", "GREEK"],
			maxRegexPatternLength: 1_000,
		};
		this.sensitiveFiles = options.sensitiveFiles ?? { patterns: [] };
		this.commandSafety = options.commandSafety ?? {
			safeCommands: new Set(),
			cautionCommands: new Set(),
			riskyCommands: new Set(),
			dangerousCommands: new Set(),
			dangerousArgPatterns: [],
		};
		this.analyzers = options.analyzers ?? { static: true, bytecode: true, pipeline: true };
		this.llmAnalysis = options.llmAnalysis ?? {
			maxInstructionBodyChars: 20_000,
			maxCodeFileChars: 15_000,
			maxReferencedFileChars: 10_000,
			maxTotalPromptChars: 100_000,
			maxOutputTokens: 8_192,
			metaBudgetMultiplier: 3.0,
		};
		this.findingOutput = options.findingOutput ?? {
			dedupeExactFindings: true,
			dedupeSameIssuePerLocation: true,
			sameIssuePreferredAnalyzers: [
				"meta_analyzer",
				"llm_analyzer",
				"meta",
				"llm",
				"behavioral",
				"pipeline",
				"static",
				"yara",
				"analyzability",
			],
			sameIssueCollapseWithinAnalyzer: true,
			annotateSamePathRuleCooccurrence: true,
			attachPolicyFingerprint: true,
		};
		this.severityOverrides = options.severityOverrides ?? [];
		this.disabledRules = options.disabledRules ?? new Set();
		this.docFilenameRegexCache = undefined;
		this.benignPipesCache = undefined;
	}

	public get metaMaxInstructionBodyChars(): number {
		return Math.trunc(this.llmAnalysis.maxInstructionBodyChars * this.llmAnalysis.metaBudgetMultiplier);
	}

	public get metaMaxCodeFileChars(): number {
		return Math.trunc(this.llmAnalysis.maxCodeFileChars * this.llmAnalysis.metaBudgetMultiplier);
	}

	public get metaMaxReferencedFileChars(): number {
		return Math.trunc(this.llmAnalysis.maxReferencedFileChars * this.llmAnalysis.metaBudgetMultiplier);
	}

	public get metaMaxTotalPromptChars(): number {
		return Math.trunc(this.llmAnalysis.maxTotalPromptChars * this.llmAnalysis.metaBudgetMultiplier);
	}

	public getSeverityOverride(ruleId: string): Severity | null {
		for (const override of this.severityOverrides) {
			if (override.ruleId === ruleId) {
				return override.severity;
			}
		}
		return null;
	}

	public get compiledDocFilenameRegex(): RegExp | null {
		if (this.docFilenameRegexCache !== undefined) {
			return this.docFilenameRegexCache;
		}

		const patterns = this.ruleScoping.docFilenamePatterns;
		if (patterns.length === 0) {
			this.docFilenameRegexCache = null;
			return null;
		}

		const maxPatternLength = this.analysisThresholds.maxRegexPatternLength;
		const compiledPatterns = patterns
			.map((pattern) => safeCompile(pattern, "i", maxPatternLength))
			.filter((pattern): pattern is RegExp => pattern !== null);

		if (compiledPatterns.length === 0) {
			this.docFilenameRegexCache = null;
			return null;
		}

		const combinedPattern = compiledPatterns.map((compiled) => `(?:${compiled.source})`).join("|");
		const combinedLimit = maxPatternLength * Math.max(compiledPatterns.length, 1) + compiledPatterns.length * 4;
		this.docFilenameRegexCache = safeCompile(combinedPattern, "i", combinedLimit);
		return this.docFilenameRegexCache;
	}

	public get compiledBenignPipes(): RegExp[] {
		if (this.benignPipesCache !== undefined) {
			return this.benignPipesCache;
		}

		this.benignPipesCache = this.pipeline.benignPipeTargets
			.map((pattern) => safeCompile(pattern))
			.filter((pattern): pattern is RegExp => pattern !== null);
		return this.benignPipesCache;
	}

	public get _compiledDocFilenameRe(): RegExp | null {
		return this.compiledDocFilenameRegex;
	}

	public get _compiledBenignPipes(): RegExp[] {
		return this.compiledBenignPipes;
	}

	public static default(): ScanPolicy {
		return ScanPolicy.fromYaml(DEFAULT_POLICY_PATH);
	}

	public static fromPreset(name: string): ScanPolicy {
		const normalized = name.toLowerCase();
		const preset = PRESET_POLICIES[normalized as keyof typeof PRESET_POLICIES];
		if (preset === undefined) {
			throw new Error(`Unknown preset '${name}'. Available: ${ScanPolicy.presetNames().join(", ")}`);
		}
		return ScanPolicy.fromYaml(preset);
	}

	public static presetNames(): string[] {
		return Object.keys(PRESET_POLICIES).sort((a, b) => a.localeCompare(b));
	}

	public static fromYaml(path: string): ScanPolicy {
		const policyPath = resolve(path);
		if (!existsSync(policyPath)) {
			throw new Error(`Policy file not found: ${path}`);
		}

		const parsed = yaml.parse(readFileSync(policyPath, "utf-8")) ?? {};
		const raw = asRecord(parsed);
		const isDefault = policyPath === DEFAULT_POLICY_PATH;

		if (isDefault) {
			return ScanPolicy._fromDict(raw);
		}

		const defaultRaw = ScanPolicy._loadDefaultRaw();
		const merged = ScanPolicy._deepMerge(defaultRaw, raw);
		return ScanPolicy._fromDict(merged);
	}

	public toYaml(path: string): void {
		const data = this._toDict();
		const header = [
			"# Skill Scanner - Scan Policy",
			"# Customise this file to match your organisation's security bar.",
			"# Only include sections you want to override; omitted sections",
			"# will use the built-in defaults.",
			"",
		].join("\n");
		const serialized = yaml.stringify(data, { lineWidth: 120 });
		writeFileSync(path, `${header}${serialized}`, "utf-8");
	}

	public static _loadDefaultRaw(): Record<string, unknown> {
		if (!existsSync(DEFAULT_POLICY_PATH)) {
			return {};
		}
		return asRecord(yaml.parse(readFileSync(DEFAULT_POLICY_PATH, "utf-8")) ?? {});
	}

	public static _deepMerge(base: Record<string, unknown>, override: Record<string, unknown>): Record<string, unknown> {
		const result: Record<string, unknown> = { ...base };
		for (const [key, value] of Object.entries(override)) {
			const baseValue = result[key];
			if (
				baseValue !== undefined &&
				baseValue !== null &&
				typeof baseValue === "object" &&
				!Array.isArray(baseValue) &&
				value !== null &&
				typeof value === "object" &&
				!Array.isArray(value)
			) {
				result[key] = ScanPolicy._deepMerge(baseValue as Record<string, unknown>, value as Record<string, unknown>);
			} else {
				result[key] = value;
			}
		}
		return result;
	}

	public static _fromDict(data: Record<string, unknown>): ScanPolicy {
		const hiddenFiles = asRecord(data.hidden_files);
		const pipeline = asRecord(data.pipeline);
		const ruleScoping = asRecord(data.rule_scoping);
		const credentials = asRecord(data.credentials);
		const systemCleanup = asRecord(data.system_cleanup);
		const fileClassification = asRecord(data.file_classification);
		const fileLimits = asRecord(data.file_limits);
		const analysisThresholds = asRecord(data.analysis_thresholds);
		const sensitiveFiles = asRecord(data.sensitive_files);
		const commandSafety = asRecord(data.command_safety);
		const analyzers = asRecord(data.analyzers);
		const llmAnalysis = asRecord(data.llm_analysis);
		const findingOutput = asRecord(data.finding_output);

		const severityOverrides: SeverityOverride[] = [];
		for (const rawOverride of Array.isArray(data.severity_overrides) ? data.severity_overrides : []) {
			const override = asRecord(rawOverride);
			const ruleId = asString(override.rule_id);
			const severity = asString(override.severity) as Severity;
			if (ruleId.length === 0 || severity.length === 0) {
				continue;
			}
			severityOverrides.push({
				ruleId,
				severity,
				reason: asString(override.reason),
			});
		}

		return new ScanPolicy({
			policyName: asString(data.policy_name, "default"),
			policyVersion: asString(data.policy_version, "1.0"),
			presetBase: asString(data.preset_base, "balanced"),
			hiddenFiles: {
				benignDotfiles: asSet(hiddenFiles.benign_dotfiles),
				benignDotdirs: asSet(hiddenFiles.benign_dotdirs),
			},
			pipeline: {
				knownInstallerDomains: asSet(pipeline.known_installer_domains),
				benignPipeTargets: asStringArray(pipeline.benign_pipe_targets),
				docPathIndicators: asSet(pipeline.doc_path_indicators),
				demoteInDocs: asBoolean(pipeline.demote_in_docs, true),
				demoteInstructional: asBoolean(pipeline.demote_instructional, true),
				checkKnownInstallers: asBoolean(pipeline.check_known_installers, true),
				dedupeEquivalentPipelines: asBoolean(pipeline.dedupe_equivalent_pipelines, true),
				compoundFetchRequireDownloadIntent: asBoolean(pipeline.compound_fetch_require_download_intent, true),
				compoundFetchFilterApiRequests: asBoolean(pipeline.compound_fetch_filter_api_requests, true),
				compoundFetchFilterShellWrappedFetch: asBoolean(pipeline.compound_fetch_filter_shell_wrapped_fetch, true),
				compoundFetchExecPrefixes:
					asStringArray(pipeline.compound_fetch_exec_prefixes).length > 0
						? asStringArray(pipeline.compound_fetch_exec_prefixes)
						: ["sudo", "env", "command", "time", "nohup", "nice"],
				compoundFetchExecCommands:
					asStringArray(pipeline.compound_fetch_exec_commands).length > 0
						? asStringArray(pipeline.compound_fetch_exec_commands)
						: ["bash", "sh", "zsh", "source", "python", "python3", "."],
				exfilHints:
					asStringArray(pipeline.exfil_hints).length > 0
						? asStringArray(pipeline.exfil_hints)
						: ["send", "upload", "transmit", "webhook", "slack", "exfil", "forward"],
				apiDocTokens:
					asStringArray(pipeline.api_doc_tokens).length > 0
						? asStringArray(pipeline.api_doc_tokens)
						: ["@app.", "app.", "router.", "route", "endpoint"],
			},
			ruleScoping: {
				skillMdAndScriptsOnly: asSet(ruleScoping.skillmd_and_scripts_only),
				skipInDocs: asSet(ruleScoping.skip_in_docs),
				codeOnly: asSet(ruleScoping.code_only),
				docPathIndicators: asSet(ruleScoping.doc_path_indicators),
				docFilenamePatterns: asStringArray(ruleScoping.doc_filename_patterns),
				dedupeReferenceAliases: asBoolean(ruleScoping.dedupe_reference_aliases, true),
				dedupeDuplicateFindings: asBoolean(ruleScoping.dedupe_duplicate_findings, true),
				assetPromptInjectionSkipInDocs: asBoolean(ruleScoping.asset_prompt_injection_skip_in_docs, true),
			},
			credentials: {
				knownTestValues: asSet(credentials.known_test_values),
				placeholderMarkers: asSet(credentials.placeholder_markers),
			},
			systemCleanup: {
				safeRmTargets: asSet(systemCleanup.safe_rm_targets),
			},
			fileClassification: {
				inertExtensions: asSet(fileClassification.inert_extensions),
				structuredExtensions: asSet(fileClassification.structured_extensions),
				archiveExtensions: asSet(fileClassification.archive_extensions),
				codeExtensions: asSet(fileClassification.code_extensions),
				skipInertExtensions: asBoolean(fileClassification.skip_inert_extensions, true),
				allowScriptShebangTextExtensions: asBoolean(fileClassification.allow_script_shebang_text_extensions, true),
				scriptShebangExtensions: asSet(fileClassification.script_shebang_extensions),
			},
			fileLimits: {
				maxFileCount: asNumber(fileLimits.max_file_count, 100),
				maxFileSizeBytes: asNumber(fileLimits.max_file_size_bytes, 5_242_880),
				maxReferenceDepth: asNumber(fileLimits.max_reference_depth, 5),
				maxNameLength: asNumber(fileLimits.max_name_length, 64),
				maxDescriptionLength: asNumber(fileLimits.max_description_length, 1024),
				minDescriptionLength: asNumber(fileLimits.min_description_length, 20),
				maxYaraScanFileSizeBytes: asNumber(fileLimits.max_yara_scan_file_size_bytes, 52_428_800),
				maxLoaderFileSizeBytes: asNumber(fileLimits.max_loader_file_size_bytes, 10_485_760),
			},
			analysisThresholds: {
				zerowidthThresholdWithDecode: asNumber(analysisThresholds.zerowidth_threshold_with_decode, 50),
				zerowidthThresholdAlone: asNumber(analysisThresholds.zerowidth_threshold_alone, 200),
				analyzabilityLowRisk: asNumber(analysisThresholds.analyzability_low_risk, 90),
				analyzabilityMediumRisk: asNumber(analysisThresholds.analyzability_medium_risk, 70),
				minDangerousLines: asNumber(analysisThresholds.min_dangerous_lines, 5),
				minConfidencePct: asNumber(analysisThresholds.min_confidence_pct, 80),
				exceptionHandlerContextLines: asNumber(analysisThresholds.exception_handler_context_lines, 20),
				shortMatchMaxChars: asNumber(analysisThresholds.short_match_max_chars, 2),
				cyrillicCjkMinChars: asNumber(analysisThresholds.cyrillic_cjk_min_chars, 10),
				homoglyphFilterMathContext: asBoolean(analysisThresholds.homoglyph_filter_math_context, true),
				homoglyphMathAliases:
					asStringArray(analysisThresholds.homoglyph_math_aliases).length > 0
						? asStringArray(analysisThresholds.homoglyph_math_aliases)
						: ["COMMON", "GREEK"],
				maxRegexPatternLength: asNumber(analysisThresholds.max_regex_pattern_length, 1000),
			},
			sensitiveFiles: {
				patterns: asStringArray(sensitiveFiles.patterns),
			},
			commandSafety: {
				safeCommands: asSet(commandSafety.safe_commands),
				cautionCommands: asSet(commandSafety.caution_commands),
				riskyCommands: asSet(commandSafety.risky_commands),
				dangerousCommands: asSet(commandSafety.dangerous_commands),
				dangerousArgPatterns: asStringArray(commandSafety.dangerous_arg_patterns),
			},
			analyzers: {
				static: asBoolean(analyzers.static, true),
				bytecode: asBoolean(analyzers.bytecode, true),
				pipeline: asBoolean(analyzers.pipeline, true),
			},
			llmAnalysis: {
				maxInstructionBodyChars: asNumber(llmAnalysis.max_instruction_body_chars, 20_000),
				maxCodeFileChars: asNumber(llmAnalysis.max_code_file_chars, 15_000),
				maxReferencedFileChars: asNumber(llmAnalysis.max_referenced_file_chars, 10_000),
				maxTotalPromptChars: asNumber(llmAnalysis.max_total_prompt_chars, 100_000),
				maxOutputTokens: asNumber(llmAnalysis.max_output_tokens, 8192),
				metaBudgetMultiplier: asNumber(llmAnalysis.meta_budget_multiplier, 3.0),
			},
			findingOutput: {
				dedupeExactFindings: asBoolean(findingOutput.dedupe_exact_findings, true),
				dedupeSameIssuePerLocation: asBoolean(findingOutput.dedupe_same_issue_per_location, true),
				sameIssuePreferredAnalyzers:
					asStringArray(findingOutput.same_issue_preferred_analyzers).length > 0
						? asStringArray(findingOutput.same_issue_preferred_analyzers)
						: [
								"meta_analyzer",
								"llm_analyzer",
								"meta",
								"llm",
								"behavioral",
								"pipeline",
								"static",
								"yara",
								"analyzability",
							],
				sameIssueCollapseWithinAnalyzer: asBoolean(findingOutput.same_issue_collapse_within_analyzer, true),
				annotateSamePathRuleCooccurrence: asBoolean(findingOutput.annotate_same_path_rule_cooccurrence, true),
				attachPolicyFingerprint: asBoolean(findingOutput.attach_policy_fingerprint, true),
			},
			severityOverrides,
			disabledRules: asSet(data.disabled_rules),
		});
	}

	public _toDict(): Record<string, unknown> {
		return {
			policy_name: this.policyName,
			policy_version: this.policyVersion,
			preset_base: this.presetBase,
			hidden_files: {
				benign_dotfiles: sortedSetValues(this.hiddenFiles.benignDotfiles),
				benign_dotdirs: sortedSetValues(this.hiddenFiles.benignDotdirs),
			},
			pipeline: {
				known_installer_domains: sortedSetValues(this.pipeline.knownInstallerDomains),
				benign_pipe_targets: this.pipeline.benignPipeTargets,
				doc_path_indicators: sortedSetValues(this.pipeline.docPathIndicators),
				demote_in_docs: this.pipeline.demoteInDocs,
				demote_instructional: this.pipeline.demoteInstructional,
				check_known_installers: this.pipeline.checkKnownInstallers,
				dedupe_equivalent_pipelines: this.pipeline.dedupeEquivalentPipelines,
				compound_fetch_require_download_intent: this.pipeline.compoundFetchRequireDownloadIntent,
				compound_fetch_filter_api_requests: this.pipeline.compoundFetchFilterApiRequests,
				compound_fetch_filter_shell_wrapped_fetch: this.pipeline.compoundFetchFilterShellWrappedFetch,
				compound_fetch_exec_prefixes: this.pipeline.compoundFetchExecPrefixes,
				compound_fetch_exec_commands: this.pipeline.compoundFetchExecCommands,
				exfil_hints: this.pipeline.exfilHints,
				api_doc_tokens: this.pipeline.apiDocTokens,
			},
			rule_scoping: {
				skillmd_and_scripts_only: sortedSetValues(this.ruleScoping.skillMdAndScriptsOnly),
				skip_in_docs: sortedSetValues(this.ruleScoping.skipInDocs),
				code_only: sortedSetValues(this.ruleScoping.codeOnly),
				doc_path_indicators: sortedSetValues(this.ruleScoping.docPathIndicators),
				doc_filename_patterns: this.ruleScoping.docFilenamePatterns,
				dedupe_reference_aliases: this.ruleScoping.dedupeReferenceAliases,
				dedupe_duplicate_findings: this.ruleScoping.dedupeDuplicateFindings,
				asset_prompt_injection_skip_in_docs: this.ruleScoping.assetPromptInjectionSkipInDocs,
			},
			credentials: {
				known_test_values: sortedSetValues(this.credentials.knownTestValues),
				placeholder_markers: sortedSetValues(this.credentials.placeholderMarkers),
			},
			system_cleanup: {
				safe_rm_targets: sortedSetValues(this.systemCleanup.safeRmTargets),
			},
			file_classification: {
				inert_extensions: sortedSetValues(this.fileClassification.inertExtensions),
				structured_extensions: sortedSetValues(this.fileClassification.structuredExtensions),
				archive_extensions: sortedSetValues(this.fileClassification.archiveExtensions),
				code_extensions: sortedSetValues(this.fileClassification.codeExtensions),
				skip_inert_extensions: this.fileClassification.skipInertExtensions,
				allow_script_shebang_text_extensions: this.fileClassification.allowScriptShebangTextExtensions,
				script_shebang_extensions: sortedSetValues(this.fileClassification.scriptShebangExtensions),
			},
			file_limits: {
				max_file_count: this.fileLimits.maxFileCount,
				max_file_size_bytes: this.fileLimits.maxFileSizeBytes,
				max_reference_depth: this.fileLimits.maxReferenceDepth,
				max_name_length: this.fileLimits.maxNameLength,
				max_description_length: this.fileLimits.maxDescriptionLength,
				min_description_length: this.fileLimits.minDescriptionLength,
				max_yara_scan_file_size_bytes: this.fileLimits.maxYaraScanFileSizeBytes,
				max_loader_file_size_bytes: this.fileLimits.maxLoaderFileSizeBytes,
			},
			analysis_thresholds: {
				zerowidth_threshold_with_decode: this.analysisThresholds.zerowidthThresholdWithDecode,
				zerowidth_threshold_alone: this.analysisThresholds.zerowidthThresholdAlone,
				analyzability_low_risk: this.analysisThresholds.analyzabilityLowRisk,
				analyzability_medium_risk: this.analysisThresholds.analyzabilityMediumRisk,
				min_dangerous_lines: this.analysisThresholds.minDangerousLines,
				min_confidence_pct: this.analysisThresholds.minConfidencePct,
				exception_handler_context_lines: this.analysisThresholds.exceptionHandlerContextLines,
				short_match_max_chars: this.analysisThresholds.shortMatchMaxChars,
				cyrillic_cjk_min_chars: this.analysisThresholds.cyrillicCjkMinChars,
				homoglyph_filter_math_context: this.analysisThresholds.homoglyphFilterMathContext,
				homoglyph_math_aliases: this.analysisThresholds.homoglyphMathAliases,
				max_regex_pattern_length: this.analysisThresholds.maxRegexPatternLength,
			},
			sensitive_files: {
				patterns: this.sensitiveFiles.patterns,
			},
			command_safety: {
				safe_commands: sortedSetValues(this.commandSafety.safeCommands),
				caution_commands: sortedSetValues(this.commandSafety.cautionCommands),
				risky_commands: sortedSetValues(this.commandSafety.riskyCommands),
				dangerous_commands: sortedSetValues(this.commandSafety.dangerousCommands),
				dangerous_arg_patterns: this.commandSafety.dangerousArgPatterns,
			},
			analyzers: {
				static: this.analyzers.static,
				bytecode: this.analyzers.bytecode,
				pipeline: this.analyzers.pipeline,
			},
			llm_analysis: {
				max_instruction_body_chars: this.llmAnalysis.maxInstructionBodyChars,
				max_code_file_chars: this.llmAnalysis.maxCodeFileChars,
				max_referenced_file_chars: this.llmAnalysis.maxReferencedFileChars,
				max_total_prompt_chars: this.llmAnalysis.maxTotalPromptChars,
				max_output_tokens: this.llmAnalysis.maxOutputTokens,
				meta_budget_multiplier: this.llmAnalysis.metaBudgetMultiplier,
			},
			finding_output: {
				dedupe_exact_findings: this.findingOutput.dedupeExactFindings,
				dedupe_same_issue_per_location: this.findingOutput.dedupeSameIssuePerLocation,
				same_issue_preferred_analyzers: this.findingOutput.sameIssuePreferredAnalyzers,
				same_issue_collapse_within_analyzer: this.findingOutput.sameIssueCollapseWithinAnalyzer,
				annotate_same_path_rule_cooccurrence: this.findingOutput.annotateSamePathRuleCooccurrence,
				attach_policy_fingerprint: this.findingOutput.attachPolicyFingerprint,
			},
			severity_overrides: this.severityOverrides.map((override) => ({
				rule_id: override.ruleId,
				severity: override.severity,
				reason: override.reason,
			})),
			disabled_rules: sortedSetValues(this.disabledRules),
		};
	}
}
