import { createHash } from "node:crypto";
import { existsSync, lstatSync, readdirSync } from "node:fs";

import matter from "gray-matter";
import { basename, extname, join, normalize, resolve } from "pathe";

import type { ScanDirectoryOptions, ScanSkillOptions, SkillContent, SkillScannerConfig } from "../types/config.js";
import { Finding, type Severity, Report, ScanResult } from "../types/models.js";
import { Skill, SkillFile, type SkillFileType, SkillManifest } from "../types/skill.js";
import { ScanPolicy } from "../policy/scan-policy.js";
import { getFileType } from "../utils/file-utils.js";
import { AnalyzerFactory, type BuildAnalyzersOptions } from "./analyzer-factory.js";
import { type AnalyzabilityReport, computeAnalyzability } from "./analyzability.js";
import type { BaseAnalyzer } from "./analyzers/base.js";
import { CrossSkillScanner } from "./analyzers/cross-skill.js";
import { applyMetaAnalysisToResults, type MetaAnalysisResult, type MetaAnalyzer } from "./analyzers/meta.js";
import { ContentExtractor, ExtractionResult } from "./extractors/content-extractor.js";
import { SkillLoader } from "./loader.js";

export interface SkillScannerOptions {
	analyzers?: BaseAnalyzer[] | null;
	policy?: ScanPolicy | null;
	config?: SkillScannerConfig;
	useVirustotal?: boolean;
	virustotalApiKey?: string | null;
	virustotalUploadFiles?: boolean;
}

export interface ScanSkillFunctionOptions {
	analyzers?: BaseAnalyzer[] | null;
	policy?: ScanPolicy | null;
	config?: SkillScannerConfig;
	scannerOptions?: SkillScannerOptions;
	scanOptions?: ScanSkillOptions;
}

export interface ScanDirectoryFunctionOptions {
	analyzers?: BaseAnalyzer[] | null;
	policy?: ScanPolicy | null;
	config?: SkillScannerConfig;
	scannerOptions?: SkillScannerOptions;
	scanOptions?: ScanDirectoryOptions;
}

const STOP_WORDS = new Set([
	"the",
	"a",
	"an",
	"is",
	"are",
	"was",
	"were",
	"be",
	"been",
	"being",
	"have",
	"has",
	"had",
	"do",
	"does",
	"did",
	"will",
	"would",
	"could",
	"should",
	"can",
	"may",
	"might",
	"must",
	"shall",
	"to",
	"of",
	"in",
	"for",
	"on",
	"with",
	"at",
	"by",
	"from",
	"as",
	"into",
	"through",
	"and",
	"or",
	"but",
	"if",
	"then",
	"else",
	"when",
	"up",
	"down",
	"out",
	"that",
	"this",
	"these",
	"those",
	"it",
	"its",
	"they",
	"them",
	"their",
]);

const FILESYSTEM_DEPENDENT_ANALYZERS = new Set(["bytecode", "virustotal_analyzer"]);

function inferPolicyFromAnalyzers(analyzers: BaseAnalyzer[] | null | undefined): ScanPolicy | null {
	if (!analyzers || analyzers.length === 0) {
		return null;
	}
	return analyzers[0]?.policy ?? null;
}

function isSeverity(value: string): value is Severity {
	return (
		value === "CRITICAL" ||
		value === "HIGH" ||
		value === "MEDIUM" ||
		value === "LOW" ||
		value === "INFO" ||
		value === "SAFE"
	);
}

function sortObjectKeys(value: unknown): unknown {
	if (Array.isArray(value)) {
		return value.map((item) => sortObjectKeys(item));
	}
	if (value !== null && typeof value === "object") {
		const record = value as Record<string, unknown>;
		const entries = Object.entries(record).sort(([left], [right]) => left.localeCompare(right));
		return Object.fromEntries(entries.map(([key, nestedValue]) => [key, sortObjectKeys(nestedValue)]));
	}
	return value;
}

function resolveSkillFileType(fileType: string | undefined, path: string): SkillFileType {
	if (
		fileType === "markdown" ||
		fileType === "python" ||
		fileType === "bash" ||
		fileType === "javascript" ||
		fileType === "typescript" ||
		fileType === "binary" ||
		fileType === "other"
	) {
		return fileType;
	}
	return getFileType(path);
}

export class SkillScanner {
	public readonly policy: ScanPolicy;
	public readonly config: SkillScannerConfig;
	public analyzers: BaseAnalyzer[];
	public readonly loader: SkillLoader;
	public readonly contentExtractor: ContentExtractor;
	public readonly analyzerFactory: AnalyzerFactory;

	public constructor(options: SkillScannerOptions = {}) {
		this.policy = options.policy ?? inferPolicyFromAnalyzers(options.analyzers) ?? ScanPolicy.default();
		this.config = options.config ?? {};
		this.loader = new SkillLoader({
			maxFileSizeBytes: this.policy.fileLimits.maxLoaderFileSizeBytes,
		});
		this.contentExtractor = new ContentExtractor();
		this.analyzerFactory = new AnalyzerFactory({
			policy: this.policy,
			config: this.config,
		});
		this.analyzers =
			options.analyzers ??
			this.analyzerFactory.buildAnalyzers({
				customYaraRulesPath: this.config.yaraRulesDirectory ?? null,
				useBehavioral: this.config.enableBehavioralAnalyzer ?? false,
				useLlm: this.config.enableLlmAnalyzer ?? false,
				llmModel: this.config.llmModel ?? null,
				llmApiKey: this.config.llmProviderApiKey ?? null,
				llmBaseUrl: this.config.llmBaseUrl ?? null,
				llmApiVersion: this.config.llmApiVersion ?? null,
				useVirustotal: options.useVirustotal ?? false,
				vtApiKey: options.virustotalApiKey ?? this.config.virustotalApiKey ?? null,
				vtUploadFiles: options.virustotalUploadFiles ?? this.config.virustotalUploadFiles ?? false,
				useAidefense: this.config.enableAidefense ?? false,
				aidefenseApiKey: this.config.aidefenseApiKey ?? null,
			});

		if (this.analyzers.some((analyzer) => analyzer.getName() === "meta_analyzer")) {
			console.warn(
				"MetaAnalyzer was passed in the analyzers list. SkillScanner runs meta analysis as a second pass; prefer providing it via scanner orchestration instead of direct analyzer injection.",
			);
		}
	}

	public async scanSkill(
		skillPathOrContent: string | SkillContent,
		options: ScanSkillOptions = {},
	): Promise<ScanResult> {
		const contentInput = typeof skillPathOrContent === "string" ? (options.content ?? null) : skillPathOrContent;

		if (contentInput !== null) {
			const skill = this._buildSkillFromContent(contentInput);
			const skillDirectory =
				contentInput.skillPath && contentInput.skillPath.trim().length > 0
					? contentInput.skillPath
					: `virtual://${contentInput.skillName ?? skill.name}`;
			return this._scanSingleSkill(skill, skillDirectory);
		}

		const skillDirectory = resolve(skillPathOrContent as string);
		const skill = this.loader.loadSkill(skillDirectory, { lenient: options.lenient ?? false });
		return this._scanSingleSkill(skill, skillDirectory);
	}

	public async scan_skill(
		skillPathOrContent: string | SkillContent,
		options: ScanSkillOptions = {},
	): Promise<ScanResult> {
		return this.scanSkill(skillPathOrContent, options);
	}

	protected async _scanSingleSkill(skill: Skill, skillDirectory: string): Promise<ScanResult> {
		const startTime = Date.now();
		const contentOnly = skillDirectory.startsWith("virtual://") || skill.directory.startsWith("virtual://");
		const extractionResult = contentOnly
			? new ExtractionResult()
			: this.contentExtractor.extractSkillArchives(skill.files);
		if (extractionResult.extractedFiles.length > 0) {
			skill.files.push(...extractionResult.extractedFiles);
		}

		let findings: Finding[] = [];
		let analyzersUsed: string[] = [];
		let analyzersFailed: Array<{ analyzer: string; error: string }> = [];
		let analyzability = computeAnalyzability(skill, this.policy);
		let scanMetadata: Record<string, unknown> = {};

		try {
			findings = [...extractionResult.findings];
			analyzersUsed = [];
			analyzersFailed = [];

			const validatedBinaryFiles = new Set<string>();
			const llmAnalyzers: BaseAnalyzer[] = [];
			const metaAnalyzers: BaseAnalyzer[] = [];
			let unreferencedScripts: string[] = [];
			const llmScanMetadata: Record<string, unknown> = {};

			for (const analyzer of this.analyzers) {
				const analyzerName = analyzer.getName();
				if (contentOnly && FILESYSTEM_DEPENDENT_ANALYZERS.has(analyzerName)) {
					continue;
				}

				if (analyzerName === "llm_analyzer") {
					llmAnalyzers.push(analyzer);
					continue;
				}
				if (analyzerName === "meta_analyzer") {
					metaAnalyzers.push(analyzer);
					continue;
				}

				const analyzerFindings = await this._runAnalyzer(analyzer, skill);
				findings.push(...analyzerFindings);
				analyzersUsed.push(analyzerName);

				const validated = (analyzer as { validatedBinaryFiles?: string[] }).validatedBinaryFiles;
				if (Array.isArray(validated)) {
					for (const filePath of validated) {
						validatedBinaryFiles.add(filePath);
					}
				}

				const getUnreferenced = (analyzer as { getUnreferencedScripts?: () => string[] }).getUnreferencedScripts;
				if (typeof getUnreferenced === "function") {
					unreferencedScripts = getUnreferenced.call(analyzer);
				}
			}

			if (llmAnalyzers.length > 0) {
				const shouldEnrich = SkillScanner._buildEnrichmentContext(skill, findings, unreferencedScripts);
				for (const analyzer of llmAnalyzers) {
					if (shouldEnrich) {
						const setEnrichmentContext = (
							analyzer as {
								setEnrichmentContext?: (options: {
									fileInventory?: Record<string, unknown> | null;
									magicMismatches?: string[] | null;
									staticFindingsSummary?: string[] | null;
								}) => void;
							}
						).setEnrichmentContext;

						if (typeof setEnrichmentContext === "function") {
							const typeCounts: Record<string, number> = {};
							for (const file of skill.files) {
								typeCounts[file.fileType] = (typeCounts[file.fileType] ?? 0) + 1;
							}

							const magicMismatches = findings
								.filter((finding) => finding.ruleId.includes("MAGIC") && finding.filePath)
								.map((finding) => finding.filePath as string);
							const staticFindingsSummary = findings
								.filter((finding) => finding.severity === "CRITICAL" || finding.severity === "HIGH")
								.slice(0, 10)
								.map((finding) => `${finding.ruleId}: ${finding.title}`);

							setEnrichmentContext.call(analyzer, {
								fileInventory: {
									total_files: skill.files.length,
									types: typeCounts,
									unreferenced_scripts: unreferencedScripts,
								},
								magicMismatches: magicMismatches.length > 0 ? magicMismatches : null,
								staticFindingsSummary: staticFindingsSummary.length > 0 ? staticFindingsSummary : null,
							});
						}
					}

					const analyzerFindings = await this._runAnalyzer(analyzer, skill);
					findings.push(...analyzerFindings);
					analyzersUsed.push(analyzer.getName());

					const analyzerState = analyzer as {
						lastError?: string | null;
						lastOverallAssessment?: string;
						lastPrimaryThreats?: string[];
					};
					if (typeof analyzerState.lastError === "string" && analyzerState.lastError.length > 0) {
						analyzersFailed.push({
							analyzer: analyzer.getName(),
							error: analyzerState.lastError,
						});
					}
					if (typeof analyzerState.lastOverallAssessment === "string") {
						llmScanMetadata.llm_overall_assessment = analyzerState.lastOverallAssessment;
						llmScanMetadata.llm_primary_threats = Array.isArray(analyzerState.lastPrimaryThreats)
							? analyzerState.lastPrimaryThreats
							: [];
					}
				}
			}

			if (metaAnalyzers.length > 0) {
				for (const analyzer of metaAnalyzers) {
					analyzersUsed.push(analyzer.getName());
					const metaAnalyzer = analyzer as MetaAnalyzer;
					try {
						if (typeof metaAnalyzer.analyzeWithFindings === "function") {
							const metaResult = (await metaAnalyzer.analyzeWithFindings(
								skill,
								findings,
								analyzersUsed,
							)) as MetaAnalysisResult;
							findings = applyMetaAnalysisToResults(findings, metaResult, skill);
						} else {
							findings.push(...(await this._runAnalyzer(analyzer, skill)));
						}
					} catch (error) {
						analyzersFailed.push({
							analyzer: analyzer.getName(),
							error: error instanceof Error ? error.message : String(error),
						});
					}
				}
			}

			if (validatedBinaryFiles.size > 0) {
				findings = findings.filter(
					(finding) => !(finding.ruleId === "BINARY_FILE_DETECTED" && validatedBinaryFiles.has(finding.filePath ?? "")),
				);
			}

			if (this.policy.disabledRules.size > 0) {
				findings = findings.filter((finding) => !this.policy.disabledRules.has(finding.ruleId));
			}

			this._applySeverityOverrides(findings);

			analyzability = computeAnalyzability(skill, this.policy);
			findings.push(...this._analyzabilityFindings(analyzability));
			findings = this._normalizeFindings(findings);
			this._annotateSamePathRuleCooccurrence(findings);

			scanMetadata = this._policyFingerprintMetadata();
			for (const [key, value] of Object.entries(llmScanMetadata)) {
				scanMetadata[key] = value;
			}
			this._annotateFindingsWithPolicy(findings, scanMetadata as Record<string, string>);
		} finally {
			if (!contentOnly) {
				this.contentExtractor.cleanup();
			}
		}

		return new ScanResult({
			skillName: skill.name,
			skillDirectory: skillDirectory.startsWith("virtual://") ? skillDirectory : resolve(skillDirectory),
			findings,
			scanDurationSeconds: (Date.now() - startTime) / 1000,
			analyzersUsed,
			analyzersFailed,
			analyzabilityScore: analyzability.score,
			analyzabilityDetails: analyzability.toDict(),
			scanMetadata,
		});
	}

	protected _scan_single_skill(skill: Skill, skillDirectory: string): Promise<ScanResult> {
		return this._scanSingleSkill(skill, skillDirectory);
	}

	protected _analyzabilityFindings(report: AnalyzabilityReport): Finding[] {
		const findings: Finding[] = [];

		const unanalyzableEnabled = !this.policy.disabledRules.has("UNANALYZABLE_BINARY");
		const skipInert = this.policy.fileClassification.skipInertExtensions;
		const inertExtensions = skipInert ? this.policy.fileClassification.inertExtensions : new Set<string>();
		const docIndicators = new Set([...this.policy.ruleScoping.docPathIndicators].map((item) => item.toLowerCase()));

		for (const fileDetail of report.fileDetails) {
			if (fileDetail.isAnalyzable || !fileDetail.skipReason || !fileDetail.skipReason.includes("Binary file")) {
				continue;
			}
			if (!unanalyzableEnabled) {
				continue;
			}

			const extension = extname(fileDetail.relativePath).toLowerCase();
			if (skipInert && inertExtensions.has(extension)) {
				continue;
			}

			const pathParts = fileDetail.relativePath.split("/").map((part) => part.toLowerCase());
			if (pathParts.some((part) => docIndicators.has(part))) {
				continue;
			}

			findings.push(
				new Finding({
					id: `UNANALYZABLE_BINARY_${fileDetail.relativePath}`,
					ruleId: "UNANALYZABLE_BINARY",
					category: "policy_violation",
					severity: "MEDIUM",
					title: "Unanalyzable binary file",
					description: `Binary file '${fileDetail.relativePath}' cannot be inspected by the scanner. Reason: ${fileDetail.skipReason}. Binary files resist static analysis and may contain hidden functionality.`,
					filePath: fileDetail.relativePath,
					remediation:
						"Replace binary files with source code, or submit the binary to VirusTotal for independent verification (--use-virustotal).",
					analyzer: "analyzability",
					metadata: {
						skip_reason: fileDetail.skipReason,
						weight: fileDetail.weight,
					},
				}),
			);
		}

		if (this.policy.disabledRules.has("LOW_ANALYZABILITY")) {
			return findings;
		}

		if (report.riskLevel === "HIGH") {
			findings.push(
				new Finding({
					id: "LOW_ANALYZABILITY_CRITICAL",
					ruleId: "LOW_ANALYZABILITY",
					category: "policy_violation",
					severity: "HIGH",
					title: "Critically low analyzability score",
					description: `Only ${report.score.toFixed(0)}% of skill content could be analyzed. ${String(report.unanalyzableFiles)} of ${String(report.totalFiles)} files are opaque to the scanner. The safety assessment has low confidence.`,
					remediation:
						"Replace opaque files (binaries, encrypted content) with inspectable source code to improve scan confidence.",
					analyzer: "analyzability",
					metadata: {
						score: Number(report.score.toFixed(1)),
						unanalyzable_files: report.unanalyzableFiles,
						total_files: report.totalFiles,
						risk_level: report.riskLevel,
					},
				}),
			);
		} else if (report.riskLevel === "MEDIUM") {
			findings.push(
				new Finding({
					id: "LOW_ANALYZABILITY_MODERATE",
					ruleId: "LOW_ANALYZABILITY",
					category: "policy_violation",
					severity: "MEDIUM",
					title: "Moderate analyzability score",
					description: `Only ${report.score.toFixed(0)}% of skill content could be analyzed. ${String(report.unanalyzableFiles)} of ${String(report.totalFiles)} files are opaque to the scanner. Some content could not be verified as safe.`,
					remediation: "Review opaque files and replace with inspectable formats where possible.",
					analyzer: "analyzability",
					metadata: {
						score: Number(report.score.toFixed(1)),
						unanalyzable_files: report.unanalyzableFiles,
						total_files: report.totalFiles,
						risk_level: report.riskLevel,
					},
				}),
			);
		}

		return findings;
	}

	protected _analyzability_findings(report: AnalyzabilityReport): Finding[] {
		return this._analyzabilityFindings(report);
	}

	protected static _buildEnrichmentContext(
		skill: Skill,
		findings: Finding[],
		unreferencedScripts: string[] | null = null,
	): boolean {
		void skill;
		const hasCriticalOrHigh = findings.some(
			(finding) => finding.severity === "CRITICAL" || finding.severity === "HIGH",
		);
		const hasUnreferencedScripts = Array.isArray(unreferencedScripts) && unreferencedScripts.length > 0;
		const hasMagicMismatch = findings.some((finding) => finding.ruleId.includes("MAGIC"));
		return hasCriticalOrHigh || hasUnreferencedScripts || hasMagicMismatch;
	}

	protected static _build_enrichment_context(
		skill: Skill,
		findings: Finding[],
		unreferencedScripts: string[] | null = null,
	): boolean {
		return SkillScanner._buildEnrichmentContext(skill, findings, unreferencedScripts);
	}

	protected _applySeverityOverrides(findings: Finding[]): void {
		for (const finding of findings) {
			const overrideSeverity = this.policy.getSeverityOverride(finding.ruleId);
			if (overrideSeverity && isSeverity(overrideSeverity)) {
				finding.severity = overrideSeverity;
			}
		}
	}

	protected _apply_severity_overrides(findings: Finding[]): void {
		this._applySeverityOverrides(findings);
	}

	protected static _normalizeSnippet(snippet: string | null): string {
		if (!snippet) {
			return "";
		}
		return snippet.toLowerCase().replace(/\s+/gu, " ").trim().slice(0, 240);
	}

	protected static _normalize_snippet(snippet: string | null): string {
		return SkillScanner._normalizeSnippet(snippet);
	}

	protected static _severityRank(severity: Finding["severity"]): number {
		const order: Record<Severity, number> = {
			CRITICAL: 5,
			HIGH: 4,
			MEDIUM: 3,
			LOW: 2,
			INFO: 1,
			SAFE: 0,
		};
		return order[severity] ?? 0;
	}

	protected static _severity_rank(severity: Finding["severity"]): number {
		return SkillScanner._severityRank(severity);
	}

	protected _analyzerRank(name: string | null): number {
		if (!name) {
			return 0;
		}

		const lowerName = name.toLowerCase();
		const preferences = this.policy.findingOutput.sameIssuePreferredAnalyzers.map((item) => item.toLowerCase());
		for (const [index, token] of preferences.entries()) {
			if (token.length > 0 && lowerName.includes(token)) {
				return preferences.length - index;
			}
		}
		return 0;
	}

	protected _analyzer_rank(name: string | null): number {
		return this._analyzerRank(name);
	}

	protected _normalizeFindings(findings: Finding[]): Finding[] {
		const outputPolicy = this.policy.findingOutput;
		if (findings.length === 0 || (!outputPolicy.dedupeExactFindings && !outputPolicy.dedupeSameIssuePerLocation)) {
			return findings;
		}

		let normalized = [...findings];

		if (outputPolicy.dedupeExactFindings) {
			const dedupedExact: Finding[] = [];
			const seenExact = new Set<string>();
			for (const finding of normalized) {
				const exactKey = JSON.stringify([
					finding.ruleId,
					finding.category,
					finding.severity,
					(finding.filePath ?? "").toLowerCase(),
					Number(finding.lineNumber ?? 0),
					SkillScanner._normalizeSnippet(finding.snippet),
					(finding.analyzer ?? "").toLowerCase(),
				]);
				if (seenExact.has(exactKey)) {
					continue;
				}
				seenExact.add(exactKey);
				dedupedExact.push(finding);
			}
			normalized = dedupedExact;
		}

		if (!outputPolicy.dedupeSameIssuePerLocation) {
			return normalized;
		}

		const grouped = new Map<string, Finding[]>();
		const passthrough: Finding[] = [];
		for (const finding of normalized) {
			const fileKey = (finding.filePath ?? "").toLowerCase();
			const lineKey = Number(finding.lineNumber ?? 0);
			const snippetKey = SkillScanner._normalizeSnippet(finding.snippet);
			const hasLocation = fileKey.length > 0 && (lineKey > 0 || snippetKey.length > 0);
			if (!hasLocation) {
				passthrough.push(finding);
				continue;
			}

			const groupKey = JSON.stringify([fileKey, lineKey, snippetKey, finding.category]);
			if (!grouped.has(groupKey)) {
				grouped.set(groupKey, []);
			}
			grouped.get(groupKey)?.push(finding);
		}

		const merged: Finding[] = [];
		for (const group of grouped.values()) {
			if (group.length === 1) {
				merged.push(group[0] as Finding);
				continue;
			}

			const analyzersInGroup = new Set(
				group.map((finding) => (finding.analyzer ?? "").toLowerCase().trim()).filter((value) => value.length > 0),
			);
			if (analyzersInGroup.size <= 1 && !outputPolicy.sameIssueCollapseWithinAnalyzer) {
				merged.push(
					...group.sort((left, right) => {
						const severityDiff = SkillScanner._severityRank(right.severity) - SkillScanner._severityRank(left.severity);
						if (severityDiff !== 0) {
							return severityDiff;
						}
						return left.ruleId.localeCompare(right.ruleId);
					}),
				);
				continue;
			}

			const winner = group.reduce((best, candidate) => {
				const bestTuple: [number, number, string] = [
					this._analyzerRank(best.analyzer),
					SkillScanner._severityRank(best.severity),
					best.ruleId,
				];
				const candidateTuple: [number, number, string] = [
					this._analyzerRank(candidate.analyzer),
					SkillScanner._severityRank(candidate.severity),
					candidate.ruleId,
				];
				if (candidateTuple[0] !== bestTuple[0]) {
					return candidateTuple[0] > bestTuple[0] ? candidate : best;
				}
				if (candidateTuple[1] !== bestTuple[1]) {
					return candidateTuple[1] > bestTuple[1] ? candidate : best;
				}
				return candidateTuple[2].localeCompare(bestTuple[2]) > 0 ? candidate : best;
			});

			const maxSeverity = group.reduce((max, candidate) => {
				return SkillScanner._severityRank(candidate.severity) > SkillScanner._severityRank(max)
					? candidate.severity
					: max;
			}, winner.severity);
			if (SkillScanner._severityRank(maxSeverity) > SkillScanner._severityRank(winner.severity)) {
				winner.metadata.deduped_original_severity = winner.severity;
				winner.severity = maxSeverity;
			}

			const mergedRuleIds = [
				...new Set(group.map((finding) => finding.ruleId).filter((ruleId) => ruleId !== winner.ruleId)),
			].sort((left, right) => left.localeCompare(right));
			const mergedAnalyzers = [
				...new Set(
					group
						.map((finding) => finding.analyzer ?? "")
						.filter((analyzer) => analyzer.length > 0 && analyzer !== (winner.analyzer ?? "")),
				),
			].sort((left, right) => left.localeCompare(right));

			if (!winner.remediation) {
				const fallback = group.reduce((best, candidate) => {
					const bestTuple: [number, number, number] = [
						SkillScanner._severityRank(best.severity),
						this._analyzerRank(best.analyzer),
						best.remediation ? 1 : 0,
					];
					const candidateTuple: [number, number, number] = [
						SkillScanner._severityRank(candidate.severity),
						this._analyzerRank(candidate.analyzer),
						candidate.remediation ? 1 : 0,
					];
					if (candidateTuple[0] !== bestTuple[0]) {
						return candidateTuple[0] > bestTuple[0] ? candidate : best;
					}
					if (candidateTuple[1] !== bestTuple[1]) {
						return candidateTuple[1] > bestTuple[1] ? candidate : best;
					}
					return candidateTuple[2] > bestTuple[2] ? candidate : best;
				});
				if (fallback.remediation) {
					winner.remediation = fallback.remediation;
				}
			}

			if (mergedRuleIds.length > 0) {
				winner.metadata.deduped_rule_ids = mergedRuleIds;
			}
			if (mergedAnalyzers.length > 0) {
				winner.metadata.deduped_analyzers = mergedAnalyzers;
			}
			winner.metadata.deduped_count = group.length - 1;
			merged.push(winner);
		}

		const finalFindings = [...merged, ...passthrough];
		finalFindings.sort((left, right) => {
			const leftPath = left.filePath ?? "";
			const rightPath = right.filePath ?? "";
			if (leftPath !== rightPath) {
				return leftPath.localeCompare(rightPath);
			}

			const lineDiff = Number(left.lineNumber ?? 0) - Number(right.lineNumber ?? 0);
			if (lineDiff !== 0) {
				return lineDiff;
			}

			const severityDiff = SkillScanner._severityRank(right.severity) - SkillScanner._severityRank(left.severity);
			if (severityDiff !== 0) {
				return severityDiff;
			}

			return left.ruleId.localeCompare(right.ruleId);
		});

		return finalFindings;
	}

	protected _normalize_findings(findings: Finding[]): Finding[] {
		return this._normalizeFindings(findings);
	}

	protected static _findingRuleIds(finding: Finding): Set<string> {
		const ruleIds = new Set<string>([finding.ruleId]);
		const dedupedRuleIds = finding.metadata.deduped_rule_ids;
		if (Array.isArray(dedupedRuleIds)) {
			for (const ruleId of dedupedRuleIds) {
				if (typeof ruleId === "string" && ruleId.length > 0) {
					ruleIds.add(ruleId);
				}
			}
		}
		return ruleIds;
	}

	protected static _finding_rule_ids(finding: Finding): Set<string> {
		return SkillScanner._findingRuleIds(finding);
	}

	protected _annotateSamePathRuleCooccurrence(findings: Finding[]): void {
		if (!this.policy.findingOutput.annotateSamePathRuleCooccurrence || findings.length === 0) {
			return;
		}

		const groupedByPath = new Map<string, Finding[]>();
		for (const finding of findings) {
			const path = (finding.filePath ?? "").trim().toLowerCase();
			if (path.length === 0) {
				continue;
			}
			if (!groupedByPath.has(path)) {
				groupedByPath.set(path, []);
			}
			groupedByPath.get(path)?.push(finding);
		}

		for (const group of groupedByPath.values()) {
			const ruleUniverse = new Set<string>();
			for (const finding of group) {
				for (const ruleId of SkillScanner._findingRuleIds(finding)) {
					ruleUniverse.add(ruleId);
				}
			}

			if (ruleUniverse.size <= 1) {
				continue;
			}

			const sortedUniverse = [...ruleUniverse].sort((left, right) => left.localeCompare(right));
			for (const finding of group) {
				const ownRuleIds = SkillScanner._findingRuleIds(finding);
				const otherRules = sortedUniverse.filter((ruleId) => !ownRuleIds.has(ruleId));
				if (otherRules.length === 0) {
					continue;
				}
				finding.metadata.same_path_other_rule_ids = otherRules;
				finding.metadata.same_path_unique_rule_count = sortedUniverse.length;
				finding.metadata.same_path_findings_count = group.length;
			}
		}
	}

	protected _annotate_same_path_rule_cooccurrence(findings: Finding[]): void {
		this._annotateSamePathRuleCooccurrence(findings);
	}

	protected _policyFingerprintMetadata(): Record<string, string> {
		const canonicalPolicy = JSON.stringify(sortObjectKeys(this.policy._toDict()));
		return {
			policy_name: this.policy.policyName,
			policy_version: this.policy.policyVersion,
			policy_preset_base: this.policy.presetBase,
			policy_fingerprint_sha256: createHash("sha256").update(canonicalPolicy).digest("hex"),
		};
	}

	protected _policy_fingerprint_metadata(): Record<string, string> {
		return this._policyFingerprintMetadata();
	}

	protected _annotateFindingsWithPolicy(findings: Finding[], policyMeta: Record<string, string>): void {
		if (!this.policy.findingOutput.attachPolicyFingerprint) {
			return;
		}

		for (const finding of findings) {
			finding.metadata.scan_policy_name ??= policyMeta.policy_name;
			finding.metadata.scan_policy_version ??= policyMeta.policy_version;
			finding.metadata.scan_policy_preset_base ??= policyMeta.policy_preset_base;
			finding.metadata.scan_policy_fingerprint_sha256 ??= policyMeta.policy_fingerprint_sha256;
		}
	}

	protected _annotate_findings_with_policy(findings: Finding[], policyMeta: Record<string, string>): void {
		this._annotateFindingsWithPolicy(findings, policyMeta);
	}

	public async scanDirectory(skillsDirectory: string, options: ScanDirectoryOptions = {}): Promise<Report> {
		const rootDirectory = resolve(skillsDirectory);
		if (!existsSync(rootDirectory)) {
			throw new Error(`Directory does not exist: ${rootDirectory}`);
		}
		if (!lstatSync(rootDirectory).isDirectory()) {
			throw new Error(`Path is not a directory: ${rootDirectory}`);
		}

		const skillDirectories = this._findSkillDirectories(rootDirectory, options.recursive ?? false);
		const report = new Report();
		const loadedSkills: Skill[] = [];

		for (const skillDirectory of skillDirectories) {
			try {
				const skill = this.loader.loadSkill(skillDirectory, { lenient: options.lenient ?? false });
				const result = await this._scanSingleSkill(skill, skillDirectory);
				report.addScanResult(result);
				if (options.checkOverlap ?? false) {
					loadedSkills.push(skill);
				}
			} catch (error) {
				report.skillsSkipped.push({
					skill: skillDirectory,
					reason: error instanceof Error ? error.message : String(error),
				});
			}
		}

		if ((options.checkOverlap ?? false) && loadedSkills.length > 1) {
			let overlapFindings: Finding[] = [];
			let crossSkillFindings: Finding[] = [];
			try {
				overlapFindings = this._checkDescriptionOverlap(loadedSkills);
			} catch {}
			try {
				crossSkillFindings = new CrossSkillScanner().analyzeSkillSet(loadedSkills);
			} catch {}
			if (overlapFindings.length > 0 || crossSkillFindings.length > 0) {
				report.addCrossSkillFindings([...overlapFindings, ...crossSkillFindings]);
			}
		}

		return report;
	}

	public async scan_directory(skillsDirectory: string, options: ScanDirectoryOptions = {}): Promise<Report> {
		return this.scanDirectory(skillsDirectory, options);
	}

	protected _checkDescriptionOverlap(skills: Skill[]): Finding[] {
		const findings: Finding[] = [];

		for (const [index, skillA] of skills.entries()) {
			for (const skillB of skills.slice(index + 1)) {
				const similarity = this._jaccardSimilarity(skillA.description, skillB.description);
				const digest = createHash("sha256").update(`${skillA.name}${skillB.name}`).digest("hex").slice(0, 8);

				if (similarity > 0.7) {
					findings.push(
						new Finding({
							id: `OVERLAP_${digest}`,
							ruleId: "TRIGGER_OVERLAP_RISK",
							category: "social_engineering",
							severity: "MEDIUM",
							title: "Skills have overlapping descriptions",
							description: `Skills '${skillA.name}' and '${skillB.name}' have ${(similarity * 100).toFixed(0)}% similar descriptions. This may cause confusion about which skill should handle a request, or enable trigger hijacking attacks.`,
							filePath: `${skillA.name}/SKILL.md`,
							remediation:
								"Make skill descriptions more distinct by clearly specifying the unique capabilities, file types, or use cases for each skill.",
							metadata: {
								skill_a: skillA.name,
								skill_b: skillB.name,
								similarity,
							},
						}),
					);
				} else if (similarity > 0.5) {
					findings.push(
						new Finding({
							id: `OVERLAP_WARN_${digest}`,
							ruleId: "TRIGGER_OVERLAP_WARNING",
							category: "social_engineering",
							severity: "LOW",
							title: "Skills have somewhat similar descriptions",
							description: `Skills '${skillA.name}' and '${skillB.name}' have ${(similarity * 100).toFixed(0)}% similar descriptions. Consider making descriptions more distinct.`,
							filePath: `${skillA.name}/SKILL.md`,
							remediation: "Consider making skill descriptions more distinct",
							metadata: {
								skill_a: skillA.name,
								skill_b: skillB.name,
								similarity,
							},
						}),
					);
				}
			}
		}

		return findings;
	}

	protected _check_description_overlap(skills: Skill[]): Finding[] {
		return this._checkDescriptionOverlap(skills);
	}

	protected _jaccardSimilarity(textA: string, textB: string): number {
		const tokensA = new Set(
			(textA.toLowerCase().match(/\b[a-zA-Z]+\b/gu) ?? []).filter((token) => !STOP_WORDS.has(token)),
		);
		const tokensB = new Set(
			(textB.toLowerCase().match(/\b[a-zA-Z]+\b/gu) ?? []).filter((token) => !STOP_WORDS.has(token)),
		);
		if (tokensA.size === 0 || tokensB.size === 0) {
			return 0;
		}

		const intersectionCount = [...tokensA].filter((token) => tokensB.has(token)).length;
		const unionCount = new Set([...tokensA, ...tokensB]).size;
		return unionCount > 0 ? intersectionCount / unionCount : 0;
	}

	protected _jaccard_similarity(textA: string, textB: string): number {
		return this._jaccardSimilarity(textA, textB);
	}

	protected _findSkillDirectories(directory: string, recursive: boolean): string[] {
		const resolvedDirectory = resolve(directory);
		const skillDirectories: string[] = [];

		if (recursive) {
			const stack = [resolvedDirectory];
			while (stack.length > 0) {
				const current = stack.pop();
				if (!current) {
					continue;
				}

				const entries = readdirSync(current, { withFileTypes: true });
				if (entries.some((entry) => entry.isFile() && entry.name === "SKILL.md")) {
					skillDirectories.push(current);
				}

				for (const entry of entries) {
					if (entry.isDirectory()) {
						stack.push(join(current, entry.name));
					}
				}
			}
		} else {
			const entries = readdirSync(resolvedDirectory, { withFileTypes: true });
			for (const entry of entries) {
				if (!entry.isDirectory()) {
					continue;
				}

				const candidate = join(resolvedDirectory, entry.name);
				if (existsSync(join(candidate, "SKILL.md"))) {
					skillDirectories.push(candidate);
				}
			}
		}

		return skillDirectories.sort((left, right) => left.localeCompare(right));
	}

	protected _find_skill_directories(directory: string, recursive: boolean): string[] {
		return this._findSkillDirectories(directory, recursive);
	}

	public addAnalyzer(analyzer: BaseAnalyzer): void {
		this.analyzers.push(analyzer);
	}

	public add_analyzer(analyzer: BaseAnalyzer): void {
		this.addAnalyzer(analyzer);
	}

	public listAnalyzers(): string[] {
		return this.analyzers.map((analyzer) => analyzer.getName());
	}

	public list_analyzers(): string[] {
		return this.listAnalyzers();
	}

	public buildAnalyzers(options: BuildAnalyzersOptions = {}): BaseAnalyzer[] {
		this.analyzers = this.analyzerFactory.buildAnalyzers(options);
		return this.analyzers;
	}

	public build_analyzers(options: BuildAnalyzersOptions = {}): BaseAnalyzer[] {
		return this.buildAnalyzers(options);
	}

	private async _runAnalyzer(analyzer: BaseAnalyzer, skill: Skill): Promise<Finding[]> {
		const withAsync = analyzer as BaseAnalyzer & { analyzeAsync?: (skill: Skill) => Promise<Finding[]> };
		if (typeof withAsync.analyzeAsync === "function") {
			const findings = await withAsync.analyzeAsync(skill);
			return Array.isArray(findings) ? findings : [];
		}

		const findings = await Promise.resolve(analyzer.analyze(skill));
		return Array.isArray(findings) ? findings : [];
	}

	private _buildSkillFromContent(content: SkillContent): Skill {
		const parsed = matter(content.skillMd);
		const metadata = parsed.data && typeof parsed.data === "object" ? (parsed.data as Record<string, unknown>) : {};
		const name =
			typeof metadata.name === "string" && metadata.name.trim().length > 0
				? metadata.name.trim()
				: (content.skillName ?? "virtual-skill");
		const description =
			typeof metadata.description === "string" && metadata.description.trim().length > 0
				? metadata.description.trim()
				: "(content-only scan)";
		const skillRoot =
			content.skillPath && content.skillPath.trim().length > 0 ? content.skillPath : `virtual://${name}`;

		const files: SkillFile[] = [
			new SkillFile({
				path: `${skillRoot}/SKILL.md`,
				relativePath: "SKILL.md",
				fileType: "markdown",
				content: content.skillMd,
				sizeBytes: Buffer.byteLength(content.skillMd, "utf-8"),
			}),
		];

		for (const [index, file] of (content.files ?? []).entries()) {
			const normalizedPath = normalize(file.path)
				.replaceAll("\\", "/")
				.replace(/^\.?\//u, "");
			const relativePath = normalizedPath.length > 0 ? normalizedPath : `${basename(file.path)}_${String(index)}`;
			const fileType = resolveSkillFileType(file.fileType, relativePath);
			files.push(
				new SkillFile({
					path: `${skillRoot}/${relativePath}`,
					relativePath,
					fileType,
					content: file.content,
					sizeBytes: file.sizeBytes ?? Buffer.byteLength(file.content, "utf-8"),
					extractedFrom: file.extractedFrom ?? null,
					archiveDepth: file.archiveDepth ?? 0,
				}),
			);
		}

		const referencedFiles = this.loader._extractReferencedFiles(parsed.content);
		return new Skill({
			directory: skillRoot,
			manifest: new SkillManifest({
				name,
				description,
				license: typeof metadata.license === "string" ? metadata.license : null,
				compatibility: typeof metadata.compatibility === "string" ? metadata.compatibility : null,
				allowedTools:
					(Array.isArray(metadata.allowedTools) || typeof metadata.allowedTools === "string"
						? (metadata.allowedTools as string[] | string)
						: Array.isArray(metadata["allowed-tools"]) || typeof metadata["allowed-tools"] === "string"
							? (metadata["allowed-tools"] as string[] | string)
							: null) ?? null,
				metadata:
					metadata.metadata && typeof metadata.metadata === "object" && !Array.isArray(metadata.metadata)
						? (metadata.metadata as Record<string, unknown>)
						: null,
				disableModelInvocation:
					metadata.disableModelInvocation === true ||
					metadata["disable-model-invocation"] === true ||
					metadata.disable_model_invocation === true,
			}),
			skillMdPath: `${skillRoot}/SKILL.md`,
			instructionBody: parsed.content,
			files,
			referencedFiles,
		});
	}
}

export async function scanSkill(
	skillPathOrContent: string | SkillContent,
	options: ScanSkillFunctionOptions = {},
): Promise<ScanResult> {
	const analyzers = options.analyzers ?? options.scannerOptions?.analyzers ?? null;
	const policy = options.policy ?? options.scannerOptions?.policy ?? inferPolicyFromAnalyzers(analyzers);
	const scanner = new SkillScanner({
		...options.scannerOptions,
		analyzers,
		policy,
		config: options.config ?? options.scannerOptions?.config,
	});
	return scanner.scanSkill(skillPathOrContent, options.scanOptions);
}

export async function scan_skill(
	skillPathOrContent: string | SkillContent,
	options: ScanSkillFunctionOptions = {},
): Promise<ScanResult> {
	return scanSkill(skillPathOrContent, options);
}

export async function scanDirectory(
	skillsDirectory: string,
	options: ScanDirectoryFunctionOptions = {},
): Promise<Report> {
	const analyzers = options.analyzers ?? options.scannerOptions?.analyzers ?? null;
	const policy = options.policy ?? options.scannerOptions?.policy ?? inferPolicyFromAnalyzers(analyzers);
	const scanner = new SkillScanner({
		...options.scannerOptions,
		analyzers,
		policy,
		config: options.config ?? options.scannerOptions?.config,
	});
	return scanner.scanDirectory(skillsDirectory, options.scanOptions);
}

export async function scan_directory(
	skillsDirectory: string,
	options: ScanDirectoryFunctionOptions = {},
): Promise<Report> {
	return scanDirectory(skillsDirectory, options);
}
