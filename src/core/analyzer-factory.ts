import type { ScanPolicy } from "../policy/scan-policy.js";
import type { SkillScannerConfig } from "../types/config.js";
import type { BaseAnalyzer } from "./analyzers/base.js";
import { BehavioralAnalyzer } from "./analyzers/behavioral.js";
import { BytecodeAnalyzer } from "./analyzers/bytecode.js";
import { LLMAnalyzer } from "./analyzers/llm/analyzer.js";
import { PipelineAnalyzer } from "./analyzers/pipeline.js";
import { StaticAnalyzer } from "./analyzers/static.js";
import { TriggerAnalyzer } from "./analyzers/trigger.js";
import { VirusTotalAnalyzer } from "./analyzers/virustotal.js";
import { AIDefenseAnalyzer } from "./analyzers/aidefense.js";

export interface AnalyzerFactoryOptions {
	policy: ScanPolicy;
	config?: SkillScannerConfig;
}

export interface BuildCoreAnalyzersOptions {
	customYaraRulesPath?: string | null;
}

export interface BuildOptionalAnalyzersOptions {
	useBehavioral?: boolean;
	useLlm?: boolean;
	llmModel?: string | null;
	llmApiKey?: string | null;
	llmBaseUrl?: string | null;
	llmApiVersion?: string | null;
	llmProvider?: string | null;
	useVirustotal?: boolean;
	vtApiKey?: string | null;
	vtUploadFiles?: boolean;
	useAidefense?: boolean;
	aidefenseApiKey?: string | null;
	aidefenseApiUrl?: string | null;
	useTrigger?: boolean;
	llmConsensusRuns?: number;
	llmMaxTokens?: number | null;
}

export interface BuildAnalyzersOptions extends BuildCoreAnalyzersOptions, BuildOptionalAnalyzersOptions {}

export class AnalyzerFactory {
	public readonly policy: ScanPolicy;
	public readonly config: SkillScannerConfig;

	public constructor(options: AnalyzerFactoryOptions) {
		this.policy = options.policy;
		this.config = options.config ?? {};
	}

	public buildCoreAnalyzers(options: BuildCoreAnalyzersOptions = {}): BaseAnalyzer[] {
		const analyzers: BaseAnalyzer[] = [];

		if (this.policy.analyzers.static) {
			analyzers.push(
				new StaticAnalyzer({
					customYaraRulesPath: options.customYaraRulesPath ?? null,
					policy: this.policy,
				}),
			);
		}
		if (this.policy.analyzers.bytecode) {
			analyzers.push(
				new BytecodeAnalyzer({
					policy: this.policy,
				}),
			);
		}
		if (this.policy.analyzers.pipeline) {
			analyzers.push(
				new PipelineAnalyzer({
					policy: this.policy,
				}),
			);
		}

		return analyzers;
	}

	public build_core_analyzers(_options: BuildCoreAnalyzersOptions = {}): BaseAnalyzer[] {
		return this.buildCoreAnalyzers(_options);
	}

	public buildOptionalAnalyzers(options: BuildOptionalAnalyzersOptions = {}): BaseAnalyzer[] {
		const analyzers: BaseAnalyzer[] = [];

		const useBehavioral = options.useBehavioral ?? this.config.enableBehavioralAnalyzer ?? false;
		if (useBehavioral) {
			try {
				analyzers.push(
					new BehavioralAnalyzer({
						policy: this.policy,
					}),
				);
			} catch {}
		}

		const useLlm = options.useLlm ?? this.config.enableLlmAnalyzer ?? false;
		if (useLlm) {
			try {
				const llm = new LLMAnalyzer({
					model: options.llmModel ?? this.config.llmModel ?? null,
					apiKey: options.llmApiKey ?? this.config.llmProviderApiKey ?? process.env.SKILL_SCANNER_LLM_API_KEY ?? null,
					baseUrl: options.llmBaseUrl ?? this.config.llmBaseUrl ?? process.env.SKILL_SCANNER_LLM_BASE_URL ?? null,
					apiVersion:
						options.llmApiVersion ?? this.config.llmApiVersion ?? process.env.SKILL_SCANNER_LLM_API_VERSION ?? null,
					provider: options.llmProvider ?? null,
					maxTokens: options.llmMaxTokens ?? this.policy.llmAnalysis.maxOutputTokens,
					policy: this.policy,
				});
				if ((options.llmConsensusRuns ?? 1) > 1) {
					llm.consensusRuns = options.llmConsensusRuns ?? 1;
				}
				analyzers.push(llm);
			} catch {}
		}

		const useVirustotal = options.useVirustotal ?? false;
		if (useVirustotal) {
			try {
				const key = options.vtApiKey ?? this.config.virustotalApiKey ?? process.env.VIRUSTOTAL_API_KEY ?? null;
				if (key) {
					analyzers.push(
						new VirusTotalAnalyzer({
							apiKey: key,
							enabled: true,
							uploadFiles: options.vtUploadFiles ?? this.config.virustotalUploadFiles ?? false,
						}),
					);
				}
			} catch {}
		}

		const useAidefense = options.useAidefense ?? this.config.enableAidefense ?? false;
		if (useAidefense) {
			try {
				const key = options.aidefenseApiKey ?? this.config.aidefenseApiKey ?? process.env.AI_DEFENSE_API_KEY ?? null;
				if (key) {
					analyzers.push(
						new AIDefenseAnalyzer({
							apiKey: key,
							apiUrl: options.aidefenseApiUrl ?? process.env.AI_DEFENSE_API_URL ?? null,
						}),
					);
				}
			} catch {}
		}

		const useTrigger = options.useTrigger ?? false;
		if (useTrigger) {
			try {
				analyzers.push(
					new TriggerAnalyzer({
						policy: this.policy,
					}),
				);
			} catch {}
		}

		return analyzers;
	}

	public build_optional_analyzers(_options: BuildOptionalAnalyzersOptions = {}): BaseAnalyzer[] {
		return this.buildOptionalAnalyzers(_options);
	}

	public buildAnalyzers(options: BuildAnalyzersOptions = {}): BaseAnalyzer[] {
		return [...this.buildCoreAnalyzers(options), ...this.buildOptionalAnalyzers(options)];
	}

	public build_analyzers(_options: BuildAnalyzersOptions = {}): BaseAnalyzer[] {
		return this.buildAnalyzers(_options);
	}
}

export function buildCoreAnalyzers(
	policy: ScanPolicy,
	options: BuildCoreAnalyzersOptions = {},
	config: SkillScannerConfig = {},
): BaseAnalyzer[] {
	return new AnalyzerFactory({ policy, config }).buildCoreAnalyzers(options);
}

export function build_core_analyzers(
	policy: ScanPolicy,
	options: BuildCoreAnalyzersOptions = {},
	config: SkillScannerConfig = {},
): BaseAnalyzer[] {
	return buildCoreAnalyzers(policy, options, config);
}

export function buildOptionalAnalyzers(
	policy: ScanPolicy,
	options: BuildOptionalAnalyzersOptions = {},
	config: SkillScannerConfig = {},
): BaseAnalyzer[] {
	return new AnalyzerFactory({ policy, config }).buildOptionalAnalyzers(options);
}

export function build_optional_analyzers(
	policy: ScanPolicy,
	options: BuildOptionalAnalyzersOptions = {},
	config: SkillScannerConfig = {},
): BaseAnalyzer[] {
	return buildOptionalAnalyzers(policy, options, config);
}

export function buildAnalyzers(
	policy: ScanPolicy,
	options: BuildAnalyzersOptions = {},
	config: SkillScannerConfig = {},
): BaseAnalyzer[] {
	return new AnalyzerFactory({ policy, config }).buildAnalyzers(options);
}

export function build_analyzers(
	policy: ScanPolicy,
	options: BuildAnalyzersOptions = {},
	config: SkillScannerConfig = {},
): BaseAnalyzer[] {
	return buildAnalyzers(policy, options, config);
}
