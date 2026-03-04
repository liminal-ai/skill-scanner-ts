export const yaraModeValues = ["strict", "balanced", "permissive", "custom"] as const;

export type YaraMode = (typeof yaraModeValues)[number];

export interface UnicodeStegConfigOptions {
	zerowidthThresholdWithDecode?: number;
	zerowidthThresholdAlone?: number;
	detectRtlOverride?: boolean;
	detectLtlOverride?: boolean;
	detectLineSeparators?: boolean;
	detectUnicodeTags?: boolean;
	detectVariationSelectors?: boolean;
}

export class UnicodeStegConfig {
	public zerowidthThresholdWithDecode: number;
	public zerowidthThresholdAlone: number;
	public detectRtlOverride: boolean;
	public detectLtlOverride: boolean;
	public detectLineSeparators: boolean;
	public detectUnicodeTags: boolean;
	public detectVariationSelectors: boolean;

	constructor(options: UnicodeStegConfigOptions = {}) {
		this.zerowidthThresholdWithDecode = options.zerowidthThresholdWithDecode ?? 50;
		this.zerowidthThresholdAlone = options.zerowidthThresholdAlone ?? 200;
		this.detectRtlOverride = options.detectRtlOverride ?? true;
		this.detectLtlOverride = options.detectLtlOverride ?? true;
		this.detectLineSeparators = options.detectLineSeparators ?? true;
		this.detectUnicodeTags = options.detectUnicodeTags ?? true;
		this.detectVariationSelectors = options.detectVariationSelectors ?? true;
	}
}

export interface CredentialHarvestingConfigOptions {
	filterPlaceholderPatterns?: boolean;
	detectAiApiKeys?: boolean;
	detectAwsKeys?: boolean;
	detectSshKeys?: boolean;
	detectEnvExfiltration?: boolean;
}

export class CredentialHarvestingConfig {
	public filterPlaceholderPatterns: boolean;
	public detectAiApiKeys: boolean;
	public detectAwsKeys: boolean;
	public detectSshKeys: boolean;
	public detectEnvExfiltration: boolean;

	constructor(options: CredentialHarvestingConfigOptions = {}) {
		this.filterPlaceholderPatterns = options.filterPlaceholderPatterns ?? true;
		this.detectAiApiKeys = options.detectAiApiKeys ?? true;
		this.detectAwsKeys = options.detectAwsKeys ?? true;
		this.detectSshKeys = options.detectSshKeys ?? true;
		this.detectEnvExfiltration = options.detectEnvExfiltration ?? true;
	}
}

export interface ToolChainingConfigOptions {
	filterApiDocumentation?: boolean;
	filterGenericHttpVerbs?: boolean;
	filterEmailFieldMentions?: boolean;
	detectReadSend?: boolean;
	detectCollectExfil?: boolean;
	detectEnvNetwork?: boolean;
}

export class ToolChainingConfig {
	public filterApiDocumentation: boolean;
	public filterGenericHttpVerbs: boolean;
	public filterEmailFieldMentions: boolean;
	public detectReadSend: boolean;
	public detectCollectExfil: boolean;
	public detectEnvNetwork: boolean;

	constructor(options: ToolChainingConfigOptions = {}) {
		this.filterApiDocumentation = options.filterApiDocumentation ?? true;
		this.filterGenericHttpVerbs = options.filterGenericHttpVerbs ?? true;
		this.filterEmailFieldMentions = options.filterEmailFieldMentions ?? true;
		this.detectReadSend = options.detectReadSend ?? true;
		this.detectCollectExfil = options.detectCollectExfil ?? true;
		this.detectEnvNetwork = options.detectEnvNetwork ?? true;
	}
}

export interface YaraModeConfigOptions {
	mode?: YaraMode;
	description?: string;
	unicodeSteg?: UnicodeStegConfig;
	credentialHarvesting?: CredentialHarvestingConfig;
	toolChaining?: ToolChainingConfig;
	enabledRules?: Set<string>;
	disabledRules?: Set<string>;
}

export class YaraModeConfig {
	public mode: YaraMode;
	public description: string;
	public unicodeSteg: UnicodeStegConfig;
	public credentialHarvesting: CredentialHarvestingConfig;
	public toolChaining: ToolChainingConfig;
	public enabledRules: Set<string>;
	public disabledRules: Set<string>;

	constructor(options: YaraModeConfigOptions = {}) {
		this.mode = options.mode ?? "balanced";
		this.description = options.description ?? "";
		this.unicodeSteg = options.unicodeSteg ?? new UnicodeStegConfig();
		this.credentialHarvesting = options.credentialHarvesting ?? new CredentialHarvestingConfig();
		this.toolChaining = options.toolChaining ?? new ToolChainingConfig();
		this.enabledRules = options.enabledRules ?? new Set();
		this.disabledRules = options.disabledRules ?? new Set();
	}

	public static strict(): YaraModeConfig {
		return new YaraModeConfig({
			mode: "strict",
			description: "Maximum security - flags more potential threats",
			unicodeSteg: new UnicodeStegConfig({
				zerowidthThresholdWithDecode: 20,
				zerowidthThresholdAlone: 100,
			}),
			credentialHarvesting: new CredentialHarvestingConfig({
				filterPlaceholderPatterns: false,
			}),
			toolChaining: new ToolChainingConfig({
				filterApiDocumentation: false,
				filterGenericHttpVerbs: false,
			}),
		});
	}

	public static balanced(): YaraModeConfig {
		return new YaraModeConfig({
			mode: "balanced",
			description: "Balanced detection - default mode",
			unicodeSteg: new UnicodeStegConfig({
				zerowidthThresholdWithDecode: 50,
				zerowidthThresholdAlone: 200,
			}),
			credentialHarvesting: new CredentialHarvestingConfig({
				filterPlaceholderPatterns: true,
			}),
			toolChaining: new ToolChainingConfig({
				filterApiDocumentation: true,
				filterGenericHttpVerbs: true,
				filterEmailFieldMentions: true,
			}),
		});
	}

	public static permissive(): YaraModeConfig {
		return new YaraModeConfig({
			mode: "permissive",
			description: "Minimal false positives - may miss some threats",
			unicodeSteg: new UnicodeStegConfig({
				zerowidthThresholdWithDecode: 100,
				zerowidthThresholdAlone: 500,
				detectLineSeparators: false,
			}),
			credentialHarvesting: new CredentialHarvestingConfig({
				filterPlaceholderPatterns: true,
			}),
			toolChaining: new ToolChainingConfig({
				filterApiDocumentation: true,
				filterGenericHttpVerbs: true,
				filterEmailFieldMentions: true,
			}),
			disabledRules: new Set(["capability_inflation_generic", "indirect_prompt_injection_generic"]),
		});
	}

	public static custom(options: Partial<YaraModeConfigOptions> = {}): YaraModeConfig {
		return new YaraModeConfig({
			mode: "custom",
			description: "Custom user-defined configuration",
			unicodeSteg: options.unicodeSteg ?? new UnicodeStegConfig(),
			credentialHarvesting: options.credentialHarvesting ?? new CredentialHarvestingConfig(),
			toolChaining: options.toolChaining ?? new ToolChainingConfig(),
			enabledRules: options.enabledRules ?? new Set(),
			disabledRules: options.disabledRules ?? new Set(),
		});
	}

	public static fromModeName(modeName: string): YaraModeConfig {
		const mode = modeName.toLowerCase();
		if (mode === "strict") {
			return YaraModeConfig.strict();
		}
		if (mode === "balanced") {
			return YaraModeConfig.balanced();
		}
		if (mode === "permissive") {
			return YaraModeConfig.permissive();
		}
		throw new Error("Unknown mode: use strict, balanced, permissive, or custom");
	}

	public isRuleEnabled(ruleName: string): boolean {
		if (this.enabledRules.size > 0 && !this.enabledRules.has(ruleName)) {
			return false;
		}
		return !this.disabledRules.has(ruleName);
	}

	public toDict(): Record<string, unknown> {
		return {
			mode: this.mode,
			description: this.description,
			unicode_steg: {
				zerowidth_threshold_with_decode: this.unicodeSteg.zerowidthThresholdWithDecode,
				zerowidth_threshold_alone: this.unicodeSteg.zerowidthThresholdAlone,
				detect_rtl_override: this.unicodeSteg.detectRtlOverride,
				detect_ltl_override: this.unicodeSteg.detectLtlOverride,
				detect_line_separators: this.unicodeSteg.detectLineSeparators,
				detect_unicode_tags: this.unicodeSteg.detectUnicodeTags,
				detect_variation_selectors: this.unicodeSteg.detectVariationSelectors,
			},
			credential_harvesting: {
				filter_placeholder_patterns: this.credentialHarvesting.filterPlaceholderPatterns,
				detect_ai_api_keys: this.credentialHarvesting.detectAiApiKeys,
				detect_aws_keys: this.credentialHarvesting.detectAwsKeys,
				detect_ssh_keys: this.credentialHarvesting.detectSshKeys,
				detect_env_exfiltration: this.credentialHarvesting.detectEnvExfiltration,
			},
			tool_chaining: {
				filter_api_documentation: this.toolChaining.filterApiDocumentation,
				filter_generic_http_verbs: this.toolChaining.filterGenericHttpVerbs,
				filter_email_field_mentions: this.toolChaining.filterEmailFieldMentions,
				detect_read_send: this.toolChaining.detectReadSend,
				detect_collect_exfil: this.toolChaining.detectCollectExfil,
				detect_env_network: this.toolChaining.detectEnvNetwork,
			},
			enabled_rules: [...this.enabledRules],
			disabled_rules: [...this.disabledRules],
		};
	}
}

export const DEFAULT_YARA_MODE = YaraModeConfig.balanced();
