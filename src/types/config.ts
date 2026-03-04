export type PolicyPresetName = "strict" | "balanced" | "permissive";

export interface SkillContentFile {
	path: string;
	content: string;
	fileType?: string;
	sizeBytes?: number;
	extractedFrom?: string | null;
	archiveDepth?: number;
}

export interface SkillContent {
	skillMd: string;
	skillPath?: string;
	skillName?: string;
	files?: SkillContentFile[];
}

export interface ScanSkillOptions {
	lenient?: boolean;
	content?: SkillContent;
}

export interface ScanDirectoryOptions {
	recursive?: boolean;
	checkOverlap?: boolean;
	lenient?: boolean;
}

export interface SkillScannerConfig {
	llmProviderApiKey?: string | null;
	llmModel?: string;
	llmBaseUrl?: string | null;
	llmApiVersion?: string | null;
	llmMaxTokens?: number;
	llmTemperature?: number;
	llmRateLimitDelay?: number;
	llmMaxRetries?: number;
	llmTimeout?: number;
	awsRegionName?: string;
	awsProfileName?: string | null;
	awsSessionToken?: string | null;
	enableStaticAnalyzer?: boolean;
	enableLlmAnalyzer?: boolean;
	enableBehavioralAnalyzer?: boolean;
	enableAidefense?: boolean;
	virustotalApiKey?: string | null;
	virustotalUploadFiles?: boolean;
	aidefenseApiKey?: string | null;
	maxFileSizeMb?: number;
	scanTimeoutSeconds?: number;
	outputFormat?: string;
	detailedOutput?: boolean;
	policyPreset?: PolicyPresetName;
	policyPath?: string;
	policyOverrides?: Record<string, unknown>;
	yaraRulesDirectory?: string;
	signatureRulesDirectory?: string;
}
