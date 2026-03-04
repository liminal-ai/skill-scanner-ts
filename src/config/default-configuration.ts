import type { SkillScannerConfiguration } from "./configuration-schema.js";
import {
	failOnSeverityValues,
	llmProviderValues,
	outputFormatValues,
	policyPresetValues,
} from "./configuration-schema.js";

export const SKILL_SCANNER_ENV_PREFIX = "SKILL_SCANNER_";

export function getDefaultConfiguration(): SkillScannerConfiguration {
	return {
		policy: "balanced",
		format: "human",
		useLlm: false,
		useBehavioral: false,
		useTrigger: false,
		useVirustotal: false,
		recursive: false,
		checkOverlap: false,
		lenient: false,
		verbose: false,
	};
}

export function readEnvironmentConfiguration(env: NodeJS.ProcessEnv = process.env): Partial<SkillScannerConfiguration> {
	const config: Partial<SkillScannerConfiguration> = {};

	const policy = readEnum(env.SKILL_SCANNER_POLICY, policyPresetValues);
	if (policy) {
		config.policy = policy;
	}

	const policyFile = readString(env.SKILL_SCANNER_POLICY_FILE);
	if (policyFile) {
		config.policyFile = policyFile;
	}

	const customRules = readString(env.SKILL_SCANNER_CUSTOM_RULES);
	if (customRules) {
		config.customRules = customRules;
	}

	const failOn = readEnum(env.SKILL_SCANNER_FAIL_ON, failOnSeverityValues);
	if (failOn) {
		config.failOn = failOn;
	}

	const format = readEnum(env.SKILL_SCANNER_FORMAT, outputFormatValues);
	if (format) {
		config.format = format;
	}

	const useLlm = readBoolean(env.SKILL_SCANNER_USE_LLM);
	if (useLlm !== undefined) {
		config.useLlm = useLlm;
	}

	const useBehavioral = readBoolean(env.SKILL_SCANNER_USE_BEHAVIORAL);
	if (useBehavioral !== undefined) {
		config.useBehavioral = useBehavioral;
	}

	const useTrigger = readBoolean(env.SKILL_SCANNER_USE_TRIGGER);
	if (useTrigger !== undefined) {
		config.useTrigger = useTrigger;
	}

	const useVirustotal = readBoolean(env.SKILL_SCANNER_USE_VIRUSTOTAL);
	if (useVirustotal !== undefined) {
		config.useVirustotal = useVirustotal;
	}

	const llmProvider = readEnum(env.SKILL_SCANNER_LLM_PROVIDER, llmProviderValues);
	if (llmProvider) {
		config.llmProvider = llmProvider;
	}

	const llmApiKey = readString(env.SKILL_SCANNER_LLM_API_KEY);
	if (llmApiKey) {
		config.llmApiKey = llmApiKey;
	}

	const llmModel = readString(env.SKILL_SCANNER_LLM_MODEL);
	if (llmModel) {
		config.llmModel = llmModel;
	}

	const virustotalApiKey = readString(env.SKILL_SCANNER_VIRUSTOTAL_API_KEY);
	if (virustotalApiKey) {
		config.virustotalApiKey = virustotalApiKey;
	}

	const recursive = readBoolean(env.SKILL_SCANNER_RECURSIVE);
	if (recursive !== undefined) {
		config.recursive = recursive;
	}

	const checkOverlap = readBoolean(env.SKILL_SCANNER_CHECK_OVERLAP);
	if (checkOverlap !== undefined) {
		config.checkOverlap = checkOverlap;
	}

	const lenient = readBoolean(env.SKILL_SCANNER_LENIENT);
	if (lenient !== undefined) {
		config.lenient = lenient;
	}

	const verbose = readBoolean(env.SKILL_SCANNER_VERBOSE);
	if (verbose !== undefined) {
		config.verbose = verbose;
	}

	return config;
}

function readString(value: string | undefined): string | undefined {
	if (value === undefined) {
		return undefined;
	}
	const trimmed = value.trim();
	return trimmed.length > 0 ? trimmed : undefined;
}

function readEnum<T extends readonly string[]>(value: string | undefined, allowed: T): T[number] | undefined {
	const normalized = readString(value)?.toLowerCase();
	if (!normalized) {
		return undefined;
	}
	return (allowed as readonly string[]).includes(normalized) ? (normalized as T[number]) : undefined;
}

function readBoolean(value: string | undefined): boolean | undefined {
	const normalized = readString(value)?.toLowerCase();
	if (!normalized) {
		return undefined;
	}
	if (["1", "true", "yes", "on"].includes(normalized)) {
		return true;
	}
	if (["0", "false", "no", "off"].includes(normalized)) {
		return false;
	}
	return undefined;
}
