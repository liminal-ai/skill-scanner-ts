import { dirname, resolve } from "pathe";
import { fileURLToPath } from "node:url";

const currentPath = fileURLToPath(import.meta.url);
const currentDirectory = dirname(currentPath);

const PROJECT_ROOT = resolve(currentDirectory, "..", "..");
const PACKAGE_ROOT = resolve(currentDirectory, "..");
const DATA_DIR = resolve(PACKAGE_ROOT, "data");
const PROMPTS_DIR = resolve(DATA_DIR, "prompts");
const YARA_RULES_DIR = resolve(DATA_DIR, "packs", "core", "yara");
const SIGNATURES_DIR = resolve(DATA_DIR, "packs", "core", "signatures");

export const SkillScannerConstants = {
	VERSION: "0.0.0-dev",
	PROJECT_ROOT,
	PACKAGE_ROOT,
	DATA_DIR,
	PROMPTS_DIR,
	YARA_RULES_DIR,
	SIGNATURES_DIR,
	DEFAULT_MAX_FILE_SIZE_MB: 10,
	DEFAULT_SCAN_TIMEOUT: 300,
	DEFAULT_LLM_MODEL: "claude-3-5-sonnet-20241022",
	DEFAULT_LLM_MAX_TOKENS: 4000,
	DEFAULT_LLM_TEMPERATURE: 0,
	getPromptsPath(): string {
		return PROMPTS_DIR;
	},
	getDataPath(): string {
		return DATA_DIR;
	},
	getYaraRulesPath(): string {
		return YARA_RULES_DIR;
	},
} as const;
