import { defineCommand } from "citty";
import { buildAnalyzers } from "../core/analyzer-factory.js";
import { SkillScanner } from "../core/scanner.js";
import { loadConfiguration } from "../config/configuration-loader.js";
import { formatJsonReport, formatMarkdownReport, formatSarifReport, formatTableReport } from "../output/index.js";
import { ScanPolicy } from "../policy/scan-policy.js";
import type { Report } from "../types/models.js";

type CliSeverity = "critical" | "high" | "medium" | "low" | "info";

interface ScanAllCommandArgs {
	dir: string;
	json?: boolean;
	sarif?: boolean;
	markdown?: boolean;
	"fail-on"?: CliSeverity;
	policy?: "strict" | "balanced" | "permissive";
	"policy-file"?: string;
	"custom-rules"?: string;
	recursive?: boolean;
	"check-overlap"?: boolean;
	"use-llm"?: boolean;
	"use-behavioral"?: boolean;
	"use-trigger"?: boolean;
	"use-virustotal"?: boolean;
	"llm-provider"?: "openai" | "anthropic" | "ollama";
	"llm-api-key"?: string;
	"llm-model"?: string;
	"virustotal-api-key"?: string;
	lenient?: boolean;
	verbose?: boolean;
}

export const scanAllCommand = defineCommand({
	meta: {
		name: "scan-all",
		description: "Scan all skills in a directory",
	},

	args: {
		dir: {
			type: "positional",
			description: "Path to directory containing skills",
			required: true,
		},
		json: {
			type: "boolean",
			description: "Output JSON report",
		},
		sarif: {
			type: "boolean",
			description: "Output SARIF report",
		},
		markdown: {
			type: "boolean",
			description: "Output Markdown report",
		},
		"fail-on": {
			type: "string",
			description: "Fail on findings at or above severity (critical/high/medium/low/info)",
		},
		policy: {
			type: "string",
			description: "Policy preset (strict/balanced/permissive)",
		},
		"policy-file": {
			type: "string",
			description: "Path to custom policy YAML file",
		},
		"custom-rules": {
			type: "string",
			description: "Path to custom rules directory",
		},
		recursive: {
			type: "boolean",
			alias: "r",
			description: "Recursively discover skills",
		},
		"check-overlap": {
			type: "boolean",
			description: "Check for cross-skill overlap findings",
		},
		"use-llm": {
			type: "boolean",
			description: "Enable LLM analyzer",
		},
		"use-behavioral": {
			type: "boolean",
			description: "Enable behavioral analyzer",
		},
		"use-trigger": {
			type: "boolean",
			description: "Enable trigger analyzer",
		},
		"use-virustotal": {
			type: "boolean",
			description: "Enable VirusTotal analyzer",
		},
		"llm-provider": {
			type: "string",
			description: "LLM provider (openai/anthropic/ollama)",
		},
		"llm-api-key": {
			type: "string",
			description: "LLM API key",
		},
		"llm-model": {
			type: "string",
			description: "LLM model",
		},
		"virustotal-api-key": {
			type: "string",
			description: "VirusTotal API key",
		},
		lenient: {
			type: "boolean",
			description: "Enable lenient SKILL.md parsing",
		},
		verbose: {
			type: "boolean",
			alias: "v",
			description: "Enable verbose output",
		},
	},

	async run({ args }) {
		const parsedArgs = args as ScanAllCommandArgs;

		try {
			const config = await loadConfiguration({
				format: resolveFormatFromFlags(parsedArgs),
				failOn: parsedArgs["fail-on"],
				policy: parsedArgs.policy,
				policyFile: parsedArgs["policy-file"],
				customRules: parsedArgs["custom-rules"],
				recursive: parsedArgs.recursive,
				checkOverlap: parsedArgs["check-overlap"],
				useLlm: parsedArgs["use-llm"],
				useBehavioral: parsedArgs["use-behavioral"],
				useTrigger: parsedArgs["use-trigger"],
				useVirustotal: parsedArgs["use-virustotal"],
				llmProvider: parsedArgs["llm-provider"],
				llmApiKey: parsedArgs["llm-api-key"],
				llmModel: parsedArgs["llm-model"],
				virustotalApiKey: parsedArgs["virustotal-api-key"],
				lenient: parsedArgs.lenient,
				verbose: parsedArgs.verbose,
			});

			const policy = resolvePolicy(config.policy, config.policyFile);
			const analyzers = buildAnalyzers(policy, {
				customYaraRulesPath: config.customRules ?? null,
				useBehavioral: config.useBehavioral ?? false,
				useLlm: config.useLlm ?? false,
				llmProvider: config.llmProvider ?? null,
				llmApiKey: config.llmApiKey ?? null,
				llmModel: config.llmModel ?? null,
				useVirustotal: config.useVirustotal ?? false,
				vtApiKey: config.virustotalApiKey ?? null,
				useTrigger: config.useTrigger ?? false,
			});

			const scanner = new SkillScanner({ policy, analyzers });
			const report = await scanner.scanDirectory(parsedArgs.dir, {
				recursive: config.recursive ?? false,
				checkOverlap: config.checkOverlap ?? false,
				lenient: config.lenient ?? false,
			});

			console.log(formatResult(report, config.format ?? "human"));
			if (config.failOn && reportHasFindingsAtOrAbove(report, config.failOn)) {
				process.exit(1);
				return;
			}
			process.exit(0);
		} catch (error) {
			const message = error instanceof Error ? error.message : String(error);
			console.error(`Error: ${message}`);
			process.exit(2);
		}
	},
});

function resolveFormatFromFlags(args: ScanAllCommandArgs): "json" | "sarif" | "markdown" | undefined {
	if (args.json) {
		return "json";
	}
	if (args.sarif) {
		return "sarif";
	}
	if (args.markdown) {
		return "markdown";
	}
	return undefined;
}

function resolvePolicy(
	preset: "strict" | "balanced" | "permissive" | undefined,
	policyFile: string | undefined,
): ScanPolicy {
	if (policyFile) {
		return ScanPolicy.fromYaml(policyFile);
	}
	if (preset) {
		return ScanPolicy.fromPreset(preset);
	}
	return ScanPolicy.default();
}

function reportHasFindingsAtOrAbove(report: Report, threshold: CliSeverity): boolean {
	const severityOrder: CliSeverity[] = ["critical", "high", "medium", "low", "info"];
	const thresholdIndex = severityOrder.indexOf(threshold);
	if (thresholdIndex < 0) {
		return false;
	}
	const failingLevels = new Set(severityOrder.slice(0, thresholdIndex + 1).map((severity) => severity.toUpperCase()));
	const allFindings = [...report.scanResults.flatMap((result) => result.findings), ...report.crossSkillFindings];
	return allFindings.some((finding) => failingLevels.has(finding.severity));
}

function formatResult(report: Report, format: "human" | "json" | "sarif" | "markdown"): string {
	if (format === "json") {
		return formatJsonReport(report);
	}
	if (format === "sarif") {
		return formatSarifReport(report);
	}
	if (format === "markdown") {
		return formatMarkdownReport(report);
	}
	return formatTableReport(report);
}
