import { existsSync } from "node:fs";
import { extname } from "pathe";

import { generateFindingId, isDocFile } from "../../../checks/helpers.js";
import { evaluateCommand } from "../../../core/command-safety.js";
import type { ScanPolicy } from "../../../policy/scan-policy.js";
import type { YaraModeConfig } from "../../../policy/yara-modes.js";
import type { YaraRuleMatch, YaraScanner } from "../../../rules/yara-scanner.js";
import type { Finding, Severity, ThreatCategory } from "../../../types/models.js";
import { Finding as FindingModel } from "../../../types/models.js";
import type { Skill, SkillFile } from "../../../types/skill.js";

const RM_TARGET_PATTERN = /rm\s+-r[^;]*?\s+([^\s;]+)/giu;
const ZERO_WIDTH_CHARS = new Set(["\u200b", "\u200c", "\u200d"]);
const DECODE_PATTERNS = ["atob", "unescape", "fromCharCode", "base64", "decode"];
const I18N_MARKERS = ["i18n", "locale", "translation", "lang=", "charset", "utf-8", "encoding"];
const SCRIPT_EXTENSIONS = new Set([".py", ".sh", ".bash", ".rb", ".pl", ".js", ".ts"]);

const DEFAULT_SAFE_CLEANUP_DIRS = new Set([
	"dist",
	"build",
	"tmp",
	"temp",
	".tmp",
	".temp",
	"bundle.html",
	"bundle.js",
	"bundle.css",
	"node_modules",
	".next",
	".nuxt",
	".cache",
]);

const DEFAULT_PLACEHOLDER_MARKERS = new Set([
	"your-",
	"your_",
	"your ",
	"example",
	"sample",
	"dummy",
	"placeholder",
	"replace",
	"changeme",
	"change_me",
	"<your",
	"<insert",
]);

export interface YaraMatchingOptions {
	yaraMode: YaraModeConfig;
	disabledRules: Set<string>;
}

export function runYaraMatching(
	skill: Skill,
	scanner: YaraScanner | null,
	policy: ScanPolicy,
	options: YaraMatchingOptions,
): Finding[] {
	if (scanner === null) {
		return [];
	}

	const findings: Finding[] = [];
	const scannedFiles = new Set<string>(["SKILL.md"]);

	const instructionMatches = scanner.scanContent(skill.instructionBody, "SKILL.md");
	for (const match of instructionMatches) {
		if (!isYaraRuleEnabled(match.ruleName, options)) {
			continue;
		}
		if (match.ruleName === "embedded_shebang_in_binary") {
			continue;
		}
		findings.push(...createFindingsFromYaraMatch(match, policy, options));
	}

	const skillMdAndScriptsOnly = policy.ruleScoping.skillMdAndScriptsOnly;
	const skipInDocs = policy.ruleScoping.skipInDocs;
	const codeOnly = policy.ruleScoping.codeOnly;

	for (const file of skill.files) {
		if (scannedFiles.has(file.relativePath)) {
			continue;
		}
		scannedFiles.add(file.relativePath);

		if (file.fileType === "binary") {
			if (!existsSync(file.path)) {
				continue;
			}
			const extension = resolveExtension(file.relativePath);
			const isInert = policy.fileClassification.inertExtensions.has(extension);
			const skipShebangInert = policy.fileClassification.skipInertExtensions;
			let matches: YaraRuleMatch[] = [];
			try {
				matches = scanner.scanFile(file.path, file.relativePath);
			} catch {
				matches = [];
			}

			for (const match of matches) {
				if (!isYaraRuleEnabled(match.ruleName, options)) {
					continue;
				}
				if (match.ruleName === "embedded_shebang_in_binary" && isInert && skipShebangInert) {
					continue;
				}
				findings.push(...createFindingsFromYaraMatch(match, policy, options));
			}
			continue;
		}

		const content = file.readContent();
		if (content.length === 0) {
			continue;
		}

		const docFile = isDocFile(file.relativePath, policy);
		const matches = scanner.scanContent(content, file.relativePath);
		for (const match of matches) {
			const ruleName = match.ruleName;
			if (!isYaraRuleEnabled(ruleName, options)) {
				continue;
			}
			if (skillMdAndScriptsOnly.has(ruleName) && !isSkillMdOrScript(file)) {
				continue;
			}
			if (docFile && skipInDocs.has(ruleName)) {
				continue;
			}

			const nonScript = file.fileType !== "python" && file.fileType !== "bash";
			if (nonScript && codeOnly.has(ruleName)) {
				continue;
			}
			if (ruleName === "embedded_shebang_in_binary") {
				continue;
			}

			findings.push(...createFindingsFromYaraMatch(match, policy, options));
		}
	}

	return applyUnicodePolicyThresholds(findings, skill, policy);
}

export function createFindingsFromYaraMatch(
	match: YaraRuleMatch,
	policy: ScanPolicy,
	options: YaraMatchingOptions,
): Finding[] {
	if (!isYaraRuleEnabled(match.ruleName, options)) {
		return [];
	}

	const ruleName = match.ruleName;
	const ruleId = `YARA_${ruleName}`;
	const filePath = match.filePath ?? "unknown";
	const meta = asRecord(match.meta.meta);
	const [category, severity] = mapYaraRuleToThreat(meta);

	const safeCleanupDirs =
		policy.systemCleanup.safeRmTargets.size > 0 ? policy.systemCleanup.safeRmTargets : DEFAULT_SAFE_CLEANUP_DIRS;
	const placeholderMarkers =
		policy.credentials.placeholderMarkers.size > 0
			? policy.credentials.placeholderMarkers
			: DEFAULT_PLACEHOLDER_MARKERS;
	const exfilHints = policy.pipeline.exfilHints
		.map((hint) => hint.trim().toLowerCase())
		.filter((hint) => hint.length > 0);
	const apiDocTokens = policy.pipeline.apiDocTokens.map((token) => token.trim()).filter((token) => token.length > 0);

	const findings: Finding[] = [];
	for (const stringMatch of match.strings) {
		if (stringMatch.identifier.startsWith("$documentation") || stringMatch.identifier.startsWith("$safe")) {
			continue;
		}

		const lineContent = stringMatch.lineContent;
		const matchedData = stringMatch.matchedData;
		const lowerLine = lineContent.toLowerCase();
		const lowerMatched = matchedData.toLowerCase();

		if (ruleName === "code_execution_generic" || ruleName === "system_manipulation_generic") {
			const commandToEvaluate = lowerMatched.trim() || lowerLine.trim();
			const verdict = evaluateCommand(commandToEvaluate, policy);
			if (verdict.shouldSuppressYara) {
				continue;
			}
		}

		if (ruleName === "system_manipulation_generic") {
			const rmSource = lowerLine.includes("rm -rf") || lowerLine.includes("rm -r") ? lowerLine : lowerMatched;
			if (rmSource.includes("rm -rf") || rmSource.includes("rm -r")) {
				const rmTargets = [...rmSource.matchAll(RM_TARGET_PATTERN)]
					.map((rmMatch) => rmMatch[1] ?? "")
					.filter((target) => target.length > 0);
				if (
					rmTargets.length > 0 &&
					rmTargets.every((target) => [...safeCleanupDirs].some((safeDir) => target.includes(safeDir)))
				) {
					continue;
				}
			}
		}

		if (
			ruleName === "credential_harvesting_generic" &&
			options.yaraMode.credentialHarvesting.filterPlaceholderPatterns
		) {
			const combined = `${lineContent} ${matchedData}`.toLowerCase();
			if ([...placeholderMarkers].some((marker) => combined.includes(marker))) {
				continue;
			}
			if (combined.includes("export ") && combined.includes("=")) {
				const value = combined.slice(combined.indexOf("=") + 1);
				if ([...placeholderMarkers].some((marker) => value.includes(marker))) {
					continue;
				}
			}
		}

		if (ruleName === "tool_chaining_abuse_generic") {
			if (options.yaraMode.toolChaining.filterGenericHttpVerbs) {
				if (
					lowerLine.includes("get") &&
					lowerLine.includes("post") &&
					!exfilHints.some((hint) => lowerLine.includes(hint))
				) {
					continue;
				}
			}

			if (options.yaraMode.toolChaining.filterApiDocumentation) {
				if (
					apiDocTokens.some((token) => lineContent.includes(token)) &&
					!exfilHints.some((hint) => lowerLine.includes(hint))
				) {
					continue;
				}
			}

			if (options.yaraMode.toolChaining.filterEmailFieldMentions) {
				if (
					lowerLine.includes("by email") ||
					lowerLine.includes("email address") ||
					lowerLine.includes("email field")
				) {
					continue;
				}
			}
		}

		if (ruleName === "prompt_injection_unicode_steganography") {
			const hasAsciiLetters = /[A-Za-z]/u.test(lineContent);
			if (matchedData.length <= policy.analysisThresholds.shortMatchMaxChars && !hasAsciiLetters) {
				continue;
			}
			if (I18N_MARKERS.some((marker) => lowerLine.includes(marker))) {
				continue;
			}

			const hasNonLatinText = [...lineContent].some((char) => {
				return (
					(char >= "\u0400" && char <= "\u04ff") ||
					(char >= "\u4e00" && char <= "\u9fff") ||
					(char >= "\u0600" && char <= "\u06ff") ||
					(char >= "\u0590" && char <= "\u05ff")
				);
			});
			if (hasNonLatinText && matchedData.length < policy.analysisThresholds.cyrillicCjkMinChars) {
				continue;
			}
		}

		const description = asString(meta.description, `YARA rule ${ruleName} matched`);
		const threatType = asString(meta.threat_type, "SECURITY THREAT");
		findings.push(
			new FindingModel({
				id: generateFindingId(ruleId, `${filePath}:${stringMatch.lineNumber}`),
				ruleId,
				category,
				severity,
				title: `${threatType} detected by YARA`,
				description: `${description}: ${matchedData.slice(0, 100)}`,
				filePath,
				lineNumber: stringMatch.lineNumber,
				snippet: lineContent,
				remediation: `Review and remove ${threatType.toLowerCase()} pattern`,
				analyzer: "static",
				metadata: {
					yara_rule: ruleName,
					yara_namespace: match.namespace,
					matched_string: stringMatch.identifier,
					threat_type: threatType,
				},
			}),
		);
	}

	return findings;
}

function applyUnicodePolicyThresholds(findings: Finding[], skill: Skill, policy: ScanPolicy): Finding[] {
	const thresholdWithDecode = policy.analysisThresholds.zerowidthThresholdWithDecode;
	const thresholdAlone = policy.analysisThresholds.zerowidthThresholdAlone;
	if (thresholdWithDecode === 50 && thresholdAlone === 200) {
		return findings;
	}

	const stegFiles = new Set<string>();
	for (const finding of findings) {
		if (finding.ruleId === "YARA_prompt_injection_unicode_steganography" && finding.filePath !== null) {
			stegFiles.add(finding.filePath);
		}
	}
	if (stegFiles.size === 0) {
		return findings;
	}

	const suppressedFiles = new Set<string>();
	for (const relativePath of stegFiles) {
		const skillFile = skill.files.find((file) => file.relativePath === relativePath);
		if (!skillFile) {
			continue;
		}
		const content = skillFile.readContent();
		if (content.length === 0) {
			continue;
		}

		let zeroWidthCount = 0;
		for (const char of content) {
			if (ZERO_WIDTH_CHARS.has(char)) {
				zeroWidthCount += 1;
			}
		}

		const hasDecode = DECODE_PATTERNS.some((pattern) => content.includes(pattern));
		const threshold = hasDecode ? thresholdWithDecode : thresholdAlone;
		if (zeroWidthCount <= threshold) {
			suppressedFiles.add(relativePath);
		}
	}

	if (suppressedFiles.size === 0) {
		return findings;
	}
	return findings.filter(
		(finding) =>
			!(
				finding.ruleId === "YARA_prompt_injection_unicode_steganography" &&
				finding.filePath !== null &&
				suppressedFiles.has(finding.filePath)
			),
	);
}

function isYaraRuleEnabled(ruleName: string, options: YaraMatchingOptions): boolean {
	const yaraRuleId = `YARA_${ruleName}`;
	if (!options.yaraMode.isRuleEnabled(ruleName) || !options.yaraMode.isRuleEnabled(yaraRuleId)) {
		return false;
	}
	if (options.disabledRules.has(ruleName) || options.disabledRules.has(yaraRuleId)) {
		return false;
	}
	return true;
}

function resolveExtension(path: string): string {
	const lower = path.toLowerCase();
	if (lower.endsWith(".tar.gz")) {
		return ".tar.gz";
	}
	if (lower.endsWith(".tar.bz2")) {
		return ".tar.bz2";
	}
	if (lower.endsWith(".tar.xz")) {
		return ".tar.xz";
	}
	return extname(lower).toLowerCase();
}

function isSkillMdOrScript(file: SkillFile): boolean {
	if (file.relativePath === "SKILL.md") {
		return true;
	}
	if (file.fileType === "python" || file.fileType === "bash") {
		return true;
	}
	const extension = extname(file.relativePath).toLowerCase();
	return SCRIPT_EXTENSIONS.has(extension);
}

function asRecord(value: unknown): Record<string, unknown> {
	if (value !== null && typeof value === "object" && !Array.isArray(value)) {
		return value as Record<string, unknown>;
	}
	return {};
}

function asString(value: unknown, fallback = ""): string {
	return typeof value === "string" ? value : fallback;
}

function mapYaraRuleToThreat(meta: Record<string, unknown>): [ThreatCategory, Severity] {
	const threatType = asString(meta.threat_type).toUpperCase().replaceAll("_", " ");
	const categoryMap: Record<string, ThreatCategory> = {
		"PROMPT INJECTION": "prompt_injection",
		"INJECTION ATTACK": "command_injection",
		"COMMAND INJECTION": "command_injection",
		"CREDENTIAL HARVESTING": "hardcoded_secrets",
		"DATA EXFILTRATION": "data_exfiltration",
		"SYSTEM MANIPULATION": "unauthorized_tool_use",
		"CODE EXECUTION": "command_injection",
		"SQL INJECTION": "command_injection",
		"SKILL DISCOVERY ABUSE": "skill_discovery_abuse",
		"TRANSITIVE TRUST ABUSE": "transitive_trust_abuse",
		"AUTONOMY ABUSE": "autonomy_abuse",
		"TOOL CHAINING ABUSE": "tool_chaining_abuse",
		"UNICODE STEGANOGRAPHY": "unicode_steganography",
		"SUPPLY CHAIN ATTACK": "supply_chain_attack",
		OBFUSCATION: "obfuscation",
	};

	const category = categoryMap[threatType] ?? "policy_violation";
	const classification = asString(meta.classification, "harmful").toLowerCase();
	const harmfulClassification =
		classification === "harmful" ||
		classification.includes("malicious") ||
		classification.includes("danger") ||
		classification.includes("attack") ||
		classification.includes("exploit");

	if (harmfulClassification) {
		if (threatType.includes("INJECTION") || threatType.includes("CREDENTIAL")) {
			return [category, "CRITICAL"];
		}
		if (
			threatType.includes("EXFILTRATION") ||
			threatType.includes("MANIPULATION") ||
			threatType.includes("AUTONOMY") ||
			threatType.includes("CHAINING") ||
			threatType.includes("SUPPLY CHAIN")
		) {
			return [category, "HIGH"];
		}
		return [category, "MEDIUM"];
	}

	if (
		classification.includes("suspicious") ||
		classification.includes("potential") ||
		classification.includes("risky") ||
		classification.includes("warning")
	) {
		return [category, "MEDIUM"];
	}

	return [category, "LOW"];
}
