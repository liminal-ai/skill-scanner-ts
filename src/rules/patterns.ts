import { readFileSync, readdirSync, statSync } from "node:fs";

import { resolve } from "pathe";
import yaml from "yaml";

import { SkillScannerConstants } from "../config/constants.js";
import { severityValues, threatCategoryValues, type Severity, type ThreatCategory } from "../types/models.js";

const CHAR_CLASS_REGEX = /\[[^\]]*\]/g;
const INLINE_FLAGS_PREFIX = /^\(\?([imsux]+)\)/u;

function asRecord(value: unknown): Record<string, unknown> {
	if (value !== null && typeof value === "object" && !Array.isArray(value)) {
		return value as Record<string, unknown>;
	}
	return {};
}

function asString(value: unknown, fallback = ""): string {
	return typeof value === "string" ? value : fallback;
}

function asStringArray(value: unknown): string[] {
	if (!Array.isArray(value)) {
		return [];
	}
	return value.filter((item): item is string => typeof item === "string");
}

const validSeverities = new Set<string>(severityValues);
const validThreatCategories = new Set<string>(threatCategoryValues);

function parseSeverity(value: unknown): Severity {
	const severity = asString(value);
	if (!validSeverities.has(severity)) {
		throw new Error(`invalid severity '${severity}'`);
	}
	return severity as Severity;
}

function parseThreatCategory(value: unknown): ThreatCategory {
	const category = asString(value);
	if (!validThreatCategories.has(category)) {
		throw new Error(`invalid category '${category}'`);
	}
	return category as ThreatCategory;
}

export interface RuleMatch {
	lineNumber: number;
	lineContent: string;
	matchedPattern: string;
	matchedText: string;
	filePath: string | null;
}

export interface SecurityRuleData {
	id: string;
	category: ThreatCategory;
	severity: Severity;
	patterns: string[];
	excludePatterns?: string[];
	fileTypes?: string[];
	description: string;
	remediation?: string;
}

export class SecurityRule {
	public id: string;
	public category: ThreatCategory;
	public severity: Severity;
	public patterns: string[];
	public excludePatterns: string[];
	public fileTypes: string[];
	public description: string;
	public remediation: string;
	public compiledPatterns: RegExp[];
	public compiledExcludePatterns: RegExp[];

	constructor(ruleData: SecurityRuleData) {
		this.id = ruleData.id;
		this.category = ruleData.category;
		this.severity = ruleData.severity;
		this.patterns = ruleData.patterns;
		this.excludePatterns = ruleData.excludePatterns ?? [];
		this.fileTypes = ruleData.fileTypes ?? [];
		this.description = ruleData.description;
		this.remediation = ruleData.remediation ?? "";
		this.compiledPatterns = [];
		this.compiledExcludePatterns = [];

		for (const pattern of this.patterns) {
			const compiled = compilePattern(pattern);
			if (compiled !== null) {
				this.compiledPatterns.push(compiled);
			}
		}

		for (const pattern of this.excludePatterns) {
			const compiled = compilePattern(pattern);
			if (compiled !== null) {
				this.compiledExcludePatterns.push(compiled);
			}
		}
	}

	public matchesFileType(fileType: string): boolean {
		if (this.fileTypes.length === 0) {
			return true;
		}
		return this.fileTypes.includes(fileType);
	}

	public scanContent(content: string, filePath: string | null = null): RuleMatch[] {
		const matches: RuleMatch[] = [];
		const lines = content.split("\n");

		for (const [index, line] of lines.entries()) {
			let isExcluded = false;
			for (const excludePattern of this.compiledExcludePatterns) {
				if (excludePattern.test(line)) {
					isExcluded = true;
					break;
				}
			}
			if (isExcluded) {
				continue;
			}

			for (const pattern of this.compiledPatterns) {
				const lineMatch = pattern.exec(line);
				if (lineMatch === null) {
					continue;
				}
				matches.push({
					lineNumber: index + 1,
					lineContent: line.trim(),
					matchedPattern: pattern.source,
					matchedText: lineMatch[0],
					filePath,
				});
			}
		}

		for (const pattern of this.compiledPatterns) {
			const stripped = pattern.source.replace(CHAR_CLASS_REGEX, "");
			if (!stripped.includes("\\n")) {
				continue;
			}

			const globalFlags = pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`;
			for (const match of content.matchAll(new RegExp(pattern.source, globalFlags))) {
				const matchedText = match[0] ?? "";
				let isExcluded = false;
				for (const excludePattern of this.compiledExcludePatterns) {
					if (excludePattern.test(matchedText)) {
						isExcluded = true;
						break;
					}
				}
				if (isExcluded) {
					continue;
				}

				const offset = match.index ?? 0;
				const lineNumber = content.slice(0, offset).split("\n").length;
				const lineContent = lines[lineNumber - 1]?.trim() ?? "";
				matches.push({
					lineNumber,
					lineContent,
					matchedPattern: pattern.source,
					matchedText: matchedText.slice(0, 200),
					filePath,
				});
			}
		}

		return matches;
	}
}

function compilePattern(pattern: string): RegExp | null {
	let source = pattern;
	let flags = "";

	const inlineFlagsMatch = pattern.match(INLINE_FLAGS_PREFIX);
	if (inlineFlagsMatch) {
		source = pattern.slice(inlineFlagsMatch[0].length);
		flags = inlineFlagsMatch[1] ?? "";
	}

	try {
		return new RegExp(source, flags);
	} catch {
		return null;
	}
}

export interface RuleLoaderOptions {
	rulesFile?: string;
}

export class RuleLoader {
	public readonly rulesFile: string;
	public rules: SecurityRule[];
	public rulesById: Map<string, SecurityRule>;
	public rulesByCategory: Map<ThreatCategory, SecurityRule[]>;

	constructor(options: RuleLoaderOptions = {}) {
		this.rulesFile = options.rulesFile ?? SkillScannerConstants.SIGNATURES_DIR;
		this.rules = [];
		this.rulesById = new Map();
		this.rulesByCategory = new Map();
	}

	public loadRules(): SecurityRule[] {
		const rulesPath = resolve(this.rulesFile);
		let rulesData: unknown[] = [];

		if (statSync(rulesPath).isDirectory()) {
			const yamlFiles = readdirSync(rulesPath)
				.filter((fileName) => fileName.endsWith(".yaml"))
				.sort((a, b) => a.localeCompare(b));
			if (yamlFiles.length === 0) {
				throw new Error(`No .yaml rule files found in ${rulesPath}`);
			}
			for (const yamlFile of yamlFiles) {
				let parsed: unknown;
				try {
					parsed = yaml.parse(readFileSync(resolve(rulesPath, yamlFile), "utf-8"));
				} catch (error) {
					const message = error instanceof Error ? error.message : String(error);
					throw new Error(`Failed to load rules from ${yamlFile}: ${message}`);
				}
				if (!Array.isArray(parsed)) {
					throw new Error(`Failed to load rules from ${yamlFile}: expected a YAML list of rule objects`);
				}
				rulesData = [...rulesData, ...parsed];
			}
		} else {
			let parsed: unknown;
			try {
				parsed = yaml.parse(readFileSync(rulesPath, "utf-8"));
			} catch (error) {
				const message = error instanceof Error ? error.message : String(error);
				throw new Error(`Failed to load rules from ${rulesPath}: ${message}`);
			}
			if (!Array.isArray(parsed)) {
				throw new Error(`Failed to load rules from ${rulesPath}: expected a YAML list of rule objects`);
			}
			rulesData = parsed;
		}

		this.rules = [];
		this.rulesById = new Map();
		this.rulesByCategory = new Map();

		for (const ruleData of rulesData) {
			const raw = asRecord(ruleData);
			const ruleId = asString(raw.id, "unknown");
			try {
				const rule = new SecurityRule({
					id: asString(raw.id),
					category: parseThreatCategory(raw.category),
					severity: parseSeverity(raw.severity),
					patterns: asStringArray(raw.patterns),
					excludePatterns: asStringArray(raw.exclude_patterns),
					fileTypes: asStringArray(raw.file_types),
					description: asString(raw.description),
					remediation: asString(raw.remediation),
				});
				this.rules.push(rule);
				this.rulesById.set(rule.id, rule);
				const byCategory = this.rulesByCategory.get(rule.category) ?? [];
				byCategory.push(rule);
				this.rulesByCategory.set(rule.category, byCategory);
			} catch (error) {
				const message = error instanceof Error ? error.message : String(error);
				console.warn(`Failed to load rule ${ruleId}: ${message}`);
			}
		}

		return this.rules;
	}

	public getRule(ruleId: string): SecurityRule | null {
		return this.rulesById.get(ruleId) ?? null;
	}

	public getRulesForFileType(fileType: string): SecurityRule[] {
		return this.rules.filter((rule) => rule.matchesFileType(fileType));
	}

	public getRulesForCategory(category: ThreatCategory): SecurityRule[] {
		return this.rulesByCategory.get(category) ?? [];
	}
}
