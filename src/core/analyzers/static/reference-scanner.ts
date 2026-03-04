import { existsSync, readFileSync, realpathSync } from "node:fs";
import { extname, join } from "pathe";

import { generateFindingId, isDocFile } from "../../../checks/helpers.js";
import type { ScanPolicy } from "../../../policy/scan-policy.js";
import type { RuleLoader } from "../../../rules/patterns.js";
import type { Finding } from "../../../types/models.js";
import { Finding as FindingModel } from "../../../types/models.js";
import type { Skill } from "../../../types/skill.js";
import { createFindingFromRuleMatch } from "./signature-matching.js";

export interface ReferenceScanOptions {
	maxDepth?: number;
}

export function extractReferencesFromContent(filePath: string, content: string): string[] {
	const references: string[] = [];
	const extension = extname(filePath).toLowerCase();

	if (extension === ".md" || extension === ".markdown") {
		for (const match of content.matchAll(/\[([^\]]+)\]\(([^)]+)\)/g)) {
			const link = match[2] ?? "";
			if (
				!link.startsWith("http://") &&
				!link.startsWith("https://") &&
				!link.startsWith("ftp://") &&
				!link.startsWith("#")
			) {
				references.push(link);
			}
		}
		return references;
	}

	if (extension === ".py") {
		for (const match of content.matchAll(/^from\s+\.([A-Za-z0-9_.]*)\s+import/gm)) {
			const moduleName = match[1];
			if (moduleName) {
				references.push(`${moduleName}.py`);
			}
		}
		return references;
	}

	if (extension === ".sh" || extension === ".bash") {
		for (const match of content.matchAll(/(?:source|\.)\s+([A-Za-z0-9_\-./]+\.(?:sh|bash))/g)) {
			const scriptRef = match[1];
			if (scriptRef) {
				references.push(scriptRef);
			}
		}
	}

	return references;
}

export function scanReferencedFiles(
	skill: Skill,
	ruleLoader: RuleLoader,
	policy: ScanPolicy,
	options: ReferenceScanOptions = {},
): Finding[] {
	const maxDepth = options.maxDepth ?? policy.fileLimits.maxReferenceDepth;
	return scanReferencesRecursive(skill, skill.referencedFiles, ruleLoader, policy, maxDepth, 0, new Set<string>());
}

function resolveReferencePath(skill: Skill, referencePath: string): string | null {
	const directPath = join(skill.directory, referencePath);
	if (existsSync(directPath)) {
		return directPath;
	}

	const alternatePaths = [
		join(skill.directory, "references", referencePath),
		join(skill.directory, "assets", referencePath),
		join(skill.directory, "templates", referencePath),
		join(skill.directory, "scripts", referencePath),
	];

	for (const candidatePath of alternatePaths) {
		if (existsSync(candidatePath)) {
			return candidatePath;
		}
	}

	return null;
}

function getRuleFileType(filePath: string): string | null {
	const extension = extname(filePath).toLowerCase();
	if (extension === ".md" || extension === ".markdown") {
		return "markdown";
	}
	if (extension === ".py") {
		return "python";
	}
	if (extension === ".sh" || extension === ".bash") {
		return "bash";
	}
	if (extension === ".js" || extension === ".mjs" || extension === ".cjs") {
		return "javascript";
	}
	if (extension === ".ts" || extension === ".tsx") {
		return "typescript";
	}
	return null;
}

function canonicalDisplayPath(skill: Skill, resolvedPath: string, fallback: string): string {
	const resolvedRealPath = realpathSync(resolvedPath);
	for (const skillFile of skill.files) {
		try {
			if (realpathSync(skillFile.path) === resolvedRealPath) {
				return skillFile.relativePath;
			}
		} catch (error) {
			console.warn(`Failed to resolve realpath for skill file '${skillFile.path}': ${String(error)}`);
		}
	}
	return fallback;
}

function scanReferencesRecursive(
	skill: Skill,
	references: string[],
	ruleLoader: RuleLoader,
	policy: ScanPolicy,
	maxDepth: number,
	currentDepth: number,
	visited: Set<string>,
): Finding[] {
	const findings: Finding[] = [];
	if (currentDepth > maxDepth) {
		if (references.length > 0) {
			findings.push(
				new FindingModel({
					id: generateFindingId("LAZY_LOAD_DEEP", String(currentDepth)),
					ruleId: "LAZY_LOAD_DEEP_NESTING",
					category: "obfuscation",
					severity: "MEDIUM",
					title: "Deeply nested file references detected",
					description: `Skill has file references nested more than ${maxDepth} levels deep. This could be an attempt to hide malicious content in files that are only loaded under specific conditions.`,
					filePath: "SKILL.md",
					remediation: "Flatten the reference structure or ensure all nested files are safe",
					analyzer: "static",
				}),
			);
		}
		return findings;
	}

	if (ruleLoader.rules.length === 0) {
		ruleLoader.loadRules();
	}

	const dedupeReferenceAliases = policy.ruleScoping.dedupeReferenceAliases;
	const skipInDocs = policy.ruleScoping.skipInDocs;
	for (const referencePath of references) {
		const resolvedPath = resolveReferencePath(skill, referencePath);
		if (resolvedPath === null) {
			continue;
		}

		let visitedKey = referencePath;
		if (dedupeReferenceAliases) {
			try {
				visitedKey = realpathSync(resolvedPath);
			} catch (error) {
				console.warn(`Failed to resolve realpath for reference '${resolvedPath}': ${String(error)}`);
				visitedKey = resolvedPath;
			}
		}

		if (visited.has(visitedKey)) {
			continue;
		}
		visited.add(visitedKey);

		let displayPath = referencePath;
		if (dedupeReferenceAliases) {
			try {
				displayPath = canonicalDisplayPath(skill, resolvedPath, displayPath);
			} catch (error) {
				console.warn(`Failed to canonicalize display path for '${resolvedPath}': ${String(error)}`);
			}
		}

		let content = "";
		try {
			content = readFileSync(resolvedPath, "utf-8");
		} catch (error) {
			console.warn(`Failed to scan reference '${resolvedPath}': ${String(error)}`);
			continue;
		}

		const ruleFileType = getRuleFileType(resolvedPath);
		if (ruleFileType !== null) {
			const rules = ruleLoader.getRulesForFileType(ruleFileType);
			const inDocContext = isDocFile(displayPath, policy);
			for (const rule of rules) {
				if (inDocContext && skipInDocs.has(rule.id)) {
					continue;
				}

				const matches = rule.scanContent(content, displayPath);
				for (const match of matches) {
					const finding = createFindingFromRuleMatch(rule, match, "static");
					finding.metadata.reference_depth = currentDepth;
					findings.push(finding);
				}
			}
		}

		const nestedReferences = extractReferencesFromContent(resolvedPath, content);
		if (nestedReferences.length > 0) {
			findings.push(
				...scanReferencesRecursive(skill, nestedReferences, ruleLoader, policy, maxDepth, currentDepth + 1, visited),
			);
		}
	}

	return findings;
}
