import { generateFindingId, isDocFile } from "../../../checks/helpers.js";
import type { ScanPolicy } from "../../../policy/scan-policy.js";
import type { RuleLoader, RuleMatch, SecurityRule } from "../../../rules/patterns.js";
import type { Finding } from "../../../types/models.js";
import { Finding as FindingModel } from "../../../types/models.js";
import type { Skill } from "../../../types/skill.js";
import { ThreatMapping } from "../../../threats/threat-mapping.js";

const EXCEPTION_PATTERNS = [
	/except\s+(EOFError|StopIteration|KeyboardInterrupt|Exception|BaseException)/u,
	/except\s*:/u,
	/break\s*$/mu,
	/return\s*$/mu,
	/sys\.exit\s*\(/u,
	/raise\s+StopIteration/u,
];

export function runSignatureMatching(skill: Skill, ruleLoader: RuleLoader, policy: ScanPolicy): Finding[] {
	const findings: Finding[] = [];

	if (ruleLoader.rules.length === 0) {
		ruleLoader.loadRules();
	}

	const markdownRules = ruleLoader.getRulesForFileType("markdown");
	let instructionBody = skill.instructionBody;
	if (instructionBody.trim().length === 0) {
		const skillMdFile = skill.files.find((file) => file.relativePath.toLowerCase() === "skill.md");
		if (skillMdFile) {
			const rawContent = skillMdFile.readContent();
			const frontmatterMatch = rawContent.match(/^---\r?\n[\s\S]*?\r?\n---\r?\n?/u);
			instructionBody =
				frontmatterMatch && frontmatterMatch[0].length < rawContent.length
					? rawContent.slice(frontmatterMatch[0].length)
					: rawContent;
		}
	}

	for (const rule of markdownRules) {
		const matches = rule.scanContent(instructionBody, "SKILL.md");
		for (const match of matches) {
			findings.push(createFindingFromRuleMatch(rule, match, "static"));
		}
	}

	const skipInDocs = policy.ruleScoping.skipInDocs;
	for (const skillFile of skill.files) {
		if (
			skillFile.fileType !== "python" &&
			skillFile.fileType !== "bash" &&
			skillFile.fileType !== "javascript" &&
			skillFile.fileType !== "typescript"
		) {
			continue;
		}

		const content = skillFile.readContent();
		if (content.length === 0) {
			continue;
		}

		const rules = ruleLoader.getRulesForFileType(skillFile.fileType);
		const inDocContext = isDocFile(skillFile.relativePath, policy);
		for (const rule of rules) {
			if (inDocContext && skipInDocs.has(rule.id)) {
				continue;
			}

			const matches = rule.scanContent(content, skillFile.relativePath);
			for (const match of matches) {
				if (
					rule.id === "RESOURCE_ABUSE_INFINITE_LOOP" &&
					skillFile.fileType === "python" &&
					isLoopWithExceptionHandler(content, match.lineNumber, policy.analysisThresholds.exceptionHandlerContextLines)
				) {
					continue;
				}
				findings.push(createFindingFromRuleMatch(rule, match, "static"));
			}
		}
	}

	return findings;
}

function isLoopWithExceptionHandler(content: string, loopLineNum: number, contextSize: number): boolean {
	const lines = content.split("\n");
	const contextLines = lines.slice(loopLineNum - 1, Math.min(loopLineNum + contextSize, lines.length));
	const contextText = contextLines.join("\n");
	return EXCEPTION_PATTERNS.some((pattern) => pattern.test(contextText));
}

export function createFindingFromRuleMatch(rule: SecurityRule, match: RuleMatch, analyzer = "static"): Finding {
	let threatMapping: ReturnType<typeof ThreatMapping.getThreatMapping> | null = null;
	try {
		const threatName = rule.category.toUpperCase().replaceAll("_", " ");
		threatMapping = ThreatMapping.getThreatMapping("static", threatName);
	} catch {
		threatMapping = null;
	}

	return new FindingModel({
		id: generateFindingId(rule.id, `${match.filePath ?? "unknown"}:${match.lineNumber}`),
		ruleId: rule.id,
		category: rule.category,
		severity: rule.severity,
		title: rule.description,
		description: `Pattern detected: ${match.matchedText || "N/A"}`,
		filePath: match.filePath,
		lineNumber: match.lineNumber,
		snippet: match.lineContent,
		remediation: rule.remediation,
		analyzer,
		metadata: {
			matched_pattern: match.matchedPattern,
			matched_text: match.matchedText,
			aitech: threatMapping?.aitech ?? null,
			aitech_name: threatMapping?.aitech_name ?? null,
			scanner_category: threatMapping?.scanner_category ?? null,
		},
	});
}
