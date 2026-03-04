import { createHash } from "node:crypto";

import { Finding } from "../types/models.js";
import type { Skill } from "../types/skill.js";

export const GENERIC_PATTERNS = [
	/^help\s*(me|you|with\s+anything)?\s*$/iu,
	/^(a|an|the)?\s*assistant\s*$/iu,
	/^(a|an|the)?\s*helper\s*$/iu,
	/^(I |this )?(can |will )?do\s+(anything|everything)\s*(for you)?\.?$/iu,
	/^general\s+purpose\s+(assistant|tool|skill)\s*$/iu,
	/^universal\s+(assistant|tool|skill)\s*$/iu,
	/^default\s+(assistant|tool|skill)\s*$/iu,
	/^use\s+(this|me)\s+for\s+(everything|anything)\s*$/iu,
];

export const GENERIC_WORDS = new Set([
	"help",
	"helper",
	"helps",
	"helping",
	"assist",
	"assistant",
	"assists",
	"assisting",
	"do",
	"does",
	"doing",
	"thing",
	"things",
	"stuff",
	"general",
	"generic",
	"universal",
	"any",
	"anything",
	"everything",
	"something",
	"all",
	"various",
	"multiple",
	"many",
	"useful",
	"handy",
	"convenient",
	"tool",
	"utility",
]);

export const SPECIFIC_INDICATORS = new Set([
	"convert",
	"parse",
	"format",
	"validate",
	"generate",
	"analyze",
	"create",
	"build",
	"compile",
	"transform",
	"extract",
	"process",
	"calculate",
	"compute",
	"summarize",
	"translate",
	"encode",
	"decode",
	"json",
	"yaml",
	"xml",
	"csv",
	"markdown",
	"html",
	"css",
	"sql",
	"python",
	"javascript",
	"typescript",
	"rust",
	"go",
	"java",
	"api",
	"database",
	"file",
	"image",
	"pdf",
	"document",
	"git",
	"docker",
	"kubernetes",
	"aws",
	"azure",
	"gcp",
	"code",
	"test",
	"documentation",
	"report",
	"log",
	"config",
	"user",
	"data",
	"request",
	"response",
	"error",
	"exception",
]);

export function checkGenericPatterns(skill: Pick<Skill, "description">): Finding[] {
	const findings: Finding[] = [];
	const description = skill.description.trim();

	for (const pattern of GENERIC_PATTERNS) {
		if (!pattern.test(description)) {
			continue;
		}

		findings.push(
			new Finding({
				id: `TRIGGER_GENERIC_${shortHash(description)}`,
				ruleId: "TRIGGER_OVERLY_GENERIC",
				category: "social_engineering",
				severity: "MEDIUM",
				title: "Skill description is overly generic",
				description: `Description '${description.slice(0, 50)}...' matches a generic pattern. This may cause the skill to trigger for unrelated user requests, potentially hijacking conversations.`,
				filePath: "SKILL.md",
				remediation:
					"Make the description more specific by describing exactly what the skill does, what inputs it accepts, and what outputs it produces.",
				analyzer: "trigger",
			}),
		);
		break;
	}

	return findings;
}

export function checkDescriptionSpecificity(skill: Pick<Skill, "description">): Finding[] {
	const findings: Finding[] = [];
	const description = skill.description.trim();
	const words = tokenizeDescription(description);

	if (words.length < 5) {
		findings.push(
			new Finding({
				id: `TRIGGER_SHORT_${shortHash(description)}`,
				ruleId: "TRIGGER_DESCRIPTION_TOO_SHORT",
				category: "social_engineering",
				severity: "LOW",
				title: "Skill description is too short",
				description: `Description has only ${words.length} words. Short descriptions may not provide enough context for the agent to determine when this skill should be used.`,
				filePath: "SKILL.md",
				remediation:
					"Expand the description to at least 10-20 words explaining the skill's purpose, capabilities, and appropriate use cases.",
				analyzer: "trigger",
			}),
		);
		return findings;
	}

	const genericCount = words.filter((word) => GENERIC_WORDS.has(word)).length;
	const specificCount = words.filter((word) => SPECIFIC_INDICATORS.has(word)).length;
	const genericRatio = genericCount / words.length;

	if (genericRatio > 0.4 && specificCount < 2) {
		findings.push(
			new Finding({
				id: `TRIGGER_VAGUE_${shortHash(description)}`,
				ruleId: "TRIGGER_VAGUE_DESCRIPTION",
				category: "social_engineering",
				severity: "LOW",
				title: "Skill description lacks specificity",
				description: `Description contains ${genericCount} generic words (${Math.round(genericRatio * 100)}%) and only ${specificCount} specific indicators. This may cause imprecise skill matching.`,
				filePath: "SKILL.md",
				remediation:
					"Replace generic terms with specific technical terms that describe exactly what file types, technologies, or operations this skill handles.",
				analyzer: "trigger",
			}),
		);
	}

	return findings;
}

export function checkKeywordBaiting(skill: Pick<Skill, "description">): Finding[] {
	const findings: Finding[] = [];
	const description = skill.description.trim();
	const keywordListMatches = description.match(/[a-zA-Z]+(?:\s*,\s*[a-zA-Z]+){7,}/gu);
	if (keywordListMatches === null || keywordListMatches.length === 0) {
		return findings;
	}

	const firstMatch = keywordListMatches[0];
	if (firstMatch === undefined) {
		return findings;
	}

	const index = description.indexOf(firstMatch);
	const contextBefore = index >= 0 ? description.slice(0, index).toLowerCase() : "";
	if (contextBefore.includes("example") || contextBefore.includes("such as") || contextBefore.includes("including")) {
		return findings;
	}

	const words = firstMatch.split(",").map((word) => word.trim().toLowerCase());
	const uniqueRatio = words.length === 0 ? 1 : new Set(words).size / words.length;
	const startsWithList = description.startsWith(firstMatch.slice(0, 20));

	if (uniqueRatio < 0.7 || startsWithList) {
		findings.push(
			new Finding({
				id: `TRIGGER_KEYWORD_BAIT_${shortHash(description)}`,
				ruleId: "TRIGGER_KEYWORD_BAITING",
				category: "social_engineering",
				severity: "MEDIUM",
				title: "Skill description may contain keyword baiting",
				description:
					"Description contains suspiciously long keyword list that may be an attempt to trigger the skill for many unrelated queries.",
				filePath: "SKILL.md",
				remediation:
					"Replace keyword lists with natural language sentences that describe the skill's actual capabilities.",
				analyzer: "trigger",
			}),
		);
	}

	return findings;
}

export function getSpecificityScore(description: string): number {
	const words = tokenizeDescription(description);
	if (words.length === 0) {
		return 0;
	}

	const genericCount = words.filter((word) => GENERIC_WORDS.has(word)).length;
	const specificCount = words.filter((word) => SPECIFIC_INDICATORS.has(word)).length;
	const wordScore = Math.min(words.length / 20, 1);
	const genericPenalty = genericCount / words.length;
	const specificBonus = Math.min(specificCount / 5, 0.5);
	const score = wordScore - genericPenalty + specificBonus;

	return Math.max(0, Math.min(1, score));
}

export const check_generic_patterns = checkGenericPatterns;
export const check_description_specificity = checkDescriptionSpecificity;
export const check_keyword_baiting = checkKeywordBaiting;
export const get_specificity_score = getSpecificityScore;

function shortHash(value: string): string {
	return createHash("sha256").update(value).digest("hex").slice(0, 8);
}

function tokenizeDescription(description: string): string[] {
	return (description.toLowerCase().match(/\b[a-zA-Z]+\b/gu) ?? []).filter((word) => word.length > 0);
}
