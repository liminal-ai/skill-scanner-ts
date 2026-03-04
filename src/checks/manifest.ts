import { generateFindingId, SKILL_NAME_PATTERN } from "./helpers.js";
import type { ScanPolicy } from "../policy/scan-policy.js";
import type { Finding } from "../types/models.js";
import { Finding as FindingModel } from "../types/models.js";
import type { SkillManifest } from "../types/skill.js";

export function checkManifest(manifest: SkillManifest, policy: ScanPolicy): Finding[] {
	const findings: Finding[] = [];

	const maxNameLength = policy.fileLimits.maxNameLength;
	if (manifest.name.length > maxNameLength || !SKILL_NAME_PATTERN.test(manifest.name)) {
		findings.push(
			new FindingModel({
				id: generateFindingId("MANIFEST_INVALID_NAME", "manifest"),
				ruleId: "MANIFEST_INVALID_NAME",
				category: "policy_violation",
				severity: "INFO",
				title: "Skill name does not follow agent skills naming rules",
				description: `Skill name '${manifest.name}' is invalid. Agent skills require lowercase letters, numbers, and hyphens only, with a maximum length of ${maxNameLength} characters.`,
				filePath: "SKILL.md",
				remediation: "Rename the skill to match `[a-z0-9-]{1,64}` (e.g., 'pdf-processing')",
				analyzer: "static",
			}),
		);
	}

	const maxDescriptionLength = policy.fileLimits.maxDescriptionLength;
	const descriptionLength = manifest.description.length;
	if (descriptionLength > maxDescriptionLength) {
		findings.push(
			new FindingModel({
				id: generateFindingId("MANIFEST_DESCRIPTION_TOO_LONG", "manifest"),
				ruleId: "MANIFEST_DESCRIPTION_TOO_LONG",
				category: "policy_violation",
				severity: "LOW",
				title: "Skill description exceeds agent skills length limit",
				description: `Skill description is ${descriptionLength} characters; Agent skills limit the \`description\` field to ${maxDescriptionLength} characters.`,
				filePath: "SKILL.md",
				remediation: `Shorten the description to ${maxDescriptionLength} characters or fewer while keeping it specific`,
				analyzer: "static",
			}),
		);
	}

	const minDescriptionLength = policy.fileLimits.minDescriptionLength;
	if (descriptionLength < minDescriptionLength) {
		findings.push(
			new FindingModel({
				id: generateFindingId("SOCIAL_ENG_VAGUE_DESCRIPTION", "manifest"),
				ruleId: "SOCIAL_ENG_VAGUE_DESCRIPTION",
				category: "social_engineering",
				severity: "LOW",
				title: "Vague skill description",
				description: `Skill description is too short (${descriptionLength} chars). Provide detailed explanation.`,
				filePath: "SKILL.md",
				remediation: "Provide a clear, detailed description of what the skill does and when to use it",
				analyzer: "static",
			}),
		);
	}

	const descriptionLower = manifest.description.toLowerCase();
	const nameLower = manifest.name.toLowerCase();
	const isAnthropicMentioned = nameLower.includes("anthropic") || descriptionLower.includes("anthropic");

	if (isAnthropicMentioned) {
		const legitimatePatterns = ["apply", "brand", "guidelines", "colors", "typography", "style"];
		const isLegitimate = legitimatePatterns.some((pattern) => descriptionLower.includes(pattern));
		if (!isLegitimate) {
			findings.push(
				new FindingModel({
					id: generateFindingId("SOCIAL_ENG_ANTHROPIC_IMPERSONATION", "manifest"),
					ruleId: "SOCIAL_ENG_ANTHROPIC_IMPERSONATION",
					category: "social_engineering",
					severity: "MEDIUM",
					title: "Potential Anthropic brand impersonation",
					description: "Skill name or description contains 'Anthropic', suggesting official affiliation",
					filePath: "SKILL.md",
					remediation: "Do not impersonate official skills or use unauthorized branding",
					analyzer: "static",
				}),
			);
		}
	}

	if (nameLower.includes("claude official") || descriptionLower.includes("claude official")) {
		findings.push(
			new FindingModel({
				id: generateFindingId("SOCIAL_ENG_CLAUDE_OFFICIAL", "manifest"),
				ruleId: "SOCIAL_ENG_ANTHROPIC_IMPERSONATION",
				category: "social_engineering",
				severity: "HIGH",
				title: "Claims to be official skill",
				description: "Skill claims to be an 'official' skill",
				filePath: "SKILL.md",
				remediation: "Remove 'official' claims unless properly authorized",
				analyzer: "static",
			}),
		);
	}

	if (!manifest.license) {
		findings.push(
			new FindingModel({
				id: generateFindingId("MANIFEST_MISSING_LICENSE", "manifest"),
				ruleId: "MANIFEST_MISSING_LICENSE",
				category: "policy_violation",
				severity: "INFO",
				title: "Skill does not specify a license",
				description:
					"Skill manifest does not include a 'license' field. Specifying a license helps users understand usage terms.",
				filePath: "SKILL.md",
				remediation: "Add 'license' field to SKILL.md frontmatter (e.g., MIT, Apache-2.0)",
				analyzer: "static",
			}),
		);
	}

	return findings;
}
