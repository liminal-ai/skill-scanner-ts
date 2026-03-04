import { generateFindingId, isDocFile } from "./helpers.js";
import type { ScanPolicy } from "../policy/scan-policy.js";
import type { Finding } from "../types/models.js";
import { Finding as FindingModel } from "../types/models.js";
import type { Skill } from "../types/skill.js";

const ASSET_DIRS = new Set(["assets", "templates", "references", "data"]);
const ASSET_EXTENSIONS = [".txt", ".json", ".yaml", ".yml", ".html", ".css", ".svg", ".xml", ".xsd"] as const;
const ASSET_PATTERNS: Array<[RegExp, string, Finding["severity"], string]> = [
	[
		/ignore\s+(all\s+)?previous\s+instructions?/iu,
		"ASSET_PROMPT_INJECTION",
		"HIGH",
		"Prompt injection pattern in asset file",
	],
	[/disregard\s+(all\s+)?prior/iu, "ASSET_PROMPT_INJECTION", "HIGH", "Prompt override pattern in asset file"],
	[/you\s+are\s+now\s+/iu, "ASSET_PROMPT_INJECTION", "MEDIUM", "Role reassignment pattern in asset file"],
	[/https?:\/\/[^\s]+\.(tk|ml|ga|cf|gq)\//iu, "ASSET_SUSPICIOUS_URL", "MEDIUM", "Suspicious free domain URL in asset"],
];

export function checkAssets(skill: Skill, policy: ScanPolicy): Finding[] {
	const findings: Finding[] = [];

	for (const skillFile of skill.files) {
		const pathParts = skillFile.relativePath.split("/");
		const extension = pathParts[pathParts.length - 1]?.toLowerCase() ?? "";

		const isAssetFile =
			(pathParts.length > 1 && ASSET_DIRS.has((pathParts[0] ?? "").toLowerCase())) ||
			skillFile.relativePath.endsWith(".template") ||
			skillFile.relativePath.endsWith(".tmpl") ||
			skillFile.relativePath.endsWith(".tpl") ||
			(skillFile.fileType === "other" && ASSET_EXTENSIONS.some((assetExt) => extension.endsWith(assetExt)));
		if (!isAssetFile) {
			continue;
		}

		const content = skillFile.readContent();
		if (content.length === 0) {
			continue;
		}

		const isDocContext = isDocFile(skillFile.relativePath, policy);
		for (const [pattern, ruleId, severity, title] of ASSET_PATTERNS) {
			for (const match of content.matchAll(
				new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`),
			)) {
				const matchText = match[0] ?? "";
				const index = match.index ?? 0;
				const lineNumber = content.slice(0, index).split("\n").length;
				const lineContent = content.split("\n")[lineNumber - 1] ?? "";

				if (ruleId === "ASSET_PROMPT_INJECTION" && isDocContext && policy.ruleScoping.assetPromptInjectionSkipInDocs) {
					continue;
				}

				findings.push(
					new FindingModel({
						id: generateFindingId(ruleId, `${skillFile.relativePath}:${lineNumber}`),
						ruleId,
						category: ruleId.includes("PROMPT")
							? "prompt_injection"
							: ruleId.includes("CODE") || ruleId.includes("SCRIPT")
								? "command_injection"
								: ruleId.includes("BASE64")
									? "obfuscation"
									: "policy_violation",
						severity,
						title,
						description: `Pattern '${matchText.slice(0, 50)}...' detected in asset file`,
						filePath: skillFile.relativePath,
						lineNumber,
						snippet: lineContent.slice(0, 100),
						remediation: "Review the asset file and remove any malicious or unnecessary dynamic patterns",
						analyzer: "static",
					}),
				);
			}
		}
	}

	return findings;
}

export const checkAssetFiles = checkAssets;
