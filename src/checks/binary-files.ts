import { existsSync } from "node:fs";
import { extname } from "pathe";
import { generateFindingId } from "./helpers.js";
import { checkExtensionMismatch } from "../core/file-magic.js";
import type { ScanPolicy } from "../policy/scan-policy.js";
import type { Finding } from "../types/models.js";
import { Finding as FindingModel } from "../types/models.js";
import type { Skill } from "../types/skill.js";

export function checkBinaryFiles(skill: Skill, policy: ScanPolicy): Finding[] {
	const findings: Finding[] = [];
	const inertExtensions = policy.fileClassification.inertExtensions;
	const structuredExtensions = policy.fileClassification.structuredExtensions;
	const archiveExtensions = policy.fileClassification.archiveExtensions;
	const minConfidence = policy.analysisThresholds.minConfidencePct / 100;
	const allowScriptShebangTextExtensions = policy.fileClassification.allowScriptShebangTextExtensions;
	const shebangCompatibleExtensions = policy.fileClassification.scriptShebangExtensions;

	for (const skillFile of skill.files) {
		const relativePathLower = skillFile.relativePath.toLowerCase();
		let extension = extname(relativePathLower).toLowerCase();
		if (relativePathLower.endsWith(".tar.gz")) {
			extension = ".tar.gz";
		} else if (relativePathLower.endsWith(".tar.bz2")) {
			extension = ".tar.bz2";
		} else if (relativePathLower.endsWith(".tar.xz")) {
			extension = ".tar.xz";
		}

		if (existsSync(skillFile.path)) {
			const mismatch = checkExtensionMismatch(
				skillFile.path,
				minConfidence,
				allowScriptShebangTextExtensions,
				shebangCompatibleExtensions,
			);
			if (mismatch !== null) {
				const [mismatchSeverity, mismatchDescription, magicMatch] = mismatch;
				const severity = mismatchSeverity === "CRITICAL" ? "CRITICAL" : mismatchSeverity === "HIGH" ? "HIGH" : "MEDIUM";
				findings.push(
					new FindingModel({
						id: generateFindingId("FILE_MAGIC_MISMATCH", skillFile.relativePath),
						ruleId: "FILE_MAGIC_MISMATCH",
						category: "obfuscation",
						severity,
						title: "File extension does not match actual content type",
						description: mismatchDescription,
						filePath: skillFile.relativePath,
						remediation: "Rename the file to match its actual content type, or remove it if it appears malicious.",
						analyzer: "static",
						metadata: {
							actual_type: magicMatch.contentType,
							actual_family: magicMatch.contentFamily,
							claimed_extension: extension,
							confidence_score: magicMatch.score,
						},
					}),
				);
			}
		}

		if (skillFile.fileType !== "binary") {
			continue;
		}

		if (inertExtensions.has(extension) || structuredExtensions.has(extension)) {
			continue;
		}

		if (archiveExtensions.has(extension)) {
			findings.push(
				new FindingModel({
					id: generateFindingId("ARCHIVE_FILE_DETECTED", skillFile.relativePath),
					ruleId: "ARCHIVE_FILE_DETECTED",
					category: "policy_violation",
					severity: "MEDIUM",
					title: "Archive file detected in skill package",
					description: `Archive file found: ${skillFile.relativePath}. Archives can contain hidden executables, scripts, or other malicious content that is not visible without extraction.`,
					filePath: skillFile.relativePath,
					remediation: "Extract archive contents and include files directly, or document the archive's purpose.",
					analyzer: "static",
				}),
			);
			continue;
		}

		findings.push(
			new FindingModel({
				id: generateFindingId("BINARY_FILE_DETECTED", skillFile.relativePath),
				ruleId: "BINARY_FILE_DETECTED",
				category: "policy_violation",
				severity: "INFO",
				title: "Binary file detected in skill package",
				description: `Binary file found: ${skillFile.relativePath}. Binary files cannot be inspected by static analysis. Consider using Python or Bash scripts for transparency.`,
				filePath: skillFile.relativePath,
				remediation: "Review binary file necessity. Replace with auditable scripts if possible.",
				analyzer: "static",
			}),
		);
	}

	return findings;
}
