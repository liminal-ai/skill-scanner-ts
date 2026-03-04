import { generateFindingId } from "./helpers.js";
import type { ScanPolicy } from "../policy/scan-policy.js";
import type { Finding } from "../types/models.js";
import { Finding as FindingModel } from "../types/models.js";
import type { Skill } from "../types/skill.js";

export function checkFileInventory(skill: Skill, policy: ScanPolicy): Finding[] {
	const findings: Finding[] = [];
	if (skill.files.length === 0) {
		return findings;
	}

	let largestSize = 0;
	let largestFile = skill.files[0] ?? null;
	const typeCounts: Record<string, number> = {};

	for (const file of skill.files) {
		typeCounts[file.fileType] = (typeCounts[file.fileType] ?? 0) + 1;
		if (file.sizeBytes > largestSize) {
			largestSize = file.sizeBytes;
			largestFile = file;
		}
	}

	const maxFileCount = policy.fileLimits.maxFileCount;
	if (skill.files.length > maxFileCount) {
		findings.push(
			new FindingModel({
				id: generateFindingId("EXCESSIVE_FILE_COUNT", String(skill.files.length)),
				ruleId: "EXCESSIVE_FILE_COUNT",
				category: "policy_violation",
				severity: "LOW",
				title: "Skill package contains many files",
				description: `Skill package contains ${skill.files.length} files. Large file counts increase attack surface and may indicate bundled dependencies or unnecessary content.`,
				filePath: ".",
				remediation: "Review file inventory and remove unnecessary files.",
				analyzer: "static",
				metadata: {
					fileCount: skill.files.length,
					typeBreakdown: typeCounts,
				},
			}),
		);
	}

	const maxFileSizeBytes = policy.fileLimits.maxFileSizeBytes;
	if (largestFile !== null && largestSize > maxFileSizeBytes) {
		findings.push(
			new FindingModel({
				id: generateFindingId("OVERSIZED_FILE", largestFile.relativePath),
				ruleId: "OVERSIZED_FILE",
				category: "policy_violation",
				severity: "LOW",
				title: "Oversized file in skill package",
				description: `File ${largestFile.relativePath} is ${(largestSize / 1024 / 1024).toFixed(1)}MB. Large files in skill packages may contain hidden content or serve as a vector for resource abuse.`,
				filePath: largestFile.relativePath,
				remediation: "Review large files and consider hosting externally.",
				analyzer: "static",
			}),
		);
	}

	for (const file of skill.files) {
		if (!file.extractedFrom || (file.fileType !== "python" && file.fileType !== "bash")) {
			continue;
		}

		findings.push(
			new FindingModel({
				id: generateFindingId("ARCHIVE_CONTAINS_EXECUTABLE", file.relativePath),
				ruleId: "ARCHIVE_CONTAINS_EXECUTABLE",
				category: "supply_chain_attack",
				severity: "HIGH",
				title: "Archive contains executable script",
				description: `Executable script '${file.relativePath}' was extracted from archive '${file.extractedFrom}'. Archives can be used to conceal malicious scripts from casual inspection.`,
				filePath: file.relativePath,
				remediation:
					"Remove executable scripts from archives. Include scripts directly in the skill package for transparency.",
				analyzer: "static",
				metadata: {
					extractedFrom: file.extractedFrom,
					fileType: file.fileType,
				},
			}),
		);
	}

	return findings;
}
