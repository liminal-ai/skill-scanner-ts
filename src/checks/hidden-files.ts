import { dirname, extname } from "pathe";
import { generateFindingId } from "./helpers.js";
import type { ScanPolicy } from "../policy/scan-policy.js";
import type { Finding } from "../types/models.js";
import { Finding as FindingModel } from "../types/models.js";
import type { Skill } from "../types/skill.js";

export function checkHiddenFiles(skill: Skill, policy: ScanPolicy): Finding[] {
	const findings: Finding[] = [];
	const codeExtensions = policy.fileClassification.codeExtensions;
	const benignDotfiles = policy.hiddenFiles.benignDotfiles;
	const benignDotdirs = policy.hiddenFiles.benignDotdirs;
	const flaggedPycacheDirs = new Set<string>();

	for (const skillFile of skill.files) {
		const relativePath = skillFile.relativePath;

		if (skillFile.isPycache) {
			const pycacheDir = dirname(relativePath);
			if (flaggedPycacheDirs.has(pycacheDir)) {
				continue;
			}
			flaggedPycacheDirs.add(pycacheDir);

			const pycCount = skill.files.filter((file) => file.isPycache && dirname(file.relativePath) === pycacheDir).length;
			findings.push(
				new FindingModel({
					id: generateFindingId("PYCACHE_FILES_DETECTED", pycacheDir),
					ruleId: "PYCACHE_FILES_DETECTED",
					category: "policy_violation",
					severity: "LOW",
					title: "Python bytecode cache directory detected",
					description: `__pycache__ directory found at ${pycacheDir}/ containing ${pycCount} bytecode file(s). Pre-compiled bytecode should not be distributed in skill packages.`,
					filePath: pycacheDir,
					remediation: "Remove __pycache__ directories from skill packages. Ship source code only.",
					analyzer: "static",
				}),
			);
			continue;
		}

		if (!skillFile.isHidden) {
			continue;
		}

		const filename = relativePath.split("/").at(-1) ?? relativePath;
		if (benignDotfiles.has(filename.toLowerCase())) {
			continue;
		}

		const hiddenParts = relativePath.split("/").filter((part) => part.startsWith(".") && part !== ".");
		if (hiddenParts.some((part) => benignDotdirs.has(part.toLowerCase()))) {
			continue;
		}

		const extension = extname(relativePath).toLowerCase();
		if (codeExtensions.has(extension)) {
			findings.push(
				new FindingModel({
					id: generateFindingId("HIDDEN_EXECUTABLE_SCRIPT", relativePath),
					ruleId: "HIDDEN_EXECUTABLE_SCRIPT",
					category: "obfuscation",
					severity: "HIGH",
					title: "Hidden executable script detected",
					description: `Hidden script file found: ${relativePath}. Hidden files (dotfiles) are often used to conceal malicious code from casual inspection.`,
					filePath: relativePath,
					remediation: "Move script to a visible location or remove if not needed.",
					analyzer: "static",
				}),
			);
			continue;
		}

		findings.push(
			new FindingModel({
				id: generateFindingId("HIDDEN_DATA_FILE", relativePath),
				ruleId: "HIDDEN_DATA_FILE",
				category: "obfuscation",
				severity: "LOW",
				title: "Hidden data file detected",
				description: `Hidden file found: ${relativePath}. Hidden files may contain concealed configuration or data that should be reviewed.`,
				filePath: relativePath,
				remediation: "Move file to a visible location or document its purpose.",
				analyzer: "static",
			}),
		);
	}

	return findings;
}
