import { extname } from "pathe";

import type { AnalyzabilityReport } from "../core/analyzability.js";
import type { ScanPolicy } from "../policy/scan-policy.js";
import type { Finding } from "../types/models.js";
import { Finding as FindingModel } from "../types/models.js";

function roundToOneDecimal(value: number): number {
	return Math.round(value * 10) / 10;
}

export function checkAnalyzability(report: AnalyzabilityReport, policy: ScanPolicy): Finding[] {
	const findings: Finding[] = [];

	const unanalyzableEnabled = !policy.disabledRules.has("UNANALYZABLE_BINARY");
	const skipInertExtensions = policy.fileClassification.skipInertExtensions;
	const inertExtensions = skipInertExtensions ? policy.fileClassification.inertExtensions : new Set<string>();
	const docIndicators = policy.ruleScoping.docPathIndicators;

	for (const fileDetail of report.fileDetails) {
		if (fileDetail.isAnalyzable || !fileDetail.skipReason || !fileDetail.skipReason.includes("Binary file")) {
			continue;
		}
		if (!unanalyzableEnabled) {
			continue;
		}

		const extension = extname(fileDetail.relativePath).toLowerCase();
		if (skipInertExtensions && inertExtensions.has(extension)) {
			continue;
		}

		const parts = fileDetail.relativePath.split("/");
		if (parts.some((part) => docIndicators.has(part.toLowerCase()))) {
			continue;
		}

		findings.push(
			new FindingModel({
				id: `UNANALYZABLE_BINARY_${fileDetail.relativePath}`,
				ruleId: "UNANALYZABLE_BINARY",
				category: "policy_violation",
				severity: "MEDIUM",
				title: "Unanalyzable binary file",
				description: `Binary file '${fileDetail.relativePath}' cannot be inspected by the scanner. Reason: ${fileDetail.skipReason}. Binary files resist static analysis and may contain hidden functionality.`,
				filePath: fileDetail.relativePath,
				remediation:
					"Replace binary files with source code, or submit the binary to VirusTotal for independent verification (--use-virustotal).",
				analyzer: "analyzability",
				metadata: {
					skip_reason: fileDetail.skipReason,
					weight: fileDetail.weight,
				},
			}),
		);
	}

	if (policy.disabledRules.has("LOW_ANALYZABILITY")) {
		return findings;
	}

	if (report.riskLevel === "HIGH") {
		findings.push(
			new FindingModel({
				id: "LOW_ANALYZABILITY_CRITICAL",
				ruleId: "LOW_ANALYZABILITY",
				category: "policy_violation",
				severity: "HIGH",
				title: "Critically low analyzability score",
				description: `Only ${report.score.toFixed(0)}% of skill content could be analyzed. ${report.unanalyzableFiles} of ${report.totalFiles} files are opaque to the scanner. The safety assessment has low confidence.`,
				remediation:
					"Replace opaque files (binaries, encrypted content) with inspectable source code to improve scan confidence.",
				analyzer: "analyzability",
				metadata: {
					score: roundToOneDecimal(report.score),
					unanalyzable_files: report.unanalyzableFiles,
					total_files: report.totalFiles,
					risk_level: report.riskLevel,
				},
			}),
		);
	} else if (report.riskLevel === "MEDIUM") {
		findings.push(
			new FindingModel({
				id: "LOW_ANALYZABILITY_MODERATE",
				ruleId: "LOW_ANALYZABILITY",
				category: "policy_violation",
				severity: "MEDIUM",
				title: "Moderate analyzability score",
				description: `Only ${report.score.toFixed(0)}% of skill content could be analyzed. ${report.unanalyzableFiles} of ${report.totalFiles} files are opaque to the scanner. Some content could not be verified as safe.`,
				remediation: "Review opaque files and replace with inspectable formats where possible.",
				analyzer: "analyzability",
				metadata: {
					score: roundToOneDecimal(report.score),
					unanalyzable_files: report.unanalyzableFiles,
					total_files: report.totalFiles,
					risk_level: report.riskLevel,
				},
			}),
		);
	}

	return findings;
}
