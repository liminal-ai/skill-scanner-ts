import type { Report, ScanResult } from "../types/models.js";

export interface MarkdownFormatterOptions {
	detailed?: boolean;
}

export function formatMarkdownReport(data: ScanResult | Report, options: MarkdownFormatterOptions = {}): string {
	const detailed = options.detailed ?? true;
	return "scanResults" in data ? generateMultiSkillReport(data, detailed) : generateSingleSkillReport(data, detailed);
}

function generateSingleSkillReport(result: ScanResult, detailed: boolean): string {
	const lines: string[] = [];

	lines.push("# Agent Skill Security Scan Report");
	lines.push("");
	lines.push(`**Skill:** ${result.skillName}`);
	lines.push(`**Directory:** ${result.skillDirectory}`);
	lines.push(`**Status:** ${result.isSafe ? "[OK] SAFE" : "[FAIL] ISSUES FOUND"}`);
	lines.push(`**Max Severity:** ${result.maxSeverity}`);
	lines.push(`**Scan Duration:** ${result.scanDurationSeconds.toFixed(2)}s`);
	lines.push(`**Timestamp:** ${result.timestamp}`);
	lines.push("");

	lines.push("## Summary");
	lines.push("");
	lines.push(`- **Total Findings:** ${result.findings.length}`);
	lines.push(`- **Critical:** ${result.getFindingsBySeverity("CRITICAL").length}`);
	lines.push(`- **High:** ${result.getFindingsBySeverity("HIGH").length}`);
	lines.push(`- **Medium:** ${result.getFindingsBySeverity("MEDIUM").length}`);
	lines.push(`- **Low:** ${result.getFindingsBySeverity("LOW").length}`);
	lines.push(`- **Info:** ${result.getFindingsBySeverity("INFO").length}`);
	lines.push("");

	if (result.findings.length > 0) {
		lines.push("## Findings");
		lines.push("");
		for (const severity of ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const) {
			const findings = result.getFindingsBySeverity(severity);
			if (findings.length === 0) {
				continue;
			}
			lines.push(`### ${severity} Severity`);
			lines.push("");
			for (const finding of findings) {
				lines.push(...formatFinding(finding, detailed));
				lines.push("");
			}
		}
	} else {
		lines.push("## [OK] No Issues Found");
		lines.push("");
		lines.push("This skill passed all security checks.");
		lines.push("");
	}

	const metadata = result.scanMetadata ?? {};
	lines.push(...formatRiskAssessment(metadata));
	lines.push(...formatCorrelations(metadata, result.findings));
	lines.push(...formatRecommendations(metadata));

	lines.push("## Analyzers");
	lines.push("");
	lines.push("The following analyzers were used:");
	lines.push("");
	for (const analyzer of result.analyzersUsed) {
		lines.push(`- ${analyzer}`);
	}
	lines.push("");

	return lines.join("\n");
}

function generateMultiSkillReport(report: Report, detailed: boolean): string {
	const lines: string[] = [];

	lines.push("# Agent Skills Security Scan Report");
	lines.push("");
	lines.push(`**Timestamp:** ${report.timestamp}`);
	lines.push("");

	lines.push("## Summary");
	lines.push("");
	lines.push(`- **Total Skills Scanned:** ${report.totalSkillsScanned}`);
	lines.push(`- **Safe Skills:** ${report.safeCount}`);
	lines.push(`- **Total Findings:** ${report.totalFindings}`);
	lines.push("");
	lines.push("### Findings by Severity");
	lines.push("");
	lines.push(`- **Critical:** ${report.criticalCount}`);
	lines.push(`- **High:** ${report.highCount}`);
	lines.push(`- **Medium:** ${report.mediumCount}`);
	lines.push(`- **Low:** ${report.lowCount}`);
	lines.push(`- **Info:** ${report.infoCount}`);
	lines.push("");

	lines.push("## Skill Results");
	lines.push("");
	for (const result of report.scanResults) {
		lines.push("\n---\n");
		lines.push(`### ${result.isSafe ? "[OK]" : "[FAIL]"} ${result.skillName}`);
		lines.push("");
		lines.push(`- **Max Severity:** ${result.maxSeverity}`);
		lines.push(`- **Findings:** ${result.findings.length}`);
		lines.push(`- **Directory:** ${result.skillDirectory}`);
		lines.push("");

		if (!detailed || result.findings.length === 0) {
			continue;
		}
		for (const finding of result.findings) {
			lines.push(...formatFinding(finding, detailed, 1));
			lines.push("");
		}
	}

	if (report.crossSkillFindings.length > 0) {
		lines.push("\n---\n");
		lines.push("### Cross-Skill Findings");
		lines.push("");
		lines.push(`- **Findings:** ${report.crossSkillFindings.length}`);
		lines.push("");
		if (detailed) {
			for (const finding of report.crossSkillFindings) {
				lines.push(...formatFinding(finding, detailed, 1));
				lines.push("");
			}
		}
	}

	return lines.join("\n");
}

function formatFinding(finding: ScanResult["findings"][number], detailed: boolean, indent = 0): string[] {
	const lines: string[] = [];
	const indentText = "  ".repeat(indent);

	const prefix = {
		CRITICAL: "[CRITICAL]",
		HIGH: "[HIGH]",
		MEDIUM: "[MEDIUM]",
		LOW: "[LOW]",
		INFO: "[INFO]",
		SAFE: "[INFO]",
	}[finding.severity];

	lines.push(`${indentText}#### ${prefix} ${finding.title}`);
	lines.push(`${indentText}`);
	lines.push(`${indentText}**Severity:** ${finding.severity}`);
	lines.push(`${indentText}**Category:** ${finding.category}`);
	lines.push(`${indentText}**Rule ID:** ${finding.ruleId}`);

	if (finding.filePath) {
		const location = finding.lineNumber ? `${finding.filePath}:${String(finding.lineNumber)}` : finding.filePath;
		lines.push(`${indentText}**Location:** ${location}`);
	}

	lines.push(`${indentText}`);
	lines.push(`${indentText}**Description:** ${finding.description}`);

	if (detailed) {
		if (finding.snippet) {
			lines.push(`${indentText}`);
			lines.push(`${indentText}**Code Snippet:**`);
			const hasCodeFence = finding.snippet.includes("```");
			if (!hasCodeFence) {
				lines.push(`${indentText}\`\`\``);
			}
			for (const line of finding.snippet.split("\n")) {
				lines.push(`${indentText}${line}`);
			}
			if (!hasCodeFence) {
				lines.push(`${indentText}\`\`\``);
			}
		}

		if (finding.remediation) {
			lines.push(`${indentText}`);
			lines.push(`${indentText}**Remediation:** ${finding.remediation}`);
		}
	}

	return lines;
}

function formatRiskAssessment(scanMetadata: Record<string, unknown>): string[] {
	const riskAssessment = scanMetadata.meta_risk_assessment;
	if (!isRecord(riskAssessment)) {
		return [];
	}

	const lines: string[] = [];
	const verdict = String(riskAssessment.skill_verdict ?? "UNKNOWN");
	const riskLevel = String(riskAssessment.risk_level ?? "UNKNOWN");
	const summary = riskAssessment.summary;
	const verdictReasoning = riskAssessment.verdict_reasoning;

	lines.push("## Risk Assessment");
	lines.push("");
	lines.push(`**Verdict:** ${verdict} | **Risk Level:** ${riskLevel}`);
	lines.push("");

	if (typeof summary === "string" && summary.length > 0) {
		lines.push(`> ${summary}`);
		lines.push("");
	}

	if (typeof verdictReasoning === "string" && verdictReasoning.length > 0) {
		lines.push(`**Reasoning:** ${verdictReasoning}`);
		lines.push("");
	}

	return lines;
}

function formatCorrelations(scanMetadata: Record<string, unknown>, findings: ScanResult["findings"]): string[] {
	const correlations = scanMetadata.meta_correlations;
	if (!Array.isArray(correlations)) {
		return [];
	}

	const lines: string[] = [];
	lines.push("## Attack Correlation Groups");
	lines.push("");

	for (const correlation of correlations) {
		if (!isRecord(correlation)) {
			continue;
		}

		const groupName = String(correlation.group_name ?? "Correlated Findings");
		const combinedSeverity = String(correlation.combined_severity ?? "UNKNOWN");
		const relation = correlation.relationship;
		const remediation = correlation.consolidated_remediation;
		const indices = Array.isArray(correlation.finding_indices)
			? correlation.finding_indices.filter((value) => typeof value === "number")
			: [];

		lines.push(`### ${groupName} (${combinedSeverity}, ${indices.length} findings)`);
		lines.push("");

		if (typeof relation === "string" && relation.length > 0) {
			lines.push(`> ${relation}`);
			lines.push("");
		}

		const flows = extractPipelineFlows(indices, findings);
		if (flows.length > 0) {
			lines.push("**Pipeline taint flows:**");
			lines.push("```");
			for (const flow of flows) {
				lines.push(`  ${flow.join("  -->  ")}`);
			}
			lines.push("```");
			lines.push("");
		}

		lines.push("| # | Severity | Rule | File | Analyzer |");
		lines.push("|---|----------|------|------|----------|");
		for (const index of indices) {
			if (index < 0 || index >= findings.length) {
				continue;
			}
			const finding = findings[index];
			let location = finding?.filePath ?? "?";
			if (finding?.lineNumber) {
				location += `:${String(finding.lineNumber)}`;
			}
			lines.push(
				`| ${index} | ${finding?.severity ?? "INFO"} | ${finding?.ruleId ?? ""} | ${location} | ${finding?.analyzer ?? "unknown"} |`,
			);
		}
		lines.push("");

		if (typeof remediation === "string" && remediation.length > 0) {
			lines.push(`**Remediation:** ${remediation}`);
			lines.push("");
		}
	}

	return lines;
}

function formatRecommendations(scanMetadata: Record<string, unknown>): string[] {
	const recommendations = scanMetadata.meta_recommendations;
	if (!Array.isArray(recommendations)) {
		return [];
	}

	const lines: string[] = [];
	lines.push("## Recommendations");
	lines.push("");

	for (const recommendation of recommendations) {
		if (!isRecord(recommendation)) {
			continue;
		}
		const priority = String(recommendation.priority ?? "?");
		const title = String(recommendation.title ?? "");
		const effort = recommendation.effort;
		const fix = recommendation.fix;
		const affectedFindings = recommendation.affected_findings;

		lines.push(`### ${priority}. ${title}`);
		lines.push("");

		if (typeof effort === "string" && Array.isArray(affectedFindings)) {
			lines.push(`**Effort:** ${effort} | **Affected findings:** ${affectedFindings.length}`);
			lines.push("");
		}

		if (typeof fix === "string" && fix.length > 0) {
			lines.push(fix);
			lines.push("");
		}
	}

	return lines;
}

function extractPipelineFlows(indices: number[], findings: ScanResult["findings"]): string[][] {
	const flows: string[][] = [];

	for (const index of indices) {
		if (index < 0 || index >= findings.length) {
			continue;
		}
		const snippet = findings[index]?.snippet;
		if (!snippet) {
			continue;
		}

		const steps = parsePipelineSteps(snippet);
		if (steps.length >= 2) {
			flows.push(steps);
		}
	}

	return flows;
}

function parsePipelineSteps(snippet: string): string[] {
	if (snippet.length === 0) {
		return [];
	}

	for (const rawLine of snippet.split("\n")) {
		const line = rawLine.trim().replace(/^[>$\s]+/, "");
		if (!line.includes("|")) {
			continue;
		}
		return line
			.split("|")
			.map((step) => step.trim())
			.filter((step) => step.length > 0);
	}

	return [];
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null;
}
