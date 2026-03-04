import type { Report, ScanResult } from "../types/models.js";

export interface TableFormatterOptions {
	formatStyle?: "grid" | "simple" | "plain";
	showSnippets?: boolean;
}

export function formatTableReport(data: ScanResult | Report, options: TableFormatterOptions = {}): string {
	const formatStyle = options.formatStyle ?? "grid";
	const showSnippets = options.showSnippets ?? false;

	return "scanResults" in data
		? generateMultiSkillReport(data, formatStyle)
		: generateSingleSkillReport(data, formatStyle, showSnippets);
}

function generateSingleSkillReport(
	result: ScanResult,
	formatStyle: TableFormatterOptions["formatStyle"],
	showSnippets: boolean,
): string {
	const lines: string[] = [];

	lines.push("=".repeat(80));
	lines.push(`Agent Skill Security Scan: ${result.skillName}`);
	lines.push("=".repeat(80));
	lines.push("");

	const summaryRows = [
		["Skill", result.skillName],
		["Status", result.isSafe ? "[OK] SAFE" : "[FAIL] ISSUES FOUND"],
		["Max Severity", result.maxSeverity],
		["Total Findings", String(result.findings.length)],
		["Scan Duration", `${result.scanDurationSeconds.toFixed(2)}s`],
	];
	lines.push(renderTable(summaryRows, undefined, formatStyle));
	lines.push("");

	if (result.findings.length > 0) {
		const severityRows = [
			["Critical", String(result.getFindingsBySeverity("CRITICAL").length)],
			["High", String(result.getFindingsBySeverity("HIGH").length)],
			["Medium", String(result.getFindingsBySeverity("MEDIUM").length)],
			["Low", String(result.getFindingsBySeverity("LOW").length)],
			["Info", String(result.getFindingsBySeverity("INFO").length)],
		];
		lines.push("Findings by Severity:");
		lines.push(renderTable(severityRows, ["Severity", "Count"], formatStyle));
		lines.push("");

		lines.push("Detailed Findings:");
		const findingsRows = result.findings.map((finding) => {
			let location = finding.filePath ?? "N/A";
			if (finding.lineNumber) {
				location += `:${String(finding.lineNumber)}`;
			}

			return [finding.severity, finding.category, truncate(finding.title, 40), truncate(location, 30)];
		});
		lines.push(renderTable(findingsRows, ["Severity", "Category", "Title", "Location"], formatStyle));

		if (showSnippets) {
			lines.push("");
			lines.push("=".repeat(80));
			lines.push("CODE EVIDENCE");
			lines.push("=".repeat(80));
			lines.push("");

			for (const [index, finding] of result.findings.entries()) {
				lines.push(`Finding #${String(index + 1)}: ${finding.title}`);
				lines.push(`  Location: ${finding.filePath ?? "N/A"}:${String(finding.lineNumber ?? "N/A")}`);
				lines.push(`  Severity: ${finding.severity}`);
				if (finding.snippet) {
					lines.push(`  Code: ${finding.snippet}`);
				}
				if (finding.remediation) {
					lines.push(`  Fix: ${finding.remediation}`);
				}
				lines.push("");
			}
		}
	} else {
		lines.push("[OK] No security issues found!");
	}

	lines.push("");
	return lines.join("\n");
}

function generateMultiSkillReport(report: Report, formatStyle: TableFormatterOptions["formatStyle"]): string {
	const lines: string[] = [];

	lines.push("=".repeat(80));
	lines.push("Agent Skills Security Scan Report");
	lines.push("=".repeat(80));
	lines.push("");

	const summaryRows = [
		["Total Skills Scanned", String(report.totalSkillsScanned)],
		["Safe Skills", String(report.safeCount)],
		["Total Findings", String(report.totalFindings)],
		["Critical", String(report.criticalCount)],
		["High", String(report.highCount)],
		["Medium", String(report.mediumCount)],
		["Low", String(report.lowCount)],
		["Info", String(report.infoCount)],
	];
	lines.push(renderTable(summaryRows, undefined, formatStyle));
	lines.push("");

	lines.push("Skills Overview:");
	const skillRows = report.scanResults.map((result) => [
		result.skillName,
		result.isSafe ? "[OK] SAFE" : "[FAIL] ISSUES",
		result.maxSeverity,
		String(result.findings.length),
		String(result.getFindingsBySeverity("CRITICAL").length),
		String(result.getFindingsBySeverity("HIGH").length),
	]);

	if (report.crossSkillFindings.length > 0) {
		const maxSeverity = highestSeverity(report.crossSkillFindings.map((finding) => finding.severity));
		skillRows.push([
			"[cross-skill]",
			"",
			maxSeverity,
			String(report.crossSkillFindings.length),
			String(report.crossSkillFindings.filter((finding) => finding.severity === "CRITICAL").length),
			String(report.crossSkillFindings.filter((finding) => finding.severity === "HIGH").length),
		]);
	}

	lines.push(renderTable(skillRows, ["Skill", "Status", "Max Severity", "Total", "Critical", "High"], formatStyle));
	lines.push("");

	return lines.join("\n");
}

function truncate(value: string, maxLength: number): string {
	return value.length > maxLength ? `${value.slice(0, maxLength)}...` : value;
}

function highestSeverity(severities: string[]): string {
	const priority = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
	for (const severity of priority) {
		if (severities.includes(severity)) {
			return severity;
		}
	}
	return "INFO";
}

function renderTable(
	rows: string[][],
	headers: string[] | undefined,
	formatStyle: TableFormatterOptions["formatStyle"],
): string {
	const tableRows = headers ? [headers, ...rows] : rows;
	const widths = tableRows[0]?.map((_cell, index) => Math.max(...tableRows.map((row) => row[index]?.length ?? 0)));
	const divider = widths.map((width) => "-".repeat(width)).join("-+-");

	const renderRow = (row: string[]) => row.map((cell, index) => cell.padEnd(widths[index] ?? 0)).join(" | ");

	if (formatStyle === "plain") {
		const output: string[] = [];
		if (headers) {
			output.push(renderRow(headers));
		}
		for (const row of rows) {
			output.push(renderRow(row));
		}
		return output.join("\n");
	}

	if (formatStyle === "simple") {
		const output: string[] = [];
		if (headers) {
			output.push(renderRow(headers));
			output.push(divider);
		}
		for (const row of rows) {
			output.push(renderRow(row));
		}
		return output.join("\n");
	}

	const output: string[] = [];
	const border = `+${widths.map((width) => "-".repeat(width + 2)).join("+")}+`;
	output.push(border);
	if (headers) {
		output.push(`| ${headers.map((header, index) => header.padEnd(widths[index] ?? 0)).join(" | ")} |`);
		output.push(border);
	}
	for (const row of rows) {
		output.push(`| ${row.map((cell, index) => cell.padEnd(widths[index] ?? 0)).join(" | ")} |`);
	}
	output.push(border);
	return output.join("\n");
}
