import type { Report, ScanResult } from "../types/models.js";

export interface SarifFormatterOptions {
	toolName?: string;
	toolVersion?: string;
}

const SARIF_VERSION = "2.1.0";
const SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json";

const SEVERITY_TO_LEVEL: Record<string, "error" | "warning" | "note" | "none"> = {
	CRITICAL: "error",
	HIGH: "error",
	MEDIUM: "warning",
	LOW: "note",
	INFO: "note",
	SAFE: "none",
};

export function formatSarifReport(data: ScanResult | Report, options: SarifFormatterOptions = {}): string {
	const sarif = "scanResults" in data ? generateFromReport(data, options) : generateFromScanResult(data, options);
	return JSON.stringify(sarif, null, 2);
}

function generateFromScanResult(result: ScanResult, options: SarifFormatterOptions): Record<string, unknown> {
	const rules = extractRules(result.findings);
	const results = convertFindings(result.findings);

	return {
		$schema: SARIF_SCHEMA,
		version: SARIF_VERSION,
		runs: [
			{
				tool: createToolComponent(rules, options),
				results,
				invocations: [
					{
						executionSuccessful: true,
						endTimeUtc: toSarifTimestamp(result.timestamp),
					},
				],
			},
		],
	};
}

function generateFromReport(report: Report, options: SarifFormatterOptions): Record<string, unknown> {
	const allFindings = [
		...report.scanResults.flatMap((scanResult) => scanResult.findings),
		...report.crossSkillFindings,
	];

	const rules = extractRules(allFindings);
	const results = [
		...report.scanResults.flatMap((scanResult) => convertFindings(scanResult.findings)),
		...convertFindings(report.crossSkillFindings),
	];

	return {
		$schema: SARIF_SCHEMA,
		version: SARIF_VERSION,
		runs: [
			{
				tool: createToolComponent(rules, options),
				results,
				invocations: [
					{
						executionSuccessful: true,
						endTimeUtc: toSarifTimestamp(report.timestamp),
					},
				],
			},
		],
	};
}

function createToolComponent(rules: Array<Record<string, unknown>>, options: SarifFormatterOptions) {
	return {
		driver: {
			name: options.toolName ?? "skill-scanner",
			version: options.toolVersion ?? "1.0.0",
			informationUri: "https://github.com/cisco-ai-defense/skill-scanner",
			rules,
		},
	};
}

function extractRules(findings: ScanResult["findings"]): Array<Record<string, unknown>> {
	const seenRuleIds = new Set<string>();
	const rules: Array<Record<string, unknown>> = [];

	for (const finding of findings) {
		if (seenRuleIds.has(finding.ruleId)) {
			continue;
		}
		seenRuleIds.add(finding.ruleId);

		const rule: Record<string, unknown> = {
			id: finding.ruleId,
			name: titleCase(finding.ruleId.replaceAll("_", " ")),
			shortDescription: { text: finding.title },
			fullDescription: { text: finding.description },
			defaultConfiguration: {
				level: SEVERITY_TO_LEVEL[finding.severity] ?? "warning",
			},
			properties: {
				category: finding.category,
				severity: finding.severity,
				tags: [finding.category, "security"],
			},
		};

		if (finding.remediation) {
			rule.help = {
				text: finding.remediation,
				markdown: `**Remediation**: ${finding.remediation}`,
			};
		}

		rules.push(rule);
	}

	return rules;
}

function convertFindings(findings: ScanResult["findings"]): Array<Record<string, unknown>> {
	const results: Array<Record<string, unknown>> = [];

	for (const finding of findings) {
		const properties: Record<string, unknown> = {
			category: finding.category,
			severity: finding.severity,
		};
		if (finding.remediation) {
			properties.remediation = finding.remediation;
		}

		const location: Record<string, unknown> = {
			physicalLocation: {
				artifactLocation: {
					uri: finding.filePath ?? "SKILL.md",
					uriBaseId: "%SRCROOT%",
				},
			},
		};

		if (finding.lineNumber) {
			const region: Record<string, unknown> = {
				startLine: finding.lineNumber,
			};
			if (finding.snippet) {
				region.snippet = { text: finding.snippet };
			}
			const physicalLocation = location.physicalLocation as Record<string, unknown>;
			physicalLocation.region = region;
		}

		results.push({
			ruleId: finding.ruleId,
			level: SEVERITY_TO_LEVEL[finding.severity] ?? "warning",
			message: { text: finding.description },
			properties,
			locations: [location],
			fingerprints: {
				primaryLocationLineHash: finding.id,
			},
		});
	}

	return results;
}

function toSarifTimestamp(timestamp: string): string {
	const date = new Date(timestamp);
	if (Number.isNaN(date.getTime())) {
		return timestamp;
	}
	return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

function titleCase(value: string): string {
	return value.replace(/\w+/g, (segment) => segment[0]?.toUpperCase() + segment.slice(1).toLowerCase());
}
