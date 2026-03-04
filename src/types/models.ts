import { z } from "zod";

export const severityValues = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "SAFE"] as const;

export const SeveritySchema = z.enum(severityValues);

export type Severity = z.infer<typeof SeveritySchema>;

export const threatCategoryValues = [
	"prompt_injection",
	"command_injection",
	"data_exfiltration",
	"unauthorized_tool_use",
	"obfuscation",
	"hardcoded_secrets",
	"social_engineering",
	"resource_abuse",
	"policy_violation",
	"malware",
	"harmful_content",
	"skill_discovery_abuse",
	"transitive_trust_abuse",
	"autonomy_abuse",
	"tool_chaining_abuse",
	"unicode_steganography",
	"supply_chain_attack",
] as const;

export const ThreatCategorySchema = z.enum(threatCategoryValues);

export type ThreatCategory = z.infer<typeof ThreatCategorySchema>;

export const findingAnalyzerValues = [
	"static",
	"llm",
	"behavioral",
	"aidefense",
	"virustotal",
	"cross_skill",
	"trigger",
	"analyzability",
] as const;

export type FindingAnalyzer = (typeof findingAnalyzerValues)[number] | (string & {});

export interface FindingOptions {
	id: string;
	ruleId: string;
	category: ThreatCategory;
	severity: Severity;
	title: string;
	description: string;
	filePath?: string | null;
	lineNumber?: number | null;
	snippet?: string | null;
	remediation?: string | null;
	analyzer?: FindingAnalyzer | null;
	metadata?: Record<string, unknown>;
}

export interface AnalyzerFailure {
	analyzer: string;
	error: string;
}

export class Finding {
	public id: string;
	public ruleId: string;
	public category: ThreatCategory;
	public severity: Severity;
	public title: string;
	public description: string;
	public filePath: string | null;
	public lineNumber: number | null;
	public snippet: string | null;
	public remediation: string | null;
	public analyzer: FindingAnalyzer | null;
	public metadata: Record<string, unknown>;

	constructor(options: FindingOptions) {
		this.id = options.id;
		this.ruleId = options.ruleId;
		this.category = options.category;
		this.severity = options.severity;
		this.title = options.title;
		this.description = options.description;
		this.filePath = options.filePath ?? null;
		this.lineNumber = options.lineNumber ?? null;
		this.snippet = options.snippet ?? null;
		this.remediation = options.remediation ?? null;
		this.analyzer = options.analyzer ?? null;
		this.metadata = options.metadata ?? {};
	}

	public toDict(): Record<string, unknown> {
		return {
			id: this.id,
			rule_id: this.ruleId,
			category: this.category,
			severity: this.severity,
			title: this.title,
			description: this.description,
			file_path: this.filePath,
			line_number: this.lineNumber,
			snippet: this.snippet,
			remediation: this.remediation,
			analyzer: this.analyzer,
			metadata: this.metadata,
		};
	}
}

export interface ScanResultOptions {
	skillName: string;
	skillDirectory: string;
	findings?: Finding[];
	scanDurationSeconds?: number;
	analyzersUsed?: string[];
	analyzersFailed?: AnalyzerFailure[];
	timestamp?: string;
	analyzabilityScore?: number | null;
	analyzabilityDetails?: Record<string, unknown> | null;
	scanMetadata?: Record<string, unknown> | null;
}

export class ScanResult {
	public skillName: string;
	public skillDirectory: string;
	public findings: Finding[];
	public scanDurationSeconds: number;
	public analyzersUsed: string[];
	public analyzersFailed: AnalyzerFailure[];
	public timestamp: string;
	public analyzabilityScore: number | null;
	public analyzabilityDetails: Record<string, unknown> | null;
	public scanMetadata: Record<string, unknown> | null;

	constructor(options: ScanResultOptions) {
		this.skillName = options.skillName;
		this.skillDirectory = options.skillDirectory;
		this.findings = options.findings ?? [];
		this.scanDurationSeconds = options.scanDurationSeconds ?? 0;
		this.analyzersUsed = options.analyzersUsed ?? [];
		this.analyzersFailed = options.analyzersFailed ?? [];
		this.timestamp = options.timestamp ?? new Date().toISOString();
		this.analyzabilityScore = options.analyzabilityScore ?? null;
		this.analyzabilityDetails = options.analyzabilityDetails ?? null;
		this.scanMetadata = options.scanMetadata ?? null;
	}

	public get isSafe(): boolean {
		return !this.findings.some((finding) => finding.severity === "CRITICAL" || finding.severity === "HIGH");
	}

	public get maxSeverity(): Severity {
		if (this.findings.length === 0) {
			return "SAFE";
		}

		const severityOrder: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
		for (const severity of severityOrder) {
			if (this.findings.some((finding) => finding.severity === severity)) {
				return severity;
			}
		}

		return "SAFE";
	}

	public getFindingsBySeverity(severity: Severity): Finding[] {
		return this.findings.filter((finding) => finding.severity === severity);
	}

	public getFindingsByCategory(category: ThreatCategory): Finding[] {
		return this.findings.filter((finding) => finding.category === category);
	}

	public toDict(): Record<string, unknown> {
		const result: Record<string, unknown> = {
			skill_name: this.skillName,
			skill_path: this.skillDirectory,
			is_safe: this.isSafe,
			max_severity: this.maxSeverity,
			findings_count: this.findings.length,
			findings: this.findings.map((finding) => finding.toDict()),
			scan_duration_seconds: this.scanDurationSeconds,
			duration_ms: Math.trunc(this.scanDurationSeconds * 1000),
			analyzers_used: this.analyzersUsed,
			timestamp: this.timestamp,
			scan_metadata: this.scanMetadata ?? {},
		};

		if (this.analyzersFailed.length > 0) {
			result.analyzers_failed = this.analyzersFailed;
		}

		return result;
	}
}

export interface ReportOptions {
	scanResults?: ScanResult[];
	totalSkillsScanned?: number;
	totalFindings?: number;
	criticalCount?: number;
	highCount?: number;
	mediumCount?: number;
	lowCount?: number;
	infoCount?: number;
	safeCount?: number;
	skillsSkipped?: Array<Record<string, string>>;
	crossSkillFindings?: Finding[];
	timestamp?: string;
}

export class Report {
	public scanResults: ScanResult[];
	public totalSkillsScanned: number;
	public totalFindings: number;
	public criticalCount: number;
	public highCount: number;
	public mediumCount: number;
	public lowCount: number;
	public infoCount: number;
	public safeCount: number;
	public skillsSkipped: Array<Record<string, string>>;
	public crossSkillFindings: Finding[];
	public timestamp: string;

	constructor(options: ReportOptions = {}) {
		this.scanResults = options.scanResults ?? [];
		this.totalSkillsScanned = options.totalSkillsScanned ?? 0;
		this.totalFindings = options.totalFindings ?? 0;
		this.criticalCount = options.criticalCount ?? 0;
		this.highCount = options.highCount ?? 0;
		this.mediumCount = options.mediumCount ?? 0;
		this.lowCount = options.lowCount ?? 0;
		this.infoCount = options.infoCount ?? 0;
		this.safeCount = options.safeCount ?? 0;
		this.skillsSkipped = options.skillsSkipped ?? [];
		this.crossSkillFindings = options.crossSkillFindings ?? [];
		this.timestamp = options.timestamp ?? new Date().toISOString();
	}

	private incrementSeverityCounters(findings: Finding[]): void {
		for (const finding of findings) {
			if (finding.severity === "CRITICAL") {
				this.criticalCount += 1;
			} else if (finding.severity === "HIGH") {
				this.highCount += 1;
			} else if (finding.severity === "MEDIUM") {
				this.mediumCount += 1;
			} else if (finding.severity === "LOW") {
				this.lowCount += 1;
			} else if (finding.severity === "INFO") {
				this.infoCount += 1;
			}
		}
	}

	public addScanResult(result: ScanResult): void {
		this.scanResults.push(result);
		this.totalSkillsScanned += 1;
		this.totalFindings += result.findings.length;
		this.incrementSeverityCounters(result.findings);
		if (result.isSafe) {
			this.safeCount += 1;
		}
	}

	public addCrossSkillFindings(findings: Finding[]): void {
		this.crossSkillFindings.push(...findings);
		this.totalFindings += findings.length;
		this.incrementSeverityCounters(findings);
	}

	public toDict(): Record<string, unknown> {
		const result: Record<string, unknown> = {
			summary: {
				total_skills_scanned: this.totalSkillsScanned,
				total_findings: this.totalFindings,
				safe_skills: this.safeCount,
				findings_by_severity: {
					critical: this.criticalCount,
					high: this.highCount,
					medium: this.mediumCount,
					low: this.lowCount,
					info: this.infoCount,
				},
				timestamp: this.timestamp,
			},
			results: this.scanResults.map((scanResult) => scanResult.toDict()),
		};

		if (this.crossSkillFindings.length > 0) {
			result.cross_skill_findings = this.crossSkillFindings.map((finding) => finding.toDict());
		}

		if (this.skillsSkipped.length > 0) {
			const summary = result.summary as Record<string, unknown>;
			summary.skills_skipped = this.skillsSkipped;
		}

		return result;
	}
}
