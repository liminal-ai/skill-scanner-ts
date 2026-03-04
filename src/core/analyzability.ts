import { extname, basename } from "pathe";

import type { ScanPolicy } from "../policy/scan-policy.js";
import type { Skill, SkillFile } from "../types/skill.js";

export interface FileAnalyzabilityOptions {
	relativePath: string;
	fileType: string;
	sizeBytes: number;
	isAnalyzable: boolean;
	analysisMethods?: string[];
	skipReason?: string | null;
	weight?: number;
}

export class FileAnalyzability {
	public relativePath: string;
	public fileType: string;
	public sizeBytes: number;
	public isAnalyzable: boolean;
	public analysisMethods: string[];
	public skipReason: string | null;
	public weight: number;

	constructor(options: FileAnalyzabilityOptions) {
		this.relativePath = options.relativePath;
		this.fileType = options.fileType;
		this.sizeBytes = options.sizeBytes;
		this.isAnalyzable = options.isAnalyzable;
		this.analysisMethods = options.analysisMethods ?? [];
		this.skipReason = options.skipReason ?? null;
		this.weight = options.weight ?? 1.0;
	}
}

export interface AnalyzabilityReportOptions {
	score?: number;
	totalFiles?: number;
	analyzedFiles?: number;
	unanalyzableFiles?: number;
	totalWeight?: number;
	analyzedWeight?: number;
	fileDetails?: FileAnalyzability[];
	riskLevel?: string;
}

export class AnalyzabilityReport {
	public score: number;
	public totalFiles: number;
	public analyzedFiles: number;
	public unanalyzableFiles: number;
	public totalWeight: number;
	public analyzedWeight: number;
	public fileDetails: FileAnalyzability[];
	public riskLevel: string;

	constructor(options: AnalyzabilityReportOptions = {}) {
		this.score = options.score ?? 100.0;
		this.totalFiles = options.totalFiles ?? 0;
		this.analyzedFiles = options.analyzedFiles ?? 0;
		this.unanalyzableFiles = options.unanalyzableFiles ?? 0;
		this.totalWeight = options.totalWeight ?? 0.0;
		this.analyzedWeight = options.analyzedWeight ?? 0.0;
		this.fileDetails = options.fileDetails ?? [];
		this.riskLevel = options.riskLevel ?? "LOW";
	}

	public toDict(): Record<string, unknown> {
		return {
			score: Math.round(this.score * 10) / 10,
			total_files: this.totalFiles,
			analyzed_files: this.analyzedFiles,
			unanalyzable_files: this.unanalyzableFiles,
			risk_level: this.riskLevel,
			unanalyzable_file_list: this.fileDetails
				.filter((detail) => !detail.isAnalyzable)
				.map((detail) => ({
					path: detail.relativePath,
					reason: detail.skipReason,
				})),
		};
	}

	public to_dict(): Record<string, unknown> {
		return this.toDict();
	}
}

const ANALYZABLE_TYPES = new Set(["python", "bash", "markdown", "other", "javascript", "typescript"]);

const INERT_EXTENSIONS = new Set([
	".png",
	".jpg",
	".jpeg",
	".gif",
	".bmp",
	".webp",
	".ico",
	".tiff",
	".tif",
	".svg",
	".ttf",
	".otf",
	".woff",
	".woff2",
	".eot",
]);

function normalizedPyStem(path: string): string {
	const ext = extname(path).toLowerCase();
	if (ext === ".py") {
		return basename(path, ".py");
	}
	if (ext === ".pyc" || ext === ".pyo") {
		return basename(path, ext).split(".cpython-")[0] ?? basename(path, ext);
	}
	return basename(path, ext);
}

export function computeAnalyzability(skill: Skill, policy: ScanPolicy | null = null): AnalyzabilityReport {
	const report = new AnalyzabilityReport();
	if (skill.files.length === 0) {
		report.score = 100.0;
		report.riskLevel = "LOW";
		return report;
	}

	for (const skillFile of skill.files) {
		const weight = Math.max(1.0, Math.log2(Math.max(skillFile.sizeBytes, 1)));
		const detail = new FileAnalyzability({
			relativePath: skillFile.relativePath,
			fileType: skillFile.fileType,
			sizeBytes: skillFile.sizeBytes,
			isAnalyzable: false,
			weight,
		});

		const extension = extname(skillFile.path).toLowerCase();
		if (ANALYZABLE_TYPES.has(skillFile.fileType)) {
			const content = skillFile.readContent();
			if (content.length > 0) {
				detail.isAnalyzable = true;
				detail.analysisMethods = _getAnalysisMethods(skillFile);
			} else {
				detail.skipReason = "File exists but content is empty or unreadable";
			}
		} else if (INERT_EXTENSIONS.has(extension)) {
			detail.isAnalyzable = true;
			detail.analysisMethods = ["magic_byte_check", "extension_validation"];
		} else if (extension === ".pyc" || extension === ".pyo") {
			const bytecodeStem = normalizedPyStem(skillFile.path);
			const hasSource = skill.files.some(
				(file) => extname(file.path).toLowerCase() === ".py" && normalizedPyStem(file.path) === bytecodeStem,
			);

			if (hasSource) {
				detail.isAnalyzable = true;
				detail.analysisMethods = ["bytecode_integrity_check"];
			} else {
				detail.skipReason = "Bytecode without matching source - cannot verify";
			}
		} else if (skillFile.fileType === "binary") {
			detail.skipReason = `Binary file (${extension}) - cannot inspect content`;
		} else {
			detail.skipReason = `Unknown file type (${extension})`;
		}

		report.fileDetails.push(detail);
		report.totalFiles += 1;
		report.totalWeight += weight;
		if (detail.isAnalyzable) {
			report.analyzedFiles += 1;
			report.analyzedWeight += weight;
		} else {
			report.unanalyzableFiles += 1;
		}
	}

	report.score = report.totalWeight > 0 ? (report.analyzedWeight / report.totalWeight) * 100.0 : 100.0;

	const lowThreshold = policy?.analysisThresholds.analyzabilityLowRisk ?? 90;
	const mediumThreshold = policy?.analysisThresholds.analyzabilityMediumRisk ?? 70;
	if (report.score >= lowThreshold) {
		report.riskLevel = "LOW";
	} else if (report.score >= mediumThreshold) {
		report.riskLevel = "MEDIUM";
	} else {
		report.riskLevel = "HIGH";
	}

	return report;
}

export function _getAnalysisMethods(skillFile: SkillFile): string[] {
	const methods: string[] = [];
	const extension = extname(skillFile.path).toLowerCase();

	if (skillFile.fileType === "python") {
		methods.push("static_regex", "yara_scan", "behavioral_ast");
	} else if (skillFile.fileType === "bash") {
		methods.push("static_regex", "yara_scan", "command_safety");
	} else if (skillFile.fileType === "markdown") {
		methods.push("static_regex", "yara_scan", "prompt_analysis");
	} else {
		methods.push("yara_scan");
	}

	if (extension === ".json" || extension === ".yaml" || extension === ".yml" || extension === ".toml") {
		methods.push("config_analysis");
	}

	return methods;
}

export const compute_analyzability = computeAnalyzability;
export const _get_analysis_methods = _getAnalysisMethods;
