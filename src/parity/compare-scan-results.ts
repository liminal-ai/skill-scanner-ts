import { isAbsolute, relative, sep } from "node:path";

import type { Finding } from "../types/models.js";

export interface NormalizedTuple {
	ruleId: string;
	severity: string;
	category: string;
	filePath: string | null;
	lineNumber: number | null;
}

export interface ParityResult {
	matches: NormalizedTuple[];
	missingFromTypescript: NormalizedTuple[];
	extraInTypescript: NormalizedTuple[];
	isEquivalent: boolean;
}

export interface NormalizeFindingOptions {
	baseDirectory?: string;
}

export function normalizePathForParity(path: string | null | undefined, baseDirectory?: string): string | null {
	if (typeof path !== "string") {
		return null;
	}

	const trimmed = path.trim();
	if (trimmed.length === 0) {
		return null;
	}

	const relativePath =
		typeof baseDirectory === "string" && baseDirectory.length > 0 && isAbsolute(trimmed)
			? relative(baseDirectory, trimmed)
			: trimmed;
	const normalized = stripLeadingDotSlash(normalizeSlashes(relativePath));
	return normalized.length > 0 ? normalized : null;
}

export function normalizeFindingTuple(
	finding: Finding | Record<string, unknown>,
	options: NormalizeFindingOptions = {},
): NormalizedTuple {
	const ruleId = toStringOrEmpty(getFindingField<unknown>(finding, "ruleId", "rule_id"));
	const severity = toStringOrEmpty(getFindingField<unknown>(finding, "severity", "severity"));
	const category = toStringOrEmpty(getFindingField<unknown>(finding, "category", "category"));
	const filePathRaw = getFindingField<unknown>(finding, "filePath", "file_path");
	const lineNumberRaw = getFindingField<unknown>(finding, "lineNumber", "line_number");

	return {
		ruleId,
		severity,
		category,
		filePath: normalizePathForParity(typeof filePathRaw === "string" ? filePathRaw : null, options.baseDirectory),
		lineNumber: toNumberOrNull(lineNumberRaw),
	};
}

export function sortNormalizedTuples(tuples: NormalizedTuple[]): NormalizedTuple[] {
	return [...tuples].sort((left, right) => {
		const ruleCompare = left.ruleId.localeCompare(right.ruleId);
		if (ruleCompare !== 0) {
			return ruleCompare;
		}

		const categoryCompare = left.category.localeCompare(right.category);
		if (categoryCompare !== 0) {
			return categoryCompare;
		}

		const fileCompare = (left.filePath ?? "").localeCompare(right.filePath ?? "");
		if (fileCompare !== 0) {
			return fileCompare;
		}

		const lineDiff = (left.lineNumber ?? 0) - (right.lineNumber ?? 0);
		if (lineDiff !== 0) {
			return lineDiff;
		}

		const severityCompare = left.severity.localeCompare(right.severity);
		if (severityCompare !== 0) {
			return severityCompare;
		}

		return tupleKey(left).localeCompare(tupleKey(right));
	});
}

export function compareScanResults(python: NormalizedTuple[], typescript: NormalizedTuple[]): ParityResult {
	const normalizedPython = sortNormalizedTuples(python);
	const normalizedTypescript = sortNormalizedTuples(typescript);

	const matches: NormalizedTuple[] = [];
	const missingFromTypescript: NormalizedTuple[] = [];
	const extraInTypescript: NormalizedTuple[] = [];

	const typescriptCounts = new Map<string, number>();
	for (const tuple of normalizedTypescript) {
		const key = tupleKey(tuple);
		typescriptCounts.set(key, (typescriptCounts.get(key) ?? 0) + 1);
	}

	for (const pythonTuple of normalizedPython) {
		const key = tupleKey(pythonTuple);
		const count = typescriptCounts.get(key) ?? 0;
		if (count > 0) {
			matches.push(pythonTuple);
			typescriptCounts.set(key, count - 1);
			continue;
		}
		missingFromTypescript.push(pythonTuple);
	}

	const pythonCounts = new Map<string, number>();
	for (const tuple of normalizedPython) {
		const key = tupleKey(tuple);
		pythonCounts.set(key, (pythonCounts.get(key) ?? 0) + 1);
	}

	for (const typescriptTuple of normalizedTypescript) {
		const key = tupleKey(typescriptTuple);
		const count = pythonCounts.get(key) ?? 0;
		if (count > 0) {
			pythonCounts.set(key, count - 1);
			continue;
		}
		extraInTypescript.push(typescriptTuple);
	}

	return {
		matches,
		missingFromTypescript,
		extraInTypescript,
		isEquivalent: missingFromTypescript.length === 0 && extraInTypescript.length === 0,
	};
}

export function tupleKey(tuple: NormalizedTuple): string {
	const filePath = tuple.filePath ?? "";
	const lineNumber = tuple.lineNumber ?? 0;
	return `${tuple.ruleId}|${tuple.severity}|${tuple.category}|${filePath}|${lineNumber}`;
}

function normalizeSlashes(path: string): string {
	return path.split(sep).join("/").replaceAll("\\", "/");
}

function stripLeadingDotSlash(path: string): string {
	return path.replace(/^\.\//, "");
}

function toStringOrEmpty(value: unknown): string {
	if (typeof value === "string") {
		return value;
	}
	return "";
}

function toNumberOrNull(value: unknown): number | null {
	if (typeof value === "number" && Number.isFinite(value)) {
		return value;
	}
	if (typeof value === "string" && value.trim().length > 0) {
		const parsed = Number(value);
		if (Number.isFinite(parsed)) {
			return parsed;
		}
	}
	return null;
}

function getFindingField<T>(
	finding: Finding | Record<string, unknown>,
	camelCase: string,
	snakeCase: string,
): T | null {
	if (camelCase in finding) {
		return (finding as Record<string, T>)[camelCase] ?? null;
	}
	if (snakeCase in finding) {
		return (finding as Record<string, T>)[snakeCase] ?? null;
	}
	return null;
}
