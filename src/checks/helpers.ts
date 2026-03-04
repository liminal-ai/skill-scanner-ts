import { createHash } from "node:crypto";
import { parse } from "pathe";
import type { ScanPolicy } from "../policy/scan-policy.js";

export const READ_PATTERNS = [
	/open\([^)]+['"]r['"]/u,
	/\.read\(/u,
	/\.readline\(/u,
	/\.readlines\(/u,
	/Path\([^)]+\)\.read_text/u,
	/Path\([^)]+\)\.read_bytes/u,
	/with\s+open\([^)]+['"]r/u,
];

export const WRITE_PATTERNS = [
	/open\([^)]+['"]w['"]/u,
	/\.write\(/u,
	/\.writelines\(/u,
	/pathlib\.Path\([^)]+\)\.write/u,
	/with\s+open\([^)]+['"]w/u,
];

export const GREP_PATTERNS = [
	/re\.search\(/u,
	/re\.findall\(/u,
	/re\.match\(/u,
	/re\.finditer\(/u,
	/re\.sub\(/u,
	/grep/u,
];

export const GLOB_PATTERNS = [
	/glob\.glob\(/u,
	/glob\.iglob\(/u,
	/Path\([^)]*\)\.glob\(/u,
	/\.glob\(/u,
	/\.rglob\(/u,
	/fnmatch\./u,
];

export const SKILL_NAME_PATTERN = /^[a-z0-9-]+$/u;

export function generateFindingId(ruleId: string, context: string): string {
	const hash = createHash("sha256");
	hash.update(`${ruleId}:${context}`);
	return `${ruleId}_${hash.digest("hex").slice(0, 10)}`;
}

export function isDocFile(relativePath: string, policy: ScanPolicy): boolean {
	const parts = relativePath.split("/");
	const docIndicators = policy.ruleScoping.docPathIndicators;
	if (parts.some((part) => docIndicators.has(part.toLowerCase()))) {
		return true;
	}

	const docRegex = policy.compiledDocFilenameRegex;
	if (docRegex === null) {
		return false;
	}

	return docRegex.test(parse(relativePath).name);
}
