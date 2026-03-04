import { readFileSync, statSync } from "node:fs";
import { extname } from "pathe";
import type { SkillFileType } from "../types/skill.js";

export function readFileSafe(filePath: string, maxSizeMb = 10): string | null {
	try {
		const sizeBytes = statSync(filePath).size;
		const maxBytes = maxSizeMb * 1024 * 1024;
		if (sizeBytes > maxBytes) {
			return null;
		}

		return readFileSync(filePath, "utf-8");
	} catch {
		return null;
	}
}

export function getFileType(filePath: string): SkillFileType {
	const suffix = extname(filePath).toLowerCase();

	const typeMapping: Record<string, SkillFileType> = {
		".py": "python",
		".sh": "bash",
		".bash": "bash",
		".js": "javascript",
		".mjs": "javascript",
		".cjs": "javascript",
		".ts": "typescript",
		".tsx": "typescript",
		".md": "markdown",
		".markdown": "markdown",
		".exe": "binary",
		".so": "binary",
		".dylib": "binary",
		".dll": "binary",
		".bin": "binary",
	};

	return typeMapping[suffix] ?? "other";
}

export function isBinaryFile(filePath: string): boolean {
	return getFileType(filePath) === "binary";
}
