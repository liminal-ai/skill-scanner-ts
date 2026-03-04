import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import matter from "gray-matter";
import { basename, extname, join, relative, resolve } from "pathe";

import { SkillValidationError } from "../errors/index.js";

export const validationErrorCodeValues = [
	"SYMLINK",
	"HIDDEN_FILE",
	"DISALLOWED_DIRECTORY",
	"DISALLOWED_FILE_EXTENSION",
	"BINARY_CONTENT",
	"FILE_NOT_UTF8",
	"MISSING_SKILL_MD",
	"FRONTMATTER_PARSE_ERROR",
	"MISSING_REQUIRED_FIELD",
	"NAME_INVALID_FORMAT",
	"NAME_LENGTH_OUT_OF_RANGE",
	"NAME_DIR_MISMATCH",
	"DESCRIPTION_EMPTY",
	"DESCRIPTION_TOO_LONG",
	"COMPATIBILITY_TOO_LONG",
] as const;

export const ValidationErrorCode = {
	SYMLINK: "SYMLINK",
	HIDDEN_FILE: "HIDDEN_FILE",
	DISALLOWED_DIRECTORY: "DISALLOWED_DIRECTORY",
	DISALLOWED_FILE_EXTENSION: "DISALLOWED_FILE_EXTENSION",
	BINARY_CONTENT: "BINARY_CONTENT",
	FILE_NOT_UTF8: "FILE_NOT_UTF8",
	MISSING_SKILL_MD: "MISSING_SKILL_MD",
	FRONTMATTER_PARSE_ERROR: "FRONTMATTER_PARSE_ERROR",
	MISSING_REQUIRED_FIELD: "MISSING_REQUIRED_FIELD",
	NAME_INVALID_FORMAT: "NAME_INVALID_FORMAT",
	NAME_LENGTH_OUT_OF_RANGE: "NAME_LENGTH_OUT_OF_RANGE",
	NAME_DIR_MISMATCH: "NAME_DIR_MISMATCH",
	DESCRIPTION_EMPTY: "DESCRIPTION_EMPTY",
	DESCRIPTION_TOO_LONG: "DESCRIPTION_TOO_LONG",
	COMPATIBILITY_TOO_LONG: "COMPATIBILITY_TOO_LONG",
} as const;

export type ValidationErrorCode = (typeof ValidationErrorCode)[keyof typeof ValidationErrorCode];

export interface ValidationError {
	code: ValidationErrorCode;
	message: string;
	filePath?: string | null;
	detail?: string | null;
}

export interface ValidationResultOptions {
	skillDirectory: string;
	errors?: ValidationError[];
}

export class ValidationResult {
	public readonly skillDirectory: string;
	public readonly errors: ValidationError[];

	constructor(options: ValidationResultOptions) {
		this.skillDirectory = options.skillDirectory;
		this.errors = options.errors ?? [];
	}

	public get isValid(): boolean {
		return this.errors.length === 0;
	}

	public toDict(): Record<string, unknown> {
		return {
			skill_directory: this.skillDirectory,
			is_valid: this.isValid,
			errors: this.errors.map((error) => ({
				code: error.code,
				message: error.message,
				file_path: error.filePath ?? null,
				detail: error.detail ?? null,
			})),
		};
	}
}

/**
 * Strict structural validator for Agent Skills directories.
 */
export class StructuralValidator {
	public static readonly ALLOWED_EXTENSIONS = new Set([
		".md",
		".py",
		".sh",
		".json",
		".yaml",
		".txt",
		".js",
		".ts",
		".html",
		".css",
		".svg",
		".xml",
		".xsd",
	]);

	public static readonly ALLOWED_SUBDIRS = new Set(["scripts", "references", "assets"]);
	public static readonly NAME_PATTERN = /^[a-z0-9](?:[a-z0-9]|-(?!-))*[a-z0-9]$|^[a-z0-9]$/;

	public validate(path: string): ValidationResult {
		const resolvedPath = resolve(path);
		const result = new ValidationResult({ skillDirectory: resolvedPath });

		if (!existsSync(resolvedPath) || !lstatSync(resolvedPath).isDirectory()) {
			return result;
		}

		const validFiles = this._validateStructure(resolvedPath, result);
		this._validateEncoding(validFiles, resolvedPath, result);

		const skillMdPath = join(resolvedPath, "SKILL.md");
		const hasSkillMd =
			existsSync(skillMdPath) && lstatSync(skillMdPath).isFile() && readdirSync(resolvedPath).includes("SKILL.md");
		if (!hasSkillMd) {
			result.errors.push({
				code: ValidationErrorCode.MISSING_SKILL_MD,
				message: "SKILL.md not found (case-sensitive)",
			});
		} else {
			this._validateFrontmatter(skillMdPath, resolvedPath, result);
		}

		return result;
	}

	protected _validateStructure(root: string, result: ValidationResult): string[] {
		const validFiles: string[] = [];
		const itemsToInspect: string[] = [];

		const stack = [root];
		while (stack.length > 0) {
			const currentDirectory = stack.pop();
			if (!currentDirectory) {
				continue;
			}
			const entries = readdirSync(currentDirectory, { withFileTypes: true });
			for (const entry of entries) {
				const entryPath = join(currentDirectory, entry.name);
				itemsToInspect.push(entryPath);
				if (entry.isDirectory() && !entry.isSymbolicLink()) {
					stack.push(entryPath);
				}
			}
		}

		for (const itemPath of itemsToInspect.sort()) {
			const relativePath = relative(root, itemPath);
			const parts = relativePath.split("/");
			const itemStat = lstatSync(itemPath);

			if (itemStat.isSymbolicLink()) {
				let target = "";
				try {
					target = resolve(itemPath);
				} catch {
					target = "<unresolved>";
				}
				result.errors.push({
					code: ValidationErrorCode.SYMLINK,
					message: `Symlink not allowed: ${relativePath}`,
					filePath: relativePath,
					detail: `Target: ${target}`,
				});
				continue;
			}

			const hiddenPartIndex = parts.findIndex((part) => part.startsWith("."));
			if (hiddenPartIndex >= 0) {
				if (parts.length === hiddenPartIndex + 1 || parts.length === 1) {
					result.errors.push({
						code: ValidationErrorCode.HIDDEN_FILE,
						message: `Hidden file or directory: ${relativePath}`,
						filePath: relativePath,
					});
				}
				continue;
			}

			if (itemStat.isDirectory()) {
				if (parts.length === 1 && !StructuralValidator.ALLOWED_SUBDIRS.has(parts[0] ?? "")) {
					result.errors.push({
						code: ValidationErrorCode.DISALLOWED_DIRECTORY,
						message: `Disallowed top-level directory: ${parts[0]}/`,
						filePath: relativePath,
						detail: `Allowed: ${Array.from(StructuralValidator.ALLOWED_SUBDIRS).sort().join(", ")}`,
					});
				}
				continue;
			}

			const extension = extname(itemPath).toLowerCase();
			if (!StructuralValidator.ALLOWED_EXTENSIONS.has(extension)) {
				result.errors.push({
					code: ValidationErrorCode.DISALLOWED_FILE_EXTENSION,
					message: `Disallowed file extension: ${extension || "(none)"}`,
					filePath: relativePath,
					detail: `Allowed: ${Array.from(StructuralValidator.ALLOWED_EXTENSIONS).sort().join(", ")}`,
				});
				continue;
			}

			if (parts.length === 1 || StructuralValidator.ALLOWED_SUBDIRS.has(parts[0] ?? "")) {
				validFiles.push(itemPath);
			}
		}

		return validFiles;
	}

	protected _validateEncoding(files: string[], root: string, result: ValidationResult): void {
		for (const filePath of files) {
			const relativePath = relative(root, filePath);
			let fileBytes: Buffer;
			try {
				fileBytes = readFileSync(filePath);
			} catch {
				continue;
			}

			if (fileBytes.includes(0)) {
				result.errors.push({
					code: ValidationErrorCode.BINARY_CONTENT,
					message: "File contains null bytes (binary content)",
					filePath: relativePath,
				});
				continue;
			}

			try {
				new TextDecoder("utf-8", { fatal: true }).decode(fileBytes);
			} catch {
				result.errors.push({
					code: ValidationErrorCode.FILE_NOT_UTF8,
					message: "File is not valid UTF-8",
					filePath: relativePath,
				});
			}
		}
	}

	protected _validateFrontmatter(skillMdPath: string, root: string, result: ValidationResult): void {
		let content: string;
		try {
			content = readFileSync(skillMdPath, "utf-8");
		} catch {
			result.errors.push({
				code: ValidationErrorCode.FRONTMATTER_PARSE_ERROR,
				message: "Failed to read SKILL.md",
				filePath: "SKILL.md",
			});
			return;
		}

		let metadata: Record<string, unknown>;
		try {
			const post = matter(content);
			metadata = (post.data as Record<string, unknown>) ?? {};
		} catch (error) {
			result.errors.push({
				code: ValidationErrorCode.FRONTMATTER_PARSE_ERROR,
				message: "Failed to parse YAML frontmatter",
				filePath: "SKILL.md",
				detail: String(error),
			});
			return;
		}

		const directoryName = basename(root);

		if (!Object.hasOwn(metadata, "name")) {
			result.errors.push({
				code: ValidationErrorCode.MISSING_REQUIRED_FIELD,
				message: "Missing required field: name",
				filePath: "SKILL.md",
			});
		} else {
			const name = String(metadata.name);
			if (name.length < 1 || name.length > 64) {
				result.errors.push({
					code: ValidationErrorCode.NAME_LENGTH_OUT_OF_RANGE,
					message: `Name length ${name.length} outside allowed range 1-64`,
					filePath: "SKILL.md",
				});
			}
			if (!StructuralValidator.NAME_PATTERN.test(name)) {
				result.errors.push({
					code: ValidationErrorCode.NAME_INVALID_FORMAT,
					message: "Name must be lowercase alphanumeric with single hyphens",
					filePath: "SKILL.md",
					detail: `Got: ${JSON.stringify(name)}`,
				});
			}
			if (name !== directoryName) {
				result.errors.push({
					code: ValidationErrorCode.NAME_DIR_MISMATCH,
					message: `Name ${JSON.stringify(name)} does not match directory name ${JSON.stringify(directoryName)}`,
					filePath: "SKILL.md",
				});
			}
		}

		if (!Object.hasOwn(metadata, "description")) {
			result.errors.push({
				code: ValidationErrorCode.MISSING_REQUIRED_FIELD,
				message: "Missing required field: description",
				filePath: "SKILL.md",
			});
		} else {
			const description = String(metadata.description);
			if (description.trim().length === 0) {
				result.errors.push({
					code: ValidationErrorCode.DESCRIPTION_EMPTY,
					message: "Description must not be empty or whitespace-only",
					filePath: "SKILL.md",
				});
			} else if (description.length > 1024) {
				result.errors.push({
					code: ValidationErrorCode.DESCRIPTION_TOO_LONG,
					message: `Description length ${description.length} exceeds maximum 1024`,
					filePath: "SKILL.md",
				});
			}
		}

		if (
			Object.hasOwn(metadata, "compatibility") &&
			metadata.compatibility !== null &&
			metadata.compatibility !== undefined
		) {
			const compatibility = String(metadata.compatibility);
			if (compatibility.length > 500) {
				result.errors.push({
					code: ValidationErrorCode.COMPATIBILITY_TOO_LONG,
					message: `Compatibility length ${compatibility.length} exceeds maximum 500`,
					filePath: "SKILL.md",
				});
			}
		}

		if (Object.hasOwn(metadata, "metadata") && metadata.metadata !== null && metadata.metadata !== undefined) {
			if (typeof metadata.metadata !== "object" || Array.isArray(metadata.metadata)) {
				result.errors.push({
					code: ValidationErrorCode.FRONTMATTER_PARSE_ERROR,
					message: "metadata field must be a dict",
					filePath: "SKILL.md",
				});
			}
		}
	}
}

export class SkillValidator extends StructuralValidator {}

export function validateSkill(path: string): ValidationResult {
	return new StructuralValidator().validate(path);
}

export function validateSkillOrRaise(path: string): ValidationResult {
	const result = validateSkill(path);
	if (!result.isValid) {
		throw new SkillValidationError(
			`Skill validation failed with ${result.errors.length} error(s): ${result.errors.map((error) => error.message).join("; ")}`,
		);
	}
	return result;
}
