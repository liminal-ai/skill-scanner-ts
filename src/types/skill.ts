import { existsSync, readFileSync } from "node:fs";

export type SkillFileType = "markdown" | "python" | "bash" | "javascript" | "typescript" | "binary" | "other";

export interface SkillManifestOptions {
	name: string;
	description: string;
	license?: string | null;
	compatibility?: string | null;
	allowedTools?: string[] | string | null;
	metadata?: Record<string, unknown> | null;
	disableModelInvocation?: boolean;
}

export class SkillManifest {
	public name: string;
	public description: string;
	public license: string | null;
	public compatibility: string | null;
	public allowedTools: string[] | string | null;
	public metadata: Record<string, unknown> | null;
	public disableModelInvocation: boolean;

	constructor(options: SkillManifestOptions) {
		this.name = options.name;
		this.description = options.description;
		this.license = options.license ?? null;
		this.compatibility = options.compatibility ?? null;
		this.allowedTools = options.allowedTools ?? [];
		this.metadata = options.metadata ?? null;
		this.disableModelInvocation = options.disableModelInvocation ?? false;

		if (typeof this.allowedTools === "string") {
			const parts = this.allowedTools.split(",").map((part) => part.trim());
			this.allowedTools = parts.filter((part) => part.length > 0);
		}
	}

	public get shortDescription(): string | null {
		if (this.metadata && typeof this.metadata === "object") {
			const shortDescription = this.metadata["short-description"];
			return typeof shortDescription === "string" ? shortDescription : null;
		}
		return null;
	}
}

export interface SkillFileOptions {
	path: string;
	relativePath: string;
	fileType: SkillFileType;
	content?: string | null;
	sizeBytes?: number;
	extractedFrom?: string | null;
	archiveDepth?: number;
}

export class SkillFile {
	public path: string;
	public relativePath: string;
	public fileType: SkillFileType;
	public content: string | null;
	public sizeBytes: number;
	public extractedFrom: string | null;
	public archiveDepth: number;

	constructor(options: SkillFileOptions) {
		this.path = options.path;
		this.relativePath = options.relativePath;
		this.fileType = options.fileType;
		this.content = options.content ?? null;
		this.sizeBytes = options.sizeBytes ?? 0;
		this.extractedFrom = options.extractedFrom ?? null;
		this.archiveDepth = options.archiveDepth ?? 0;
	}

	public readContent(): string {
		if (this.content === null && existsSync(this.path)) {
			try {
				this.content = readFileSync(this.path, "utf-8");
			} catch {
				this.content = "";
			}
		}
		return this.content ?? "";
	}

	public get isHidden(): boolean {
		return this.relativePath.split("/").some((part) => part.startsWith(".") && part !== ".");
	}

	public get isPycache(): boolean {
		return this.relativePath.split("/").includes("__pycache__");
	}
}

export interface SkillOptions {
	directory: string;
	manifest: SkillManifest;
	skillMdPath: string;
	instructionBody: string;
	files?: SkillFile[];
	referencedFiles?: string[];
}

export class Skill {
	public directory: string;
	public manifest: SkillManifest;
	public skillMdPath: string;
	public instructionBody: string;
	public files: SkillFile[];
	public referencedFiles: string[];

	constructor(options: SkillOptions) {
		this.directory = options.directory;
		this.manifest = options.manifest;
		this.skillMdPath = options.skillMdPath;
		this.instructionBody = options.instructionBody;
		this.files = options.files ?? [];
		this.referencedFiles = options.referencedFiles ?? [];
	}

	public get name(): string {
		return this.manifest.name;
	}

	public get description(): string {
		return this.manifest.description;
	}

	public getScripts(): SkillFile[] {
		return this.files.filter(
			(file) =>
				file.fileType === "python" ||
				file.fileType === "bash" ||
				file.fileType === "javascript" ||
				file.fileType === "typescript",
		);
	}

	public getMarkdownFiles(): SkillFile[] {
		return this.files.filter((file) => file.fileType === "markdown");
	}
}
