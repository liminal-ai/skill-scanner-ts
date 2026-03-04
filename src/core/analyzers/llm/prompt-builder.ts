import { existsSync, readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { extname, isAbsolute, join, normalize, resolve, sep } from "node:path";

import { SkillScannerConstants } from "../../../config/constants.js";
import type { Skill, SkillManifest } from "../../../types/skill.js";

export interface PromptBudgetSkip {
	path: string;
	size: number;
	reason: string;
	thresholdName: string;
}

export interface BuildThreatAnalysisPromptOptions {
	enrichmentContext?: string | null;
}

export class PromptBuilder {
	public protectionRules: string;
	public threatAnalysisPrompt: string;

	constructor() {
		this.protectionRules = "You are a security analyst analyzing agent skills.";
		this.threatAnalysisPrompt = "Analyze for security threats.";
		this.loadPrompts();
	}

	public buildThreatAnalysisPrompt(
		skillName: string,
		description: string,
		manifestDetails: string,
		instructionBody: string,
		codeFiles: string,
		referencedFiles: string,
		options: BuildThreatAnalysisPromptOptions = {},
	): [string, boolean] {
		const randomId = randomBytes(16).toString("hex");
		const startTag = `<!---UNTRUSTED_INPUT_START_${randomId}--->`;
		const endTag = `<!---UNTRUSTED_INPUT_END_${randomId}--->`;

		let analysisContent = `Skill Name: ${skillName}
Description: ${description}

YAML Manifest Details:
${manifestDetails}

Instruction Body (SKILL.md markdown):
${instructionBody}

Script Files (Python/Bash):
${codeFiles}

Referenced Files:
${referencedFiles}
`;

		if (options.enrichmentContext) {
			analysisContent += `
Pre-Scan Context (from static analyzers - use this to focus your analysis):
${options.enrichmentContext}
`;
		}

		const injectionDetected = analysisContent.includes(startTag) || analysisContent.includes(endTag);
		const protectedRules = this.protectionRules
			.replace("<!---UNTRUSTED_INPUT_START--->", startTag)
			.replace("<!---UNTRUSTED_INPUT_END--->", endTag);

		const prompt = `${protectedRules}

${this.threatAnalysisPrompt}

${startTag}
${analysisContent}
${endTag}
`;

		return [prompt.trim(), injectionDetected];
	}

	public formatManifest(manifest: SkillManifest): string {
		const allowedTools =
			Array.isArray(manifest.allowedTools) && manifest.allowedTools.length > 0
				? manifest.allowedTools.join(", ")
				: "Not specified";

		const lines = [
			`- name: ${manifest.name}`,
			`- description: ${manifest.description}`,
			`- license: ${manifest.license ?? "Not specified"}`,
			`- compatibility: ${manifest.compatibility ?? "Not specified"}`,
			`- allowed-tools: ${allowedTools}`,
		];

		if (manifest.metadata) {
			lines.push(`- additional metadata: ${JSON.stringify(manifest.metadata)}`);
		}

		return lines.join("\n");
	}

	public formatCodeFiles(skill: Skill, _maxFileChars = 15_000, _maxTotalChars = 100_000): [string, PromptBudgetSkip[]] {
		const lines: string[] = [];
		const skipped: PromptBudgetSkip[] = [];
		let totalChars = 0;

		for (const skillFile of skill.getScripts()) {
			const content = skillFile.readContent();
			if (!content) {
				continue;
			}

			const fileSize = content.length;
			if (fileSize > _maxFileChars) {
				skipped.push({
					path: skillFile.relativePath,
					size: fileSize,
					reason: `file size (${fileSize.toLocaleString()} chars) exceeds per-file limit (${_maxFileChars.toLocaleString()})`,
					thresholdName: "llm_analysis.max_code_file_chars",
				});
				continue;
			}

			if (totalChars + fileSize > _maxTotalChars) {
				skipped.push({
					path: skillFile.relativePath,
					size: fileSize,
					reason: `including this file would exceed the total prompt budget (${(totalChars + fileSize).toLocaleString()} > ${_maxTotalChars.toLocaleString()})`,
					thresholdName: "llm_analysis.max_total_prompt_chars",
				});
				continue;
			}

			lines.push(`**File: ${skillFile.relativePath}**`);
			lines.push(`\`\`\`${skillFile.fileType}`);
			lines.push(content);
			lines.push("```");
			lines.push("");
			totalChars += fileSize;
		}

		return [lines.length > 0 ? lines.join("\n") : "No script files found.", skipped];
	}

	public formatReferencedFiles(
		skill: Skill,
		_maxFileChars = 10_000,
		_remainingBudget = 100_000,
	): [string, PromptBudgetSkip[]] {
		if (skill.referencedFiles.length === 0) {
			return ["No referenced files.", []];
		}

		const lines: string[] = [];
		const skipped: PromptBudgetSkip[] = [];
		let totalChars = 0;

		lines.push(`Files referenced in instructions: ${skill.referencedFiles.join(", ")}`);
		lines.push("");

		for (const referencedFile of skill.referencedFiles) {
			if (referencedFile.includes("..") || referencedFile.startsWith("/") || referencedFile.startsWith("\\")) {
				lines.push(`**Referenced File: ${referencedFile}** (blocked: path traversal attempt)`);
				lines.push("");
				continue;
			}

			const resolvedPath = this.findReferencedFile(skill, referencedFile);
			if (!resolvedPath) {
				lines.push(`**Referenced File: ${referencedFile}** (not found)`);
				lines.push("");
				continue;
			}

			if (!this.isPathWithinDirectory(resolvedPath, skill.directory)) {
				lines.push(`**Referenced File: ${referencedFile}** (blocked: outside skill directory)`);
				lines.push("");
				continue;
			}

			try {
				const content = readFileSync(resolvedPath, "utf-8");
				const fileSize = content.length;

				if (fileSize > _maxFileChars) {
					skipped.push({
						path: referencedFile,
						size: fileSize,
						reason: `file size (${fileSize.toLocaleString()} chars) exceeds per-file limit (${_maxFileChars.toLocaleString()})`,
						thresholdName: "llm_analysis.max_referenced_file_chars",
					});
					lines.push(`**Referenced File: ${referencedFile}** (skipped: exceeds budget)`);
					lines.push("");
					continue;
				}

				if (totalChars + fileSize > _remainingBudget) {
					skipped.push({
						path: referencedFile,
						size: fileSize,
						reason: `including this file would exceed the total prompt budget (${(totalChars + fileSize).toLocaleString()} > ${_remainingBudget.toLocaleString()})`,
						thresholdName: "llm_analysis.max_total_prompt_chars",
					});
					lines.push(`**Referenced File: ${referencedFile}** (skipped: exceeds total budget)`);
					lines.push("");
					continue;
				}

				const extension = extname(resolvedPath).toLowerCase();
				const fileType = extension === ".md" || extension === ".markdown" ? "markdown" : "text";
				lines.push(`**Referenced File: ${referencedFile}**`);
				lines.push(`\`\`\`${fileType}`);
				lines.push(content);
				lines.push("```");
				lines.push("");
				totalChars += fileSize;
			} catch (error) {
				const message = error instanceof Error ? error.message : String(error);
				lines.push(`**Referenced File: ${referencedFile}** (error reading: ${message})`);
				lines.push("");
			}
		}

		return [lines.join("\n"), skipped];
	}

	private loadPrompts(): void {
		try {
			const protectionPath = join(SkillScannerConstants.PROMPTS_DIR, "boilerplate_protection_rule_prompt.md");
			const threatPath = join(SkillScannerConstants.PROMPTS_DIR, "skill_threat_analysis_prompt.md");

			if (existsSync(protectionPath)) {
				this.protectionRules = readFileSync(protectionPath, "utf-8");
			}
			if (existsSync(threatPath)) {
				this.threatAnalysisPrompt = readFileSync(threatPath, "utf-8");
			}
		} catch {
			// Keep fallback prompt text from constructor.
		}
	}

	private isPathWithinDirectory(path: string, directory: string): boolean {
		try {
			const resolvedPath = resolve(path);
			const resolvedDirectory = resolve(directory);
			const relative = normalize(resolvedPath).slice(normalize(resolvedDirectory).length);
			if (relative.length === 0) {
				return true;
			}
			return resolvedPath === resolvedDirectory || resolvedPath.startsWith(`${resolvedDirectory}${sep}`);
		} catch {
			return false;
		}
	}

	private findReferencedFile(skill: Skill, refFilePath: string): string | null {
		const normalizedReference = normalize(refFilePath).replaceAll("\\", "/");
		for (const skillFile of skill.files) {
			const normalizedSkillFile = normalize(skillFile.relativePath).replaceAll("\\", "/");
			if (normalizedSkillFile === normalizedReference) {
				return skillFile.path;
			}
		}

		const primaryPath = isAbsolute(refFilePath) ? refFilePath : resolve(skill.directory, refFilePath);
		if (existsSync(primaryPath)) {
			return primaryPath;
		}

		const fileName = refFilePath.split(/[\\/]/u).at(-1) ?? refFilePath;
		const alternatives = [
			resolve(skill.directory, "rules", fileName),
			resolve(skill.directory, "references", refFilePath),
			resolve(skill.directory, "assets", refFilePath),
			resolve(skill.directory, "templates", refFilePath),
		];

		for (const alternative of alternatives) {
			if (existsSync(alternative)) {
				return alternative;
			}
		}

		return null;
	}
}
