import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";

import { create } from "@litko/yara-x";
import { join, resolve } from "pathe";

import { SkillScannerConstants } from "../config/constants.js";

interface YaraRawMatch {
	offset: number;
	length: number;
	data: string;
	identifier: string;
}

interface YaraRawRuleMatch {
	ruleIdentifier: string;
	namespace: string;
	meta: Record<string, unknown>;
	tags: string[];
	matches: YaraRawMatch[];
}

interface YaraCompiledScanner {
	scan(data: Buffer): YaraRawRuleMatch[];
	addRuleFile(filePath: string): void;
}

export interface YaraStringMatch {
	identifier: string;
	offset: number;
	matchedData: string;
	lineNumber: number;
	lineContent: string;
}

export interface YaraRuleMetadata {
	ruleName: string;
	namespace: string;
	tags: string[];
	meta: Record<string, unknown>;
}

export interface YaraRuleMatch {
	ruleName: string;
	namespace: string;
	filePath: string | null;
	meta: YaraRuleMetadata;
	strings: YaraStringMatch[];
}

export interface YaraScannerOptions {
	rulesDirectory?: string;
	maxScanFileSize?: number;
}

function getLineContext(contentBytes: Buffer, offset: number): { lineNumber: number; lineContent: string } {
	let lineNumber = 1;
	for (let index = 0; index < offset; index += 1) {
		if (contentBytes[index] === 10) {
			lineNumber += 1;
		}
	}

	let lineStart = 0;
	for (let index = offset - 1; index >= 0; index -= 1) {
		if (contentBytes[index] === 10) {
			lineStart = index + 1;
			break;
		}
	}

	let lineEnd = contentBytes.length;
	for (let index = offset; index < contentBytes.length; index += 1) {
		if (contentBytes[index] === 10) {
			lineEnd = index;
			break;
		}
	}

	return {
		lineNumber,
		lineContent: contentBytes.subarray(lineStart, lineEnd).toString("utf-8").trim(),
	};
}

function mapMatchMetadata(rule: YaraRawRuleMatch): YaraRuleMetadata {
	return {
		ruleName: rule.ruleIdentifier,
		namespace: rule.namespace,
		tags: rule.tags,
		meta: rule.meta,
	};
}

export class YaraScanner {
	public readonly rulesDirectory: string;
	public readonly maxScanFileSize: number;
	private rules: YaraCompiledScanner | null;

	constructor(options: YaraScannerOptions = {}) {
		this.rulesDirectory = options.rulesDirectory ?? SkillScannerConstants.YARA_RULES_DIR;
		this.maxScanFileSize = options.maxScanFileSize ?? 50 * 1024 * 1024;
		this.rules = null;
		this._loadRules();
	}

	public scanContent(content: string, filePath: string | null = null): YaraRuleMatch[] {
		if (this.rules === null) {
			return [];
		}

		const contentBytes = Buffer.from(content, "utf-8");
		try {
			const matches = this.rules.scan(contentBytes);
			return matches.map(
				(rule): YaraRuleMatch => ({
					ruleName: rule.ruleIdentifier,
					namespace: rule.namespace,
					filePath,
					meta: mapMatchMetadata(rule),
					strings: rule.matches.map((match): YaraStringMatch => {
						const lineContext = getLineContext(contentBytes, match.offset);
						const matchedDataBytes = contentBytes.subarray(match.offset, match.offset + match.length);
						return {
							identifier: match.identifier,
							offset: match.offset,
							matchedData: matchedDataBytes.toString("utf-8"),
							lineNumber: lineContext.lineNumber,
							lineContent: lineContext.lineContent,
						};
					}),
				}),
			);
		} catch {
			return [];
		}
	}

	public scanFile(filePath: string, displayPath: string | null = null): YaraRuleMatch[] {
		const contextPath = displayPath ?? filePath;

		let fileBytes: Buffer;
		try {
			fileBytes = readFileSync(filePath);
		} catch {
			return [];
		}

		try {
			const decoder = new TextDecoder("utf-8", { fatal: true });
			const content = decoder.decode(fileBytes);
			return this.scanContent(content, contextPath);
		} catch {
			return this._scanFileBinary(filePath, contextPath);
		}
	}

	public getLoadedRules(): string[] {
		if (!existsSync(this.rulesDirectory) || !statSync(this.rulesDirectory).isDirectory()) {
			return [];
		}
		return readdirSync(this.rulesDirectory)
			.filter((fileName) => fileName.endsWith(".yara"))
			.map((fileName) => fileName.replace(/\.yara$/u, ""));
	}

	public _loadRules(): void {
		const rulesDirectory = resolve(this.rulesDirectory);
		if (!existsSync(rulesDirectory) || !statSync(rulesDirectory).isDirectory()) {
			throw new Error(`YARA rules directory not found: ${rulesDirectory}`);
		}

		const yaraFiles = readdirSync(rulesDirectory)
			.filter((fileName) => fileName.endsWith(".yara"))
			.sort((left, right) => left.localeCompare(right));
		if (yaraFiles.length === 0) {
			throw new Error(`No .yara files found in ${rulesDirectory}`);
		}

		try {
			const scanner = create() as unknown as YaraCompiledScanner;
			for (const yaraFile of yaraFiles) {
				scanner.addRuleFile(join(rulesDirectory, yaraFile));
			}
			this.rules = scanner;
		} catch (error) {
			throw new Error(`Failed to compile YARA rules: ${String(error)}`);
		}
	}

	public _scanFileBinary(filePath: string, displayPath: string): YaraRuleMatch[] {
		if (this.rules === null) {
			return [];
		}

		let fileBytes: Buffer;
		try {
			const fileSize = statSync(filePath).size;
			if (fileSize > this.maxScanFileSize) {
				return [];
			}
			fileBytes = readFileSync(filePath);
		} catch {
			return [];
		}

		try {
			const matches = this.rules.scan(fileBytes);
			return matches.map(
				(rule): YaraRuleMatch => ({
					ruleName: rule.ruleIdentifier,
					namespace: rule.namespace,
					filePath: displayPath,
					meta: mapMatchMetadata(rule),
					strings: rule.matches.map(
						(match): YaraStringMatch => ({
							identifier: match.identifier,
							offset: match.offset,
							matchedData: match.data,
							lineNumber: 0,
							lineContent: `[binary file at byte offset ${match.offset}]`,
						}),
					),
				}),
			);
		} catch {
			return [];
		}
	}
}
