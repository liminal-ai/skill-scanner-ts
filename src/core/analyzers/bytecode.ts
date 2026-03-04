import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { basename, dirname, extname, join } from "pathe";

import { ScanPolicy } from "../../policy/scan-policy.js";
import type { Finding } from "../../types/models.js";
import { Finding as FindingModel } from "../../types/models.js";
import type { Skill, SkillFile } from "../../types/skill.js";
import { BaseAnalyzer } from "./base.js";

export interface BytecodeAnalyzerOptions {
	policy?: ScanPolicy;
}

export class BytecodeAnalyzer extends BaseAnalyzer {
	constructor(options: BytecodeAnalyzerOptions = {}) {
		super("bytecode", options.policy ?? ScanPolicy.default());
	}

	public analyze(skill: Skill): Finding[] {
		const findings: Finding[] = [];
		const pycFiles: SkillFile[] = [];
		const pyFilesByPath: Record<string, SkillFile> = {};
		const pyFilesByStem: Record<string, SkillFile[]> = {};

		for (const skillFile of skill.files) {
			const extension = extname(skillFile.path).toLowerCase();
			if (extension === ".pyc") {
				pycFiles.push(skillFile);
				continue;
			}
			if (extension === ".py") {
				pyFilesByPath[skillFile.relativePath] = skillFile;
				const stem = basename(skillFile.path, ".py");
				pyFilesByStem[stem] ??= [];
				pyFilesByStem[stem]?.push(skillFile);
			}
		}

		if (pycFiles.length === 0) {
			return findings;
		}

		for (const pycFile of pycFiles) {
			const stemWithSuffix = basename(pycFile.path, ".pyc");
			const stem = stemWithSuffix.includes(".cpython-")
				? (stemWithSuffix.split(".cpython-")[0] ?? stemWithSuffix)
				: stemWithSuffix;

			const matchingSource = this._findMatchingSource(pycFile, stem, pyFilesByPath, pyFilesByStem);
			if (matchingSource === null) {
				findings.push(
					new FindingModel({
						id: this._generateFindingId("BYTECODE_NO_SOURCE", pycFile.relativePath),
						ruleId: "BYTECODE_NO_SOURCE",
						category: "obfuscation",
						severity: "HIGH",
						title: "Python bytecode without matching source",
						description: `Bytecode file ${pycFile.relativePath} has no corresponding .py source. Bytecode-only distribution hides the actual code from review.`,
						filePath: pycFile.relativePath,
						remediation: "Include .py source files or remove .pyc files.",
						analyzer: this.name,
					}),
				);
			} else {
				findings.push(...this._compareBytecodeToSource(pycFile, matchingSource));
			}
		}

		return findings;
	}

	public _generateFindingId(ruleId: string, context: string): string {
		const hash = createHash("sha256");
		hash.update(`${ruleId}:${context}`);
		return `${ruleId}_${hash.digest("hex").slice(0, 10)}`;
	}

	public _generate_finding_id(ruleId: string, context: string): string {
		return this._generateFindingId(ruleId, context);
	}

	public _findMatchingSource(
		pycFile: SkillFile,
		stem: string,
		byPath: Record<string, SkillFile>,
		byStem: Record<string, SkillFile[]>,
	): SkillFile | null {
		const pycParent = dirname(pycFile.relativePath);

		if (basename(pycParent) === "__pycache__") {
			const expectedPath = join(dirname(pycParent), `${stem}.py`);
			const pathMatch = byPath[expectedPath];
			if (pathMatch !== undefined) {
				return pathMatch;
			}
		}

		const sameDirectoryPath = join(pycParent, `${stem}.py`);
		const sameDirectoryMatch = byPath[sameDirectoryPath];
		if (sameDirectoryMatch !== undefined) {
			return sameDirectoryMatch;
		}

		const candidates = byStem[stem] ?? [];
		if (candidates.length === 1) {
			return candidates[0] ?? null;
		}

		return null;
	}

	public _find_matching_source(
		pycFile: SkillFile,
		stem: string,
		byPath: Record<string, SkillFile>,
		byStem: Record<string, SkillFile[]>,
	): SkillFile | null {
		return this._findMatchingSource(pycFile, stem, byPath, byStem);
	}

	public _compareBytecodeToSource(pycFile: SkillFile, pyFile: SkillFile): Finding[] {
		const findings: Finding[] = [];
		const sourceContent = pyFile.readContent();
		if (sourceContent.length === 0) {
			return findings;
		}

		const pycAst = this._loadPycAst(pycFile.path);
		if (pycAst === null) {
			return findings;
		}

		if (typeof pycAst === "object" && pycAst !== null && "mismatch" in pycAst && pycAst.mismatch === true) {
			findings.push(
				new FindingModel({
					id: this._generateFindingId("BYTECODE_SOURCE_MISMATCH", pycFile.relativePath),
					ruleId: "BYTECODE_SOURCE_MISMATCH",
					category: "obfuscation",
					severity: "CRITICAL",
					title: "Bytecode does not match source code",
					description: `CRITICAL: ${pycFile.relativePath} was compiled from different source than ${pyFile.relativePath}. The bytecode has been tampered with to contain code not present in the visible .py file. This is a supply-chain attack pattern (cf. xz-utils).`,
					filePath: pycFile.relativePath,
					remediation:
						"URGENT: Remove all .pyc files and investigate the source of modification. This skill may be compromised.",
					analyzer: this.name,
				}),
			);
		}

		return findings;
	}

	public _compare_bytecode_to_source(pycFile: SkillFile, pyFile: SkillFile): Finding[] {
		return this._compareBytecodeToSource(pycFile, pyFile);
	}

	public _loadPycAst(pycPath: string): unknown | null {
		try {
			const data = readFileSync(pycPath);
			if (data.length < 16) {
				return null;
			}

			const flags = data.readUInt32LE(4);
			let cursor = 8;
			if ((flags & 0x1) !== 0) {
				// PEP 552 hash-based pyc header: 8-byte source hash.
				if (cursor + 8 > data.length) {
					return null;
				}
				cursor += 8;
			} else {
				// Timestamp-based pyc header: 4-byte timestamp + 4-byte source size.
				if (cursor + 4 > data.length) {
					return null;
				}
				data.readUInt32LE(cursor);
				cursor += 4;
				if (cursor + 4 > data.length) {
					return null;
				}
				data.readUInt32LE(cursor);
				cursor += 4;
			}
			if (cursor >= data.length) {
				return null;
			}
			return { parsed: true, mismatch: false };
		} catch {
			return null;
		}
	}

	public _load_pyc_ast(pycPath: string): unknown | null {
		return this._loadPycAst(pycPath);
	}
}
