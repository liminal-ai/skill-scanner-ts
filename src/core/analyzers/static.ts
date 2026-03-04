import { extname } from "pathe";

import { checkAllowedTools } from "../../checks/allowed-tools.js";
import { checkAssets } from "../../checks/assets.js";
import { checkBinaryFiles } from "../../checks/binary-files.js";
import { checkConsistency } from "../../checks/consistency.js";
import { checkExternalTools } from "../../checks/external-tools.js";
import { checkFileInventory } from "../../checks/file-inventory.js";
import { checkHiddenFiles } from "../../checks/hidden-files.js";
import { checkManifest } from "../../checks/manifest.js";
import { ScanPolicy } from "../../policy/scan-policy.js";
import { YaraModeConfig } from "../../policy/yara-modes.js";
import { RuleLoader } from "../../rules/patterns.js";
import { YaraScanner } from "../../rules/yara-scanner.js";
import type { Finding } from "../../types/models.js";
import type { Skill } from "../../types/skill.js";
import { BaseAnalyzer } from "./base.js";
import { applySeverityOverrides, dedupeFindings } from "./static/deduplication.js";
import { scanReferencedFiles } from "./static/reference-scanner.js";
import { runSignatureMatching } from "./static/signature-matching.js";
import { runYaraMatching } from "./static/yara-matching.js";

const PRESET_TO_YARA_MODE: Record<string, string> = {
	strict: "strict",
	permissive: "permissive",
};

export interface StaticAnalyzerOptions {
	rulesFile?: string;
	useYara?: boolean;
	yaraMode?: YaraModeConfig | string | null;
	customYaraRulesPath?: string | null;
	disabledRules?: Set<string>;
	policy?: ScanPolicy;
}

export class StaticAnalyzer extends BaseAnalyzer {
	public _unreferencedScripts: string[];
	public readonly ruleLoader: RuleLoader;
	public readonly yaraMode: YaraModeConfig;
	public readonly disabledRules: Set<string>;
	public readonly customYaraRulesPath: string | null;
	public readonly useYara: boolean;
	public readonly yaraScanner: YaraScanner | null;

	constructor(options: StaticAnalyzerOptions = {}) {
		super("static_analyzer", options.policy ?? ScanPolicy.default());
		this._unreferencedScripts = [];
		this.ruleLoader = new RuleLoader(options.rulesFile ? { rulesFile: options.rulesFile } : {});
		this.ruleLoader.loadRules();
		this.yaraMode = this.resolveYaraMode(options.yaraMode);
		this.disabledRules = new Set([
			...this.yaraMode.disabledRules,
			...this.policy.disabledRules,
			...(options.disabledRules ?? []),
		]);
		this.customYaraRulesPath = options.customYaraRulesPath ?? null;
		this.useYara = options.useYara ?? true;
		this.yaraScanner = null;
		if (this.useYara) {
			try {
				this.yaraScanner = new YaraScanner({
					rulesDirectory: this.customYaraRulesPath ?? undefined,
					maxScanFileSize: this.policy.fileLimits.maxYaraScanFileSizeBytes,
				});
			} catch {
				this.yaraScanner = null;
			}
		}
	}

	public analyze(skill: Skill): Finding[] {
		let findings: Finding[] = [];
		this._unreferencedScripts = [];

		findings.push(...checkManifest(skill.manifest, this.policy));
		findings.push(...runSignatureMatching(skill, this.ruleLoader, this.policy));
		findings.push(...checkConsistency(skill));
		findings.push(...checkAllowedTools(skill, this.policy));
		findings.push(...this._scanReferencedFiles(skill));
		findings.push(...checkBinaryFiles(skill, this.policy));
		findings.push(...checkHiddenFiles(skill, this.policy));
		findings.push(...checkFileInventory(skill, this.policy));
		findings.push(...checkExternalTools(skill, this.policy));
		this.collectUnreferencedScripts(skill);

		if (this.yaraScanner !== null) {
			findings.push(
				...runYaraMatching(skill, this.yaraScanner, this.policy, {
					yaraMode: this.yaraMode,
					disabledRules: this.disabledRules,
				}),
			);
		}
		findings.push(...checkAssets(skill, this.policy));

		findings = findings.filter((finding) => this._isRuleEnabled(finding.ruleId));
		findings = findings.filter((finding) => !this.isKnownTestCredential(finding));
		findings = applySeverityOverrides(findings, this.policy);
		findings = dedupeFindings(findings, this.policy);
		return findings;
	}

	public getUnreferencedScripts(): string[] {
		return [...this._unreferencedScripts];
	}

	public get_unreferenced_scripts(): string[] {
		return this.getUnreferencedScripts();
	}

	public _isRuleEnabled(ruleName: string): boolean {
		if (!this.yaraMode.isRuleEnabled(ruleName)) {
			return false;
		}
		if (this.disabledRules.has(ruleName)) {
			return false;
		}

		const baseName = ruleName.startsWith("YARA_") ? ruleName.replace(/^YARA_/u, "") : ruleName;
		return !this.disabledRules.has(baseName);
	}

	public _is_rule_enabled(ruleName: string): boolean {
		return this._isRuleEnabled(ruleName);
	}

	public _scanReferencedFiles(skill: Skill): Finding[] {
		return scanReferencedFiles(skill, this.ruleLoader, this.policy, {
			maxDepth: this.policy.fileLimits.maxReferenceDepth,
		});
	}

	public _scan_referenced_files(skill: Skill): Finding[] {
		return this._scanReferencedFiles(skill);
	}

	private isKnownTestCredential(finding: Finding): boolean {
		if (finding.category !== "hardcoded_secrets") {
			return false;
		}

		const snippet = finding.snippet ?? "";
		for (const knownValue of this.policy.credentials.knownTestValues) {
			if (snippet.includes(knownValue)) {
				return true;
			}
		}

		return false;
	}

	private resolveYaraMode(yaraMode: YaraModeConfig | string | null | undefined): YaraModeConfig {
		if (yaraMode instanceof YaraModeConfig) {
			return yaraMode;
		}

		if (typeof yaraMode === "string") {
			return YaraModeConfig.fromModeName(yaraMode);
		}

		const policyPreset = this.policy.presetBase.toLowerCase();
		const defaultModeName = PRESET_TO_YARA_MODE[policyPreset] ?? "balanced";
		return YaraModeConfig.fromModeName(defaultModeName);
	}

	private collectUnreferencedScripts(skill: Skill): void {
		const referencedLower = new Set(skill.referencedFiles.map((reference) => reference.toLowerCase()));
		const expandedReferences = new Set(referencedLower);
		const instructionBodyLower = skill.instructionBody.toLowerCase();
		const importPattern = /^(?:from\s+\.?(\w[\w.]*)\s+import|import\s+\.?(\w[\w.]*))/gm;
		const sourcePattern = /(?:source|\.)\s+["']?([A-Za-z0-9_\-./]+\.(?:sh|bash))["']?/g;

		for (const file of skill.files) {
			const relativeLower = file.relativePath.toLowerCase();
			const filenameLower = (file.relativePath.split("/").at(-1) ?? file.relativePath).toLowerCase();
			if (
				!referencedLower.has(relativeLower) &&
				!referencedLower.has(filenameLower) &&
				!instructionBodyLower.includes(filenameLower)
			) {
				continue;
			}

			const content = file.readContent();
			if (content.length === 0) {
				continue;
			}

			if (file.fileType === "python") {
				for (const match of content.matchAll(importPattern)) {
					const moduleName = (match[1] ?? match[2] ?? "").replaceAll(".", "/");
					if (moduleName.length === 0) {
						continue;
					}

					expandedReferences.add(`${moduleName}.py`);
					const nameParts = moduleName.split("/");
					const basename = nameParts[nameParts.length - 1];
					if (basename) {
						expandedReferences.add(`${basename}.py`);
					}
				}
			} else if (file.fileType === "bash") {
				for (const match of content.matchAll(sourcePattern)) {
					const sourceRef = (match[1] ?? "").toLowerCase();
					if (sourceRef.length === 0) {
						continue;
					}

					expandedReferences.add(sourceRef);
					const sourceBasename = sourceRef.split("/").at(-1);
					if (sourceBasename) {
						expandedReferences.add(sourceBasename);
					}
				}
			}
		}

		const benignFilenames = new Set([
			"__init__.py",
			"__main__.py",
			"conftest.py",
			"setup.py",
			"setup.cfg",
			"manage.py",
			"wsgi.py",
			"asgi.py",
			"fabfile.py",
			"noxfile.py",
			"tasks.py",
			"makefile",
			"rakefile",
			"gulpfile.js",
			"gruntfile.js",
			"webpack.config.js",
			"tsconfig.json",
			"jest.config.js",
			"babel.config.js",
			".eslintrc.js",
			"vite.config.js",
		]);

		const testFilePattern = /^(?:test_|tests_).*\.py$|^.*_test\.py$|^conftest\.py$/i;
		for (const file of skill.files) {
			const extension = extname(file.relativePath).toLowerCase();
			const isScript = file.fileType === "python" || file.fileType === "bash";
			if (!isScript && !this.policy.fileClassification.codeExtensions.has(extension)) {
				continue;
			}

			const relativeLower = file.relativePath.toLowerCase();
			if (relativeLower === "skill.md") {
				continue;
			}

			const filename = file.relativePath.split("/").at(-1) ?? file.relativePath;
			const filenameLower = filename.toLowerCase();
			if (benignFilenames.has(filenameLower) || testFilePattern.test(filename)) {
				continue;
			}

			const isReferenced =
				expandedReferences.has(relativeLower) ||
				expandedReferences.has(filenameLower) ||
				[...expandedReferences].some((reference) => reference.length > 0 && relativeLower.includes(reference)) ||
				instructionBodyLower.includes(filenameLower);

			if (!isReferenced && !this._unreferencedScripts.includes(file.relativePath)) {
				this._unreferencedScripts.push(file.relativePath);
			}
		}
	}
}
