import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

import { describe, expect, test } from "vitest";

import { ScanPolicy } from "../../src/policy/scan-policy.js";

function createTempDir(prefix: string): string {
	return mkdtempSync(join(tmpdir(), `${prefix}-`));
}

function writePolicyFile(dir: string, fileName: string, content: string): string {
	const policyPath = join(dir, fileName);
	writeFileSync(policyPath, content, "utf-8");
	return policyPath;
}

describe("ScanPolicy defaults", () => {
	test("loads default policy metadata", () => {
		const policy = ScanPolicy.default();
		expect(policy.policyName).toBe("default");
		expect(policy.policyVersion).toBe("1.0");
	});

	test("includes expected benign dotfiles and dotdirs", () => {
		const policy = ScanPolicy.default();
		expect(policy.hiddenFiles.benignDotfiles.has(".gitignore")).toBe(true);
		expect(policy.hiddenFiles.benignDotfiles.has(".editorconfig")).toBe(true);
		expect(policy.hiddenFiles.benignDotdirs.has(".github")).toBe(true);
		expect(policy.hiddenFiles.benignDotdirs.has(".vscode")).toBe(true);
	});

	test("includes expected pipeline defaults and compiled benign regex", () => {
		const policy = ScanPolicy.default();
		expect(policy.pipeline.knownInstallerDomains.has("sh.rustup.rs")).toBe(true);
		expect(policy.pipeline.knownInstallerDomains.has("brew.sh")).toBe(true);
		expect(policy.pipeline.dedupeEquivalentPipelines).toBe(true);
		expect(policy.pipeline.compoundFetchRequireDownloadIntent).toBe(true);
		expect(policy.compiledBenignPipes.length).toBeGreaterThan(0);
	});

	test("has expected default policy knobs", () => {
		const policy = ScanPolicy.default();
		expect(policy.ruleScoping.dedupeReferenceAliases).toBe(true);
		expect(policy.ruleScoping.dedupeDuplicateFindings).toBe(true);
		expect(policy.fileClassification.allowScriptShebangTextExtensions).toBe(true);
		expect(policy.analysisThresholds.homoglyphFilterMathContext).toBe(true);
		expect(policy.analysisThresholds.homoglyphMathAliases).toContain("GREEK");
		expect(policy.disabledRules.size).toBe(0);
		expect(policy.severityOverrides.length).toBe(0);
		expect(policy.findingOutput.sameIssuePreferredAnalyzers[0]).toBe("meta_analyzer");
	});
});

describe("ScanPolicy customization", () => {
	test("custom yaml replaces list-style policy sections", () => {
		const tempDir = createTempDir("scan-policy-override");
		const policyPath = writePolicyFile(
			tempDir,
			"custom.yaml",
			[
				"policy_name: strict-corp",
				"hidden_files:",
				"  benign_dotfiles:",
				'    - ".gitignore"',
				"  benign_dotdirs:",
				'    - ".github"',
			].join("\n"),
		);

		try {
			const policy = ScanPolicy.fromYaml(policyPath);
			expect(policy.policyName).toBe("strict-corp");
			expect(policy.hiddenFiles.benignDotfiles).toEqual(new Set([".gitignore"]));
			expect(policy.hiddenFiles.benignDotdirs).toEqual(new Set([".github"]));
			expect(policy.pipeline.knownInstallerDomains.has("sh.rustup.rs")).toBe(true);
		} finally {
			rmSync(tempDir, { recursive: true, force: true });
		}
	});

	test("loads disabled rules and severity overrides from yaml", () => {
		const tempDir = createTempDir("scan-policy-disabled");
		const policyPath = writePolicyFile(
			tempDir,
			"quiet.yaml",
			[
				"disabled_rules:",
				"  - LAZY_LOAD_DEEP_NESTING",
				"severity_overrides:",
				"  - rule_id: BINARY_FILE_DETECTED",
				"    severity: MEDIUM",
				'    reason: "Treat unknown binaries as medium risk"',
			].join("\n"),
		);

		try {
			const policy = ScanPolicy.fromYaml(policyPath);
			expect(policy.disabledRules.has("LAZY_LOAD_DEEP_NESTING")).toBe(true);
			expect(policy.getSeverityOverride("BINARY_FILE_DETECTED")).toBe("MEDIUM");
			expect(policy.getSeverityOverride("NONEXISTENT_RULE")).toBeNull();
		} finally {
			rmSync(tempDir, { recursive: true, force: true });
		}
	});

	test("empty policy file preserves default sections", () => {
		const tempDir = createTempDir("scan-policy-empty");
		const policyPath = writePolicyFile(tempDir, "empty.yaml", "# empty policy\n");

		try {
			const policy = ScanPolicy.fromYaml(policyPath);
			const defaults = ScanPolicy.default();
			expect(policy.hiddenFiles.benignDotfiles).toEqual(defaults.hiddenFiles.benignDotfiles);
			expect(policy.pipeline.knownInstallerDomains).toEqual(defaults.pipeline.knownInstallerDomains);
		} finally {
			rmSync(tempDir, { recursive: true, force: true });
		}
	});

	test("round-trips yaml serialization", () => {
		const tempDir = createTempDir("scan-policy-roundtrip");
		const roundTripPath = join(tempDir, "roundtrip.yaml");

		try {
			const original = ScanPolicy.default();
			original.toYaml(roundTripPath);
			const reloaded = ScanPolicy.fromYaml(roundTripPath);

			expect(reloaded.hiddenFiles.benignDotfiles).toEqual(original.hiddenFiles.benignDotfiles);
			expect(reloaded.hiddenFiles.benignDotdirs).toEqual(original.hiddenFiles.benignDotdirs);
			expect(reloaded.pipeline.knownInstallerDomains).toEqual(original.pipeline.knownInstallerDomains);
		} finally {
			rmSync(tempDir, { recursive: true, force: true });
		}
	});
});

describe("ScanPolicy presets and helpers", () => {
	test("loads strict, balanced, and permissive presets", () => {
		const strict = ScanPolicy.fromPreset("strict");
		const balanced = ScanPolicy.fromPreset("balanced");
		const permissive = ScanPolicy.fromPreset("permissive");

		expect(strict.policyName).toBe("strict");
		expect(balanced.policyName).toBe("default");
		expect(permissive.policyName).toBe("permissive");
	});

	test("throws on unknown preset", () => {
		expect(() => ScanPolicy.fromPreset("nonexistent")).toThrow(/unknown preset/i);
	});

	test("preset names include strict, balanced, and permissive", () => {
		const names = ScanPolicy.presetNames();
		expect(names).toContain("strict");
		expect(names).toContain("balanced");
		expect(names).toContain("permissive");
	});

	test("strict and permissive differ from balanced defaults", () => {
		const strict = ScanPolicy.fromPreset("strict");
		const balanced = ScanPolicy.fromPreset("balanced");
		const permissive = ScanPolicy.fromPreset("permissive");

		expect(strict.hiddenFiles.benignDotfiles.size).toBeLessThan(balanced.hiddenFiles.benignDotfiles.size);
		expect(permissive.hiddenFiles.benignDotfiles.size).toBeGreaterThan(balanced.hiddenFiles.benignDotfiles.size);
		expect(strict.ruleScoping.skillMdAndScriptsOnly.size).toBe(0);
		expect(permissive.disabledRules.has("LAZY_LOAD_DEEP_NESTING")).toBe(true);
	});

	test("meta llm budget helpers scale by multiplier", () => {
		const policy = new ScanPolicy({
			llmAnalysis: {
				maxInstructionBodyChars: 20_000,
				maxCodeFileChars: 15_000,
				maxReferencedFileChars: 10_000,
				maxTotalPromptChars: 100_000,
				maxOutputTokens: 8192,
				metaBudgetMultiplier: 3,
			},
		});

		expect(policy.metaMaxInstructionBodyChars).toBe(60_000);
		expect(policy.metaMaxCodeFileChars).toBe(45_000);
		expect(policy.metaMaxReferencedFileChars).toBe(30_000);
		expect(policy.metaMaxTotalPromptChars).toBe(300_000);
	});
});
