import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, test } from "vitest";

import { ScanPolicy } from "../../src/policy/scan-policy.js";

function createTempDir(prefix: string): string {
	return mkdtempSync(join(tmpdir(), `${prefix}-`));
}

describe("Policy knobs: file limits", () => {
	test("default file limits are loaded", () => {
		const policy = ScanPolicy.default();
		expect(policy.fileLimits.maxFileCount).toBe(100);
		expect(policy.fileLimits.maxFileSizeBytes).toBe(5_242_880);
		expect(policy.fileLimits.maxYaraScanFileSizeBytes).toBe(52_428_800);
		expect(policy.fileLimits.maxLoaderFileSizeBytes).toBe(10_485_760);
	});

	test("strict preset has expected hardened file and regex limits", () => {
		const policy = ScanPolicy.fromPreset("strict");
		expect(policy.fileLimits.maxYaraScanFileSizeBytes).toBe(20_971_520);
		expect(policy.fileLimits.maxLoaderFileSizeBytes).toBe(5_242_880);
		expect(policy.analysisThresholds.maxRegexPatternLength).toBe(500);
	});

	test("permissive preset has looser-or-equal limits than strict", () => {
		const permissive = ScanPolicy.fromPreset("permissive");
		const strict = ScanPolicy.fromPreset("strict");
		expect(permissive.fileLimits.maxFileCount).toBeGreaterThanOrEqual(100);
		expect(permissive.fileLimits.maxYaraScanFileSizeBytes).toBeGreaterThanOrEqual(
			strict.fileLimits.maxYaraScanFileSizeBytes,
		);
		expect(permissive.fileLimits.maxLoaderFileSizeBytes).toBeGreaterThanOrEqual(
			strict.fileLimits.maxLoaderFileSizeBytes,
		);
		expect(permissive.analysisThresholds.maxRegexPatternLength).toBeGreaterThanOrEqual(
			strict.analysisThresholds.maxRegexPatternLength,
		);
	});

	test("strict preset tightens file limits", () => {
		const strict = ScanPolicy.fromPreset("strict");
		const balanced = ScanPolicy.fromPreset("balanced");
		expect(strict.fileLimits.maxFileCount).toBeLessThan(balanced.fileLimits.maxFileCount);
		expect(strict.fileLimits.maxFileSizeBytes).toBeLessThan(balanced.fileLimits.maxFileSizeBytes);
	});
});

describe("Policy knobs: command safety", () => {
	test("strict preset promotes docker to dangerous", () => {
		const strict = ScanPolicy.fromPreset("strict");
		expect(strict.commandSafety.dangerousCommands.has("docker")).toBe(true);
		expect(strict.commandSafety.riskyCommands.has("docker")).toBe(false);
	});

	test("default preset keeps command safety sets populated", () => {
		const policy = ScanPolicy.default();
		expect(policy.commandSafety.safeCommands.size).toBeGreaterThan(0);
		expect(policy.commandSafety.riskyCommands.size).toBeGreaterThan(0);
		expect(policy.commandSafety.dangerousCommands.size).toBeGreaterThan(0);
	});
});

describe("Policy knobs: analysis thresholds", () => {
	test("strict is more sensitive for zero-width thresholds", () => {
		const strict = ScanPolicy.fromPreset("strict");
		const balanced = ScanPolicy.fromPreset("balanced");
		expect(strict.analysisThresholds.zerowidthThresholdWithDecode).toBeLessThan(
			balanced.analysisThresholds.zerowidthThresholdWithDecode,
		);
		expect(strict.analysisThresholds.zerowidthThresholdAlone).toBeLessThan(
			balanced.analysisThresholds.zerowidthThresholdAlone,
		);
	});

	test("strict turns off homoglyph math-context suppression", () => {
		const strict = ScanPolicy.fromPreset("strict");
		expect(strict.analysisThresholds.homoglyphFilterMathContext).toBe(false);
	});
});

describe("Policy knobs: rule scoping", () => {
	test("strict broadens skillmd-and-scripts-only rules", () => {
		const strict = ScanPolicy.fromPreset("strict");
		expect(strict.ruleScoping.skillMdAndScriptsOnly.size).toBe(0);
	});

	test("balanced keeps code_execution_generic skipped in docs", () => {
		const balanced = ScanPolicy.fromPreset("balanced");
		expect(balanced.ruleScoping.skipInDocs.has("code_execution_generic")).toBe(true);
	});

	test("strict disables duplicate finding dedupe", () => {
		const strict = ScanPolicy.fromPreset("strict");
		expect(strict.ruleScoping.dedupeDuplicateFindings).toBe(false);
		expect(strict.ruleScoping.dedupeReferenceAliases).toBe(false);
	});
});

describe("Policy knobs: credentials, hidden files, and cleanup", () => {
	test("strict clears known credential test values", () => {
		const strict = ScanPolicy.fromPreset("strict");
		expect(strict.credentials.knownTestValues.size).toBe(0);
		expect(strict.credentials.placeholderMarkers.size).toBe(0);
	});

	test("balanced keeps stripe test key in known test values", () => {
		const balanced = ScanPolicy.fromPreset("balanced");
		expect(balanced.credentials.knownTestValues.has("sk_test_4eC39HqLyjWDarjtT1zdp7dc")).toBe(true);
	});

	test("permissive adds more benign dotfiles than balanced", () => {
		const permissive = ScanPolicy.fromPreset("permissive");
		const balanced = ScanPolicy.fromPreset("balanced");
		expect(permissive.hiddenFiles.benignDotfiles.size).toBeGreaterThan(balanced.hiddenFiles.benignDotfiles.size);
	});

	test("default cleanup allow-list includes deriveddata", () => {
		const policy = ScanPolicy.default();
		expect(policy.systemCleanup.safeRmTargets.has("deriveddata")).toBe(true);
	});
});

describe("Policy knobs: file classification and YAML override", () => {
	test("strict disables shebang text-extension allowance", () => {
		const strict = ScanPolicy.fromPreset("strict");
		expect(strict.fileClassification.allowScriptShebangTextExtensions).toBe(false);
		expect(strict.fileClassification.skipInertExtensions).toBe(false);
	});

	test("custom yaml can override nested knob sets", () => {
		const tempDir = createTempDir("policy-knobs");
		const policyPath = join(tempDir, "custom.yaml");
		writeFileSync(
			policyPath,
			[
				"file_classification:",
				"  inert_extensions:",
				'    - ".bin"',
				"rule_scoping:",
				"  skip_in_docs:",
				'    - "custom_rule"',
				"system_cleanup:",
				"  safe_rm_targets:",
				'    - "/root"',
				"credentials:",
				"  known_test_values:",
				'    - "my-test-key"',
			].join("\n"),
			"utf-8",
		);

		try {
			const policy = ScanPolicy.fromYaml(policyPath);
			expect(policy.fileClassification.inertExtensions.has(".bin")).toBe(true);
			expect(policy.ruleScoping.skipInDocs.has("custom_rule")).toBe(true);
			expect(policy.systemCleanup.safeRmTargets.has("/root")).toBe(true);
			expect(policy.credentials.knownTestValues.has("my-test-key")).toBe(true);
		} finally {
			rmSync(tempDir, { recursive: true, force: true });
		}
	});

	test("new knob values survive YAML round-trip serialization", () => {
		const tempDir = createTempDir("policy-knobs-roundtrip");
		const policyPath = join(tempDir, "roundtrip.yaml");

		try {
			const policy = ScanPolicy.default();
			policy.fileLimits.maxYaraScanFileSizeBytes = 99_999;
			policy.fileLimits.maxLoaderFileSizeBytes = 88_888;
			policy.analysisThresholds.maxRegexPatternLength = 777;

			policy.toYaml(policyPath);
			const reloaded = ScanPolicy.fromYaml(policyPath);

			expect(reloaded.fileLimits.maxYaraScanFileSizeBytes).toBe(99_999);
			expect(reloaded.fileLimits.maxLoaderFileSizeBytes).toBe(88_888);
			expect(reloaded.analysisThresholds.maxRegexPatternLength).toBe(777);
		} finally {
			rmSync(tempDir, { recursive: true, force: true });
		}
	});
});
