import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, test } from "vitest";

import {
	buildAnalyzers,
	buildCoreAnalyzers,
	type BuildAnalyzersOptions,
	type BuildCoreAnalyzersOptions,
} from "../../src/core/analyzer-factory.js";
import { ScanPolicy } from "../../src/policy/scan-policy.js";

function buildCore(policy: ScanPolicy, options: BuildCoreAnalyzersOptions = {}) {
	return buildCoreAnalyzers(policy, options);
}

function buildAll(policy: ScanPolicy, options: BuildAnalyzersOptions = {}) {
	return buildAnalyzers(policy, options);
}

describe("analyzer-factory core analyzers", () => {
	test("default policy returns static, bytecode, and pipeline analyzers", () => {
		const policy = ScanPolicy.default();
		const analyzers = buildCore(policy);
		const names = analyzers.map((analyzer) => analyzer.getName()).sort();

		expect(names).toEqual(["bytecode", "pipeline", "static_analyzer"]);
	});

	test(
		"disabling each core analyzer removes it from the factory output",
		{
			timeout: 20_000,
		},
		() => {
			const noStatic = ScanPolicy.default();
			noStatic.analyzers.static = false;
			expect(buildCore(noStatic).map((analyzer) => analyzer.getName())).not.toContain("static_analyzer");

			const noBytecode = ScanPolicy.default();
			noBytecode.analyzers.bytecode = false;
			expect(buildCore(noBytecode).map((analyzer) => analyzer.getName())).not.toContain("bytecode");

			const noPipeline = ScanPolicy.default();
			noPipeline.analyzers.pipeline = false;
			expect(buildCore(noPipeline).map((analyzer) => analyzer.getName())).not.toContain("pipeline");
		},
	);

	test("disabling all core analyzers yields an empty list", () => {
		const policy = ScanPolicy.default();
		policy.analyzers.static = false;
		policy.analyzers.bytecode = false;
		policy.analyzers.pipeline = false;

		expect(buildCore(policy)).toEqual([]);
	});

	test("every returned analyzer receives the same policy instance", () => {
		const policy = ScanPolicy.fromPreset("strict");
		const analyzers = buildCore(policy);

		for (const analyzer of analyzers) {
			expect(analyzer.policy).toBe(policy);
		}
	});

	test("custom yara rules path is forwarded to static analyzer", () => {
		const tempRoot = mkdtempSync(join(tmpdir(), "factory-custom-yara-"));
		try {
			const rulesDir = join(tempRoot, "custom-rules");
			mkdirSync(rulesDir, { recursive: true });
			const rulePath = join(rulesDir, "custom.yara");
			writeFileSync(rulePath, "rule custom_rule { condition: false }", "utf-8");

			const policy = ScanPolicy.default();
			const analyzers = buildCore(policy, { customYaraRulesPath: rulesDir });
			const staticAnalyzer = analyzers.find((analyzer) => analyzer.getName() === "static_analyzer");

			expect(staticAnalyzer).toBeDefined();
			expect((staticAnalyzer as unknown as { customYaraRulesPath: string | null }).customYaraRulesPath).toBe(rulesDir);
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});
});

describe("analyzer-factory full analyzer list", () => {
	test("buildAnalyzers returns only core analyzers by default", () => {
		const policy = ScanPolicy.default();
		const analyzers = buildAll(policy);
		const names = analyzers.map((analyzer) => analyzer.getName()).sort();

		expect(names).toEqual(["bytecode", "pipeline", "static_analyzer"]);
	});

	test("optional flags extend core analyzers", () => {
		const policy = ScanPolicy.default();
		const analyzers = buildAll(policy, { useTrigger: true });
		const names = analyzers.map((analyzer) => analyzer.getName());

		expect(names).toContain("static_analyzer");
		expect(names).toContain("trigger_analyzer");
	});

	test("llmProvider selects provider-specific default model in llm analyzer", () => {
		const policy = ScanPolicy.default();
		const analyzers = buildAll(policy, {
			useLlm: true,
			llmApiKey: "test-key",
			llmProvider: "openai",
		});

		const llmAnalyzer = analyzers.find((analyzer) => analyzer.getName() === "llm_analyzer") as
			| { model: string }
			| undefined;
		expect(llmAnalyzer).toBeDefined();
		expect(llmAnalyzer?.model).toBe("gpt-4o");
	});

	test("llmMaxTokens overrides policy maxOutputTokens", () => {
		const policy = ScanPolicy.default();
		policy.llmAnalysis.maxOutputTokens = 4_096;
		const analyzers = buildAll(policy, {
			useLlm: true,
			llmApiKey: "test-key",
			llmMaxTokens: 32_768,
		});

		const llmAnalyzer = analyzers.find((analyzer) => analyzer.getName() === "llm_analyzer") as
			| { maxTokens: number }
			| undefined;
		expect(llmAnalyzer).toBeDefined();
		expect(llmAnalyzer?.maxTokens).toBe(32_768);
	});

	test("llmConsensusRuns is forwarded to llm analyzer", () => {
		const policy = ScanPolicy.default();
		const analyzers = buildAll(policy, {
			useLlm: true,
			llmApiKey: "test-key",
			llmConsensusRuns: 3,
		});

		const llmAnalyzer = analyzers.find((analyzer) => analyzer.getName() === "llm_analyzer") as
			| { consensusRuns: number }
			| undefined;
		expect(llmAnalyzer).toBeDefined();
		expect(llmAnalyzer?.consensusRuns).toBe(3);
	});
});
