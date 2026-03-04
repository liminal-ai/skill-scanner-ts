import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

const { loadConfigMock } = vi.hoisted(() => ({
	loadConfigMock: vi.fn(),
}));

vi.mock("c12", () => ({
	loadConfig: loadConfigMock,
}));

import { loadConfiguration, loadConfigurationSync } from "../../src/config/configuration-loader.js";
import { getDefaultConfiguration, readEnvironmentConfiguration } from "../../src/config/default-configuration.js";

describe("default configuration + env mapping", () => {
	afterEach(() => {
		delete process.env.SKILL_SCANNER_POLICY;
		delete process.env.SKILL_SCANNER_POLICY_FILE;
		delete process.env.SKILL_SCANNER_CUSTOM_RULES;
		delete process.env.SKILL_SCANNER_FAIL_ON;
		delete process.env.SKILL_SCANNER_FORMAT;
		delete process.env.SKILL_SCANNER_USE_LLM;
		delete process.env.SKILL_SCANNER_USE_BEHAVIORAL;
		delete process.env.SKILL_SCANNER_USE_TRIGGER;
		delete process.env.SKILL_SCANNER_USE_VIRUSTOTAL;
		delete process.env.SKILL_SCANNER_LLM_PROVIDER;
		delete process.env.SKILL_SCANNER_LLM_API_KEY;
		delete process.env.SKILL_SCANNER_LLM_MODEL;
		delete process.env.SKILL_SCANNER_VIRUSTOTAL_API_KEY;
		delete process.env.SKILL_SCANNER_RECURSIVE;
		delete process.env.SKILL_SCANNER_CHECK_OVERLAP;
		delete process.env.SKILL_SCANNER_LENIENT;
		delete process.env.SKILL_SCANNER_VERBOSE;
	});

	test("provides balanced defaults", () => {
		const defaults = getDefaultConfiguration();

		expect(defaults.policy).toBe("balanced");
		expect(defaults.format).toBe("human");
		expect(defaults.useLlm).toBe(false);
		expect(defaults.recursive).toBe(false);
	});

	test("maps SKILL_SCANNER_* env vars into configuration keys", () => {
		const parsed = readEnvironmentConfiguration({
			SKILL_SCANNER_POLICY: "strict",
			SKILL_SCANNER_POLICY_FILE: "/tmp/policy.yaml",
			SKILL_SCANNER_CUSTOM_RULES: "/tmp/rules",
			SKILL_SCANNER_FAIL_ON: "high",
			SKILL_SCANNER_FORMAT: "sarif",
			SKILL_SCANNER_USE_LLM: "true",
			SKILL_SCANNER_USE_BEHAVIORAL: "1",
			SKILL_SCANNER_USE_TRIGGER: "yes",
			SKILL_SCANNER_USE_VIRUSTOTAL: "on",
			SKILL_SCANNER_LLM_PROVIDER: "openai",
			SKILL_SCANNER_LLM_API_KEY: "abc123",
			SKILL_SCANNER_LLM_MODEL: "gpt-5",
			SKILL_SCANNER_VIRUSTOTAL_API_KEY: "vt-key",
			SKILL_SCANNER_RECURSIVE: "true",
			SKILL_SCANNER_CHECK_OVERLAP: "true",
			SKILL_SCANNER_LENIENT: "true",
			SKILL_SCANNER_VERBOSE: "true",
		});

		expect(parsed).toEqual(
			expect.objectContaining({
				policy: "strict",
				policyFile: "/tmp/policy.yaml",
				customRules: "/tmp/rules",
				failOn: "high",
				format: "sarif",
				useLlm: true,
				useBehavioral: true,
				useTrigger: true,
				useVirustotal: true,
				llmProvider: "openai",
				llmApiKey: "abc123",
				llmModel: "gpt-5",
				virustotalApiKey: "vt-key",
				recursive: true,
				checkOverlap: true,
				lenient: true,
				verbose: true,
			}),
		);
	});
});

describe("configuration loader precedence", () => {
	beforeEach(() => {
		loadConfigMock.mockReset();
		loadConfigMock.mockResolvedValue({
			config: {
				policy: "strict",
				format: "markdown",
				verbose: true,
			},
		});
	});

	afterEach(() => {
		delete process.env.SKILL_SCANNER_POLICY;
		delete process.env.SKILL_SCANNER_FORMAT;
		delete process.env.SKILL_SCANNER_VERBOSE;
	});

	test("merges defaults < file < env < cli", async () => {
		process.env.SKILL_SCANNER_POLICY = "permissive";
		process.env.SKILL_SCANNER_FORMAT = "json";
		process.env.SKILL_SCANNER_VERBOSE = "true";

		const resolved = await loadConfiguration({
			policy: "balanced",
			format: "sarif",
			verbose: false,
		});

		expect(resolved.policy).toBe("balanced");
		expect(resolved.format).toBe("sarif");
		expect(resolved.verbose).toBe(false);
	});

	test("sync loader applies defaults < env < cli", () => {
		process.env.SKILL_SCANNER_POLICY = "strict";
		process.env.SKILL_SCANNER_FORMAT = "json";

		const resolved = loadConfigurationSync({
			format: "markdown",
		});

		expect(resolved.policy).toBe("strict");
		expect(resolved.format).toBe("markdown");
	});
});
