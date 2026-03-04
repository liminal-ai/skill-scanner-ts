import { describe, expect, test } from "vitest";

import {
	CredentialHarvestingConfig,
	DEFAULT_YARA_MODE,
	UnicodeStegConfig,
	YaraModeConfig,
} from "../../src/policy/yara-modes.js";

describe("YaraModeConfig", () => {
	test("balanced mode is the default", () => {
		const config = new YaraModeConfig();
		expect(config.mode).toBe("balanced");
		expect(DEFAULT_YARA_MODE.mode).toBe("balanced");
	});

	test("strict mode has lower thresholds and less filtering", () => {
		const strict = YaraModeConfig.strict();
		const balanced = YaraModeConfig.balanced();

		expect(strict.unicodeSteg.zerowidthThresholdWithDecode).toBeLessThan(
			balanced.unicodeSteg.zerowidthThresholdWithDecode,
		);
		expect(strict.unicodeSteg.zerowidthThresholdAlone).toBeLessThan(balanced.unicodeSteg.zerowidthThresholdAlone);
		expect(strict.credentialHarvesting.filterPlaceholderPatterns).toBe(false);
	});

	test("permissive mode has higher thresholds and disabled noisy rules", () => {
		const permissive = YaraModeConfig.permissive();
		const balanced = YaraModeConfig.balanced();

		expect(permissive.unicodeSteg.zerowidthThresholdWithDecode).toBeGreaterThan(
			balanced.unicodeSteg.zerowidthThresholdWithDecode,
		);
		expect(permissive.unicodeSteg.zerowidthThresholdAlone).toBeGreaterThan(
			balanced.unicodeSteg.zerowidthThresholdAlone,
		);
		expect(permissive.disabledRules.has("capability_inflation_generic")).toBe(true);
	});

	test("fromModeName creates expected mode and is case-insensitive", () => {
		expect(YaraModeConfig.fromModeName("strict").mode).toBe("strict");
		expect(YaraModeConfig.fromModeName("balanced").mode).toBe("balanced");
		expect(YaraModeConfig.fromModeName("permissive").mode).toBe("permissive");

		expect(YaraModeConfig.fromModeName("STRICT").mode).toBe("strict");
		expect(YaraModeConfig.fromModeName("Strict").mode).toBe("strict");
	});

	test("fromModeName rejects invalid modes", () => {
		expect(() => YaraModeConfig.fromModeName("invalid_mode")).toThrow(/Unknown mode/);
	});

	test("isRuleEnabled defaults to true for unspecified rules", () => {
		const config = new YaraModeConfig();
		expect(config.isRuleEnabled("credential_harvesting_generic")).toBe(true);
		expect(config.isRuleEnabled("tool_chaining_abuse_generic")).toBe(true);
	});

	test("isRuleEnabled honors disabledRules", () => {
		const config = new YaraModeConfig({
			disabledRules: new Set(["test_rule"]),
		});

		expect(config.isRuleEnabled("test_rule")).toBe(false);
		expect(config.isRuleEnabled("other_rule")).toBe(true);
	});

	test("isRuleEnabled honors enabledRules allow-list", () => {
		const config = new YaraModeConfig({
			enabledRules: new Set(["allowed_rule"]),
		});

		expect(config.isRuleEnabled("allowed_rule")).toBe(true);
		expect(config.isRuleEnabled("other_rule")).toBe(false);
	});

	test("custom mode accepts user overrides", () => {
		const unicodeSteg = new UnicodeStegConfig({
			zerowidthThresholdAlone: 1000,
			detectLineSeparators: false,
		});
		const credentialHarvesting = new CredentialHarvestingConfig({
			filterPlaceholderPatterns: false,
		});

		const config = YaraModeConfig.custom({
			unicodeSteg,
			credentialHarvesting,
			disabledRules: new Set(["noisy_rule"]),
		});

		expect(config.mode).toBe("custom");
		expect(config.unicodeSteg.zerowidthThresholdAlone).toBe(1000);
		expect(config.unicodeSteg.detectLineSeparators).toBe(false);
		expect(config.credentialHarvesting.filterPlaceholderPatterns).toBe(false);
		expect(config.disabledRules.has("noisy_rule")).toBe(true);
	});

	test("toDict serializes sections and sets", () => {
		const config = YaraModeConfig.balanced();
		const data = config.toDict();

		expect(data.mode).toBe("balanced");
		expect(data).toHaveProperty("unicode_steg");
		expect(data).toHaveProperty("credential_harvesting");
		expect(data).toHaveProperty("tool_chaining");
		expect(data).toHaveProperty("enabled_rules");
		expect(data).toHaveProperty("disabled_rules");
	});

	test("preset descriptions are non-empty and distinct", () => {
		const strict = YaraModeConfig.strict();
		const balanced = YaraModeConfig.balanced();
		const permissive = YaraModeConfig.permissive();

		expect(strict.description.length).toBeGreaterThan(0);
		expect(balanced.description.length).toBeGreaterThan(0);
		expect(permissive.description.length).toBeGreaterThan(0);

		const descriptions = new Set([strict.description, balanced.description, permissive.description]);
		expect(descriptions.size).toBe(3);
	});
});
