import { loadConfig } from "c12";
import type { SkillScannerConfiguration } from "./configuration-schema.js";
import { validateConfiguration } from "./configuration-schema.js";
import { getDefaultConfiguration, readEnvironmentConfiguration } from "./default-configuration.js";

export interface CliConfigurationOverrides extends Partial<SkillScannerConfiguration> {}

export async function loadConfiguration(cliConfig: CliConfigurationOverrides = {}): Promise<SkillScannerConfiguration> {
	const defaults = getDefaultConfiguration();
	const fileConfig = await loadConfigurationFile();
	const envConfig = readEnvironmentConfiguration();

	return validateConfiguration({
		...defaults,
		...fileConfig,
		...envConfig,
		...pickDefined(cliConfig),
	});
}

export function loadConfigurationSync(cliConfig: CliConfigurationOverrides = {}): SkillScannerConfiguration {
	const defaults = getDefaultConfiguration();
	const envConfig = readEnvironmentConfiguration();

	return validateConfiguration({
		...defaults,
		...envConfig,
		...pickDefined(cliConfig),
	});
}

interface C12Result {
	config?: unknown;
}

async function loadConfigurationFile(): Promise<Partial<SkillScannerConfiguration>> {
	try {
		const result = (await loadConfig({
			name: "skill-scanner-ts",
			defaults: {},
		})) as C12Result;

		const rawConfig = result.config ?? {};
		const parsed = validateConfiguration(rawConfig);
		return parsed;
	} catch {
		return {};
	}
}

function pickDefined(config: CliConfigurationOverrides): CliConfigurationOverrides {
	const resolved: CliConfigurationOverrides = {};
	for (const [key, value] of Object.entries(config)) {
		if (value !== undefined) {
			(resolved as Record<string, unknown>)[key] = value;
		}
	}
	return resolved;
}
