import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";

import { basename, join, resolve } from "pathe";
import yaml from "yaml";

import { SkillScannerConstants } from "../config/constants.js";

function asRecord(value: unknown): Record<string, unknown> {
	if (value !== null && typeof value === "object" && !Array.isArray(value)) {
		return value as Record<string, unknown>;
	}
	return {};
}

function asString(value: unknown, fallback = ""): string {
	return typeof value === "string" ? value : fallback;
}

function asStringArray(value: unknown): string[] {
	if (!Array.isArray(value)) {
		return [];
	}
	return value.filter((item): item is string => typeof item === "string");
}

export interface RuleDefinitionOptions {
	id: string;
	sourceType: "signature" | "yara" | "python" | (string & {});
	packName: string;
	knobs?: Record<string, unknown>;
	description?: string;
	category?: string;
	defaultSeverity?: string;
	analyzer?: string;
	fileTypes?: string[];
	remediation?: string;
}

export class RuleDefinition {
	public readonly id: string;
	public readonly sourceType: string;
	public readonly packName: string;
	public readonly knobs: Record<string, unknown>;
	public readonly description: string;
	public readonly category: string;
	public readonly defaultSeverity: string;
	public readonly analyzer: string;
	public readonly fileTypes: string[];
	public readonly remediation: string;

	constructor(options: RuleDefinitionOptions) {
		this.id = options.id;
		this.sourceType = options.sourceType;
		this.packName = options.packName;
		this.knobs = { enabled: true, ...(options.knobs ?? {}) };
		this.description = options.description ?? "";
		this.category = options.category ?? "";
		this.defaultSeverity = options.defaultSeverity ?? "";
		this.analyzer = options.analyzer ?? "";
		this.fileTypes = options.fileTypes ?? [];
		this.remediation = options.remediation ?? "";
	}
}

export interface RulePackOptions {
	name: string;
	version: string;
	description: string;
	path: string;
	rules?: Record<string, RuleDefinition>;
	signaturesFile?: string | null;
	signaturesDir?: string | null;
	yaraDirs?: string[];
}

export class RulePack {
	public readonly name: string;
	public readonly version: string;
	public readonly description: string;
	public readonly path: string;
	public readonly rules: Record<string, RuleDefinition>;
	public readonly signaturesFile: string | null;
	public readonly signaturesDir: string | null;
	public readonly yaraDirs: string[];

	constructor(options: RulePackOptions) {
		this.name = options.name;
		this.version = options.version;
		this.description = options.description;
		this.path = options.path;
		this.rules = options.rules ?? {};
		this.signaturesFile = options.signaturesFile ?? null;
		this.signaturesDir = options.signaturesDir ?? null;
		this.yaraDirs = options.yaraDirs ?? [];
	}
}

export class RuleRegistry {
	private readonly rules: Map<string, RuleDefinition>;
	private readonly packs: Map<string, RulePack>;

	constructor() {
		this.rules = new Map();
		this.packs = new Map();
	}

	public registerPack(pack: RulePack): void {
		for (const [ruleId, ruleDefinition] of Object.entries(pack.rules)) {
			const existing = this.rules.get(ruleId);
			if (existing !== undefined && existing.packName !== pack.name) {
				throw new Error(
					`Rule ID collision: '${ruleId}' is defined in both pack '${existing.packName}' and pack '${pack.name}'`,
				);
			}
			this.rules.set(ruleId, ruleDefinition);
		}
		this.packs.set(pack.name, pack);
	}

	public register(rule: RuleDefinition): void {
		this.rules.set(rule.id, rule);
	}

	public get(ruleId: string): RuleDefinition | null {
		return this.rules.get(ruleId) ?? null;
	}

	public allRules(): Record<string, RuleDefinition> {
		return Object.fromEntries(this.rules.entries());
	}

	public allPacks(): Record<string, RulePack> {
		return Object.fromEntries(this.packs.entries());
	}

	public getDefaultKnobs(): Record<string, Record<string, unknown>> {
		const result: Record<string, Record<string, unknown>> = {};
		for (const [ruleId, ruleDefinition] of this.rules.entries()) {
			result[ruleId] = { ...ruleDefinition.knobs };
		}
		return result;
	}

	public ruleIds(): Set<string> {
		return new Set(this.rules.keys());
	}

	public size(): number {
		return this.rules.size;
	}

	public has(ruleId: string): boolean {
		return this.rules.has(ruleId);
	}
}

export interface DiscoverPacksOptions {
	builtInDirectory?: string;
	extraDirectories?: string[];
}

export class PackLoader {
	public static readonly BUILT_IN_PACKS_DIR = `${SkillScannerConstants.DATA_DIR}/packs`;

	public loadPack(path: string): RulePack {
		const packPath = resolve(path);
		const manifestPath = join(packPath, "pack.yaml");
		if (!existsSync(manifestPath)) {
			throw new Error(`Pack manifest not found: ${manifestPath}`);
		}

		const raw = asRecord(yaml.parse(readFileSync(manifestPath, "utf-8")) ?? {});
		const packName = asString(raw.name, basename(packPath));
		const packVersion = asString(raw.version, "0.0");
		const packDescription = asString(raw.description);

		const rules: Record<string, RuleDefinition> = {};
		const rawRules = asRecord(raw.rules);
		for (const [ruleId, ruleData] of Object.entries(rawRules)) {
			if (ruleData === null || typeof ruleData !== "object" || Array.isArray(ruleData)) {
				continue;
			}
			const parsedRule = asRecord(ruleData);
			const knobs = asRecord(parsedRule.knobs);
			knobs.enabled = knobs.enabled ?? true;
			rules[ruleId] = new RuleDefinition({
				id: ruleId,
				sourceType: asString(parsedRule.source, "python"),
				packName,
				knobs,
				description: asString(parsedRule.description),
				category: asString(parsedRule.category),
				defaultSeverity: asString(parsedRule.severity),
				analyzer: asString(parsedRule.analyzer),
				fileTypes: asStringArray(parsedRule.file_types),
				remediation: asString(parsedRule.remediation),
			});
		}

		const signaturesDirPath = join(packPath, "signatures");
		const signaturesFilePath = join(packPath, "signatures.yaml");
		let signaturesDir: string | null = null;
		let signaturesFile: string | null = null;
		if (existsSync(signaturesDirPath) && statSync(signaturesDirPath).isDirectory()) {
			const yamlFiles = readdirSync(signaturesDirPath).filter((file) => file.endsWith(".yaml"));
			if (yamlFiles.length > 0) {
				signaturesDir = signaturesDirPath;
			}
		}
		if (signaturesDir === null && existsSync(signaturesFilePath)) {
			signaturesFile = signaturesFilePath;
		}

		const yaraDirs: string[] = [];
		const yaraSubdir = join(packPath, "yara");
		if (existsSync(yaraSubdir) && statSync(yaraSubdir).isDirectory()) {
			const yaraFiles = readdirSync(yaraSubdir).filter((file) => file.endsWith(".yara"));
			if (yaraFiles.length > 0) {
				yaraDirs.push(yaraSubdir);
			}
		} else {
			const yaraFiles = readdirSync(packPath).filter((file) => file.endsWith(".yara"));
			if (yaraFiles.length > 0) {
				yaraDirs.push(packPath);
			}
		}

		return new RulePack({
			name: packName,
			version: packVersion,
			description: packDescription,
			path: packPath,
			rules,
			signaturesFile,
			signaturesDir,
			yaraDirs,
		});
	}

	public discoverPacks(options: DiscoverPacksOptions = {}): RulePack[] {
		const packs: RulePack[] = [];
		const builtInDirectory = resolve(options.builtInDirectory ?? PackLoader.BUILT_IN_PACKS_DIR);
		if (existsSync(builtInDirectory) && statSync(builtInDirectory).isDirectory()) {
			const children = readdirSync(builtInDirectory)
				.map((child) => join(builtInDirectory, child))
				.filter((childPath) => existsSync(childPath) && statSync(childPath).isDirectory())
				.sort((left, right) => left.localeCompare(right));
			for (const childPath of children) {
				if (!existsSync(join(childPath, "pack.yaml"))) {
					continue;
				}
				try {
					packs.push(this.loadPack(childPath));
				} catch {}
			}
		}

		for (const extraDirectoryValue of options.extraDirectories ?? []) {
			const extraDirectory = resolve(extraDirectoryValue);
			if (!existsSync(extraDirectory) || !statSync(extraDirectory).isDirectory()) {
				continue;
			}

			if (existsSync(join(extraDirectory, "pack.yaml"))) {
				try {
					packs.push(this.loadPack(extraDirectory));
				} catch {
					continue;
				}
				continue;
			}

			const children = readdirSync(extraDirectory)
				.map((child) => join(extraDirectory, child))
				.filter((childPath) => existsSync(childPath) && statSync(childPath).isDirectory())
				.sort((left, right) => left.localeCompare(right));

			for (const childPath of children) {
				if (!existsSync(join(childPath, "pack.yaml"))) {
					continue;
				}
				try {
					packs.push(this.loadPack(childPath));
				} catch {}
			}
		}

		return packs;
	}

	public buildRegistry(options: DiscoverPacksOptions = {}): RuleRegistry {
		const registry = new RuleRegistry();
		for (const pack of this.discoverPacks(options)) {
			registry.registerPack(pack);
		}
		return registry;
	}
}
