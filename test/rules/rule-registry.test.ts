import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

import { describe, expect, test } from "vitest";

import { SkillScannerConstants } from "../../src/config/constants.js";
import { PackLoader, RuleDefinition, RulePack, RuleRegistry } from "../../src/rules/rule-registry.js";

function createTempDir(prefix: string): string {
	return mkdtempSync(join(tmpdir(), `${prefix}-`));
}

describe("RuleDefinition", () => {
	test("defaults knobs to enabled true", () => {
		const rule = new RuleDefinition({
			id: "TEST_RULE",
			sourceType: "python",
			packName: "test-pack",
		});

		expect(rule.knobs.enabled).toBe(true);
	});

	test("preserves custom knobs", () => {
		const rule = new RuleDefinition({
			id: "CUSTOM_RULE",
			sourceType: "signature",
			packName: "test-pack",
			knobs: { enabled: true, threshold: 5 },
		});

		expect(rule.knobs.threshold).toBe(5);
		expect(rule.knobs.enabled).toBe(true);
	});
});

describe("RuleRegistry", () => {
	test("registers and retrieves a rule", () => {
		const registry = new RuleRegistry();
		const rule = new RuleDefinition({
			id: "FOO",
			sourceType: "python",
			packName: "test-pack",
		});

		registry.register(rule);

		expect(registry.has("FOO")).toBe(true);
		expect(registry.get("FOO")).toBe(rule);
		expect(registry.size()).toBe(1);
	});

	test("registers all rules from a pack", () => {
		const pack = new RulePack({
			name: "my-pack",
			version: "1.0.0",
			description: "test pack",
			path: "/tmp/my-pack",
			rules: {
				A: new RuleDefinition({ id: "A", sourceType: "python", packName: "my-pack" }),
				B: new RuleDefinition({ id: "B", sourceType: "yara", packName: "my-pack" }),
			},
		});

		const registry = new RuleRegistry();
		registry.registerPack(pack);

		expect(registry.size()).toBe(2);
		expect(Object.keys(registry.allPacks())).toContain("my-pack");
		expect(registry.has("A")).toBe(true);
		expect(registry.has("B")).toBe(true);
	});

	test("throws on cross-pack rule id collision", () => {
		const registry = new RuleRegistry();
		registry.register(
			new RuleDefinition({
				id: "COLLISION_RULE",
				sourceType: "python",
				packName: "alpha",
			}),
		);

		const collidingPack = new RulePack({
			name: "beta",
			version: "1.0.0",
			description: "colliding pack",
			path: "/tmp/beta",
			rules: {
				COLLISION_RULE: new RuleDefinition({
					id: "COLLISION_RULE",
					sourceType: "python",
					packName: "beta",
				}),
			},
		});

		expect(() => registry.registerPack(collidingPack)).toThrow(/collision/i);
	});

	test("returns default knobs for all rules", () => {
		const registry = new RuleRegistry();
		registry.register(
			new RuleDefinition({
				id: "R1",
				sourceType: "python",
				packName: "test-pack",
				knobs: { enabled: true, threshold: 3 },
			}),
		);

		const knobs = registry.getDefaultKnobs();
		expect(knobs.R1.enabled).toBe(true);
		expect(knobs.R1.threshold).toBe(3);
	});
});

describe("PackLoader", () => {
	test("loads a pack from directory manifest", () => {
		const tempDir = createTempDir("pack-loader");
		const packDir = join(tempDir, "my-pack");
		mkdirSync(packDir, { recursive: true });

		writeFileSync(
			join(packDir, "pack.yaml"),
			[
				"name: my-pack",
				'version: "2.0"',
				"description: A test pack",
				"rules:",
				"  CUSTOM_RULE:",
				"    source: signature",
				"    knobs:",
				"      enabled: true",
				"      min_score: 10",
			].join("\n"),
			"utf-8",
		);
		writeFileSync(join(packDir, "signatures.yaml"), "[]\n", "utf-8");

		try {
			const loader = new PackLoader();
			const pack = loader.loadPack(packDir);

			expect(pack.name).toBe("my-pack");
			expect(pack.version).toBe("2.0");
			expect(pack.rules.CUSTOM_RULE).toBeDefined();
			expect(pack.rules.CUSTOM_RULE?.knobs.min_score).toBe(10);
			expect(pack.signaturesFile).toBe(join(packDir, "signatures.yaml"));
		} finally {
			rmSync(tempDir, { recursive: true, force: true });
		}
	});

	test("discovers core pack from built-in packs dir", () => {
		const loader = new PackLoader();
		const packs = loader.discoverPacks();
		const names = new Set(packs.map((pack) => pack.name));
		expect(names.has("core")).toBe(true);
	});

	test("builds registry with core rules", () => {
		const loader = new PackLoader();
		const registry = loader.buildRegistry();

		expect(registry.size()).toBeGreaterThan(50);
		expect(registry.has("FIND_EXEC_PATTERN")).toBe(true);
		expect(registry.has("YARA_embedded_elf_binary")).toBe(true);
		expect(registry.has("PDF_STRUCTURAL_THREAT")).toBe(true);
	});

	test("adds rules from extra directories", () => {
		const tempDir = createTempDir("pack-loader-extra");
		const extraPackDir = join(tempDir, "ext-rules");
		mkdirSync(extraPackDir, { recursive: true });
		writeFileSync(
			join(extraPackDir, "pack.yaml"),
			[
				"name: ext-rules",
				'version: "1.0"',
				"rules:",
				"  EXT_CUSTOM_CHECK:",
				"    source: signature",
				"    knobs:",
				"      enabled: true",
			].join("\n"),
			"utf-8",
		);

		try {
			const loader = new PackLoader();
			const registry = loader.buildRegistry({ extraDirectories: [tempDir] });
			expect(registry.has("EXT_CUSTOM_CHECK")).toBe(true);
			expect(registry.has("FIND_EXEC_PATTERN")).toBe(true);
		} finally {
			rmSync(tempDir, { recursive: true, force: true });
		}
	});

	test("throws when pack.yaml is missing", () => {
		const tempDir = createTempDir("pack-loader-missing");
		try {
			const loader = new PackLoader();
			expect(() => loader.loadPack(tempDir)).toThrow(/pack\.yaml/i);
		} finally {
			rmSync(tempDir, { recursive: true, force: true });
		}
	});

	test("built-in pack path points at data packs directory", () => {
		expect(PackLoader.BUILT_IN_PACKS_DIR).toBe(`${SkillScannerConstants.DATA_DIR}/packs`);
	});
});
