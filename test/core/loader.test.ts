import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";

import { describe, expect, test } from "vitest";

import { SkillLoader } from "../../src/core/loader.js";
import { SkillLoadError } from "../../src/errors/index.js";

const fixturesDir = resolve(process.cwd(), "test", "fixtures", "skills");

function createTempDir(prefix: string): string {
	return mkdtempSync(join(tmpdir(), `${prefix}-`));
}

describe("SkillLoader", () => {
	test("loads a valid fixture skill", () => {
		const loader = new SkillLoader();
		const skillDir = resolve(fixturesDir, "valid-skill");

		const skill = loader.loadSkill(skillDir);

		expect(skill.name).toBe("valid-skill");
		expect(skill.description.toLowerCase()).toContain("valid");
		expect(skill.manifest.license).toBe("MIT");
		expect(skill.files.length).toBeGreaterThan(0);
		expect(skill.files.some((file) => file.fileType === "python")).toBe(true);
	});

	test("loads fixture with scripts and references", () => {
		const loader = new SkillLoader();
		const skillDir = resolve(fixturesDir, "with-scripts");

		const skill = loader.loadSkill(skillDir);

		expect(skill.name).toBe("with-scripts");
		expect(skill.files.length).toBeGreaterThan(0);
	});

	test("throws on missing skill directory", () => {
		const loader = new SkillLoader();
		const missingDir = resolve(fixturesDir, "does-not-exist");

		expect(() => loader.loadSkill(missingDir)).toThrow(SkillLoadError);
	});

	test("throws when SKILL.md is missing", () => {
		const loader = new SkillLoader();
		const skillDir = resolve(fixturesDir, "no-skill-md");

		expect(() => loader.loadSkill(skillDir)).toThrow(SkillLoadError);
	});

	test("discovers expected file types", () => {
		const loader = new SkillLoader();
		const skillDir = resolve(fixturesDir, "with-scripts");

		const skill = loader.loadSkill(skillDir);
		const fileTypes = new Set(skill.files.map((file) => file.fileType));

		expect(fileTypes.has("markdown")).toBe(true);
		expect(fileTypes.has("python")).toBe(true);
		expect(fileTypes.has("bash")).toBe(true);
	});

	test("parses manifest frontmatter", () => {
		const loader = new SkillLoader();
		const skillDir = resolve(fixturesDir, "valid-skill");

		const skill = loader.loadSkill(skillDir);

		expect(skill.manifest.name).toBe("valid-skill");
		expect(skill.manifest.description.length).toBeGreaterThan(0);
		expect(skill.manifest.license).toBe("MIT");
		expect(Array.isArray(skill.manifest.allowedTools)).toBe(true);
	});

	test("splits comma-separated allowed-tools string", () => {
		const tempRoot = createTempDir("loader-comma-tools");
		const skillDir = join(tempRoot, "comma-tools-skill");
		mkdirSync(skillDir, { recursive: true });

		writeFileSync(
			join(skillDir, "SKILL.md"),
			[
				"---",
				"name: comma-tools-skill",
				"description: Test skill for allowed-tools parsing.",
				"allowed-tools: Read, Grep, Glob",
				"---",
				"",
				"# Comma Tools Skill",
			].join("\n"),
			"utf-8",
		);

		try {
			const loader = new SkillLoader();
			const skill = loader.loadSkill(skillDir);
			expect(skill.manifest.allowedTools).toEqual(["Read", "Grep", "Glob"]);
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});

	test("extracts instruction body", () => {
		const loader = new SkillLoader();
		const skillDir = resolve(fixturesDir, "with-scripts");

		const skill = loader.loadSkill(skillDir);

		expect(skill.instructionBody.length).toBeGreaterThan(0);
		expect(skill.instructionBody.toLowerCase()).toContain("scripts");
	});

	test("discovers skill under hidden parent directories", () => {
		const tempRoot = createTempDir("loader-hidden-parent");
		const skillDir = join(tempRoot, ".claude", "skills", "my-skill");
		mkdirSync(skillDir, { recursive: true });

		writeFileSync(
			join(skillDir, "SKILL.md"),
			[
				"---",
				"name: my-skill",
				"description: A test skill that proves file discovery works under .claude.",
				"allowed-tools: [Read]",
				"---",
				"",
				"# My Skill",
				"",
				"See [helper.py](helper.py).",
			].join("\n"),
			"utf-8",
		);
		writeFileSync(join(skillDir, "helper.py"), "print('hello')\n", "utf-8");

		try {
			const loader = new SkillLoader();
			const skill = loader.loadSkill(skillDir);
			const relPaths = skill.files.map((file) => file.relativePath).sort();

			expect(relPaths).toContain("SKILL.md");
			expect(relPaths).toContain("helper.py");
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});

	test("reads metadata short-description", () => {
		const tempRoot = createTempDir("loader-codex-metadata");
		const skillDir = join(tempRoot, "codex-skill");
		mkdirSync(skillDir, { recursive: true });

		writeFileSync(
			join(skillDir, "SKILL.md"),
			[
				"---",
				"name: codex-skill",
				"description: Description that helps Codex select the skill",
				"metadata:",
				"  short-description: Optional user-facing description",
				"license: MIT",
				"---",
				"",
				"# Codex Skill",
			].join("\n"),
			"utf-8",
		);

		try {
			const loader = new SkillLoader();
			const skill = loader.loadSkill(skillDir);

			expect(skill.manifest.name).toBe("codex-skill");
			expect(skill.manifest.description).toBe("Description that helps Codex select the skill");
			expect(skill.manifest.license).toBe("MIT");
			expect(skill.manifest.metadata).toEqual({ "short-description": "Optional user-facing description" });
			expect(skill.manifest.shortDescription).toBe("Optional user-facing description");
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});

	test("discovers codex directory structure", () => {
		const tempRoot = createTempDir("loader-codex-structure");
		const skillDir = join(tempRoot, "codex-structured-skill");
		mkdirSync(join(skillDir, "scripts"), { recursive: true });
		mkdirSync(join(skillDir, "references"), { recursive: true });
		mkdirSync(join(skillDir, "assets"), { recursive: true });

		writeFileSync(
			join(skillDir, "SKILL.md"),
			[
				"---",
				"name: structured-skill",
				"description: A skill with Codex Skills directory structure",
				"---",
				"",
				"# Structured Skill",
			].join("\n"),
			"utf-8",
		);
		writeFileSync(join(skillDir, "scripts", "main.py"), "print('hello')\n", "utf-8");
		writeFileSync(join(skillDir, "references", "data.json"), '{"key":"value"}\n', "utf-8");
		writeFileSync(join(skillDir, "assets", "template.txt"), "Template content\n", "utf-8");

		try {
			const loader = new SkillLoader();
			const skill = loader.loadSkill(skillDir);
			const relPaths = new Set(skill.files.map((file) => file.relativePath));
			const fileTypes = Object.fromEntries(skill.files.map((file) => [file.relativePath, file.fileType]));

			expect(relPaths.has("SKILL.md")).toBe(true);
			expect(relPaths.has("scripts/main.py")).toBe(true);
			expect(relPaths.has("references/data.json")).toBe(true);
			expect(relPaths.has("assets/template.txt")).toBe(true);
			expect(fileTypes["scripts/main.py"]).toBe("python");
			expect(fileTypes["references/data.json"]).toBe("other");
			expect(fileTypes["assets/template.txt"]).toBe("other");
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});

	test("blocks symlink traversal outside skill root during file discovery", () => {
		const tempRoot = createTempDir("loader-symlink-traversal");
		const skillDir = join(tempRoot, "skill");
		const outsideFile = join(tempRoot, "secret.txt");
		mkdirSync(skillDir, { recursive: true });

		writeFileSync(
			join(skillDir, "SKILL.md"),
			["---", "name: symlink-skill", "description: Symlink traversal test skill", "---", "", "# Skill"].join("\n"),
			"utf-8",
		);
		writeFileSync(outsideFile, "secret data\n", "utf-8");
		symlinkSync(outsideFile, join(skillDir, "linked.txt"));

		try {
			const loader = new SkillLoader();
			const files = loader._discoverFiles(skillDir);
			const relPaths = new Set(files.map((file) => file.relativePath));

			expect(relPaths.has("linked.txt")).toBe(false);
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});

	test("maxFileSizeBytes constructor option is applied", () => {
		const loader = new SkillLoader({ maxFileSizeBytes: 1_024 });
		expect(loader.maxFileSizeBytes).toBe(1_024);
	});

	test("maxFileSizeMb constructor option is used when bytes are not set", () => {
		const loader = new SkillLoader({ maxFileSizeMb: 5 });
		expect(loader.maxFileSizeBytes).toBe(5 * 1024 * 1024);
	});

	test("maxFileSizeBytes takes precedence over maxFileSizeMb", () => {
		const loader = new SkillLoader({ maxFileSizeMb: 5, maxFileSizeBytes: 999 });
		expect(loader.maxFileSizeBytes).toBe(999);
	});

	test("extractReferencesFromFile excludes stdlib and known third-party modules", () => {
		const loader = new SkillLoader();
		const refs = loader.extractReferencesFromFile(
			"scripts/main.py",
			[
				"from os import getenv",
				"from requests import get",
				"from custom_mod import run",
				"from .local_helper import parse",
				"",
			].join("\n"),
		);

		expect(refs).toContain("custom_mod.py");
		expect(refs).toContain("local_helper.py");
		expect(refs).not.toContain("os.py");
		expect(refs).not.toContain("requests.py");
	});
});
