import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, test } from "vitest";

import { SkillLoader } from "../../src/core/loader.js";
import { SkillScanner } from "../../src/core/scanner.js";
import { SkillLoadError } from "../../src/errors/index.js";
import { Finding, Report, ScanResult } from "../../src/types/models.js";

function createTempDir(prefix: string): string {
	return mkdtempSync(join(tmpdir(), `${prefix}-`));
}

function writeSkillMd(skillDir: string, content: string): void {
	mkdirSync(skillDir, { recursive: true });
	writeFileSync(join(skillDir, "SKILL.md"), content, "utf-8");
}

describe("robustness: lenient loader", () => {
	test("missing name strict raises", () => {
		const root = createTempDir("loader-missing-name-strict");
		const skillDir = join(root, "bad-skill");
		writeSkillMd(skillDir, "---\ndescription: Some skill\n---\n# Body\n");

		try {
			const loader = new SkillLoader();
			expect(() => loader.loadSkill(skillDir)).toThrow(SkillLoadError);
			expect(() => loader.loadSkill(skillDir)).toThrow(/missing required field: name/i);
		} finally {
			rmSync(root, { recursive: true, force: true });
		}
	});

	test("missing name lenient uses directory name", () => {
		const root = createTempDir("loader-missing-name-lenient");
		const skillDir = join(root, "my-dir");
		writeSkillMd(skillDir, "---\ndescription: Some skill\n---\n# Body\n");

		try {
			const loader = new SkillLoader();
			const skill = loader.loadSkill(skillDir, { lenient: true });
			expect(skill.name).toBe("my-dir");
		} finally {
			rmSync(root, { recursive: true, force: true });
		}
	});

	test("missing description strict raises", () => {
		const root = createTempDir("loader-missing-desc-strict");
		const skillDir = join(root, "bad-skill");
		writeSkillMd(skillDir, "---\nname: my-skill\n---\n# Body\n");

		try {
			const loader = new SkillLoader();
			expect(() => loader.loadSkill(skillDir)).toThrow(SkillLoadError);
			expect(() => loader.loadSkill(skillDir)).toThrow(/missing required field: description/i);
		} finally {
			rmSync(root, { recursive: true, force: true });
		}
	});

	test("missing description lenient uses placeholder", () => {
		const root = createTempDir("loader-missing-desc-lenient");
		const skillDir = join(root, "no-desc");
		writeSkillMd(skillDir, "---\nname: my-skill\n---\n# Body\n");

		try {
			const loader = new SkillLoader();
			const skill = loader.loadSkill(skillDir, { lenient: true });
			expect(skill.name).toBe("my-skill");
			expect(skill.description).toBe("(no description)");
		} finally {
			rmSync(root, { recursive: true, force: true });
		}
	});

	test("bad yaml strict raises", () => {
		const root = createTempDir("loader-bad-yaml-strict");
		const skillDir = join(root, "bad-yaml");
		mkdirSync(skillDir, { recursive: true });
		writeFileSync(join(skillDir, "SKILL.md"), "---\nname: [broken\n---\nbody\n", "utf-8");

		try {
			const loader = new SkillLoader();
			expect(() => loader.loadSkill(skillDir)).toThrow(SkillLoadError);
			expect(() => loader.loadSkill(skillDir)).toThrow(/frontmatter|missing required field: name/i);
		} finally {
			rmSync(root, { recursive: true, force: true });
		}
	});

	test("bad yaml lenient returns raw body", () => {
		const root = createTempDir("loader-bad-yaml-lenient");
		const skillDir = join(root, "bad-yaml");
		mkdirSync(skillDir, { recursive: true });
		writeFileSync(join(skillDir, "SKILL.md"), "---\nname: [broken\n---\nbody text\n", "utf-8");

		try {
			const loader = new SkillLoader();
			const skill = loader.loadSkill(skillDir, { lenient: true });
			expect(skill.name).toBe("bad-yaml");
			expect(skill.instructionBody).toContain("body text");
		} finally {
			rmSync(root, { recursive: true, force: true });
		}
	});

	test("dict name/description are coerced to strings", () => {
		const root = createTempDir("loader-dict-fields");
		const skillDir = join(root, "dict-fields");
		writeSkillMd(
			skillDir,
			["---", "name:", "  full: My Skill", "description:", "  en: English description", "---", "# Body"].join("\n"),
		);

		try {
			const loader = new SkillLoader();
			const skill = loader.loadSkill(skillDir);
			expect(typeof skill.name).toBe("string");
			expect(typeof skill.description).toBe("string");
		} finally {
			rmSync(root, { recursive: true, force: true });
		}
	});

	test("missing SKILL.md still raises in lenient mode", () => {
		const root = createTempDir("loader-no-skill-md");
		const skillDir = join(root, "empty");
		mkdirSync(skillDir, { recursive: true });

		try {
			const loader = new SkillLoader();
			expect(() => loader.loadSkill(skillDir, { lenient: true })).toThrow(SkillLoadError);
			expect(() => loader.loadSkill(skillDir, { lenient: true })).toThrow(/SKILL\.md not found/i);
		} finally {
			rmSync(root, { recursive: true, force: true });
		}
	});
});

describe("robustness: report skills skipped", () => {
	test("empty report has no skipped skills", () => {
		const report = new Report();
		expect(report.skillsSkipped).toEqual([]);
	});

	test("skills_skipped appears in toDict summary when populated", () => {
		const report = new Report();
		report.skillsSkipped.push({ skill: "/tmp/bad", reason: "missing name" });

		const payload = report.toDict();
		const summary = payload.summary as Record<string, unknown>;
		const skillsSkipped = summary.skills_skipped as Array<Record<string, string>>;
		expect(skillsSkipped).toHaveLength(1);
		expect(skillsSkipped[0]?.skill).toBe("/tmp/bad");
	});

	test("skills_skipped omitted when empty", () => {
		const report = new Report();
		const payload = report.toDict();
		const summary = payload.summary as Record<string, unknown>;
		expect(summary).not.toHaveProperty("skills_skipped");
	});

	test("addScanResult still works when skillsSkipped present", () => {
		const report = new Report();
		report.addScanResult(
			new ScanResult({
				skillName: "good",
				skillDirectory: "/tmp/good",
				findings: [
					new Finding({
						id: "f1",
						ruleId: "R1",
						category: "data_exfiltration",
						severity: "HIGH",
						title: "Test",
						description: "desc",
					}),
				],
			}),
		);
		report.skillsSkipped.push({ skill: "/tmp/bad", reason: "parse error" });

		expect(report.totalSkillsScanned).toBe(1);
		expect(report.totalFindings).toBe(1);
		expect(report.skillsSkipped).toHaveLength(1);
	});
});

describe("robustness: scanDirectory skipped skill tracking", () => {
	test("malformed skill is tracked in skipped", async () => {
		const root = createTempDir("scanner-skipped-strict");
		const goodDir = join(root, "good-skill");
		const badDir = join(root, "bad-skill");
		writeSkillMd(goodDir, "---\nname: good\ndescription: A good skill\n---\n# Hello\n");
		writeSkillMd(badDir, "---\nlicense: MIT\n---\nbody\n");

		try {
			const scanner = new SkillScanner();
			const report = await scanner.scanDirectory(root);
			expect(report.totalSkillsScanned).toBe(1);
			expect(report.skillsSkipped).toHaveLength(1);
			expect(report.skillsSkipped[0]?.skill).toContain("bad-skill");
		} finally {
			rmSync(root, { recursive: true, force: true });
		}
	});

	test("malformed skill loads in lenient scanDirectory mode", async () => {
		const root = createTempDir("scanner-skipped-lenient");
		const goodDir = join(root, "good-skill");
		const badDir = join(root, "bad-skill");
		writeSkillMd(goodDir, "---\nname: good\ndescription: A good skill\n---\n# Hello\n");
		writeSkillMd(badDir, "---\nlicense: MIT\n---\nbody\n");

		try {
			const scanner = new SkillScanner();
			const report = await scanner.scanDirectory(root, { lenient: true });
			expect(report.totalSkillsScanned).toBe(2);
			expect(report.skillsSkipped).toHaveLength(0);
		} finally {
			rmSync(root, { recursive: true, force: true });
		}
	});
});
