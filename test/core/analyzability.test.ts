import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

import { describe, expect, test } from "vitest";

import { computeAnalyzability } from "../../src/core/analyzability.js";
import { Skill, SkillFile, SkillManifest, type SkillFileType } from "../../src/types/skill.js";

type FileSpec = Record<string, { fileType: SkillFileType; content: string | null }>;

function withTempDir(prefix: string, run: (dir: string) => void): void {
	const tempDir = mkdtempSync(join(tmpdir(), `${prefix}-`));
	try {
		run(tempDir);
	} finally {
		rmSync(tempDir, { recursive: true, force: true });
	}
}

function createSkill(tempRoot: string, files: FileSpec): Skill {
	const skillDir = join(tempRoot, "test-skill");
	mkdirSync(skillDir, { recursive: true });
	const skillMdPath = join(skillDir, "SKILL.md");
	writeFileSync(skillMdPath, "---\nname: test\ndescription: Test\n---\n\n# Test\n", "utf-8");

	const skillFiles: SkillFile[] = [];
	for (const [relativePath, spec] of Object.entries(files)) {
		const fullPath = join(skillDir, relativePath);
		mkdirSync(join(fullPath, ".."), { recursive: true });

		let sizeBytes = 0;
		let content: string | null = null;
		if (spec.content !== null) {
			writeFileSync(fullPath, spec.content, "utf-8");
			sizeBytes = Buffer.byteLength(spec.content, "utf-8");
			content = spec.content;
		} else {
			writeFileSync(fullPath, Buffer.alloc(100, 0));
			sizeBytes = 100;
		}

		skillFiles.push(
			new SkillFile({
				path: fullPath,
				relativePath,
				fileType: spec.fileType,
				content,
				sizeBytes,
			}),
		);
	}

	return new Skill({
		directory: skillDir,
		manifest: new SkillManifest({ name: "test", description: "Test" }),
		skillMdPath,
		instructionBody: "# Test",
		files: skillFiles,
	});
}

describe("computeAnalyzability", () => {
	test("returns 100% score for all text files", () => {
		withTempDir("analyzability-all-text", (dir) => {
			const skill = createSkill(dir, {
				"scripts/main.py": { fileType: "python", content: "print('hello')" },
				"scripts/setup.sh": { fileType: "bash", content: "echo hello" },
				"README.md": { fileType: "markdown", content: "# Readme" },
			});
			const report = computeAnalyzability(skill);
			expect(report.score).toBe(100.0);
			expect(report.riskLevel).toBe("LOW");
		});
	});

	test("reduces score when binary files are present", () => {
		withTempDir("analyzability-binary", (dir) => {
			const skill = createSkill(dir, {
				"scripts/main.py": { fileType: "python", content: "print('hello')" },
				"data/blob.bin": { fileType: "binary", content: null },
			});
			const report = computeAnalyzability(skill);
			expect(report.score).toBeLessThan(100.0);
			expect(report.unanalyzableFiles).toBeGreaterThanOrEqual(1);
		});
	});

	test("does not reduce score for inert image/font files", () => {
		withTempDir("analyzability-inert", (dir) => {
			const skill = createSkill(dir, {
				"scripts/main.py": { fileType: "python", content: "print('hello')" },
			});

			const pngPath = join(skill.directory, "logo.png");
			writeFileSync(
				pngPath,
				Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.alloc(100)]),
			);
			skill.files.push(
				new SkillFile({
					path: pngPath,
					relativePath: "logo.png",
					fileType: "binary",
					sizeBytes: 108,
				}),
			);

			const report = computeAnalyzability(skill);
			expect(report.score).toBe(100.0);
		});
	});

	test("returns 100% score for empty skills", () => {
		withTempDir("analyzability-empty", (dir) => {
			const skill = createSkill(dir, {});
			const report = computeAnalyzability(skill);
			expect(report.score).toBe(100.0);
		});
	});

	test("assigns LOW risk for fully analyzable input", () => {
		withTempDir("analyzability-risk", (dir) => {
			const skill = createSkill(dir, {
				"main.py": { fileType: "python", content: "x=1" },
			});
			const report = computeAnalyzability(skill);
			expect(report.riskLevel).toBe("LOW");
		});
	});

	test("toDict returns expected fields", () => {
		withTempDir("analyzability-dict", (dir) => {
			const skill = createSkill(dir, {
				"main.py": { fileType: "python", content: "x=1" },
				"blob.bin": { fileType: "binary", content: null },
			});
			const report = computeAnalyzability(skill);
			const asDict = report.toDict();
			expect("score" in asDict).toBe(true);
			expect("total_files" in asDict).toBe(true);
			expect("risk_level" in asDict).toBe(true);
			expect("unanalyzable_file_list" in asDict).toBe(true);
		});
	});
});
