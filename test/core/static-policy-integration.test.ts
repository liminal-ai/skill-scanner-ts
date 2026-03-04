import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, test } from "vitest";

import { StaticAnalyzer } from "../../src/core/analyzers/static.js";
import { ScanPolicy } from "../../src/policy/scan-policy.js";
import { Skill, SkillFile, SkillManifest } from "../../src/types/skill.js";

function createSkill(tempRoot: string, files: SkillFile[] = []): Skill {
	const skillDir = join(tempRoot, "skill");
	mkdirSync(skillDir, { recursive: true });
	const skillMdPath = join(skillDir, "SKILL.md");
	if (!files.some((file) => file.relativePath === "SKILL.md")) {
		writeFileSync(
			skillMdPath,
			["---", "name: test-skill", "description: Test skill", "---", "", "# Test", "Does things."].join("\n"),
			"utf-8",
		);
	}

	return new Skill({
		directory: skillDir,
		manifest: new SkillManifest({ name: "test-skill", description: "Test skill" }),
		skillMdPath,
		instructionBody: "# Test\nDoes things.",
		files,
	});
}

function makeSkillFile(
	baseDir: string,
	relativePath: string,
	content: string,
	fileType: SkillFile["fileType"],
): SkillFile {
	const path = join(baseDir, relativePath);
	mkdirSync(join(path, ".."), { recursive: true });
	writeFileSync(path, content, "binary");
	return new SkillFile({
		path,
		relativePath,
		fileType,
		sizeBytes: Buffer.byteLength(content),
	});
}

describe("static analyzer policy integration", () => {
	test(
		"yara mode derives from policy preset by default",
		{
			timeout: 20_000,
		},
		() => {
			const strictPolicy = ScanPolicy.fromPreset("strict");
			const balancedPolicy = ScanPolicy.fromPreset("balanced");
			const permissivePolicy = ScanPolicy.fromPreset("permissive");

			expect(new StaticAnalyzer({ policy: strictPolicy }).yaraMode.mode).toBe("strict");
			expect(new StaticAnalyzer({ policy: balancedPolicy }).yaraMode.mode).toBe("balanced");
			expect(new StaticAnalyzer({ policy: permissivePolicy }).yaraMode.mode).toBe("permissive");
		},
	);

	test("disabled rules merge policy and constructor sources", () => {
		const policy = ScanPolicy.default();
		policy.disabledRules = new Set(["POLICY_RULE"]);
		const analyzer = new StaticAnalyzer({
			policy,
			disabledRules: new Set(["CLI_RULE"]),
		});

		expect(analyzer.disabledRules.has("POLICY_RULE")).toBe(true);
		expect(analyzer.disabledRules.has("CLI_RULE")).toBe(true);
	});

	test("inert binary extensions are not flagged as generic binary findings", () => {
		const tempRoot = mkdtempSync(join(tmpdir(), "static-policy-inert-"));
		try {
			const skillDir = join(tempRoot, "skill");
			mkdirSync(skillDir, { recursive: true });
			const pngFile = makeSkillFile(skillDir, "logo.png", `\u0089PNG\r\n\u001a\n${"\0".repeat(32)}`, "binary");
			const skill = createSkill(tempRoot, [pngFile]);

			const policy = ScanPolicy.default();
			const analyzer = new StaticAnalyzer({ policy });
			const findings = analyzer.analyze(skill);
			const binaryFindings = findings.filter((finding) => finding.ruleId === "BINARY_FILE_DETECTED");

			expect(binaryFindings).toHaveLength(0);
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});

	test("archive binary extensions produce archive findings", () => {
		const tempRoot = mkdtempSync(join(tmpdir(), "static-policy-archive-"));
		try {
			const skillDir = join(tempRoot, "skill");
			mkdirSync(skillDir, { recursive: true });
			const zipFile = makeSkillFile(skillDir, "payload.zip", `PK\u0005\u0006${"\0".repeat(18)}`, "binary");
			const skill = createSkill(tempRoot, [zipFile]);

			const policy = ScanPolicy.default();
			const analyzer = new StaticAnalyzer({ policy });
			const findings = analyzer.analyze(skill);
			const archiveFindings = findings.filter((finding) => finding.ruleId === "ARCHIVE_FILE_DETECTED");

			expect(archiveFindings.length).toBeGreaterThanOrEqual(1);
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});
});
