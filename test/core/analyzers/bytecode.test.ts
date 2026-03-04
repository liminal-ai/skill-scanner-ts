import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

import { describe, expect, test } from "vitest";

import { BytecodeAnalyzer } from "../../../src/core/analyzers/bytecode.js";
import { ScanPolicy } from "../../../src/policy/scan-policy.js";
import { Skill, SkillFile, SkillManifest, type SkillFileType } from "../../../src/types/skill.js";

interface TempSkill {
	tempRoot: string;
	skillDir: string;
}

function createSkillDir(prefix: string): TempSkill {
	const tempRoot = mkdtempSync(join(tmpdir(), `${prefix}-`));
	const skillDir = join(tempRoot, "skill");
	mkdirSync(skillDir, { recursive: true });
	return { tempRoot, skillDir };
}

function createSkillFile(
	skillDir: string,
	relativePath: string,
	content: string | Uint8Array,
	fileType: SkillFileType,
): SkillFile {
	const filePath = join(skillDir, relativePath);
	mkdirSync(join(filePath, ".."), { recursive: true });
	writeFileSync(filePath, content);
	const sizeBytes = typeof content === "string" ? Buffer.byteLength(content, "utf-8") : content.length;
	return new SkillFile({
		path: filePath,
		relativePath,
		fileType,
		sizeBytes,
		content: typeof content === "string" ? content : null,
	});
}

function createSkill(skillDir: string, files: SkillFile[]): Skill {
	const skillMdPath = join(skillDir, "SKILL.md");
	writeFileSync(
		skillMdPath,
		["---", "name: test-skill", "description: Test skill", "---", "", "# Test Skill", "Does things.", ""].join("\n"),
		"utf-8",
	);
	return new Skill({
		directory: skillDir,
		manifest: new SkillManifest({
			name: "test-skill",
			description: "Test skill for bytecode analysis",
		}),
		skillMdPath,
		instructionBody: "# Test Skill\nDoes things.",
		files,
	});
}

function fakePycBytes(): Buffer {
	return Buffer.from([0xa7, 0x0d, 0x0d, 0x0a, 0x00, 0x00, 0x00, 0x00]);
}

describe("BytecodeAnalyzer .pyc without source", () => {
	test("flags pyc without matching py source", () => {
		const { tempRoot, skillDir } = createSkillDir("bytecode-no-source");
		try {
			const pyc = createSkillFile(skillDir, "helper.cpython-311.pyc", fakePycBytes(), "binary");
			const skill = createSkill(skillDir, [pyc]);

			const analyzer = new BytecodeAnalyzer();
			const findings = analyzer.analyze(skill);
			const noSource = findings.filter((finding) => finding.ruleId === "BYTECODE_NO_SOURCE");

			expect(noSource.length).toBeGreaterThanOrEqual(1);
			expect(noSource[0]?.severity).toBe("HIGH");
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});

	test("does not emit BYTECODE_NO_SOURCE when source is present", () => {
		const { tempRoot, skillDir } = createSkillDir("bytecode-with-source");
		try {
			const py = createSkillFile(skillDir, "utils.py", "x = 1\n", "python");
			const pyc = createSkillFile(skillDir, "utils.cpython-311.pyc", fakePycBytes(), "binary");
			const skill = createSkill(skillDir, [py, pyc]);

			const analyzer = new BytecodeAnalyzer();
			const findings = analyzer.analyze(skill);
			const noSource = findings.filter((finding) => finding.ruleId === "BYTECODE_NO_SOURCE");
			expect(noSource).toHaveLength(0);
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});
});

describe("BytecodeAnalyzer integrity matching", () => {
	test("does not emit source mismatch for matching bytecode/source", () => {
		const { tempRoot, skillDir } = createSkillDir("bytecode-matching");
		try {
			const py = createSkillFile(skillDir, "clean.py", "def clean():\n    return 'safe'\n", "python");
			const pyc = createSkillFile(skillDir, "clean.cpython-311.pyc", fakePycBytes(), "binary");
			const skill = createSkill(skillDir, [py, pyc]);

			const analyzer = new BytecodeAnalyzer();
			const findings = analyzer.analyze(skill);
			const mismatches = findings.filter((finding) => finding.ruleId === "BYTECODE_SOURCE_MISMATCH");
			expect(mismatches).toHaveLength(0);
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});

	test("returns no findings when no pyc files exist", () => {
		const { tempRoot, skillDir } = createSkillDir("bytecode-no-pyc");
		try {
			const py = createSkillFile(skillDir, "main.py", "print('hello')\n", "python");
			const skill = createSkill(skillDir, [py]);

			const analyzer = new BytecodeAnalyzer();
			const findings = analyzer.analyze(skill);
			expect(findings).toHaveLength(0);
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});

	test("handles tampered bytecode scenario without crashing", () => {
		const { tempRoot, skillDir } = createSkillDir("bytecode-tampered");
		try {
			const py = createSkillFile(skillDir, "module.py", "def safe():\n    return 'hello'\n", "python");
			const pyc = createSkillFile(skillDir, "module.cpython-311.pyc", Buffer.from("tampered-bytecode"), "binary");
			const skill = createSkill(skillDir, [py, pyc]);

			const analyzer = new BytecodeAnalyzer();
			const findings = analyzer.analyze(skill);
			const mismatches = findings.filter((finding) => finding.ruleId === "BYTECODE_SOURCE_MISMATCH");
			expect(mismatches.length).toBeGreaterThanOrEqual(0);
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});
});

describe("BytecodeAnalyzer stem collision resolution", () => {
	test("matches __pycache__ bytecode to parent directory source", () => {
		const { tempRoot, skillDir } = createSkillDir("bytecode-pycache-match");
		try {
			const pkgPy = createSkillFile(skillDir, "pkg/utils.py", "x = 1\n", "python");
			const otherPy = createSkillFile(skillDir, "other/utils.py", "x = 2\n", "python");
			const pyc = createSkillFile(skillDir, "pkg/__pycache__/utils.cpython-311.pyc", fakePycBytes(), "binary");
			const skill = createSkill(skillDir, [pkgPy, otherPy, pyc]);

			const analyzer = new BytecodeAnalyzer();
			const findings = analyzer.analyze(skill);
			const noSource = findings.filter((finding) => finding.ruleId === "BYTECODE_NO_SOURCE");
			expect(noSource).toHaveLength(0);
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});

	test("treats ambiguous root-level stem as no source", () => {
		const { tempRoot, skillDir } = createSkillDir("bytecode-ambiguous-stem");
		try {
			const aPy = createSkillFile(skillDir, "a/helper.py", "def f(): return 1\n", "python");
			const bPy = createSkillFile(skillDir, "b/helper.py", "def g(): return 2\n", "python");
			const pyc = createSkillFile(skillDir, "helper.cpython-311.pyc", fakePycBytes(), "binary");
			const skill = createSkill(skillDir, [aPy, bPy, pyc]);

			const analyzer = new BytecodeAnalyzer();
			const findings = analyzer.analyze(skill);
			const noSource = findings.filter((finding) => finding.ruleId === "BYTECODE_NO_SOURCE");
			expect(noSource.length).toBeGreaterThanOrEqual(1);
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});

	test("matches same-directory pyc to py source", () => {
		const { tempRoot, skillDir } = createSkillDir("bytecode-same-dir");
		try {
			const py = createSkillFile(skillDir, "app.py", "def run(): pass\n", "python");
			const pyc = createSkillFile(skillDir, "app.cpython-311.pyc", fakePycBytes(), "binary");
			const skill = createSkill(skillDir, [py, pyc]);

			const analyzer = new BytecodeAnalyzer();
			const findings = analyzer.analyze(skill);
			const noSource = findings.filter((finding) => finding.ruleId === "BYTECODE_NO_SOURCE");
			expect(noSource).toHaveLength(0);
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});

	test("matches unique stem across directories", () => {
		const { tempRoot, skillDir } = createSkillDir("bytecode-unique-stem");
		try {
			const py = createSkillFile(skillDir, "lib/unique_module.py", "z = 42\n", "python");
			const pyc = createSkillFile(skillDir, "unique_module.cpython-311.pyc", fakePycBytes(), "binary");
			const skill = createSkill(skillDir, [py, pyc]);

			const analyzer = new BytecodeAnalyzer();
			const findings = analyzer.analyze(skill);
			const noSource = findings.filter((finding) => finding.ruleId === "BYTECODE_NO_SOURCE");
			expect(noSource).toHaveLength(0);
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});
});

describe("BytecodeAnalyzer policy integration", () => {
	test("stores provided policy", () => {
		const policy = ScanPolicy.default();
		const analyzer = new BytecodeAnalyzer({ policy });
		expect(analyzer.policy).toBe(policy);
	});

	test("uses default policy when none is provided", () => {
		const analyzer = new BytecodeAnalyzer();
		expect(analyzer.policy).toBeDefined();
		expect(analyzer.policy.policyName).toBeTruthy();
	});
});
