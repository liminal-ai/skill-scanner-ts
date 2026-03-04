import { mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { mkdtempSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

import { describe, expect, test } from "vitest";

import { SkillValidationError } from "../../src/errors/index.js";
import {
	SkillValidator,
	type ValidationError,
	ValidationErrorCode,
	type ValidationResult,
	validateSkill,
	validateSkillOrRaise,
} from "../../src/core/validator.js";

const MINIMAL_FRONTMATTER = `---\nname: "{name}"\ndescription: "A test skill"\n---\n# Instructions\n`;

function createTempDir(prefix: string): string {
	return mkdtempSync(join(tmpdir(), `${prefix}-`));
}

function writeSkillMd(skillDir: string, name?: string, content?: string): void {
	const resolvedName = name ?? skillDir.split("/").at(-1) ?? "my-skill";
	const resolvedContent = content ?? MINIMAL_FRONTMATTER.replace("{name}", resolvedName);
	writeFileSync(join(skillDir, "SKILL.md"), resolvedContent, "utf-8");
}

function makeValidSkill(name = "my-skill"): { rootDir: string; skillDir: string } {
	const rootDir = createTempDir("validator");
	const skillDir = join(rootDir, name);
	mkdirSync(skillDir, { recursive: true });
	writeSkillMd(skillDir, name);
	return { rootDir, skillDir };
}

function getCodes(result: ValidationResult): ValidationError["code"][] {
	return result.errors.map((error) => error.code);
}

describe("SkillValidator directory checks", () => {
	test("non-existent directory returns valid result", () => {
		const root = createTempDir("validator-missing");
		try {
			const result = new SkillValidator().validate(join(root, "nope"));
			expect(result.isValid).toBe(true);
		} finally {
			rmSync(root, { recursive: true, force: true });
		}
	});

	test("path that is not a directory returns valid result", () => {
		const root = createTempDir("validator-file");
		const filePath = join(root, "file.txt");
		writeFileSync(filePath, "hi", "utf-8");

		try {
			const result = new SkillValidator().validate(filePath);
			expect(result.isValid).toBe(true);
		} finally {
			rmSync(root, { recursive: true, force: true });
		}
	});

	test("valid minimal skill passes", () => {
		const { rootDir, skillDir } = makeValidSkill();
		try {
			const result = new SkillValidator().validate(skillDir);
			expect(result.isValid).toBe(true);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("valid skill with all allowed subdirs passes", () => {
		const { rootDir, skillDir } = makeValidSkill();
		for (const subdir of ["scripts", "references", "assets"]) {
			mkdirSync(join(skillDir, subdir), { recursive: true });
			writeFileSync(join(skillDir, subdir, "file.py"), "# ok\n", "utf-8");
		}

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(result.isValid).toBe(true);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});
});

describe("SkillValidator structure checks", () => {
	test("disallowed top-level directory", () => {
		const { rootDir, skillDir } = makeValidSkill();
		mkdirSync(join(skillDir, "lib"), { recursive: true });
		writeFileSync(join(skillDir, "lib", "util.py"), "# bad\n", "utf-8");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(result.isValid).toBe(false);
			expect(getCodes(result)).toContain(ValidationErrorCode.DISALLOWED_DIRECTORY);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("nested subdirectories under allowed directory pass", () => {
		const { rootDir, skillDir } = makeValidSkill();
		mkdirSync(join(skillDir, "scripts", "utils"), { recursive: true });
		writeFileSync(join(skillDir, "scripts", "utils", "helper.py"), "# fine\n", "utf-8");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(result.isValid).toBe(true);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("disallowed extension is rejected", () => {
		const { rootDir, skillDir } = makeValidSkill();
		writeFileSync(join(skillDir, "malware.exe"), "bad", "utf-8");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(result.isValid).toBe(false);
			expect(getCodes(result)).toContain(ValidationErrorCode.DISALLOWED_FILE_EXTENSION);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("hidden file is rejected", () => {
		const { rootDir, skillDir } = makeValidSkill();
		writeFileSync(join(skillDir, ".secret"), "hidden", "utf-8");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(result.isValid).toBe(false);
			expect(getCodes(result)).toContain(ValidationErrorCode.HIDDEN_FILE);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("hidden directory is rejected", () => {
		const { rootDir, skillDir } = makeValidSkill();
		mkdirSync(join(skillDir, ".hidden"), { recursive: true });
		writeFileSync(join(skillDir, ".hidden", "file.py"), "# sneaky\n", "utf-8");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(result.isValid).toBe(false);
			expect(getCodes(result)).toContain(ValidationErrorCode.HIDDEN_FILE);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("symlink file is rejected", () => {
		const { rootDir, skillDir } = makeValidSkill();
		const external = join(rootDir, "outside.md");
		writeFileSync(external, "external", "utf-8");
		symlinkSync(external, join(skillDir, "link.md"));

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(result.isValid).toBe(false);
			expect(getCodes(result)).toContain(ValidationErrorCode.SYMLINK);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("symlink directory is rejected", () => {
		const { rootDir, skillDir } = makeValidSkill();
		const externalDir = join(rootDir, "external");
		mkdirSync(externalDir, { recursive: true });
		writeFileSync(join(externalDir, "secret.py"), "# secret\n", "utf-8");
		symlinkSync(externalDir, join(skillDir, "scripts"));

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(result.isValid).toBe(false);
			expect(getCodes(result)).toContain(ValidationErrorCode.SYMLINK);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("root-level allowed extensions pass", () => {
		const { rootDir, skillDir } = makeValidSkill();
		writeFileSync(join(skillDir, "helper.py"), "# ok\n", "utf-8");
		writeFileSync(join(skillDir, "run.sh"), "#!/bin/bash\n", "utf-8");
		writeFileSync(join(skillDir, "config.json"), "{}\n", "utf-8");
		writeFileSync(join(skillDir, "settings.yaml"), "key: val\n", "utf-8");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(result.isValid).toBe(true);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});
});

describe("SkillValidator encoding checks", () => {
	test("valid UTF-8 passes", () => {
		const { rootDir, skillDir } = makeValidSkill();
		writeFileSync(join(skillDir, "notes.md"), "Hello world", "utf-8");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(result.isValid).toBe(true);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("non UTF-8 file is rejected", () => {
		const { rootDir, skillDir } = makeValidSkill();
		writeFileSync(join(skillDir, "bad.md"), Buffer.from([0x63, 0x61, 0x66, 0xe9]));

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(result.isValid).toBe(false);
			expect(getCodes(result)).toContain(ValidationErrorCode.FILE_NOT_UTF8);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("null bytes are rejected as binary", () => {
		const { rootDir, skillDir } = makeValidSkill();
		writeFileSync(join(skillDir, "binary.py"), Buffer.from("print('hi')\0\0", "binary"));

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(result.isValid).toBe(false);
			expect(getCodes(result)).toContain(ValidationErrorCode.BINARY_CONTENT);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("empty file passes", () => {
		const { rootDir, skillDir } = makeValidSkill();
		writeFileSync(join(skillDir, "empty.md"), "", "utf-8");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(result.isValid).toBe(true);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});
});

describe("SkillValidator SKILL.md checks", () => {
	test("missing SKILL.md", () => {
		const rootDir = createTempDir("validator-missing-skill-md");
		const skillDir = join(rootDir, "my-skill");
		mkdirSync(skillDir, { recursive: true });

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(getCodes(result)).toContain(ValidationErrorCode.MISSING_SKILL_MD);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("wrong case for skill.md is rejected", () => {
		const rootDir = createTempDir("validator-skill-md-case");
		const skillDir = join(rootDir, "my-skill");
		mkdirSync(skillDir, { recursive: true });
		writeFileSync(join(skillDir, "skill.md"), "---\nname: my-skill\ndescription: x\n---\n", "utf-8");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(getCodes(result)).toContain(ValidationErrorCode.MISSING_SKILL_MD);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});
});

describe("SkillValidator frontmatter checks", () => {
	test("missing name", () => {
		const { rootDir, skillDir } = makeValidSkill();
		writeFileSync(join(skillDir, "SKILL.md"), "---\ndescription: hi\n---\n", "utf-8");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(getCodes(result)).toContain(ValidationErrorCode.MISSING_REQUIRED_FIELD);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("missing description", () => {
		const { rootDir, skillDir } = makeValidSkill();
		writeFileSync(join(skillDir, "SKILL.md"), "---\nname: my-skill\n---\n", "utf-8");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(getCodes(result)).toContain(ValidationErrorCode.MISSING_REQUIRED_FIELD);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("name too long", () => {
		const rootDir = createTempDir("validator-name-too-long");
		const skillDir = join(rootDir, "a");
		mkdirSync(skillDir, { recursive: true });
		writeFileSync(join(skillDir, "SKILL.md"), `---\nname: ${"a".repeat(65)}\ndescription: hi\n---\n`, "utf-8");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(getCodes(result)).toContain(ValidationErrorCode.NAME_LENGTH_OUT_OF_RANGE);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("name uppercase rejected", () => {
		const rootDir = createTempDir("validator-name-uppercase");
		const skillDir = join(rootDir, "MySkill");
		mkdirSync(skillDir, { recursive: true });
		writeFileSync(join(skillDir, "SKILL.md"), "---\nname: MySkill\ndescription: hi\n---\n", "utf-8");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(getCodes(result)).toContain(ValidationErrorCode.NAME_INVALID_FORMAT);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("name with consecutive hyphens rejected", () => {
		const rootDir = createTempDir("validator-name-double-hyphen");
		const skillDir = join(rootDir, "my--skill");
		mkdirSync(skillDir, { recursive: true });
		writeFileSync(join(skillDir, "SKILL.md"), "---\nname: my--skill\ndescription: hi\n---\n", "utf-8");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(getCodes(result)).toContain(ValidationErrorCode.NAME_INVALID_FORMAT);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("name leading hyphen rejected", () => {
		const rootDir = createTempDir("validator-name-leading-hyphen");
		const skillDir = join(rootDir, "-bad");
		mkdirSync(skillDir, { recursive: true });
		writeFileSync(join(skillDir, "SKILL.md"), '---\nname: "-bad"\ndescription: hi\n---\n', "utf-8");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(getCodes(result)).toContain(ValidationErrorCode.NAME_INVALID_FORMAT);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("name and directory mismatch", () => {
		const rootDir = createTempDir("validator-name-dir-mismatch");
		const skillDir = join(rootDir, "actual-dir");
		mkdirSync(skillDir, { recursive: true });
		writeFileSync(join(skillDir, "SKILL.md"), "---\nname: other-name\ndescription: hi\n---\n", "utf-8");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(getCodes(result)).toContain(ValidationErrorCode.NAME_DIR_MISMATCH);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("single char name is valid", () => {
		const rootDir = createTempDir("validator-name-single");
		const skillDir = join(rootDir, "x");
		mkdirSync(skillDir, { recursive: true });
		writeSkillMd(skillDir, "x");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(result.isValid).toBe(true);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("description whitespace rejected", () => {
		const { rootDir, skillDir } = makeValidSkill();
		writeFileSync(join(skillDir, "SKILL.md"), '---\nname: my-skill\ndescription: "   "\n---\n', "utf-8");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(getCodes(result)).toContain(ValidationErrorCode.DESCRIPTION_EMPTY);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("description too long", () => {
		const { rootDir, skillDir } = makeValidSkill();
		writeFileSync(
			join(skillDir, "SKILL.md"),
			`---\nname: my-skill\ndescription: "${"x".repeat(1025)}"\n---\n`,
			"utf-8",
		);

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(getCodes(result)).toContain(ValidationErrorCode.DESCRIPTION_TOO_LONG);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("compatibility too long", () => {
		const { rootDir, skillDir } = makeValidSkill();
		writeFileSync(
			join(skillDir, "SKILL.md"),
			`---\nname: my-skill\ndescription: ok\ncompatibility: "${"x".repeat(501)}"\n---\n`,
			"utf-8",
		);

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(getCodes(result)).toContain(ValidationErrorCode.COMPATIBILITY_TOO_LONG);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("metadata must be a dictionary", () => {
		const { rootDir, skillDir } = makeValidSkill();
		writeFileSync(
			join(skillDir, "SKILL.md"),
			"---\nname: my-skill\ndescription: ok\nmetadata: not-a-dict\n---\n",
			"utf-8",
		);

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(getCodes(result)).toContain(ValidationErrorCode.FRONTMATTER_PARSE_ERROR);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("malformed yaml is parse error", () => {
		const { rootDir, skillDir } = makeValidSkill();
		writeFileSync(join(skillDir, "SKILL.md"), "---\n: :\n  - {\n---\n", "utf-8");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(getCodes(result)).toContain(ValidationErrorCode.FRONTMATTER_PARSE_ERROR);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});
});

describe("SkillValidator integration", () => {
	test("multiple errors are accumulated", () => {
		const rootDir = createTempDir("validator-multi-errors");
		const skillDir = join(rootDir, "my-skill");
		mkdirSync(skillDir, { recursive: true });
		writeFileSync(join(skillDir, ".hidden"), "x", "utf-8");
		writeFileSync(join(skillDir, "bad.exe"), "x", "utf-8");

		try {
			const result = new SkillValidator().validate(skillDir);
			expect(result.isValid).toBe(false);
			expect(result.errors.length).toBeGreaterThanOrEqual(3);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("toDict serialization for valid result", () => {
		const { rootDir, skillDir } = makeValidSkill();
		try {
			const result = new SkillValidator().validate(skillDir);
			const data = result.toDict() as { is_valid: boolean; errors: unknown[]; skill_directory: string };
			expect(data.is_valid).toBe(true);
			expect(data.errors).toEqual([]);
			expect(typeof data.skill_directory).toBe("string");
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("toDict includes errors for invalid result", () => {
		const rootDir = createTempDir("validator-todict-invalid");
		const skillDir = join(rootDir, "my-skill");
		mkdirSync(skillDir, { recursive: true });

		try {
			const result = new SkillValidator().validate(skillDir);
			const data = result.toDict() as { is_valid: boolean; errors: Array<Record<string, unknown>> };
			expect(data.is_valid).toBe(false);
			expect(data.errors.length).toBeGreaterThan(0);
			expect(data.errors[0]).toHaveProperty("code");
			expect(data.errors[0]).toHaveProperty("message");
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("validateSkill convenience function", () => {
		const { rootDir, skillDir } = makeValidSkill();
		try {
			const result = validateSkill(skillDir);
			expect(result.isValid).toBe(true);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("validateSkillOrRaise returns result for valid input", () => {
		const { rootDir, skillDir } = makeValidSkill();
		try {
			const result = validateSkillOrRaise(skillDir);
			expect(result.isValid).toBe(true);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});

	test("validateSkillOrRaise throws for invalid input", () => {
		const rootDir = createTempDir("validator-raise-invalid");
		const skillDir = join(rootDir, "my-skill");
		mkdirSync(skillDir, { recursive: true });

		try {
			expect(() => validateSkillOrRaise(skillDir)).toThrow(SkillValidationError);
			expect(() => validateSkillOrRaise(skillDir)).toThrow(/validation failed/i);
		} finally {
			rmSync(rootDir, { recursive: true, force: true });
		}
	});
});
