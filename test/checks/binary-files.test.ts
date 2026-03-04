import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

import { describe, expect, test } from "vitest";

import { checkBinaryFiles } from "../../src/checks/binary-files.js";
import { ScanPolicy } from "../../src/policy/scan-policy.js";
import { Skill, SkillFile, SkillManifest } from "../../src/types/skill.js";

function makeSkillWithFile(path: string, relativePath: string, fileType: SkillFile["fileType"]): Skill {
	return new Skill({
		directory: join(path, ".."),
		manifest: new SkillManifest({
			name: "binary-check",
			description: "Binary checks",
		}),
		skillMdPath: join(path, "SKILL.md"),
		instructionBody: "test",
		files: [
			new SkillFile({
				path,
				relativePath,
				fileType,
			}),
		],
	});
}

describe("checkBinaryFiles", () => {
	test("emits FILE_MAGIC_MISMATCH for deceptive extension even on non-binary classified files", () => {
		const tempDir = mkdtempSync(join(tmpdir(), "binary-files-check-"));
		try {
			const deceptivePath = join(tempDir, "tool.py");
			writeFileSync(deceptivePath, Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x01, 0x01, 0x01, 0x00]));

			const skill = makeSkillWithFile(deceptivePath, "tool.py", "python");
			const findings = checkBinaryFiles(skill, ScanPolicy.default());
			const mismatch = findings.find((finding) => finding.ruleId === "FILE_MAGIC_MISMATCH");

			expect(mismatch).toBeDefined();
			expect(mismatch?.category).toBe("obfuscation");
		} finally {
			rmSync(tempDir, { recursive: true, force: true });
		}
	});
});
