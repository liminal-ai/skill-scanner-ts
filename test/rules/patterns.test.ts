import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, test, vi } from "vitest";

import { RuleLoader, SecurityRule } from "../../src/rules/patterns.js";

function createTempDir(prefix: string): string {
	return mkdtempSync(join(tmpdir(), `${prefix}-`));
}

describe("SecurityRule", () => {
	test("matches all file types when no file_types are set", () => {
		const rule = new SecurityRule({
			id: "TEST_ALL_FILES",
			category: "obfuscation",
			severity: "LOW",
			patterns: ["eval\\("],
			description: "Detect eval",
		});

		expect(rule.matchesFileType("python")).toBe(true);
		expect(rule.matchesFileType("markdown")).toBe(true);
	});

	test("respects file_types filtering", () => {
		const rule = new SecurityRule({
			id: "TEST_SCRIPT_ONLY",
			category: "command_injection",
			severity: "HIGH",
			patterns: ["os\\.system"],
			fileTypes: ["python", "bash"],
			description: "Detect command execution",
		});

		expect(rule.matchesFileType("python")).toBe(true);
		expect(rule.matchesFileType("bash")).toBe(true);
		expect(rule.matchesFileType("markdown")).toBe(false);
	});

	test("scanContent finds line matches with location metadata", () => {
		const rule = new SecurityRule({
			id: "TEST_SCAN",
			category: "command_injection",
			severity: "HIGH",
			patterns: ["exec\\("],
			description: "Detect exec",
		});

		const matches = rule.scanContent("safe_line\nexec(user_input)\nother", "script.py");
		expect(matches).toHaveLength(1);
		expect(matches[0]).toEqual({
			lineNumber: 2,
			lineContent: "exec(user_input)",
			matchedPattern: "exec\\(",
			matchedText: "exec(",
			filePath: "script.py",
		});
	});

	test("scanContent applies exclude patterns", () => {
		const rule = new SecurityRule({
			id: "TEST_EXCLUDE",
			category: "hardcoded_secrets",
			severity: "MEDIUM",
			patterns: ['OPENAI_API_KEY\\s*=\\s*".*"'],
			excludePatterns: ['OPENAI_API_KEY\\s*=\\s*"your-api-key-here"'],
			description: "Detect real API keys",
		});

		const content = ['OPENAI_API_KEY = "your-api-key-here"', 'OPENAI_API_KEY = "sk-live-real-value"'].join("\n");
		const matches = rule.scanContent(content, "config.env");

		expect(matches).toHaveLength(1);
		expect(matches[0]?.lineNumber).toBe(2);
		expect(matches[0]?.matchedText).toContain("sk-live-real-value");
	});

	test("scanContent performs multiline pass for patterns containing newline", () => {
		const rule = new SecurityRule({
			id: "TEST_MULTILINE",
			category: "command_injection",
			severity: "HIGH",
			patterns: ["read_file\\([^)]*\\)\\n[^\\n]*upload"],
			description: "Detect read-and-upload sequence",
		});

		const content = "read_file('/tmp/secret')\nupload(secret)\n";
		const matches = rule.scanContent(content, "agent.py");

		expect(matches).toHaveLength(1);
		expect(matches[0]?.lineNumber).toBe(1);
		expect(matches[0]?.matchedPattern).toBe("read_file\\([^)]*\\)\\n[^\\n]*upload");
	});

	test("multiline pass skips single-line char-class patterns to avoid duplicates", () => {
		const rule = new SecurityRule({
			id: "TEST_NO_DUPLICATE",
			category: "obfuscation",
			severity: "LOW",
			patterns: ["base64\\.[^\\n]*decode"],
			description: "Detect base64 decode usage",
		});

		const matches = rule.scanContent("payload = base64.b64decode(data)", "script.py");
		expect(matches).toHaveLength(1);
	});

	test("invalid regex patterns are ignored without throwing", () => {
		const rule = new SecurityRule({
			id: "TEST_INVALID_REGEX",
			category: "obfuscation",
			severity: "LOW",
			patterns: ["[", "valid"],
			description: "Invalid regex should be skipped",
		});

		expect(rule.compiledPatterns).toHaveLength(1);
		expect(rule.scanContent("valid content", "doc.md")).toHaveLength(1);
	});
});

describe("RuleLoader", () => {
	test("loads rules from a single yaml file and supports lookups", () => {
		const tempDir = createTempDir("patterns-loader-file");
		const rulesPath = join(tempDir, "rules.yaml");
		writeFileSync(
			rulesPath,
			[
				"- id: FILE_RULE_1",
				"  category: obfuscation",
				"  severity: LOW",
				"  patterns:",
				"    - eval\\\\(",
				"  file_types:",
				"    - python",
				"  description: Rule one",
				"- id: FILE_RULE_2",
				"  category: command_injection",
				"  severity: HIGH",
				"  patterns:",
				"    - os\\\\.system",
				"  description: Rule two",
			].join("\n"),
			"utf-8",
		);

		try {
			const loader = new RuleLoader({ rulesFile: rulesPath });
			const rules = loader.loadRules();
			expect(rules).toHaveLength(2);
			expect(loader.getRule("FILE_RULE_1")?.id).toBe("FILE_RULE_1");
			expect(loader.getRule("MISSING_RULE")).toBeNull();
			expect(loader.getRulesForFileType("python").map((rule) => rule.id)).toContain("FILE_RULE_1");
			expect(loader.getRulesForCategory("obfuscation").map((rule) => rule.id)).toContain("FILE_RULE_1");
		} finally {
			rmSync(tempDir, { recursive: true, force: true });
		}
	});

	test("fails fast when a yaml file in a rules directory is malformed", () => {
		const tempDir = createTempDir("patterns-loader-dir");
		writeFileSync(
			join(tempDir, "good.yaml"),
			[
				"- id: DIR_RULE_1",
				"  category: obfuscation",
				"  severity: LOW",
				"  patterns:",
				"    - test_pattern",
				"  description: Good rule",
			].join("\n"),
			"utf-8",
		);
		writeFileSync(
			join(tempDir, "bad.yaml"),
			[
				"- id: BAD_RULE",
				"  category: obfuscation",
				"  severity: LOW",
				'  patterns: ["oops"',
				"  description: Broken rule",
			].join("\n"),
			"utf-8",
		);

		try {
			const loader = new RuleLoader({ rulesFile: tempDir });
			expect(() => loader.loadRules()).toThrow(/Failed to load rules from/);
		} finally {
			rmSync(tempDir, { recursive: true, force: true });
		}
	});

	test("skips rules with invalid severity or category and warns", () => {
		const tempDir = createTempDir("patterns-loader-invalid-fields");
		const rulesPath = join(tempDir, "rules.yaml");
		writeFileSync(
			rulesPath,
			[
				"- id: VALID_RULE",
				"  category: obfuscation",
				"  severity: LOW",
				"  patterns:",
				"    - eval\\\\(",
				"  description: Good rule",
				"- id: INVALID_SEVERITY_RULE",
				"  category: obfuscation",
				"  severity: NOT_A_SEVERITY",
				"  patterns:",
				"    - bad",
				"  description: Bad severity",
				"- id: INVALID_CATEGORY_RULE",
				"  category: not_a_category",
				"  severity: HIGH",
				"  patterns:",
				"    - bad",
				"  description: Bad category",
			].join("\n"),
			"utf-8",
		);

		const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});

		try {
			const loader = new RuleLoader({ rulesFile: rulesPath });
			const rules = loader.loadRules();

			expect(rules).toHaveLength(1);
			expect(rules[0]?.id).toBe("VALID_RULE");
			expect(loader.getRule("VALID_RULE")?.id).toBe("VALID_RULE");
			expect(loader.getRule("INVALID_SEVERITY_RULE")).toBeNull();
			expect(loader.getRule("INVALID_CATEGORY_RULE")).toBeNull();

			expect(warnSpy).toHaveBeenCalledTimes(2);
			const warningMessages = warnSpy.mock.calls.map((call) => call.map((part) => String(part)).join(" "));
			expect(warningMessages.some((message) => message.includes("INVALID_SEVERITY_RULE"))).toBe(true);
			expect(warningMessages.some((message) => message.includes("INVALID_CATEGORY_RULE"))).toBe(true);
		} finally {
			warnSpy.mockRestore();
			rmSync(tempDir, { recursive: true, force: true });
		}
	});
});
