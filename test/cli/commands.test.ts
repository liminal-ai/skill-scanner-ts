import { join, resolve } from "node:path";

import { afterEach, describe, expect, test, vi } from "vitest";

import { mainCommand } from "../../src/commands/main-command.js";
import { scanAllCommand } from "../../src/commands/scan-all-command.js";
import { scanCommand } from "../../src/commands/scan-command.js";
import { validateCommand } from "../../src/commands/validate-command.js";

const EVALS_DIR = resolve(process.cwd(), "skill-scanner", "evals");
const TEST_SKILLS_DIR = join(EVALS_DIR, "test_skills");
const SAFE_SKILL = join(TEST_SKILLS_DIR, "safe", "simple-formatter");
const MALICIOUS_SKILL = join(TEST_SKILLS_DIR, "malicious", "exfiltrator");

const FIXTURE_SKILLS_DIR = resolve(process.cwd(), "test", "fixtures", "skills");
const VALID_SKILL = join(FIXTURE_SKILLS_DIR, "valid-skill");
const MALFORMED_SKILL = join(FIXTURE_SKILLS_DIR, "malformed-skill");

interface CommandRunResult {
	code: number;
	stdout: string;
	stderr: string;
}

async function runCommand(
	command: { run: (context: { args: Record<string, unknown> }) => Promise<void> },
	args: Record<string, unknown>,
): Promise<CommandRunResult> {
	const outLines: string[] = [];
	const errLines: string[] = [];
	let exitCode: number | null = null;

	const logSpy = vi.spyOn(console, "log").mockImplementation((...values: unknown[]) => {
		outLines.push(values.map((value) => String(value)).join(" "));
	});
	const errorSpy = vi.spyOn(console, "error").mockImplementation((...values: unknown[]) => {
		errLines.push(values.map((value) => String(value)).join(" "));
	});
	const exitSpy = vi.spyOn(process, "exit").mockImplementation(((code?: number) => {
		exitCode = code ?? 0;
		return undefined as never;
	}) as never);

	try {
		await command.run({ args });
	} finally {
		logSpy.mockRestore();
		errorSpy.mockRestore();
		exitSpy.mockRestore();
	}

	return {
		code: exitCode ?? 0,
		stdout: outLines.join("\n"),
		stderr: errLines.join("\n"),
	};
}

afterEach(() => {
	vi.restoreAllMocks();
	delete process.env.SKILL_SCANNER_POLICY;
	delete process.env.SKILL_SCANNER_FAIL_ON;
	delete process.env.SKILL_SCANNER_FORMAT;
	delete process.env.SKILL_SCANNER_VERBOSE;
	delete process.env.SKILL_SCANNER_USE_TRIGGER;
});

describe("scan command output formats", () => {
	test("outputs human-readable table by default", async () => {
		const result = await runCommand(scanCommand as never, { path: SAFE_SKILL });

		expect(result.code).toBe(0);
		expect(result.stdout).toContain("Agent Skill Security Scan");
		expect(() => JSON.parse(result.stdout)).toThrow();
	});

	test("outputs valid JSON with --json", async () => {
		const result = await runCommand(scanCommand as never, { path: SAFE_SKILL, json: true });

		expect(result.code).toBe(0);
		const payload = JSON.parse(result.stdout) as Record<string, unknown>;
		expect(payload.skill_name).toBe("simple-formatter");
		expect(payload).toHaveProperty("findings_count");
		expect(Array.isArray(payload.findings)).toBe(true);
	});

	test("when multiple format flags are set, json takes precedence", async () => {
		const result = await runCommand(scanCommand as never, {
			path: SAFE_SKILL,
			json: true,
			sarif: true,
			markdown: true,
		});

		expect(result.code).toBe(0);
		const payload = JSON.parse(result.stdout) as Record<string, unknown>;
		expect(payload.skill_name).toBe("simple-formatter");
		expect(payload).toHaveProperty("findings");
		expect(payload).not.toHaveProperty("runs");
	});

	test("outputs valid SARIF with --sarif", async () => {
		const result = await runCommand(scanCommand as never, { path: SAFE_SKILL, sarif: true });

		expect(result.code).toBe(0);
		const payload = JSON.parse(result.stdout) as Record<string, unknown>;
		expect(payload.version).toBe("2.1.0");
		expect(Array.isArray(payload.runs)).toBe(true);
	});

	test("outputs markdown with --markdown", async () => {
		const result = await runCommand(scanCommand as never, { path: SAFE_SKILL, markdown: true });

		expect(result.code).toBe(0);
		expect(result.stdout).toContain("# Agent Skill Security Scan Report");
	});

	test("supports --policy preset and --custom-rules together", async () => {
		const rulesDir = join(process.cwd(), "src", "data", "packs", "core", "yara");
		const result = await runCommand(scanCommand as never, {
			path: SAFE_SKILL,
			json: true,
			policy: "strict",
			"custom-rules": rulesDir,
		});

		expect(result.code).toBe(0);
		const payload = JSON.parse(result.stdout) as Record<string, unknown>;
		expect(payload.skill_name).toBe("simple-formatter");
	});
});

describe("scan command exit codes", () => {
	test("returns exit code 1 when findings meet fail-on threshold", async () => {
		const result = await runCommand(scanCommand as never, {
			path: MALICIOUS_SKILL,
			json: true,
			"fail-on": "high",
		});

		expect(result.code).toBe(1);
	});

	test("returns exit code 0 when no findings meet fail-on threshold", async () => {
		const result = await runCommand(scanCommand as never, {
			path: SAFE_SKILL,
			json: true,
			"fail-on": "critical",
		});

		expect(result.code).toBe(0);
	});

	test("returns exit code 2 for scan errors", async () => {
		const result = await runCommand(scanCommand as never, {
			path: "/definitely/does/not/exist",
			json: true,
		});

		expect(result.code).toBe(2);
		expect(result.stderr.toLowerCase()).toContain("error");
	});
});

describe("scan-all command", () => {
	test("outputs report JSON with summary", async () => {
		const result = await runCommand(scanAllCommand as never, {
			dir: join(TEST_SKILLS_DIR, "safe"),
			json: true,
		});

		expect(result.code).toBe(0);
		const payload = JSON.parse(result.stdout) as Record<string, unknown>;
		expect(payload).toHaveProperty("summary");
		expect(payload).toHaveProperty("results");
	});

	test("returns exit code 1 when any skill meets fail-on threshold", async () => {
		const result = await runCommand(scanAllCommand as never, {
			dir: TEST_SKILLS_DIR,
			recursive: true,
			json: true,
			"fail-on": "high",
		});

		expect(result.code).toBe(1);
	});
});

describe("validate command", () => {
	test("returns 0 and human output for valid skill", async () => {
		const result = await runCommand(validateCommand as never, {
			path: VALID_SKILL,
		});

		expect(result.code).toBe(0);
		expect(result.stdout.toLowerCase()).toContain("valid");
	});

	test("returns 1 and json output for invalid skill", async () => {
		const result = await runCommand(validateCommand as never, {
			path: MALFORMED_SKILL,
			json: true,
		});

		expect(result.code).toBe(1);
		const payload = JSON.parse(result.stdout) as Record<string, unknown>;
		expect(payload.is_valid).toBe(false);
		expect(Array.isArray(payload.errors)).toBe(true);
	});
});

describe("main command help/version/quickstart", () => {
	test("prints version and exits 0", async () => {
		const result = await runCommand(mainCommand as never, {
			version: true,
		});

		expect(result.code).toBe(0);
		expect(result.stdout).toContain("skill-scanner-ts v0.1.0");
	});

	test("prints quickstart under 1500 chars and exits 0", async () => {
		const result = await runCommand(mainCommand as never, {
			quickstart: true,
		});

		expect(result.code).toBe(0);
		expect(result.stdout.length).toBeLessThan(1500);
		expect(result.stdout.toLowerCase()).toContain("scan");
		expect(result.stdout.toLowerCase()).toContain("ci");
	});

	test("prints comprehensive help with env section", async () => {
		const result = await runCommand(mainCommand as never, {
			help: true,
		});

		expect(result.stdout).toContain("COMMANDS");
		expect(result.stdout).toContain("ENVIRONMENT");
		expect(result.stdout).toContain("EXAMPLES");
	});
});
