import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { afterEach, describe, expect, test, vi } from "vitest";

import { scanCommand } from "../../src/commands/scan-command.js";

const EVALS_DIR = resolve(process.cwd(), "skill-scanner", "evals");
const TEST_SKILLS_DIR = join(EVALS_DIR, "test_skills");
const SAFE_SKILL = join(TEST_SKILLS_DIR, "safe", "simple-formatter");
const MALICIOUS_SKILL = join(TEST_SKILLS_DIR, "malicious", "exfiltrator");

interface CommandRunResult {
	code: number;
	stdout: string;
	stderr: string;
}

function createTempDir(prefix: string): string {
	return mkdtempSync(join(tmpdir(), `${prefix}-`));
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

async function runScan(args: Record<string, unknown>): Promise<CommandRunResult> {
	return runCommand(scanCommand as never, args);
}

afterEach(() => {
	vi.restoreAllMocks();
	delete process.env.SKILL_SCANNER_POLICY;
	delete process.env.SKILL_SCANNER_POLICY_FILE;
	delete process.env.SKILL_SCANNER_FORMAT;
});

describe("cli e2e policy behavior", () => {
	test.each([
		"strict",
		"balanced",
		"permissive",
	] as const)("policy preset %s produces valid JSON output", async (preset) => {
		const result = await runScan({ path: SAFE_SKILL, json: true, policy: preset });

		expect(result.code).toBe(0);
		const payload = JSON.parse(result.stdout) as Record<string, unknown>;
		expect(payload).toHaveProperty("skill_name");
		expect(payload).toHaveProperty("findings");
	});

	test("strict has at least as many findings as permissive on malicious fixture", async () => {
		const strictResult = await runScan({ path: MALICIOUS_SKILL, json: true, policy: "strict" });
		const permissiveResult = await runScan({ path: MALICIOUS_SKILL, json: true, policy: "permissive" });

		expect(strictResult.code).toBe(0);
		expect(permissiveResult.code).toBe(0);
		const strictPayload = JSON.parse(strictResult.stdout) as { findings: unknown[] };
		const permissivePayload = JSON.parse(permissiveResult.stdout) as { findings: unknown[] };
		expect(strictPayload.findings.length).toBeGreaterThanOrEqual(permissivePayload.findings.length);
	});

	test("policy file disabled_rules removes a firing rule", { timeout: 15000 }, async () => {
		const baselineResult = await runScan({ path: MALICIOUS_SKILL, json: true });
		expect(baselineResult.code).toBe(0);
		const baselinePayload = JSON.parse(baselineResult.stdout) as {
			findings: Array<{ rule_id: string }>;
		};
		expect(baselinePayload.findings.length).toBeGreaterThan(0);

		const ruleToDisable = baselinePayload.findings[0]?.rule_id;
		expect(ruleToDisable).toBeDefined();

		const tempDir = createTempDir("cli-policy-disable");
		const policyPath = join(tempDir, "custom-policy.yaml");
		writeFileSync(
			policyPath,
			["policy_name: test-custom", 'policy_version: "1.0"', "disabled_rules:", `  - ${ruleToDisable}`].join("\n"),
			"utf-8",
		);

		try {
			const customResult = await runScan({
				path: MALICIOUS_SKILL,
				json: true,
				"policy-file": policyPath,
			});
			expect(customResult.code).toBe(0);
			const customPayload = JSON.parse(customResult.stdout) as {
				findings: Array<{ rule_id: string }>;
			};
			const ruleIds = new Set(customPayload.findings.map((finding) => finding.rule_id));
			expect(ruleIds.has(ruleToDisable as string)).toBe(false);
		} finally {
			rmSync(tempDir, { recursive: true, force: true });
		}
	});

	test("policy file severity_overrides updates finding severity", { timeout: 15000 }, async () => {
		const baselineResult = await runScan({ path: MALICIOUS_SKILL, json: true });
		expect(baselineResult.code).toBe(0);
		const baselinePayload = JSON.parse(baselineResult.stdout) as {
			findings: Array<{ rule_id: string; severity: string }>;
		};
		expect(baselinePayload.findings.length).toBeGreaterThan(0);

		const targetFinding = baselinePayload.findings[0];
		expect(targetFinding).toBeDefined();
		const newSeverity = targetFinding?.severity === "INFO" ? "LOW" : "INFO";

		const tempDir = createTempDir("cli-policy-severity-override");
		const policyPath = join(tempDir, "override-policy.yaml");
		writeFileSync(
			policyPath,
			[
				"policy_name: test-override",
				'policy_version: "1.0"',
				"severity_overrides:",
				`  - rule_id: ${targetFinding?.rule_id}`,
				`    severity: ${newSeverity}`,
				"    reason: testing",
			].join("\n"),
			"utf-8",
		);

		try {
			const customResult = await runScan({
				path: MALICIOUS_SKILL,
				json: true,
				"policy-file": policyPath,
			});
			expect(customResult.code).toBe(0);
			const customPayload = JSON.parse(customResult.stdout) as {
				findings: Array<{ rule_id: string; severity: string }>;
			};
			const matched = customPayload.findings.filter((finding) => finding.rule_id === targetFinding?.rule_id);
			expect(matched.length).toBeGreaterThan(0);
			expect(matched.every((finding) => finding.severity === newSeverity)).toBe(true);
		} finally {
			rmSync(tempDir, { recursive: true, force: true });
		}
	});

	test("invalid policy file path fails with scan error exit code", async () => {
		const result = await runScan({
			path: SAFE_SKILL,
			json: true,
			"policy-file": "/tmp/no-such-policy.yaml",
		});

		expect(result.code).toBe(2);
		expect(result.stderr.toLowerCase()).toContain("error");
	});
});
