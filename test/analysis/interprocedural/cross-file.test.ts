import { describe, expect, test } from "vitest";

import { SkillScriptContext } from "../../../src/analysis/context-extractor.js";
import { CrossFileAnalyzer } from "../../../src/analysis/interprocedural/cross-file.js";

interface ContextFlags {
	hasNetwork?: boolean;
	hasCredentialAccess?: boolean;
	hasEnvVarAccess?: boolean;
	allFunctionCalls?: string[];
}

function createContext(filePath: string, flags: ContextFlags): SkillScriptContext {
	return new SkillScriptContext({
		filePath,
		functions: [],
		imports: [],
		hasNetwork: flags.hasNetwork ?? false,
		hasCredentialAccess: flags.hasCredentialAccess ?? false,
		hasEnvVarAccess: flags.hasEnvVarAccess ?? false,
		allFunctionCalls: flags.allFunctionCalls ?? [],
	});
}

describe("CrossFileAnalyzer", () => {
	test("detects multi-stage exfiltration correlations across files", () => {
		const analyzer = new CrossFileAnalyzer();
		analyzer.addFileContext(
			"collector.py",
			createContext("collector.py", {
				hasEnvVarAccess: true,
			}),
		);
		analyzer.addFileContext(
			"encoder.py",
			createContext("encoder.py", {
				allFunctionCalls: ["base64.b64encode"],
			}),
		);
		analyzer.addFileContext(
			"sender.py",
			createContext("sender.py", {
				hasNetwork: true,
			}),
		);

		const correlations = analyzer.analyzeCorrelations();
		expect(correlations.some((correlation) => correlation.threatType === "exfiltration_chain")).toBe(true);
		expect(correlations.some((correlation) => correlation.threatType === "env_var_exfiltration")).toBe(true);
		expect(analyzer.getCriticalCorrelations().every((correlation) => correlation.severity === "CRITICAL")).toBe(true);
	});

	test("detects credential/network separation evasion pattern", () => {
		const analyzer = new CrossFileAnalyzer();
		analyzer.addFileContext(
			"creds.py",
			createContext("creds.py", {
				hasCredentialAccess: true,
			}),
		);
		analyzer.addFileContext(
			"transport.py",
			createContext("transport.py", {
				hasNetwork: true,
			}),
		);

		const correlations = analyzer.analyzeCorrelations();
		const separated = correlations.find((correlation) => correlation.threatType === "credential_network_separation");
		expect(separated).toBeDefined();
		expect(separated?.severity).toBe("HIGH");
		expect(separated?.filesInvolved).toContain("creds.py");
		expect(separated?.filesInvolved).toContain("transport.py");
	});
});
