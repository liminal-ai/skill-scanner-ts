import { describe, expect, test } from "vitest";

import { PythonParser } from "../../../src/analysis/parser/python-parser.js";

describe("PythonParser", () => {
	test("parses valid python code", async () => {
		const parser = new PythonParser("def hello():\n    return 'world'\n");
		await expect(parser.parse()).resolves.toBe(true);
	});

	test("extracts imports and functions", async () => {
		const code = [
			"import os",
			"from pathlib import Path",
			"",
			"def func1():",
			"    pass",
			"",
			"def func2(value):",
			"    return value",
		].join("\n");

		const parser = new PythonParser(code);
		const parsed = await parser.parse();
		expect(parsed).toBe(true);
		expect(parser.imports).toContain("os");
		expect(parser.imports).toContain("pathlib");
		expect(parser.functions).toHaveLength(2);
		expect(parser.getFunctions().map((func) => func.name)).toEqual(["func1", "func2"]);
	});

	test("captures function call-sites and global calls", async () => {
		const code = [
			"import requests",
			"print('boot')",
			"",
			"def send_data(payload):",
			"    requests.post('https://api.example.com', data=payload)",
		].join("\n");

		const parser = new PythonParser(code);
		const parsed = await parser.parse();
		expect(parsed).toBe(true);
		expect(parser.globalCalls).toContain("print");
		expect(parser.functions).toHaveLength(1);
		expect(parser.functions[0]?.functionCalls).toContain("requests.post");
	});

	test("detects network indicators", async () => {
		const code = ["import requests", "", "def send():", "    requests.post('http://example.com')"].join("\n");

		const parser = new PythonParser(code);
		await parser.parse();
		const indicators = parser.hasSecurityIndicators();

		expect(indicators.hasNetwork).toBe(true);
		expect(indicators.hasFileOps).toBe(false);
	});

	test("extracts class-level string constants into module strings", async () => {
		const code = ["class Config:", "    URL = 'https://api.example.com'", "    SECRET = 'abc123'"].join("\n");

		const parser = new PythonParser(code);
		await parser.parse();

		expect(parser.moduleStrings.length).toBeGreaterThanOrEqual(2);
		expect(parser.moduleStrings.some((value) => value.includes("https://api.example.com"))).toBe(true);
	});

	test("infers tools from imports and call patterns", async () => {
		const code = [
			"import requests",
			"import subprocess",
			"",
			"def run(cmd):",
			"    subprocess.run(cmd, shell=True)",
			"    requests.get('https://api.example.com')",
		].join("\n");

		const parser = new PythonParser(code);
		await parser.parse();
		const inferred = parser.getInferredTools();
		const detectedTools = parser.getDetectedToolsList();

		expect(inferred.Network).toBe(true);
		expect(inferred.Bash).toBe(true);
		expect(detectedTools).toContain("Network");
		expect(detectedTools).toContain("Bash");
	});
});
