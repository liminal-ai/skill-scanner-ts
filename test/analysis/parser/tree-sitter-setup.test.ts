import { existsSync } from "node:fs";

import { describe, expect, test } from "vitest";

import { TreeSitterSetup } from "../../../src/analysis/parser/tree-sitter-setup.js";

describe("TreeSitterSetup", () => {
	test("returns a singleton instance", () => {
		const first = TreeSitterSetup.getInstance();
		const second = TreeSitterSetup.getInstance();
		expect(first).toBe(second);
	});

	test("resolves python and bash wasm paths", () => {
		const setup = TreeSitterSetup.getInstance();
		const pythonWasm = setup.getWasmPath("python");
		const bashWasm = setup.getWasmPath("bash");

		expect(pythonWasm).toContain("node_modules/tree-sitter-python/tree-sitter-python.wasm");
		expect(bashWasm).toContain("node_modules/tree-sitter-bash/tree-sitter-bash.wasm");
		expect(existsSync(pythonWasm)).toBe(true);
		expect(existsSync(bashWasm)).toBe(true);
	});

	test("initializes tree-sitter runtime idempotently", async () => {
		const setup = TreeSitterSetup.getInstance();

		await expect(setup.initialize()).resolves.toBeUndefined();
		await expect(setup.initialize()).resolves.toBeUndefined();
	});

	test("loads and caches language instances", async () => {
		const setup = TreeSitterSetup.getInstance();
		await setup.initialize();

		const firstLanguage = await setup.loadLanguage("python");
		const secondLanguage = await setup.loadLanguage("python");

		expect(firstLanguage).toBeDefined();
		expect(secondLanguage).toBe(firstLanguage);
	});

	test("creates parser sessions with disposable resources", async () => {
		const setup = TreeSitterSetup.getInstance();
		await setup.initialize();

		const session = await setup.createParser("python");
		expect(session.language).toBeDefined();
		expect(session.parser).toBeDefined();
		expect(() => session.dispose()).not.toThrow();
	});
});
