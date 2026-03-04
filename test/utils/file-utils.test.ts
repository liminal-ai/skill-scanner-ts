import { describe, expect, test } from "vitest";

import { getFileType } from "../../src/utils/file-utils.js";

describe("getFileType", () => {
	test("detects javascript, typescript, and python extensions", () => {
		expect(getFileType("app.js")).toBe("javascript");
		expect(getFileType("App.TS")).toBe("typescript");
		expect(getFileType("scripts/main.py")).toBe("python");
	});

	test("detects markdown extensions", () => {
		expect(getFileType("README.md")).toBe("markdown");
		expect(getFileType("guide.markdown")).toBe("markdown");
	});

	test("returns other for unknown extension", () => {
		expect(getFileType("data.xyz")).toBe("other");
	});
});
