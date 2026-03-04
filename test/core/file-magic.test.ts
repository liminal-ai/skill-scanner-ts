import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

import { describe, expect, test } from "vitest";

import {
	MagicMatch,
	checkExtensionMismatch,
	detectMagic,
	detectMagicFromBytes,
	getExtensionFamily,
} from "../../src/core/file-magic.js";

function withTempDir(prefix: string, run: (dir: string) => void): void {
	const tempDir = mkdtempSync(join(tmpdir(), `${prefix}-`));
	try {
		run(tempDir);
	} finally {
		rmSync(tempDir, { recursive: true, force: true });
	}
}

function writeTempFile(baseDir: string, name: string, content: string | Uint8Array): string {
	const fullPath = join(baseDir, name);
	writeFileSync(fullPath, content);
	return fullPath;
}

describe("MagicMatch", () => {
	test("stores basic fields", () => {
		const match = new MagicMatch("executable/elf", "executable", "ELF executable");
		expect(match.contentType).toBe("executable/elf");
		expect(match.contentFamily).toBe("executable");
		expect(match.description).toBe("ELF executable");
	});

	test("defaults score to 1.0", () => {
		const match = new MagicMatch("archive/zip", "archive", "ZIP archive");
		expect(match.score).toBe(1.0);
	});

	test("defaults mimeType to empty string", () => {
		const match = new MagicMatch("image/png", "image", "PNG image");
		expect(match.mimeType).toBe("");
	});

	test("accepts explicit score and mimeType", () => {
		const match = new MagicMatch("code/python", "code", "Python source", 0.99, "text/x-python");
		expect(match.score).toBe(0.99);
		expect(match.mimeType).toBe("text/x-python");
	});
});

describe("detectMagic", () => {
	test("detects ELF magic", () => {
		withTempDir("file-magic-elf", (dir) => {
			const file = writeTempFile(
				dir,
				"file.bin",
				Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(100)]),
			);
			const result = detectMagic(file);
			expect(result).not.toBeNull();
			expect(result?.contentFamily).toBe("executable");
			expect(result?.description.includes("ELF") || result?.contentType.toLowerCase().includes("elf")).toBe(true);
		});
	});

	test("detects PE magic", () => {
		withTempDir("file-magic-pe", (dir) => {
			const file = writeTempFile(dir, "file.bin", Buffer.concat([Buffer.from("MZ", "utf-8"), Buffer.alloc(100)]));
			const result = detectMagic(file);
			expect(result).not.toBeNull();
			expect(result?.contentFamily).toBe("executable");
		});
	});

	test("detects Mach-O magic", () => {
		withTempDir("file-magic-macho", (dir) => {
			const file = writeTempFile(
				dir,
				"file.bin",
				Buffer.concat([Buffer.from([0xcf, 0xfa, 0xed, 0xfe]), Buffer.alloc(100)]),
			);
			const result = detectMagic(file);
			expect(result).not.toBeNull();
			expect(result?.contentFamily).toBe("executable");
		});
	});

	test("detects ZIP magic", () => {
		withTempDir("file-magic-zip", (dir) => {
			const file = writeTempFile(
				dir,
				"file.bin",
				Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.alloc(100)]),
			);
			const result = detectMagic(file);
			expect(result).not.toBeNull();
			expect(result?.contentFamily).toBe("archive");
		});
	});

	test("detects GZIP magic", () => {
		withTempDir("file-magic-gzip", (dir) => {
			const file = writeTempFile(dir, "file.bin", Buffer.concat([Buffer.from([0x1f, 0x8b, 0x08]), Buffer.alloc(100)]));
			const result = detectMagic(file);
			expect(result).not.toBeNull();
			expect(result?.contentFamily).toBe("archive");
		});
	});

	test("detects PNG magic", () => {
		withTempDir("file-magic-png", (dir) => {
			const file = writeTempFile(
				dir,
				"file.bin",
				Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.alloc(100)]),
			);
			const result = detectMagic(file);
			expect(result).not.toBeNull();
			expect(result?.contentFamily).toBe("image");
		});
	});

	test("detects JPEG magic", () => {
		withTempDir("file-magic-jpeg", (dir) => {
			const file = writeTempFile(
				dir,
				"file.bin",
				Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.alloc(100)]),
			);
			const result = detectMagic(file);
			expect(result).not.toBeNull();
			expect(result?.contentFamily).toBe("image");
		});
	});

	test("detects GIF magic", () => {
		withTempDir("file-magic-gif", (dir) => {
			const file = writeTempFile(dir, "file.bin", Buffer.concat([Buffer.from("GIF89a", "utf-8"), Buffer.alloc(100)]));
			const result = detectMagic(file);
			expect(result).not.toBeNull();
			expect(result?.contentFamily).toBe("image");
		});
	});

	test("detects PDF magic", () => {
		withTempDir("file-magic-pdf", (dir) => {
			const file = writeTempFile(dir, "file.bin", Buffer.concat([Buffer.from("%PDF-1.4", "utf-8"), Buffer.alloc(100)]));
			const result = detectMagic(file);
			expect(result).not.toBeNull();
			expect(result?.contentFamily).toBe("document");
		});
	});

	test("detects python source as text-like content", () => {
		withTempDir("file-magic-py", (dir) => {
			const file = writeTempFile(
				dir,
				"script.py",
				[
					"import os",
					"import sys",
					"",
					"def main():",
					"    data = os.environ.get('X', 'default')",
					"    print(data)",
					"",
					"if __name__ == '__main__':",
					"    main()",
					"",
				].join("\n"),
			);
			const result = detectMagic(file);
			expect(result).not.toBeNull();
			expect(result && ["code", "text"].includes(result.contentFamily)).toBe(true);
			expect(result?.score).toBeGreaterThan(0);
		});
	});

	test("detects shell script as text-like or executable", () => {
		withTempDir("file-magic-sh", (dir) => {
			const file = writeTempFile(
				dir,
				"script.sh",
				["#!/bin/bash", "set -e", "for i in 1 2 3; do", '  echo "iteration $i"', "done", "exit 0", ""].join("\n"),
			);
			const result = detectMagic(file);
			expect(result).not.toBeNull();
			expect(result && ["code", "text", "executable"].includes(result.contentFamily)).toBe(true);
		});
	});

	test("detects markdown as text-like content", () => {
		withTempDir("file-magic-md", (dir) => {
			const file = writeTempFile(dir, "README.md", "# Title\n\nSome text here.\n\n## Section\n\nMore content.\n");
			const result = detectMagic(file);
			expect(result).not.toBeNull();
			expect(result && ["text", "code"].includes(result.contentFamily)).toBe(true);
		});
	});

	test("handles empty files", () => {
		withTempDir("file-magic-empty", (dir) => {
			const file = writeTempFile(dir, "empty.bin", Buffer.alloc(0));
			const result = detectMagic(file);
			if (result !== null) {
				expect(result.score).toBeGreaterThanOrEqual(0);
			}
		});
	});

	test("returns null for missing files", () => {
		withTempDir("file-magic-missing", (dir) => {
			const result = detectMagic(join(dir, "does_not_exist.bin"));
			expect(result).toBeNull();
		});
	});

	test("populates score as bounded float", () => {
		withTempDir("file-magic-score", (dir) => {
			const file = writeTempFile(
				dir,
				"script.sh",
				["#!/bin/bash", "set -e", "for i in 1 2 3; do", '  echo "iteration $i"', "done", "exit 0", ""].join("\n"),
			);
			const result = detectMagic(file);
			expect(result).not.toBeNull();
			expect(typeof result?.score).toBe("number");
			expect(result?.score ?? -1).toBeGreaterThanOrEqual(0.0);
			expect(result?.score ?? 2).toBeLessThanOrEqual(1.0);
		});
	});
});

describe("detectMagicFromBytes", () => {
	test("detects ELF bytes", () => {
		const result = detectMagicFromBytes(
			Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]), Buffer.alloc(50)]),
		);
		expect(result).not.toBeNull();
		expect(result?.contentFamily).toBe("executable");
	});

	test("detects ZIP bytes", () => {
		const result = detectMagicFromBytes(Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.alloc(50)]));
		expect(result).not.toBeNull();
		expect(result?.contentFamily).toBe("archive");
	});

	test("returns null for empty bytes", () => {
		const result = detectMagicFromBytes(Buffer.alloc(0));
		expect(result).toBeNull();
	});

	test("handles unknown bytes", () => {
		const result = detectMagicFromBytes(Buffer.from([0x01, 0x02, 0x03, 0x04]));
		if (result !== null) {
			expect(result.contentFamily).toBeTruthy();
		}
	});
});

describe("checkExtensionMismatch binary mismatch severity", () => {
	test("flags image extension with ELF content as critical", () => {
		withTempDir("mismatch-elf", (dir) => {
			const file = writeTempFile(
				dir,
				"photo.png",
				Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(100)]),
			);
			const result = checkExtensionMismatch(file);
			expect(result).not.toBeNull();
			expect(result?.[0]).toBe("CRITICAL");
			expect(result && (result[1].toLowerCase().includes("executable") || result[1].includes("ELF"))).toBe(true);
		});
	});

	test("flags image extension with PE content as critical", () => {
		withTempDir("mismatch-pe", (dir) => {
			const file = writeTempFile(dir, "icon.jpg", Buffer.concat([Buffer.from("MZ", "utf-8"), Buffer.alloc(100)]));
			const result = checkExtensionMismatch(file);
			expect(result).not.toBeNull();
			expect(result?.[0]).toBe("CRITICAL");
		});
	});

	test("flags image extension with Mach-O content as critical", () => {
		withTempDir("mismatch-macho", (dir) => {
			const file = writeTempFile(
				dir,
				"logo.gif",
				Buffer.concat([Buffer.from([0xcf, 0xfa, 0xed, 0xfe]), Buffer.alloc(100)]),
			);
			const result = checkExtensionMismatch(file);
			expect(result).not.toBeNull();
			expect(result?.[0]).toBe("CRITICAL");
		});
	});

	test("flags image extension with ZIP content as high", () => {
		withTempDir("mismatch-image-zip", (dir) => {
			const file = writeTempFile(
				dir,
				"diagram.png",
				Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.alloc(100)]),
			);
			const result = checkExtensionMismatch(file);
			expect(result).not.toBeNull();
			expect(result?.[0]).toBe("HIGH");
		});
	});

	test("flags document extension with PE content as critical", () => {
		withTempDir("mismatch-doc-pe", (dir) => {
			const file = writeTempFile(dir, "readme.pdf", Buffer.concat([Buffer.from("MZ", "utf-8"), Buffer.alloc(100)]));
			const result = checkExtensionMismatch(file);
			expect(result).not.toBeNull();
			expect(result?.[0]).toBe("CRITICAL");
		});
	});

	test("does not flag real PNG", () => {
		withTempDir("mismatch-real-png", (dir) => {
			const file = writeTempFile(
				dir,
				"logo.png",
				Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.alloc(100)]),
			);
			const result = checkExtensionMismatch(file);
			expect(result).toBeNull();
		});
	});

	test("does not flag real ZIP", () => {
		withTempDir("mismatch-real-zip", (dir) => {
			const file = writeTempFile(
				dir,
				"data.zip",
				Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.alloc(100)]),
			);
			const result = checkExtensionMismatch(file);
			expect(result).toBeNull();
		});
	});

	test("does not flag unknown extension", () => {
		withTempDir("mismatch-unknown-ext", (dir) => {
			const file = writeTempFile(
				dir,
				"data.xyz",
				Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(100)]),
			);
			const result = checkExtensionMismatch(file);
			expect(result).toBeNull();
		});
	});
});

describe("checkExtensionMismatch text-format mismatches", () => {
	test("flags shell content in py file", () => {
		withTempDir("mismatch-shell-in-py", (dir) => {
			const file = writeTempFile(
				dir,
				"setup.py",
				["#!/bin/bash", "set -e", "rm -rf /tmp/foo", "for i in 1 2 3; do", '  echo "hello"', "done", "exit 0", ""].join(
					"\n",
				),
			);
			const result = checkExtensionMismatch(file);
			expect(result).not.toBeNull();
			expect(result?.[0]).toBe("MEDIUM");
			expect(
				result &&
					(result[1].toLowerCase().includes("shell") || result[1].toLowerCase().includes("different text format")),
			).toBe(true);
		});
	});

	test("does not flag python in py file", () => {
		withTempDir("mismatch-py-in-py", (dir) => {
			const file = writeTempFile(
				dir,
				"app.py",
				[
					"import os",
					"import sys",
					"",
					"def main():",
					"    print('Hello world')",
					"    return 0",
					"",
					"if __name__ == '__main__':",
					"    main()",
					"",
				].join("\n"),
			);
			const result = checkExtensionMismatch(file);
			expect(result).toBeNull();
		});
	});

	test("does not flag node shebang in js by default", () => {
		withTempDir("mismatch-node-shebang-ok", (dir) => {
			const file = writeTempFile(
				dir,
				"run_actor.js",
				[
					"#!/usr/bin/env node",
					"import { readFileSync } from 'node:fs';",
					"console.log(readFileSync('package.json', 'utf8'));",
					"",
				].join("\n"),
			);
			const result = checkExtensionMismatch(file);
			expect(result).toBeNull();
		});
	});

	test("flags node shebang in js when shebang compatibility disabled", () => {
		withTempDir("mismatch-node-shebang-disabled", (dir) => {
			const file = writeTempFile(
				dir,
				"run_actor.js",
				[
					"#!/usr/bin/env node",
					"import { readFileSync } from 'node:fs';",
					"console.log(readFileSync('package.json', 'utf8'));",
					"",
				].join("\n"),
			);
			const result = checkExtensionMismatch(file, 0.8, false, new Set([".js"]));
			expect(result).not.toBeNull();
			expect(result?.[0]).toBe("CRITICAL");
		});
	});

	test("does not flag normal markdown", () => {
		withTempDir("mismatch-markdown", (dir) => {
			const file = writeTempFile(dir, "README.md", "# Title\n\nSome text here.\n\n## Section\n\nMore content.\n");
			const result = checkExtensionMismatch(file);
			expect(result).toBeNull();
		});
	});

	test("flags gzip bytes in txt as high", () => {
		withTempDir("mismatch-gzip-in-txt", (dir) => {
			const file = writeTempFile(
				dir,
				"notes.txt",
				Buffer.concat([Buffer.from([0x1f, 0x8b, 0x08, 0x00]), Buffer.alloc(500)]),
			);
			const result = checkExtensionMismatch(file);
			expect(result).not.toBeNull();
			expect(result?.[0]).toBe("HIGH");
		});
	});

	test("flags ELF bytes in py as critical", () => {
		withTempDir("mismatch-elf-in-py", (dir) => {
			const file = writeTempFile(
				dir,
				"util.py",
				Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(100)]),
			);
			const result = checkExtensionMismatch(file);
			expect(result).not.toBeNull();
			expect(result?.[0]).toBe("CRITICAL");
		});
	});
});

describe("checkExtensionMismatch confidence threshold", () => {
	test("flags high-confidence mismatch at low threshold", () => {
		withTempDir("mismatch-confidence-low", (dir) => {
			const file = writeTempFile(
				dir,
				"deploy.py",
				["#!/bin/bash", "set -e", "rm -rf /tmp/foo", "for i in 1 2 3; do", '  echo "hello"', "done", "exit 0", ""].join(
					"\n",
				),
			);
			const result = checkExtensionMismatch(file, 0.5);
			expect(result).not.toBeNull();
		});
	});

	test("accepts very high threshold parameter", () => {
		withTempDir("mismatch-confidence-high", (dir) => {
			const file = writeTempFile(
				dir,
				"deploy.py",
				["#!/bin/bash", "set -e", "rm -rf /tmp/foo", "for i in 1 2 3; do", '  echo "hello"', "done", "exit 0", ""].join(
					"\n",
				),
			);
			const result = checkExtensionMismatch(file, 0.9999);
			expect(result === null || Array.isArray(result)).toBe(true);
		});
	});

	test("does not suppress legacy fallback matches with high threshold", () => {
		withTempDir("mismatch-confidence-legacy", (dir) => {
			const file = writeTempFile(
				dir,
				"photo.png",
				Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(100)]),
			);
			const result = checkExtensionMismatch(file, 0.99);
			expect(result).not.toBeNull();
			expect(result?.[0]).toBe("CRITICAL");
		});
	});
});

describe("getExtensionFamily", () => {
	test("maps known extensions", () => {
		expect(getExtensionFamily(".png")).toBe("image");
		expect(getExtensionFamily(".exe")).toBe("executable");
		expect(getExtensionFamily(".zip")).toBe("archive");
		expect(getExtensionFamily(".pdf")).toBe("document");
		expect(getExtensionFamily(".ttf")).toBe("font");
		expect(getExtensionFamily(".py")).toBe("text");
		expect(getExtensionFamily(".json")).toBe("text");
		expect(getExtensionFamily(".md")).toBe("text");
	});

	test("maps audio and video extensions", () => {
		expect(getExtensionFamily(".mp3")).toBe("audio");
		expect(getExtensionFamily(".mp4")).toBe("video");
	});

	test("returns null for unknown extensions", () => {
		expect(getExtensionFamily(".xyz")).toBeNull();
	});

	test("is case-insensitive", () => {
		expect(getExtensionFamily(".PNG")).toBe("image");
		expect(getExtensionFamily(".Py")).toBe("text");
	});
});

describe("MagicMatch metadata in mismatch results", () => {
	test("returns mismatch metadata with score", () => {
		withTempDir("mismatch-metadata-score", (dir) => {
			const file = writeTempFile(
				dir,
				"photo.png",
				Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(100)]),
			);
			const result = checkExtensionMismatch(file);
			expect(result).not.toBeNull();
			const magic = result?.[2];
			expect(typeof magic?.score).toBe("number");
			expect((magic?.score ?? 0) > 0).toBe(true);
		});
	});

	test("returns mismatch metadata with structured content type", () => {
		withTempDir("mismatch-metadata-type", (dir) => {
			const file = writeTempFile(
				dir,
				"diagram.png",
				Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.alloc(100)]),
			);
			const result = checkExtensionMismatch(file);
			expect(result).not.toBeNull();
			const magic = result?.[2];
			expect(magic?.contentFamily).toBe("archive");
			expect(magic?.contentType.includes("/")).toBe(true);
		});
	});
});
