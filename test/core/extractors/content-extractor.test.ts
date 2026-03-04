import { mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { tmpdir } from "node:os";

import { describe, expect, test } from "vitest";

import { ContentExtractor, ExtractionLimits } from "../../../src/core/extractors/content-extractor.js";
import { SkillFile, type SkillFileType } from "../../../src/types/skill.js";
import { buildTarArchive, buildTarGzArchive, buildZipArchive } from "../../helpers/archive-builders.js";

function withTempDir(prefix: string, run: (dir: string) => void): void {
	const tempDir = mkdtempSync(join(tmpdir(), `${prefix}-`));
	try {
		run(tempDir);
	} finally {
		rmSync(tempDir, { recursive: true, force: true });
	}
}

function writeArchive(baseDir: string, fileName: string, bytes: Uint8Array): string {
	const fullPath = join(baseDir, fileName);
	writeFileSync(fullPath, bytes);
	return fullPath;
}

function makeSkillFile(path: string, relativePath: string, fileType: SkillFileType = "binary"): SkillFile {
	return new SkillFile({
		path,
		relativePath,
		fileType,
		sizeBytes: bytesLength(path),
	});
}

function bytesLength(path: string): number {
	try {
		return statSync(path).size;
	} catch {
		return 0;
	}
}

function compressTar(bytes: Buffer, command: "bzip2" | "xz"): Buffer {
	const compressed = spawnSync(command, ["-zc"], { encoding: "buffer", input: bytes, maxBuffer: 32 * 1024 * 1024 });
	if (compressed.error !== undefined || compressed.status !== 0 || !Buffer.isBuffer(compressed.stdout)) {
		throw new Error(`Failed to create ${command} archive fixture`);
	}
	return compressed.stdout;
}

describe("ContentExtractor ZIP extraction", () => {
	test("extracts a simple ZIP with text files", () => {
		withTempDir("extractor-zip-simple", (dir) => {
			const zipPath = writeArchive(
				dir,
				"test.zip",
				buildZipArchive([
					{ name: "hello.py", data: "print('hello')" },
					{ name: "README.md", data: "# Test" },
				]),
			);

			const extractor = new ContentExtractor();
			const result = extractor.extractSkillArchives([makeSkillFile(zipPath, "test.zip")]);

			expect(result.totalExtractedCount).toBe(2);
			const relPaths = result.extractedFiles.map((file) => file.relativePath);
			expect(relPaths.some((path) => path.includes("hello.py"))).toBe(true);
			expect(relPaths.some((path) => path.includes("README.md"))).toBe(true);
			extractor.cleanup();
		});
	});

	test("produces path traversal finding for ZIP entry with ../", () => {
		withTempDir("extractor-zip-traversal", (dir) => {
			const zipPath = writeArchive(
				dir,
				"evil.zip",
				buildZipArchive([{ name: "../../etc/passwd", data: "root:x:0:0:" }]),
			);

			const extractor = new ContentExtractor();
			const result = extractor.extractSkillArchives([makeSkillFile(zipPath, "evil.zip")]);

			const traversalFindings = result.findings.filter((finding) => finding.ruleId === "ARCHIVE_PATH_TRAVERSAL");
			expect(traversalFindings.length).toBeGreaterThanOrEqual(1);
			expect(traversalFindings[0]?.severity).toBe("CRITICAL");
			extractor.cleanup();
		});
	});

	test("detects ZIP bombs by compression ratio", () => {
		withTempDir("extractor-zip-bomb", (dir) => {
			const zipPath = writeArchive(
				dir,
				"bomb.zip",
				buildZipArchive([{ name: "zeros.bin", data: Buffer.alloc(10 * 1024 * 1024, 0), compression: "deflate" }]),
			);

			const extractor = new ContentExtractor(new ExtractionLimits({ maxCompressionRatio: 10.0 }));
			const result = extractor.extractSkillArchives([makeSkillFile(zipPath, "bomb.zip")]);

			const bombFindings = result.findings.filter((finding) => finding.ruleId === "ARCHIVE_ZIP_BOMB");
			expect(bombFindings.length).toBeGreaterThanOrEqual(1);
			extractor.cleanup();
		});
	});

	test("stops extraction at max file count", () => {
		withTempDir("extractor-zip-count", (dir) => {
			const entries = Array.from({ length: 100 }, (_value, index) => ({
				name: `file_${index}.txt`,
				data: `content ${index}`,
			}));
			const zipPath = writeArchive(dir, "many.zip", buildZipArchive(entries));

			const extractor = new ContentExtractor(new ExtractionLimits({ maxFileCount: 5 }));
			const result = extractor.extractSkillArchives([makeSkillFile(zipPath, "many.zip")]);

			expect(result.totalExtractedCount).toBeLessThanOrEqual(5);
			extractor.cleanup();
		});
	});

	test("handles nested archives with depth limit", () => {
		withTempDir("extractor-zip-nested", (dir) => {
			const innerZip = buildZipArchive([{ name: "payload.py", data: "import os" }]);
			const outerZip = buildZipArchive([{ name: "inner.zip", data: innerZip }]);
			const outerPath = writeArchive(dir, "outer.zip", outerZip);

			const extractor = new ContentExtractor(new ExtractionLimits({ maxDepth: 1 }));
			const result = extractor.extractSkillArchives([makeSkillFile(outerPath, "outer.zip")]);

			expect(result.totalExtractedCount).toBeGreaterThanOrEqual(1);
			extractor.cleanup();
		});
	});
});

describe("ContentExtractor ZIP symlink rejection", () => {
	test("produces critical finding for ZIP symlink entries", () => {
		withTempDir("extractor-zip-symlink", (dir) => {
			const zipPath = writeArchive(
				dir,
				"symlink.zip",
				buildZipArchive([
					{ name: "legit.txt", data: "hello" },
					{ name: "evil_link", data: "/etc/passwd", externalAttributes: 0o120777 << 16 },
				]),
			);

			const extractor = new ContentExtractor();
			const result = extractor.extractSkillArchives([makeSkillFile(zipPath, "symlink.zip")]);

			const symlinkFindings = result.findings.filter((finding) => finding.ruleId === "ARCHIVE_SYMLINK");
			expect(symlinkFindings.length).toBeGreaterThanOrEqual(1);
			expect(symlinkFindings[0]?.severity).toBe("CRITICAL");
			expect(symlinkFindings[0]?.description.includes("evil_link")).toBe(true);
			expect(result.totalExtractedCount).toBe(0);
			extractor.cleanup();
		});
	});
});

describe("ContentExtractor TAR symlink rejection", () => {
	test("produces critical finding for TAR symlink entries", () => {
		withTempDir("extractor-tar-symlink", (dir) => {
			const tarPath = writeArchive(
				dir,
				"symlink.tar",
				buildTarArchive([
					{ name: "legit.txt", data: "hello" },
					{ name: "evil_link", type: "symlink", linkname: "/etc/passwd" },
				]),
			);

			const extractor = new ContentExtractor();
			const result = extractor.extractSkillArchives([makeSkillFile(tarPath, "symlink.tar")]);

			const symlinkFindings = result.findings.filter((finding) => finding.ruleId === "ARCHIVE_SYMLINK");
			expect(symlinkFindings.length).toBeGreaterThanOrEqual(1);
			expect(symlinkFindings[0]?.severity).toBe("CRITICAL");
			expect(symlinkFindings[0]?.description.includes("evil_link")).toBe(true);
			expect(symlinkFindings[0]?.description.includes("/etc/passwd")).toBe(true);
			expect(result.totalExtractedCount).toBe(0);
			extractor.cleanup();
		});
	});

	test("produces critical finding for TAR hardlink entries", () => {
		withTempDir("extractor-tar-hardlink", (dir) => {
			const tarPath = writeArchive(
				dir,
				"hardlink.tar",
				buildTarArchive([
					{ name: "legit.txt", data: "hello" },
					{ name: "hard_link", type: "hardlink", linkname: "/etc/shadow" },
				]),
			);

			const extractor = new ContentExtractor();
			const result = extractor.extractSkillArchives([makeSkillFile(tarPath, "hardlink.tar")]);

			const symlinkFindings = result.findings.filter((finding) => finding.ruleId === "ARCHIVE_SYMLINK");
			expect(symlinkFindings.length).toBeGreaterThanOrEqual(1);
			expect(symlinkFindings[0]?.severity).toBe("CRITICAL");
			expect(symlinkFindings[0]?.description.includes("hard_link")).toBe(true);
			expect(result.totalExtractedCount).toBe(0);
			extractor.cleanup();
		});
	});
});

describe("ContentExtractor TAR extraction", () => {
	test("extracts a simple tar.gz archive", () => {
		withTempDir("extractor-targz-simple", (dir) => {
			const tarPath = writeArchive(
				dir,
				"test.tar.gz",
				buildTarGzArchive([{ name: "main.py", data: "print('hello')" }]),
			);

			const extractor = new ContentExtractor();
			const result = extractor.extractSkillArchives([makeSkillFile(tarPath, "test.tar.gz")]);

			expect(result.totalExtractedCount).toBeGreaterThanOrEqual(1);
			expect(result.extractedFiles.some((file) => file.relativePath.includes("main.py"))).toBe(true);
			extractor.cleanup();
		});
	});

	test("produces path traversal finding for TAR entries with ../", () => {
		withTempDir("extractor-tar-traversal", (dir) => {
			const tarPath = writeArchive(
				dir,
				"evil.tar",
				buildTarArchive([{ name: "../../etc/shadow", data: "evil content" }]),
			);

			const extractor = new ContentExtractor();
			const result = extractor.extractSkillArchives([makeSkillFile(tarPath, "evil.tar")]);

			const traversalFindings = result.findings.filter((finding) => finding.ruleId === "ARCHIVE_PATH_TRAVERSAL");
			expect(traversalFindings.length).toBeGreaterThanOrEqual(1);
			extractor.cleanup();
		});
	});

	test("extracts tar.bz2 archives", () => {
		withTempDir("extractor-tarbz2-simple", (dir) => {
			const tarBz2Path = writeArchive(
				dir,
				"test.tar.bz2",
				compressTar(buildTarArchive([{ name: "script.py", data: "print('hello')" }]), "bzip2"),
			);

			const extractor = new ContentExtractor();
			const result = extractor.extractSkillArchives([makeSkillFile(tarBz2Path, "test.tar.bz2")]);

			expect(result.totalExtractedCount).toBeGreaterThanOrEqual(1);
			expect(result.extractedFiles.some((file) => file.relativePath.includes("script.py"))).toBe(true);
			extractor.cleanup();
		});
	});

	test("extracts tar.xz archives", () => {
		withTempDir("extractor-tarxz-simple", (dir) => {
			const tarXzPath = writeArchive(
				dir,
				"test.tar.xz",
				compressTar(buildTarArchive([{ name: "script.py", data: "print('hello')" }]), "xz"),
			);

			const extractor = new ContentExtractor();
			const result = extractor.extractSkillArchives([makeSkillFile(tarXzPath, "test.tar.xz")]);

			expect(result.totalExtractedCount).toBeGreaterThanOrEqual(1);
			expect(result.extractedFiles.some((file) => file.relativePath.includes("script.py"))).toBe(true);
			extractor.cleanup();
		});
	});
});

describe("ContentExtractor Office extraction", () => {
	test("flags DOCX with VBA macros", () => {
		withTempDir("extractor-docx-vba", (dir) => {
			const docxPath = writeArchive(
				dir,
				"test.docx",
				buildZipArchive([
					{ name: "[Content_Types].xml", data: '<?xml version="1.0"?><Types></Types>' },
					{ name: "word/document.xml", data: "<document/>" },
					{ name: "word/vbaProject.bin", data: Buffer.alloc(100, 0) },
				]),
			);

			const extractor = new ContentExtractor();
			const result = extractor.extractSkillArchives([makeSkillFile(docxPath, "test.docx")]);

			const vbaFindings = result.findings.filter((finding) => finding.ruleId === "OFFICE_VBA_MACRO");
			expect(vbaFindings.length).toBeGreaterThanOrEqual(1);
			expect(vbaFindings[0]?.severity).toBe("CRITICAL");
			extractor.cleanup();
		});
	});

	test("does not flag clean DOCX files", () => {
		withTempDir("extractor-docx-clean", (dir) => {
			const docxPath = writeArchive(
				dir,
				"clean.docx",
				buildZipArchive([
					{ name: "[Content_Types].xml", data: '<?xml version="1.0"?><Types></Types>' },
					{ name: "word/document.xml", data: "<document>Hello</document>" },
					{ name: "word/styles.xml", data: "<styles/>" },
				]),
			);

			const extractor = new ContentExtractor();
			const result = extractor.extractSkillArchives([makeSkillFile(docxPath, "clean.docx")]);

			const vbaFindings = result.findings.filter((finding) => finding.ruleId === "OFFICE_VBA_MACRO");
			expect(vbaFindings.length).toBe(0);
			extractor.cleanup();
		});
	});
});

describe("ContentExtractor extracted file metadata", () => {
	test("tracks extractedFrom and archiveDepth", () => {
		withTempDir("extractor-metadata", (dir) => {
			const zipPath = writeArchive(dir, "source.zip", buildZipArchive([{ name: "inner.py", data: "x = 1" }]));

			const extractor = new ContentExtractor();
			const result = extractor.extractSkillArchives([makeSkillFile(zipPath, "source.zip")]);

			expect(result.extractedFiles.length).toBeGreaterThanOrEqual(1);
			const extracted = result.extractedFiles[0];
			expect(extracted?.extractedFrom).toBe("source.zip");
			expect(extracted?.archiveDepth).toBe(1);
			extractor.cleanup();
		});
	});
});
