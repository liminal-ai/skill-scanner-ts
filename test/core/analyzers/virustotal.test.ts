import { createHash } from "node:crypto";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join } from "node:path";

import { describe, expect, test, vi } from "vitest";

import { VirusTotalAnalyzer } from "../../../src/core/analyzers/virustotal.js";
import { Skill, SkillFile, SkillManifest, type SkillFileType } from "../../../src/types/skill.js";

function inferFileType(relativePath: string, content: string | Buffer): SkillFileType {
	if (Buffer.isBuffer(content)) {
		return "binary";
	}

	const extension = extname(relativePath).toLowerCase();
	if (extension === ".py") {
		return "python";
	}
	if (extension === ".sh" || extension === ".bash") {
		return "bash";
	}
	if (extension === ".md") {
		return "markdown";
	}
	return "other";
}

function sha256(content: Buffer): string {
	return createHash("sha256").update(content).digest("hex");
}

function createSkill(tempRoot: string, files: Record<string, string | Buffer>): Skill {
	const skillDirectory = join(tempRoot, "vt-test-skill");
	mkdirSync(skillDirectory, { recursive: true });

	const skillMdPath = join(skillDirectory, "SKILL.md");
	writeFileSync(skillMdPath, "# VT test\n", "utf-8");

	const skillFiles = Object.entries(files).map(([relativePath, content]) => {
		const fullPath = join(skillDirectory, relativePath);
		mkdirSync(join(fullPath, ".."), { recursive: true });
		writeFileSync(fullPath, content);

		return new SkillFile({
			path: fullPath,
			relativePath,
			fileType: inferFileType(relativePath, content),
			content: typeof content === "string" ? content : null,
			sizeBytes: Buffer.byteLength(content),
		});
	});

	return new Skill({
		directory: skillDirectory,
		manifest: new SkillManifest({ name: "vt-test-skill", description: "VirusTotal analyzer test skill" }),
		skillMdPath,
		instructionBody: "# VT test",
		files: skillFiles,
		referencedFiles: [],
	});
}

class DeterministicVirusTotalAnalyzer extends VirusTotalAnalyzer {
	public readonly hashResults: Record<string, [Record<string, unknown> | null, boolean]>;
	public queriedHashes: string[];

	public constructor(hashResults: Record<string, [Record<string, unknown> | null, boolean]>) {
		super({ apiKey: "test_key", enabled: true, uploadFiles: false });
		this.hashResults = hashResults;
		this.queriedHashes = [];
	}

	public override async _queryVirustotal(fileHash: string): Promise<[Record<string, unknown> | null, boolean]> {
		this.queriedHashes.push(fileHash);
		return this.hashResults[fileHash] ?? [null, false];
	}
}

describe("VirusTotalAnalyzer", () => {
	test("returns no findings when analyzer is disabled", async () => {
		const tempRoot = mkdtempSync(join(tmpdir(), "vt-disabled-"));
		try {
			const skill = createSkill(tempRoot, {
				"assets/test.bin": Buffer.from("binary-content"),
			});
			const analyzer = new VirusTotalAnalyzer({ apiKey: "test_key", enabled: false });
			await expect(analyzer.analyzeAsync(skill)).resolves.toEqual([]);
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});

	test("binary file detection uses extension filters", () => {
		const analyzer = new VirusTotalAnalyzer({ apiKey: "test_key" });

		expect(analyzer._isBinaryFile("assets/image.png")).toBe(true);
		expect(analyzer._isBinaryFile("assets/archive.zip")).toBe(true);
		expect(analyzer._isBinaryFile("assets/payload.exe")).toBe(true);

		expect(analyzer._isBinaryFile("scripts/tool.py")).toBe(false);
		expect(analyzer._isBinaryFile("docs/README.md")).toBe(false);
		expect(analyzer._isBinaryFile("config/settings.yaml")).toBe(false);
		expect(analyzer._isBinaryFile("custom/file.unknown")).toBe(false);
	});

	test("analyzeAsync queries only binary files and tracks validated files", async () => {
		const tempRoot = mkdtempSync(join(tmpdir(), "vt-analyze-"));
		try {
			const safeBinary = Buffer.from("SAFE-BINARY");
			const maliciousBinary = Buffer.from("MAL-BINARY");
			const safeHash = sha256(safeBinary);
			const maliciousHash = sha256(maliciousBinary);

			const skill = createSkill(tempRoot, {
				"assets/safe.bin": safeBinary,
				"assets/malicious.bin": maliciousBinary,
				"scripts/ignored.py": "print('hello')",
				"docs/ignored.md": "# docs",
			});

			const analyzer = new DeterministicVirusTotalAnalyzer({
				[safeHash]: [
					{
						malicious: 0,
						suspicious: 0,
						total_engines: 64,
						permalink: `https://www.virustotal.com/gui/file/${safeHash}`,
					},
					true,
				],
				[maliciousHash]: [
					{
						malicious: 19,
						suspicious: 3,
						total_engines: 64,
						permalink: `https://www.virustotal.com/gui/file/${maliciousHash}`,
					},
					true,
				],
			});

			const findings = await analyzer.analyzeAsync(skill);

			expect(analyzer.queriedHashes).toHaveLength(2);
			expect(new Set(analyzer.queriedHashes)).toEqual(new Set([safeHash, maliciousHash]));
			expect(analyzer.validatedBinaryFiles).toEqual(["assets/safe.bin"]);
			expect(findings).toHaveLength(1);
			expect(findings[0]?.filePath).toBe("assets/malicious.bin");
			expect(findings[0]?.category).toBe("malware");
			expect(findings[0]?.severity).toBe("HIGH");
			expect(findings[0]?.analyzer).toBe("virustotal");
			expect(findings[0]?.metadata.file_hash).toBe(maliciousHash);
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});

	test("unknown hash with upload disabled returns no findings", async () => {
		const tempRoot = mkdtempSync(join(tmpdir(), "vt-unknown-"));
		try {
			const unknownBuffer = Buffer.from("UNKNOWN");
			const unknownHash = sha256(unknownBuffer);
			const skill = createSkill(tempRoot, {
				"assets/unknown.bin": unknownBuffer,
			});
			const analyzer = new DeterministicVirusTotalAnalyzer({});
			const findings = await analyzer.analyzeAsync(skill);

			expect(analyzer.queriedHashes).toEqual([unknownHash]);
			expect(findings).toEqual([]);
			expect(analyzer.validatedBinaryFiles).toEqual([]);
		} finally {
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});

	test.each([
		[20, 60, "CRITICAL"],
		[8, 60, "HIGH"],
		[1, 60, "MEDIUM"],
		[0, 0, "MEDIUM"],
	] as const)("createFinding severity threshold (%i/%i)", (malicious, total, expectedSeverity) => {
		const analyzer = new VirusTotalAnalyzer({ apiKey: "test_key" });
		const skillFile = new SkillFile({
			path: "/tmp/sample.bin",
			relativePath: "assets/sample.bin",
			fileType: "binary",
			content: null,
			sizeBytes: 6,
		});
		const fileHash = sha256(Buffer.from("SAMPLE"));

		const finding = analyzer._createFinding(skillFile, fileHash, {
			malicious,
			suspicious: 0,
			total_engines: total,
			permalink: `https://www.virustotal.com/gui/file/${fileHash}`,
		});

		expect(finding.severity).toBe(expectedSeverity);
		expect(finding.filePath).toBe("assets/sample.bin");
		expect(finding.ruleId).toBe("VIRUSTOTAL_MALICIOUS_FILE");
		expect(finding.metadata.references).toEqual([`https://www.virustotal.com/gui/file/${fileHash}`]);
	});

	test("queryVirustotal parses successful response payload via fetch session", async () => {
		const fileHash = "a".repeat(64);
		const fetchMock = vi.fn().mockResolvedValue({
			status: 200,
			json: async () => ({
				data: {
					attributes: {
						last_analysis_stats: {
							malicious: 2,
							suspicious: 1,
							undetected: 55,
							harmless: 6,
						},
						last_analysis_date: 1_735_689_600,
					},
				},
			}),
		});
		vi.stubGlobal("fetch", fetchMock);

		try {
			const analyzer = new VirusTotalAnalyzer({ apiKey: "test_key" });
			const [result, found] = await analyzer._queryVirustotal(fileHash);

			expect(found).toBe(true);
			expect(result).not.toBeNull();
			expect(result?.malicious).toBe(2);
			expect(result?.suspicious).toBe(1);
			expect(result?.total_engines).toBe(64);
			expect(result?.permalink).toBe(`https://www.virustotal.com/gui/file/${fileHash}`);
			expect(fetchMock).toHaveBeenCalledTimes(1);
			expect(fetchMock).toHaveBeenCalledWith(
				`https://www.virustotal.com/api/v3/files/${fileHash}`,
				expect.objectContaining({
					method: "GET",
					headers: expect.objectContaining({
						"x-apikey": "test_key",
						Accept: "application/json",
					}),
				}),
			);
		} finally {
			vi.unstubAllGlobals();
		}
	});

	test("queryVirustotal returns not found on 404", async () => {
		vi.stubGlobal(
			"fetch",
			vi.fn().mockResolvedValue({
				status: 404,
				json: async () => ({}),
			}),
		);

		try {
			const analyzer = new VirusTotalAnalyzer({ apiKey: "test_key" });
			const [result, found] = await analyzer._queryVirustotal("b".repeat(64));

			expect(found).toBe(false);
			expect(result).toBeNull();
		} finally {
			vi.unstubAllGlobals();
		}
	});

	test("uploadAndScan uploads, polls analysis, and re-queries hash", async () => {
		const tempRoot = mkdtempSync(join(tmpdir(), "vt-upload-"));
		vi.useFakeTimers();
		try {
			const filePath = join(tempRoot, "sample.bin");
			writeFileSync(filePath, Buffer.from("uploadable-binary"));
			const fileHash = sha256(readFileSync(filePath));
			const expectedResult = {
				malicious: 0,
				suspicious: 0,
				total_engines: 64,
				permalink: `https://www.virustotal.com/gui/file/${fileHash}`,
			};

			const fetchMock = vi
				.fn()
				.mockResolvedValueOnce({
					status: 200,
					json: async () => ({ data: { id: "analysis-123" } }),
				})
				.mockResolvedValueOnce({
					status: 200,
					json: async () => ({ data: { attributes: { status: "completed", stats: { harmless: 1 } } } }),
				});
			vi.stubGlobal("fetch", fetchMock);

			const analyzer = new VirusTotalAnalyzer({
				apiKey: "test_key",
				analysisPollIntervalSeconds: 1,
				analysisPollTimeoutSeconds: 10,
			});
			const querySpy = vi.spyOn(analyzer, "_queryVirustotal").mockResolvedValue([expectedResult, true]);

			const uploadPromise = analyzer._uploadAndScan(filePath, fileHash);
			await vi.advanceTimersByTimeAsync(1_000);
			const uploadResult = await uploadPromise;

			expect(uploadResult).toEqual(expectedResult);
			expect(querySpy).toHaveBeenCalledWith(fileHash);
			expect(fetchMock).toHaveBeenCalledTimes(2);
			expect(fetchMock.mock.calls[0]?.[0]).toBe("https://www.virustotal.com/api/v3/files");
			expect(fetchMock.mock.calls[0]?.[1]).toEqual(
				expect.objectContaining({
					method: "POST",
					headers: expect.objectContaining({
						"x-apikey": "test_key",
						Accept: "application/json",
					}),
					body: expect.any(FormData),
				}),
			);
			expect(fetchMock.mock.calls[1]?.[0]).toBe("https://www.virustotal.com/api/v3/analyses/analysis-123");
		} finally {
			vi.useRealTimers();
			vi.unstubAllGlobals();
			rmSync(tempRoot, { recursive: true, force: true });
		}
	});
});
