import {
	existsSync,
	lstatSync,
	mkdtempSync,
	mkdirSync,
	readFileSync,
	rmSync,
	unlinkSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, extname, join } from "pathe";
import { gunzipSync, inflateRawSync } from "node:zlib";
import { spawnSync } from "node:child_process";

import { generateFindingId } from "../../checks/helpers.js";
import type { Finding } from "../../types/models.js";
import { Finding as FindingModel } from "../../types/models.js";
import { SkillFile } from "../../types/skill.js";
import { getFileType } from "../../utils/file-utils.js";

export interface ExtractionLimitsOptions {
	maxDepth?: number;
	maxTotalSizeBytes?: number;
	maxFileCount?: number;
	maxCompressionRatio?: number;
}

export class ExtractionLimits {
	public maxDepth: number;
	public maxTotalSizeBytes: number;
	public maxFileCount: number;
	public maxCompressionRatio: number;

	constructor(options: ExtractionLimitsOptions = {}) {
		this.maxDepth = options.maxDepth ?? 3;
		this.maxTotalSizeBytes = options.maxTotalSizeBytes ?? 50 * 1024 * 1024;
		this.maxFileCount = options.maxFileCount ?? 500;
		this.maxCompressionRatio = options.maxCompressionRatio ?? 100.0;
	}
}

export interface ExtractionResultOptions {
	extractedFiles?: SkillFile[];
	findings?: Finding[];
	totalExtractedSize?: number;
	totalExtractedCount?: number;
}

export class ExtractionResult {
	public extractedFiles: SkillFile[];
	public findings: Finding[];
	public totalExtractedSize: number;
	public totalExtractedCount: number;

	constructor(options: ExtractionResultOptions = {}) {
		this.extractedFiles = options.extractedFiles ?? [];
		this.findings = options.findings ?? [];
		this.totalExtractedSize = options.totalExtractedSize ?? 0;
		this.totalExtractedCount = options.totalExtractedCount ?? 0;
	}
}

interface ZipEntry {
	name: string;
	compressionMethod: number;
	compressedSize: number;
	uncompressedSize: number;
	externalAttributes: number;
	compressedData: Buffer;
	isDirectory: boolean;
}

interface TarEntry {
	name: string;
	type: "file" | "symlink" | "hardlink" | "other";
	linkname: string;
	size: number;
	data: Buffer;
}

function resolveExtension(path: string): string {
	const lower = path.toLowerCase();
	if (lower.endsWith(".tar.gz")) {
		return ".tar.gz";
	}
	return extname(path).toLowerCase();
}

function isTarPath(path: string): boolean {
	const lower = path.toLowerCase();
	return (
		lower.endsWith(".tar") ||
		lower.endsWith(".tar.gz") ||
		lower.endsWith(".tgz") ||
		lower.endsWith(".tar.bz2") ||
		lower.endsWith(".tar.xz")
	);
}

function isZipSymlink(externalAttributes: number): boolean {
	const unixMode = (externalAttributes >>> 16) & 0xffff;
	return unixMode !== 0 && (unixMode & 0o170000) === 0o120000;
}

function hasPathTraversal(path: string): boolean {
	return path.includes("..") || path.startsWith("/") || path.startsWith("\\");
}

function readCstring(buffer: Buffer): string {
	const nullIndex = buffer.indexOf(0);
	const end = nullIndex >= 0 ? nullIndex : buffer.length;
	return buffer.subarray(0, end).toString("utf-8").trim();
}

function parseTarOctal(buffer: Buffer): number {
	const raw = readCstring(buffer).trim();
	if (raw.length === 0) {
		return 0;
	}
	const parsed = Number.parseInt(raw, 8);
	return Number.isNaN(parsed) ? 0 : parsed;
}

function parseTarEntries(data: Buffer): TarEntry[] {
	const entries: TarEntry[] = [];
	let cursor = 0;
	while (cursor + 512 <= data.length) {
		const header = data.subarray(cursor, cursor + 512);
		const isZeroBlock = header.every((byte) => byte === 0);
		if (isZeroBlock) {
			break;
		}

		const name = readCstring(header.subarray(0, 100));
		const typeFlagByte = header[156] ?? 48;
		const typeFlag = String.fromCharCode(typeFlagByte);
		const linkname = readCstring(header.subarray(157, 257));
		const size = parseTarOctal(header.subarray(124, 136));
		const dataStart = cursor + 512;
		const dataEnd = dataStart + size;
		if (dataEnd > data.length) {
			throw new Error("Malformed TAR entry size");
		}

		const type: TarEntry["type"] =
			typeFlag === "2"
				? "symlink"
				: typeFlag === "1"
					? "hardlink"
					: typeFlag === "0" || typeFlag === "\0"
						? "file"
						: "other";
		entries.push({
			name,
			type,
			linkname,
			size,
			data: type === "file" ? Buffer.from(data.subarray(dataStart, dataEnd)) : Buffer.alloc(0),
		});

		const paddedSize = Math.ceil(size / 512) * 512;
		cursor = dataStart + paddedSize;
	}

	return entries;
}

function findEocdOffset(data: Buffer): number {
	const minOffset = Math.max(0, data.length - 65_557);
	for (let offset = data.length - 22; offset >= minOffset; offset -= 1) {
		if (offset + 4 <= data.length && data.readUInt32LE(offset) === 0x06054b50) {
			return offset;
		}
	}
	return -1;
}

function parseZipEntries(data: Buffer): ZipEntry[] {
	const eocdOffset = findEocdOffset(data);
	if (eocdOffset < 0) {
		throw new Error("Missing ZIP end of central directory");
	}

	const entryCount = data.readUInt16LE(eocdOffset + 10);
	const centralOffset = data.readUInt32LE(eocdOffset + 16);
	let cursor = centralOffset;
	const entries: ZipEntry[] = [];

	for (let index = 0; index < entryCount; index += 1) {
		if (cursor + 46 > data.length) {
			throw new Error("Malformed ZIP central directory");
		}
		if (data.readUInt32LE(cursor) !== 0x02014b50) {
			throw new Error("Invalid ZIP central directory header");
		}

		const compressionMethod = data.readUInt16LE(cursor + 10);
		const compressedSize = data.readUInt32LE(cursor + 20);
		const uncompressedSize = data.readUInt32LE(cursor + 24);
		const nameLength = data.readUInt16LE(cursor + 28);
		const extraLength = data.readUInt16LE(cursor + 30);
		const commentLength = data.readUInt16LE(cursor + 32);
		const externalAttributes = data.readUInt32LE(cursor + 38);
		const localHeaderOffset = data.readUInt32LE(cursor + 42);
		const nameStart = cursor + 46;
		const nameEnd = nameStart + nameLength;
		if (nameEnd > data.length) {
			throw new Error("Malformed ZIP entry name");
		}

		const name = data.subarray(nameStart, nameEnd).toString("utf-8");
		if (localHeaderOffset + 30 > data.length || data.readUInt32LE(localHeaderOffset) !== 0x04034b50) {
			throw new Error("Invalid ZIP local header");
		}

		const localNameLength = data.readUInt16LE(localHeaderOffset + 26);
		const localExtraLength = data.readUInt16LE(localHeaderOffset + 28);
		const compressedStart = localHeaderOffset + 30 + localNameLength + localExtraLength;
		const compressedEnd = compressedStart + compressedSize;
		if (compressedEnd > data.length) {
			throw new Error("Malformed ZIP entry data");
		}

		entries.push({
			name,
			compressionMethod,
			compressedSize,
			uncompressedSize,
			externalAttributes,
			compressedData: Buffer.from(data.subarray(compressedStart, compressedEnd)),
			isDirectory: name.endsWith("/"),
		});

		cursor += 46 + nameLength + extraLength + commentLength;
	}

	return entries;
}

function inflateZipEntry(entry: ZipEntry): Buffer {
	if (entry.compressionMethod === 0) {
		return entry.compressedData;
	}
	if (entry.compressionMethod === 8) {
		return inflateRawSync(entry.compressedData);
	}
	throw new Error(`Unsupported ZIP compression method: ${entry.compressionMethod}`);
}

function isSymlinkOnDisk(path: string): boolean {
	try {
		return lstatSync(path).isSymbolicLink();
	} catch {
		return false;
	}
}

export class ContentExtractor {
	public static readonly ZIP_EXTENSIONS = new Set([
		".zip",
		".jar",
		".war",
		".apk",
		".docx",
		".xlsx",
		".pptx",
		".odt",
		".ods",
		".odp",
	]);

	public static readonly TAR_EXTENSIONS = new Set([".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz"]);

	public static readonly OFFICE_EXTENSIONS = new Set([".docx", ".xlsx", ".pptx"]);

	public readonly limits: ExtractionLimits;
	private readonly tempDirs: string[];

	constructor(limits: ExtractionLimits | null = null) {
		this.limits = limits ?? new ExtractionLimits();
		this.tempDirs = [];
	}

	public extractSkillArchives(skillFiles: SkillFile[]): ExtractionResult {
		const result = new ExtractionResult();
		for (const skillFile of skillFiles) {
			const relativePathLower = skillFile.relativePath.toLowerCase();
			const extension = resolveExtension(relativePathLower);
			const isZip = ContentExtractor.ZIP_EXTENSIONS.has(extension);
			const isTar = isTarPath(relativePathLower);
			if (!isZip && !isTar) {
				continue;
			}
			if (!existsSync(skillFile.path)) {
				continue;
			}

			try {
				this.extractArchive(skillFile.path, skillFile.relativePath, result, 0);
			} catch (error) {
				result.findings.push(
					new FindingModel({
						id: generateFindingId("ARCHIVE_EXTRACTION_FAILED", skillFile.relativePath),
						ruleId: "ARCHIVE_EXTRACTION_FAILED",
						category: "obfuscation",
						severity: "MEDIUM",
						title: "Archive extraction failed",
						description: `Could not extract ${skillFile.relativePath}: ${String(error)}`,
						filePath: skillFile.relativePath,
						remediation: "Ensure archive is not corrupted. Consider providing files directly.",
						analyzer: "static",
					}),
				);
			}
		}
		return result;
	}

	public cleanup(): void {
		for (const tempDir of this.tempDirs) {
			try {
				rmSync(tempDir, { recursive: true, force: true });
			} catch {
				// Best-effort cleanup.
			}
		}
		this.tempDirs.length = 0;
	}

	private extractArchive(
		archivePath: string,
		sourceRelativePath: string,
		result: ExtractionResult,
		depth: number,
	): void {
		if (depth > this.limits.maxDepth) {
			result.findings.push(
				new FindingModel({
					id: generateFindingId("ARCHIVE_NESTED_TOO_DEEP", sourceRelativePath),
					ruleId: "ARCHIVE_NESTED_TOO_DEEP",
					category: "obfuscation",
					severity: "HIGH",
					title: "Deeply nested archive detected",
					description: `Archive ${sourceRelativePath} has nesting depth > ${this.limits.maxDepth}. Deep nesting is a common obfuscation technique.`,
					filePath: sourceRelativePath,
					remediation: "Flatten archive structure.",
					analyzer: "static",
				}),
			);
			return;
		}
		if (result.totalExtractedCount >= this.limits.maxFileCount) {
			return;
		}

		const pathLower = archivePath.toLowerCase();
		const extension = resolveExtension(pathLower);
		if (isTarPath(pathLower)) {
			this.extractTar(archivePath, sourceRelativePath, result, depth);
		} else if (ContentExtractor.ZIP_EXTENSIONS.has(extension)) {
			this.extractZip(archivePath, sourceRelativePath, result, depth);
		}
	}

	private extractZip(archivePath: string, sourceRelativePath: string, result: ExtractionResult, depth: number): void {
		let entries: ZipEntry[];
		try {
			entries = parseZipEntries(readFileSync(archivePath));
		} catch (error) {
			result.findings.push(
				new FindingModel({
					id: generateFindingId("ARCHIVE_EXTRACTION_FAILED", sourceRelativePath),
					ruleId: "ARCHIVE_EXTRACTION_FAILED",
					category: "obfuscation",
					severity: "MEDIUM",
					title: "Corrupt or malformed ZIP archive",
					description: `Archive ${sourceRelativePath} is corrupt: ${String(error)}`,
					filePath: sourceRelativePath,
					remediation: "Remove corrupt archive.",
					analyzer: "static",
				}),
			);
			return;
		}

		const archiveSize = readFileSync(archivePath).length;
		const totalUncompressed = entries.reduce(
			(sum, entry) => (entry.isDirectory ? sum : sum + entry.uncompressedSize),
			0,
		);
		if (archiveSize > 0) {
			const ratio = totalUncompressed / archiveSize;
			if (ratio > this.limits.maxCompressionRatio) {
				result.findings.push(
					new FindingModel({
						id: generateFindingId("ARCHIVE_ZIP_BOMB", sourceRelativePath),
						ruleId: "ARCHIVE_ZIP_BOMB",
						category: "resource_abuse",
						severity: "CRITICAL",
						title: "Potential zip bomb detected",
						description: `Archive ${sourceRelativePath} has compression ratio ${ratio.toFixed(0)}:1 (threshold: ${this.limits.maxCompressionRatio.toFixed(0)}:1). This may be a zip bomb designed to cause denial of service.`,
						filePath: sourceRelativePath,
						remediation: "Remove suspicious archive or verify its contents.",
						analyzer: "static",
					}),
				);
				return;
			}
		}

		for (const entry of entries) {
			if (hasPathTraversal(entry.name)) {
				result.findings.push(
					new FindingModel({
						id: generateFindingId("ARCHIVE_PATH_TRAVERSAL", `${sourceRelativePath}:${entry.name}`),
						ruleId: "ARCHIVE_PATH_TRAVERSAL",
						category: "command_injection",
						severity: "CRITICAL",
						title: "Path traversal in archive",
						description: `Archive ${sourceRelativePath} contains entry with path traversal: '${entry.name}'. This could overwrite files outside the extraction directory.`,
						filePath: sourceRelativePath,
						remediation: "Remove malicious archive entries.",
						analyzer: "static",
					}),
				);
				return;
			}
			if (isZipSymlink(entry.externalAttributes)) {
				result.findings.push(
					new FindingModel({
						id: generateFindingId("ARCHIVE_SYMLINK", `${sourceRelativePath}:${entry.name}`),
						ruleId: "ARCHIVE_SYMLINK",
						category: "command_injection",
						severity: "CRITICAL",
						title: "Symlink entry in archive",
						description: `Archive ${sourceRelativePath} contains a symbolic link entry: '${entry.name}'. Symlinks inside archives can be used to read or overwrite files outside the extraction directory.`,
						filePath: sourceRelativePath,
						remediation: "Remove symbolic links from the archive and include files directly.",
						analyzer: "static",
					}),
				);
				return;
			}
		}

		const tempDir = mkdtempSync(join(tmpdir(), "skill_extract_"));
		this.tempDirs.push(tempDir);

		for (const entry of entries) {
			if (entry.isDirectory) {
				continue;
			}
			if (result.totalExtractedCount >= this.limits.maxFileCount) {
				break;
			}
			if (result.totalExtractedSize + entry.uncompressedSize > this.limits.maxTotalSizeBytes) {
				break;
			}

			const outputPath = join(tempDir, entry.name);
			mkdirSync(dirname(outputPath), { recursive: true });
			const data = inflateZipEntry(entry);
			writeFileSync(outputPath, data);
			if (isSymlinkOnDisk(outputPath)) {
				try {
					unlinkSync(outputPath);
				} catch {
					// Best-effort cleanup.
				}
				result.findings.push(
					new FindingModel({
						id: generateFindingId("ARCHIVE_SYMLINK", `${sourceRelativePath}:${entry.name}`),
						ruleId: "ARCHIVE_SYMLINK",
						category: "command_injection",
						severity: "CRITICAL",
						title: "Symlink created during archive extraction",
						description: `Extracting '${entry.name}' from ${sourceRelativePath} created a symbolic link on disk. The link has been removed.`,
						filePath: sourceRelativePath,
						remediation: "Remove symbolic links from the archive and include files directly.",
						analyzer: "static",
					}),
				);
				continue;
			}

			result.totalExtractedCount += 1;
			result.totalExtractedSize += entry.uncompressedSize;
			const relativePath = `${sourceRelativePath}!/${entry.name}`;
			let fileType = getFileType(outputPath);
			let content: string | null = null;
			if (fileType !== "binary") {
				try {
					content = readFileSync(outputPath, "utf-8");
				} catch {
					fileType = "binary";
				}
			}

			result.extractedFiles.push(
				new SkillFile({
					path: outputPath,
					relativePath,
					fileType,
					content,
					sizeBytes: entry.uncompressedSize,
					extractedFrom: sourceRelativePath,
					archiveDepth: depth + 1,
				}),
			);
		}

		const extension = resolveExtension(archivePath);
		if (ContentExtractor.OFFICE_EXTENSIONS.has(extension)) {
			this.checkOfficeThreats(
				entries.map((entry) => entry.name),
				sourceRelativePath,
				result,
			);
		}

		this.extractNestedArchives(sourceRelativePath, result, depth);
	}

	private extractTar(archivePath: string, sourceRelativePath: string, result: ExtractionResult, depth: number): void {
		let data: Buffer = Buffer.from(readFileSync(archivePath));
		const pathLower = archivePath.toLowerCase();
		try {
			if (pathLower.endsWith(".tar.gz") || pathLower.endsWith(".tgz")) {
				data = gunzipSync(data);
			} else if (pathLower.endsWith(".tar.bz2")) {
				data = this.decompressWithCommand("bzip2", archivePath);
			} else if (pathLower.endsWith(".tar.xz")) {
				data = this.decompressWithCommand("xz", archivePath);
			}

			const entries = parseTarEntries(data);
			for (const entry of entries) {
				if (hasPathTraversal(entry.name)) {
					result.findings.push(
						new FindingModel({
							id: generateFindingId("ARCHIVE_PATH_TRAVERSAL", `${sourceRelativePath}:${entry.name}`),
							ruleId: "ARCHIVE_PATH_TRAVERSAL",
							category: "command_injection",
							severity: "CRITICAL",
							title: "Path traversal in archive",
							description: `Archive ${sourceRelativePath} contains entry with path traversal: '${entry.name}'.`,
							filePath: sourceRelativePath,
							remediation: "Remove malicious archive entries.",
							analyzer: "static",
						}),
					);
					return;
				}
				if (entry.type === "symlink" || entry.type === "hardlink") {
					result.findings.push(
						new FindingModel({
							id: generateFindingId("ARCHIVE_SYMLINK", `${sourceRelativePath}:${entry.name}`),
							ruleId: "ARCHIVE_SYMLINK",
							category: "command_injection",
							severity: "CRITICAL",
							title: "Symlink or hardlink entry in archive",
							description: `Archive ${sourceRelativePath} contains a ${entry.type === "symlink" ? "symbolic" : "hard"} link entry: '${entry.name}' -> '${entry.linkname}'. Links inside archives can be used to read or overwrite files outside the extraction directory.`,
							filePath: sourceRelativePath,
							remediation: "Remove symbolic/hard links from the archive and include files directly.",
							analyzer: "static",
						}),
					);
					return;
				}
			}

			const tempDir = mkdtempSync(join(tmpdir(), "skill_extract_"));
			this.tempDirs.push(tempDir);

			for (const entry of entries) {
				if (entry.type !== "file") {
					continue;
				}
				if (result.totalExtractedCount >= this.limits.maxFileCount) {
					break;
				}
				if (result.totalExtractedSize + entry.size > this.limits.maxTotalSizeBytes) {
					break;
				}

				const outputPath = join(tempDir, entry.name);
				mkdirSync(dirname(outputPath), { recursive: true });
				writeFileSync(outputPath, entry.data);
				if (isSymlinkOnDisk(outputPath)) {
					try {
						unlinkSync(outputPath);
					} catch {
						// Best-effort cleanup.
					}
					result.findings.push(
						new FindingModel({
							id: generateFindingId("ARCHIVE_SYMLINK", `${sourceRelativePath}:${entry.name}`),
							ruleId: "ARCHIVE_SYMLINK",
							category: "command_injection",
							severity: "CRITICAL",
							title: "Symlink created during archive extraction",
							description: `Extracting '${entry.name}' from ${sourceRelativePath} created a symbolic link on disk. The link has been removed.`,
							filePath: sourceRelativePath,
							remediation: "Remove symbolic links from the archive and include files directly.",
							analyzer: "static",
						}),
					);
					continue;
				}
				result.totalExtractedCount += 1;
				result.totalExtractedSize += entry.size;

				const relativePath = `${sourceRelativePath}!/${entry.name}`;
				let fileType = getFileType(outputPath);
				let content: string | null = null;
				if (fileType !== "binary") {
					try {
						content = readFileSync(outputPath, "utf-8");
					} catch {
						fileType = "binary";
					}
				}

				result.extractedFiles.push(
					new SkillFile({
						path: outputPath,
						relativePath,
						fileType,
						content,
						sizeBytes: entry.size,
						extractedFrom: sourceRelativePath,
						archiveDepth: depth + 1,
					}),
				);
			}

			this.extractNestedArchives(sourceRelativePath, result, depth);
		} catch (error) {
			result.findings.push(
				new FindingModel({
					id: generateFindingId("ARCHIVE_EXTRACTION_FAILED", sourceRelativePath),
					ruleId: "ARCHIVE_EXTRACTION_FAILED",
					category: "obfuscation",
					severity: "MEDIUM",
					title: "Corrupt or malformed TAR archive",
					description: `Archive ${sourceRelativePath} is corrupt: ${String(error)}`,
					filePath: sourceRelativePath,
					remediation: "Remove corrupt archive.",
					analyzer: "static",
				}),
			);
		}
	}

	private decompressWithCommand(command: "bzip2" | "xz", archivePath: string): Buffer {
		const maxBuffer = Math.max(this.limits.maxTotalSizeBytes * 2, 64 * 1024 * 1024);
		const result = spawnSync(command, ["-dc", archivePath], { encoding: "buffer", maxBuffer });
		if (result.error !== undefined) {
			throw new Error(`${command} decompression failed: ${result.error.message}`);
		}
		if (result.status !== 0) {
			const stderr = Buffer.isBuffer(result.stderr)
				? result.stderr.toString("utf-8")
				: String(result.stderr ?? "unknown error");
			throw new Error(`${command} decompression failed: ${stderr.trim()}`);
		}
		return Buffer.isBuffer(result.stdout) ? Buffer.from(result.stdout) : Buffer.from(result.stdout ?? "");
	}

	private extractNestedArchives(sourceRelativePath: string, result: ExtractionResult, depth: number): void {
		for (const file of [...result.extractedFiles]) {
			if (file.extractedFrom !== sourceRelativePath) {
				continue;
			}
			const lower = file.path.toLowerCase();
			if (!existsSync(file.path)) {
				continue;
			}
			const extension = resolveExtension(lower);
			if (ContentExtractor.ZIP_EXTENSIONS.has(extension) || isTarPath(lower)) {
				this.extractArchive(file.path, file.relativePath, result, depth + 1);
			}
		}
	}

	private checkOfficeThreats(names: string[], sourceRelativePath: string, result: ExtractionResult): void {
		const vbaFiles = names.filter((name) => name.includes("vbaProject"));
		if (vbaFiles.length > 0) {
			result.findings.push(
				new FindingModel({
					id: generateFindingId("OFFICE_VBA_MACRO", sourceRelativePath),
					ruleId: "OFFICE_VBA_MACRO",
					category: "command_injection",
					severity: "CRITICAL",
					title: "VBA macro detected in Office document",
					description: `Office document ${sourceRelativePath} contains VBA macros: ${vbaFiles.slice(0, 3).join(", ")}. VBA macros can execute arbitrary code.`,
					filePath: sourceRelativePath,
					remediation: "Remove VBA macros or replace with a text-based format (Markdown, plain text).",
					analyzer: "static",
				}),
			);
		}

		const oleFiles = names.filter((name) => name.includes("oleObject") || name.toLowerCase().includes("embeddings"));
		if (oleFiles.length > 0) {
			result.findings.push(
				new FindingModel({
					id: generateFindingId("OFFICE_EMBEDDED_OLE", sourceRelativePath),
					ruleId: "OFFICE_EMBEDDED_OLE",
					category: "obfuscation",
					severity: "HIGH",
					title: "Embedded OLE object in Office document",
					description: `Office document ${sourceRelativePath} contains embedded OLE objects. These can contain executables or other malicious content.`,
					filePath: sourceRelativePath,
					remediation: "Remove embedded objects from the document.",
					analyzer: "static",
				}),
			);
		}
	}
}
