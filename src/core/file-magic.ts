import { readFileSync } from "node:fs";
import { basename, extname } from "pathe";

import type { Severity } from "../types/models.js";

export class MagicMatch {
	public contentType: string;
	public contentFamily: string;
	public description: string;
	public score: number;
	public mimeType: string;

	constructor(contentType: string, contentFamily: string, description: string, score = 1.0, mimeType = "") {
		this.contentType = contentType;
		this.contentFamily = contentFamily;
		this.description = description;
		this.score = score;
		this.mimeType = mimeType;
	}
}

export type ExtensionMismatchResult = [Severity, string, MagicMatch];

const TEXT_COMPATIBLE_FAMILIES = new Set(["text", "code"]);
const MAGIKA_CONFIDENCE_FLOOR = 0.85;

const EXTENSION_FAMILY: Record<string, string> = {
	".png": "image",
	".jpg": "image",
	".jpeg": "image",
	".gif": "image",
	".bmp": "image",
	".webp": "image",
	".ico": "image",
	".tiff": "image",
	".tif": "image",
	".svg": "image",
	".zip": "archive",
	".gz": "archive",
	".tar": "archive",
	".tar.gz": "archive",
	".tgz": "archive",
	".bz2": "archive",
	".xz": "archive",
	".7z": "archive",
	".rar": "archive",
	".jar": "archive",
	".war": "archive",
	".apk": "archive",
	".docx": "archive",
	".xlsx": "archive",
	".pptx": "archive",
	".odt": "archive",
	".ods": "archive",
	".odp": "archive",
	".pdf": "document",
	".doc": "document",
	".xls": "document",
	".ppt": "document",
	".exe": "executable",
	".dll": "executable",
	".so": "executable",
	".dylib": "executable",
	".bin": "executable",
	".ttf": "font",
	".otf": "font",
	".woff": "font",
	".woff2": "font",
	".eot": "font",
	".py": "text",
	".sh": "text",
	".bash": "text",
	".js": "text",
	".ts": "text",
	".rb": "text",
	".pl": "text",
	".php": "text",
	".md": "text",
	".txt": "text",
	".json": "text",
	".yaml": "text",
	".yml": "text",
	".xml": "text",
	".html": "text",
	".css": "text",
	".csv": "text",
	".rst": "text",
	".toml": "text",
	".cfg": "text",
	".ini": "text",
	".conf": "text",
	".mp3": "audio",
	".wav": "audio",
	".ogg": "audio",
	".flac": "audio",
	".mp4": "video",
	".mkv": "video",
	".webm": "video",
	".avi": "video",
};

const EXTENSION_EXPECTED_LABELS: Record<string, Set<string>> = {
	".py": new Set(["python"]),
	".sh": new Set(["shell"]),
	".bash": new Set(["shell"]),
	".js": new Set(["javascript", "jsx"]),
	".ts": new Set(["typescript", "tsx"]),
	".rb": new Set(["ruby"]),
	".pl": new Set(["perl"]),
	".php": new Set(["php"]),
	".json": new Set(["json", "jsonl", "jsonc"]),
	".yaml": new Set(["yaml"]),
	".yml": new Set(["yaml"]),
	".xml": new Set(["xml", "svg", "rdf"]),
	".html": new Set(["html"]),
	".css": new Set(["css", "scss", "less"]),
	".md": new Set(["markdown"]),
	".txt": new Set(["txt", "txtascii", "txtutf8", "txtutf16"]),
	".csv": new Set(["csv", "tsv"]),
	".rst": new Set(["rst"]),
	".toml": new Set(["toml"]),
	".ini": new Set(["ini"]),
	".cfg": new Set(["ini", "txt", "txtascii", "txtutf8"]),
	".conf": new Set(["ini", "txt", "txtascii", "txtutf8", "shell"]),
};

const DEFAULT_SHEBANG_COMPATIBLE_EXTENSIONS = new Set([".py", ".sh", ".bash", ".js", ".ts", ".rb", ".pl", ".php"]);

const BENIGN_TEXT_LABELS = new Set(["txt", "txtascii", "txtutf8", "txtutf16", "randomascii", "randomtxt", "empty"]);

const MAGIC_SIGNATURES: Array<[number, Buffer, MagicMatch]> = [
	[0, Buffer.from([0x7f, 0x45, 0x4c, 0x46]), new MagicMatch("executable/elf", "executable", "ELF executable")],
	[0, Buffer.from("MZ"), new MagicMatch("executable/pe", "executable", "PE/Windows executable")],
	[
		0,
		Buffer.from([0xfe, 0xed, 0xfa, 0xce]),
		new MagicMatch("executable/macho32", "executable", "Mach-O 32-bit executable"),
	],
	[
		0,
		Buffer.from([0xfe, 0xed, 0xfa, 0xcf]),
		new MagicMatch("executable/macho64", "executable", "Mach-O 64-bit executable"),
	],
	[
		0,
		Buffer.from([0xce, 0xfa, 0xed, 0xfe]),
		new MagicMatch("executable/macho32le", "executable", "Mach-O 32-bit (LE) executable"),
	],
	[
		0,
		Buffer.from([0xcf, 0xfa, 0xed, 0xfe]),
		new MagicMatch("executable/macho64le", "executable", "Mach-O 64-bit (LE) executable"),
	],
	[
		0,
		Buffer.from([0xca, 0xfe, 0xba, 0xbe]),
		new MagicMatch("executable/macho_universal", "executable", "Mach-O Universal binary"),
	],
	[0, Buffer.from("PK\x03\x04"), new MagicMatch("archive/zip", "archive", "ZIP archive")],
	[0, Buffer.from("PK\x05\x06"), new MagicMatch("archive/zip_empty", "archive", "ZIP archive (empty)")],
	[0, Buffer.from("PK\x07\x08"), new MagicMatch("archive/zip_spanned", "archive", "ZIP archive (spanned)")],
	[0, Buffer.from([0x1f, 0x8b]), new MagicMatch("archive/gzip", "archive", "GZIP compressed")],
	[0, Buffer.from("BZh"), new MagicMatch("archive/bzip2", "archive", "BZIP2 compressed")],
	[0, Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]), new MagicMatch("archive/xz", "archive", "XZ compressed")],
	[0, Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]), new MagicMatch("archive/7z", "archive", "7-Zip archive")],
	[0, Buffer.from([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07]), new MagicMatch("archive/rar", "archive", "RAR archive")],
	[257, Buffer.from("ustar"), new MagicMatch("archive/tar", "archive", "TAR archive")],
	[0, Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), new MagicMatch("image/png", "image", "PNG image")],
	[0, Buffer.from([0xff, 0xd8, 0xff]), new MagicMatch("image/jpeg", "image", "JPEG image")],
	[0, Buffer.from("GIF87a"), new MagicMatch("image/gif", "image", "GIF image (87a)")],
	[0, Buffer.from("GIF89a"), new MagicMatch("image/gif", "image", "GIF image (89a)")],
	[0, Buffer.from("BM"), new MagicMatch("image/bmp", "image", "BMP image")],
	[0, Buffer.from("RIFF"), new MagicMatch("image/webp", "image", "WebP image")],
	[0, Buffer.from([0x49, 0x49, 0x2a, 0x00]), new MagicMatch("image/tiff", "image", "TIFF image (LE)")],
	[0, Buffer.from([0x4d, 0x4d, 0x00, 0x2a]), new MagicMatch("image/tiff", "image", "TIFF image (BE)")],
	[0, Buffer.from([0x00, 0x00, 0x01, 0x00]), new MagicMatch("image/ico", "image", "ICO image")],
	[0, Buffer.from("%PDF"), new MagicMatch("document/pdf", "document", "PDF document")],
	[
		0,
		Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]),
		new MagicMatch("document/ole", "document", "OLE/MS Office document"),
	],
	[0, Buffer.from([0xa7, 0x0d, 0x0d, 0x0a]), new MagicMatch("bytecode/python", "bytecode", "Python bytecode (3.11)")],
	[0, Buffer.from([0xcb, 0x0d, 0x0d, 0x0a]), new MagicMatch("bytecode/python", "bytecode", "Python bytecode (3.12)")],
	[0, Buffer.from([0xef, 0x0d, 0x0d, 0x0a]), new MagicMatch("bytecode/python", "bytecode", "Python bytecode (3.13)")],
	[0, Buffer.from([0x00, 0x01, 0x00, 0x00]), new MagicMatch("font/ttf", "font", "TrueType font")],
	[0, Buffer.from("OTTO"), new MagicMatch("font/otf", "font", "OpenType font")],
	[0, Buffer.from("wOFF"), new MagicMatch("font/woff", "font", "WOFF font")],
	[0, Buffer.from("wOF2"), new MagicMatch("font/woff2", "font", "WOFF2 font")],
];

function hasPrefixAt(data: Buffer, offset: number, signature: Buffer): boolean {
	if (data.length < offset + signature.length) {
		return false;
	}
	for (let index = 0; index < signature.length; index += 1) {
		if (data[offset + index] !== signature[index]) {
			return false;
		}
	}
	return true;
}

function matchMagicBytes(data: Buffer): MagicMatch | null {
	for (const [offset, signature, match] of MAGIC_SIGNATURES) {
		if (hasPrefixAt(data, offset, signature)) {
			return match;
		}
	}
	return null;
}

function isLikelyText(data: Buffer): boolean {
	if (data.length === 0) {
		return false;
	}

	const sampleSize = Math.min(data.length, 4096);
	let controlCount = 0;
	for (let index = 0; index < sampleSize; index += 1) {
		const value = data[index] ?? 0;
		if (value === 0) {
			return false;
		}
		const printable = (value >= 32 && value <= 126) || value === 9 || value === 10 || value === 13;
		if (!printable) {
			controlCount += 1;
		}
	}
	return controlCount / sampleSize < 0.1;
}

function detectTextualContent(data: Buffer): MagicMatch | null {
	if (!isLikelyText(data)) {
		return null;
	}

	const text = data.toString("utf-8");
	const lines = text.split(/\r?\n/u);
	const firstLine = (lines[0] ?? "").trim();
	const normalized = text.toLowerCase();

	if (firstLine.startsWith("#!")) {
		if (/(?:^|\/)(?:ba|z)?sh(?:\s|$)/u.test(firstLine)) {
			return new MagicMatch("code/shell", "code", "Shell script", 0.95, "text/x-shellscript");
		}
		if (/\bnode(?:\s|$)/u.test(firstLine)) {
			return new MagicMatch("executable/script", "executable", "Script with shebang", 0.95, "text/plain");
		}
		if (/\b(?:python|ruby|perl|php)(?:\d+)?(?:\s|$)/u.test(firstLine)) {
			return new MagicMatch("executable/script", "executable", "Script with shebang", 0.95, "text/plain");
		}
	}

	if (/^\s*#\s+/mu.test(text) || /(?:^|\n)#{1,6}\s+/u.test(text)) {
		return new MagicMatch("text/markdown", "text", "Markdown text", 0.9, "text/markdown");
	}

	const pythonSignals = [
		/\bdef\s+[A-Za-z_][A-Za-z0-9_]*\s*\(/u,
		/\bimport\s+[A-Za-z0-9_.]+/u,
		/\bfrom\s+[A-Za-z0-9_.]+\s+import\b/u,
		/\bif\s+__name__\s*==\s*['"]__main__['"]/u,
	];
	if (pythonSignals.some((pattern) => pattern.test(text))) {
		return new MagicMatch("code/python", "code", "Python source code", 0.95, "text/x-python");
	}

	const shellSignals = [
		/\bset\s+-[a-z]+/u,
		/\b(?:for|while)\b.+\bdo\b/u,
		/\bfi\b/u,
		/\b(?:echo|export|source|curl|wget)\b/u,
	];
	if (shellSignals.some((pattern) => pattern.test(normalized))) {
		return new MagicMatch("code/shell", "code", "Shell script", 0.95, "text/x-shellscript");
	}

	const javascriptSignals = [/\bimport\s+.+\s+from\s+['"]/u, /\bconsole\.log\s*\(/u, /\b(?:const|let|var)\s+\w+/u];
	if (javascriptSignals.some((pattern) => pattern.test(text))) {
		return new MagicMatch("code/javascript", "code", "JavaScript source code", 0.95, "text/javascript");
	}

	const jsonLike = normalized.trim();
	if (
		(jsonLike.startsWith("{") && jsonLike.endsWith("}")) ||
		(jsonLike.startsWith("[") && jsonLike.endsWith("]")) ||
		/^[-\w]+:\s+/mu.test(text)
	) {
		return new MagicMatch("text/structured", "text", "Structured text", 0.9, "text/plain");
	}

	return new MagicMatch("text/txt", "text", "Plain text", 0.9, "text/plain");
}

function detectShebangFallback(data: Buffer): MagicMatch | null {
	if (hasPrefixAt(data, 0, Buffer.from("#!"))) {
		return new MagicMatch("executable/script", "executable", "Script with shebang");
	}
	return null;
}

function resolveExtension(path: string): string {
	if (path.toLowerCase().endsWith(".tar.gz")) {
		return ".tar.gz";
	}
	return extname(path).toLowerCase();
}

function severityForGroupMismatch(
	filePath: string,
	extension: string,
	expectedFamily: string,
	actualFamily: string,
	magic: MagicMatch,
	allowScriptShebangTextExtensions: boolean,
	shebangCompatibleExtensions: ReadonlySet<string>,
): ExtensionMismatchResult | null {
	const fileName = basename(filePath);

	if (
		allowScriptShebangTextExtensions &&
		TEXT_COMPATIBLE_FAMILIES.has(expectedFamily) &&
		actualFamily === "executable" &&
		shebangCompatibleExtensions.has(extension) &&
		magic.contentType.startsWith("executable/script")
	) {
		return null;
	}

	if (TEXT_COMPATIBLE_FAMILIES.has(expectedFamily) && actualFamily === "executable") {
		return [
			"CRITICAL",
			`File '${fileName}' claims to be a text/code file (${extension}) but is actually an executable (${magic.description}). This is a strong indicator of intentional deception.`,
			magic,
		];
	}

	if (TEXT_COMPATIBLE_FAMILIES.has(expectedFamily) && actualFamily === "archive") {
		return [
			"HIGH",
			`File '${fileName}' claims to be a text/code file (${extension}) but is actually an archive (${magic.description}). This may hide embedded files.`,
			magic,
		];
	}

	if (expectedFamily === "image" && actualFamily === "executable") {
		return [
			"CRITICAL",
			`File '${fileName}' claims to be an image (${extension}) but is actually an executable (${magic.description}). This is a strong indicator of intentional deception.`,
			magic,
		];
	}

	if (expectedFamily === "image" && actualFamily === "archive") {
		return [
			"HIGH",
			`File '${fileName}' claims to be an image (${extension}) but is actually an archive (${magic.description}). This may be an attempt to hide embedded files.`,
			magic,
		];
	}

	if (expectedFamily === "document" && actualFamily === "executable") {
		return [
			"CRITICAL",
			`File '${fileName}' claims to be a document (${extension}) but is actually an executable (${magic.description}). This is a strong indicator of intentional deception.`,
			magic,
		];
	}

	if (actualFamily === "executable" && ["image", "document", "font"].includes(expectedFamily)) {
		return [
			"CRITICAL",
			`File '${fileName}' claims to be a ${expectedFamily} (${extension}) but is actually an executable (${magic.description}).`,
			magic,
		];
	}

	return [
		"MEDIUM",
		`File '${fileName}' extension (${extension}, expected ${expectedFamily}) does not match its actual content type (${magic.description}, ${actualFamily}).`,
		magic,
	];
}

function checkTextLabelMismatch(
	filePath: string,
	extension: string,
	magic: MagicMatch,
): ExtensionMismatchResult | null {
	const expectedLabels = EXTENSION_EXPECTED_LABELS[extension];
	if (expectedLabels === undefined) {
		return null;
	}

	const slashIndex = magic.contentType.indexOf("/");
	const actualLabel = slashIndex >= 0 ? magic.contentType.slice(slashIndex + 1) : magic.contentType;
	if (expectedLabels.has(actualLabel)) {
		return null;
	}
	if (BENIGN_TEXT_LABELS.has(actualLabel)) {
		return null;
	}

	const fileName = basename(filePath);
	return [
		"MEDIUM",
		`File '${fileName}' extension (${extension}) suggests one format but Magika detected a different text format: ${magic.description} (${actualLabel}). This may indicate content obfuscation or a misnamed file.`,
		magic,
	];
}

export function detectMagic(filePath: string): MagicMatch | null {
	let bytes: Buffer;
	try {
		bytes = readFileSync(filePath);
	} catch {
		return null;
	}

	if (bytes.length === 0) {
		return null;
	}

	return detectMagicFromBytes(bytes);
}

export function detectMagicFromBytes(data: Buffer): MagicMatch | null {
	if (data.length === 0) {
		return null;
	}

	const legacy = matchMagicBytes(data);
	if (legacy !== null) {
		return legacy;
	}

	const textMatch = detectTextualContent(data);
	if (textMatch !== null && textMatch.score >= MAGIKA_CONFIDENCE_FLOOR) {
		return textMatch;
	}

	const shebangFallback = detectShebangFallback(data);
	if (shebangFallback !== null) {
		return shebangFallback;
	}

	return textMatch;
}

export function getExtensionFamily(extension: string): string | null {
	return EXTENSION_FAMILY[extension.toLowerCase()] ?? null;
}

export function checkExtensionMismatch(
	filePath: string,
	minConfidence = 0.8,
	allowScriptShebangTextExtensions = true,
	shebangCompatibleExtensions: Set<string> | ReadonlySet<string> | string[] | null = null,
): ExtensionMismatchResult | null {
	const extension = resolveExtension(filePath);
	const expectedFamily = getExtensionFamily(extension);
	if (expectedFamily === null) {
		return null;
	}

	const magic = detectMagic(filePath);
	if (magic === null) {
		return null;
	}

	if (magic.score < minConfidence) {
		return null;
	}

	const actualFamily = magic.contentFamily;
	const shebangExtensions = new Set(
		shebangCompatibleExtensions === null ? DEFAULT_SHEBANG_COMPATIBLE_EXTENSIONS : shebangCompatibleExtensions,
	);

	if (expectedFamily === actualFamily) {
		// Exact family match, continue to label-level checks for text/code.
	} else if (TEXT_COMPATIBLE_FAMILIES.has(expectedFamily) && TEXT_COMPATIBLE_FAMILIES.has(actualFamily)) {
		// Family-compatible text/code match, continue to label-level checks.
	} else {
		return severityForGroupMismatch(
			filePath,
			extension,
			expectedFamily,
			actualFamily,
			magic,
			allowScriptShebangTextExtensions,
			shebangExtensions,
		);
	}

	if (TEXT_COMPATIBLE_FAMILIES.has(expectedFamily) && TEXT_COMPATIBLE_FAMILIES.has(actualFamily)) {
		return checkTextLabelMismatch(filePath, extension, magic);
	}

	return null;
}

export const detect_magic = detectMagic;
export const detect_magic_from_bytes = detectMagicFromBytes;
export const get_extension_family = getExtensionFamily;
export const check_extension_mismatch = checkExtensionMismatch;
