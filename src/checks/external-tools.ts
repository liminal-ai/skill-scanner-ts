import { existsSync, readFileSync } from "node:fs";
import { extname } from "pathe";
import { remove as removeConfusables } from "confusables";

import { generateFindingId } from "./helpers.js";
import type { ScanPolicy } from "../policy/scan-policy.js";
import type { Finding } from "../types/models.js";
import { Finding as FindingModel } from "../types/models.js";
import type { Skill } from "../types/skill.js";

const PDF_SUSPICIOUS_KEYWORDS: Record<string, { severity: Finding["severity"]; description: string }> = {
	"/JS": { severity: "CRITICAL", description: "Embedded JavaScript code" },
	"/JavaScript": { severity: "CRITICAL", description: "JavaScript action dictionary" },
	"/OpenAction": { severity: "HIGH", description: "Auto-execute action on open" },
	"/AA": { severity: "HIGH", description: "Additional actions (auto-trigger)" },
	"/Launch": { severity: "CRITICAL", description: "Launch external application" },
	"/EmbeddedFile": { severity: "MEDIUM", description: "Embedded file attachment" },
	"/RichMedia": { severity: "MEDIUM", description: "Rich media (Flash/video) content" },
	"/XFA": { severity: "MEDIUM", description: "XFA form (can contain scripts)" },
	"/AcroForm": { severity: "LOW", description: "Interactive form fields" },
};

const OFFICE_EXTENSIONS = new Set([
	".doc",
	".docx",
	".docm",
	".xls",
	".xlsx",
	".xlsm",
	".ppt",
	".pptx",
	".pptm",
	".odt",
	".ods",
	".odp",
]);

const CODE_TOKEN_REGEX = /[=()[\]{};]|import |def |class |if |for |while |return |print\(/u;
const MATH_OPERATOR_REGEX = /[=+\-*/×÷≤≥≈≠∑∏√]/u;
const STRING_LITERAL_REGEX = /"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/gu;
const GREEK_CHAR_REGEX = /[\u0370-\u03FF\u1F00-\u1FFF]/u;

function countOccurrences(haystack: Buffer, needle: string): number {
	const needleBytes = Buffer.from(needle);
	if (needleBytes.length === 0 || haystack.length < needleBytes.length) {
		return 0;
	}

	let count = 0;
	let offset = 0;
	while (offset <= haystack.length - needleBytes.length) {
		const index = haystack.indexOf(needleBytes, offset);
		if (index < 0) {
			break;
		}
		count += 1;
		offset = index + needleBytes.length;
	}
	return count;
}

function severityRank(severity: Finding["severity"]): number {
	if (severity === "CRITICAL") {
		return 5;
	}
	if (severity === "HIGH") {
		return 4;
	}
	if (severity === "MEDIUM") {
		return 3;
	}
	if (severity === "LOW") {
		return 2;
	}
	return 1;
}

function readFileBytes(filePath: string): Buffer | null {
	try {
		if (!existsSync(filePath)) {
			return null;
		}
		return readFileSync(filePath);
	} catch {
		return null;
	}
}

function getLowRiskNonAsciiChars(): Set<string> {
	const lowRiskChars = new Set<string>([
		"×",
		"÷",
		"≤",
		"≥",
		"≈",
		"≠",
		"∑",
		"∏",
		"√",
		"π",
		"Δ",
		"μ",
		"η",
		"λ",
		"α",
		"β",
	]);
	return lowRiskChars;
}

function lineIsLowRiskMathContext(line: string): boolean {
	const lowRiskChars = getLowRiskNonAsciiChars();
	const nonAsciiChars = [...line].filter((char) => char.charCodeAt(0) > 127);
	if (nonAsciiChars.length === 0) {
		return false;
	}
	if (!MATH_OPERATOR_REGEX.test(line) && !GREEK_CHAR_REGEX.test(line)) {
		return false;
	}
	return nonAsciiChars.every((char) => lowRiskChars.has(char));
}

export function checkPdfDocuments(skill: Skill, policy: ScanPolicy): Finding[] {
	if (policy.disabledRules.has("PDF_STRUCTURAL_THREAT")) {
		return [];
	}

	const findings: Finding[] = [];
	for (const skillFile of skill.files) {
		const extension = extname(skillFile.path).toLowerCase();
		const bytes = readFileBytes(skillFile.path);
		if (bytes === null) {
			continue;
		}

		const isPdfByHeader = bytes.length > 5 && bytes.subarray(0, 5).equals(Buffer.from("%PDF-"));
		const isPdf =
			extension === ".pdf" || ((skillFile.fileType === "binary" || skillFile.fileType === "other") && isPdfByHeader);
		if (!isPdf) {
			continue;
		}

		const detected: Array<{ keyword: string; count: number; severity: Finding["severity"]; description: string }> = [];
		for (const [keyword, details] of Object.entries(PDF_SUSPICIOUS_KEYWORDS)) {
			const count = countOccurrences(bytes, keyword);
			if (count > 0) {
				detected.push({ keyword, count, severity: details.severity, description: details.description });
			}
		}

		if (detected.length === 0) {
			continue;
		}

		const maxSeverity = detected.reduce(
			(best, current) => (severityRank(current.severity) > severityRank(best) ? current.severity : best),
			"LOW" as Finding["severity"],
		);
		const keywordSummary = detected.map((item) => `${item.keyword} (${item.count}x)`).join(", ");
		const detailLines = detected
			.map((item) => `  - ${item.keyword}: ${item.description} (found ${item.count} occurrence(s))`)
			.join("\n");

		findings.push(
			new FindingModel({
				id: generateFindingId("PDF_STRUCTURAL_THREAT", skillFile.relativePath),
				ruleId: "PDF_STRUCTURAL_THREAT",
				category: "command_injection",
				severity: maxSeverity,
				title: "PDF contains suspicious structural elements",
				description: `Structural analysis of '${skillFile.relativePath}' detected suspicious PDF keywords: ${keywordSummary}.\n${detailLines}\nThese elements can execute code when the PDF is opened.`,
				filePath: skillFile.relativePath,
				remediation:
					"Remove JavaScript actions and auto-execute triggers from PDF files. PDF files in skill packages should contain only static content.",
				analyzer: "static",
				metadata: {
					detected_keywords: Object.fromEntries(detected.map((item) => [item.keyword, item.count])),
					analysis_method: "pdfid_structural",
				},
			}),
		);
	}

	return findings;
}

export function checkOfficeDocuments(skill: Skill, policy: ScanPolicy): Finding[] {
	if (policy.disabledRules.has("OFFICE_DOCUMENT_THREAT")) {
		return [];
	}

	const findings: Finding[] = [];

	for (const skillFile of skill.files) {
		const extension = extname(skillFile.path).toLowerCase();
		if (!OFFICE_EXTENSIONS.has(extension)) {
			continue;
		}

		const bytes = readFileBytes(skillFile.path);
		if (bytes === null) {
			continue;
		}

		const text = bytes.toString("latin1");
		let hasMacros = false;
		let isEncrypted = false;
		const suspiciousIndicators: string[] = [];

		const lowerText = text.toLowerCase();
		if (lowerText.includes("vbaproject.bin") || lowerText.includes("vba/") || lowerText.includes("_vba_project")) {
			hasMacros = true;
			suspiciousIndicators.push("VBA macros detected: true");
		}
		if (lowerText.includes("xlm") && lowerText.includes("macro")) {
			hasMacros = true;
			suspiciousIndicators.push("XLM/Excel4 macros detected: true");
		}
		if (lowerText.includes("encryptedpackage") || lowerText.includes("encryptioninfo")) {
			isEncrypted = true;
			suspiciousIndicators.push("Document is encrypted: true");
		}
		if (lowerText.includes("flash") || lowerText.includes(".swf")) {
			suspiciousIndicators.push("Embedded Flash content: true");
		}
		if (lowerText.includes("objectpool") || lowerText.includes("oleobject") || lowerText.includes("embeddings/")) {
			suspiciousIndicators.push("Embedded OLE objects: true");
		}
		if (lowerText.includes('targetmode="external"') || lowerText.includes("external relationships")) {
			suspiciousIndicators.push("External relationships: true");
		}

		if (suspiciousIndicators.length === 0) {
			continue;
		}

		const severity: Finding["severity"] = hasMacros ? "CRITICAL" : isEncrypted ? "HIGH" : "MEDIUM";
		const title = hasMacros
			? "Office document contains VBA macros"
			: isEncrypted
				? "Office document is encrypted (resists analysis)"
				: "Office document contains suspicious indicators";

		findings.push(
			new FindingModel({
				id: generateFindingId("OFFICE_DOCUMENT_THREAT", skillFile.relativePath),
				ruleId: "OFFICE_DOCUMENT_THREAT",
				category: "supply_chain_attack",
				severity,
				title,
				description: `Analysis of '${skillFile.relativePath}' detected:\n${suspiciousIndicators.map((indicator) => `  - ${indicator}`).join("\n")}\nMalicious macros in Office documents can execute code when the agent processes the file.`,
				filePath: skillFile.relativePath,
				remediation:
					"Remove VBA macros from Office documents. Use plain text, Markdown, or macro-free formats (.docx, .xlsx) instead.",
				analyzer: "static",
				metadata: {
					has_macros: hasMacros,
					is_encrypted: isEncrypted,
					indicators: suspiciousIndicators,
					analysis_method: "oletools_oleid",
				},
			}),
		);
	}

	return findings;
}

export function checkHomoglyphAttacks(skill: Skill, policy: ScanPolicy): Finding[] {
	const findings: Finding[] = [];
	const codeFileTypes = new Set(["python", "bash"]);
	const minDangerousLines = policy.analysisThresholds.minDangerousLines;
	const filterMathContext = policy.analysisThresholds.homoglyphFilterMathContext;

	for (const skillFile of skill.files) {
		if (!codeFileTypes.has(skillFile.fileType)) {
			continue;
		}

		const content = skillFile.readContent();
		if (content.length === 0) {
			continue;
		}

		const dangerousLines: Array<{ lineNumber: number; text: string }> = [];
		let inTripleQuoteBlock = false;
		let tripleQuoteDelimiter = "";

		for (const [index, line] of content.split("\n").entries()) {
			const lineNumber = index + 1;
			const stripped = line.trim();
			if (stripped.length === 0 || stripped.startsWith("#") || stripped.startsWith("//")) {
				continue;
			}

			if (filterMathContext && skillFile.fileType === "python") {
				if (inTripleQuoteBlock) {
					if (tripleQuoteDelimiter.length > 0 && line.includes(tripleQuoteDelimiter)) {
						inTripleQuoteBlock = false;
						tripleQuoteDelimiter = "";
					}
					continue;
				}
				if (line.includes('"""') || line.includes("'''")) {
					const delimiter = line.includes('"""') ? '"""' : "'''";
					if (line.split(delimiter).length % 2 === 0) {
						inTripleQuoteBlock = true;
						tripleQuoteDelimiter = delimiter;
					}
					continue;
				}
			}

			if ([...stripped].every((char) => char.charCodeAt(0) < 128)) {
				continue;
			}

			if (filterMathContext) {
				const outsideLiterals = stripped.replaceAll(STRING_LITERAL_REGEX, "");
				if ([...outsideLiterals].every((char) => char.charCodeAt(0) < 128)) {
					continue;
				}
			}

			if (!CODE_TOKEN_REGEX.test(stripped)) {
				continue;
			}

			if (filterMathContext && lineIsLowRiskMathContext(stripped)) {
				continue;
			}

			const normalized = removeConfusables(stripped);
			if (normalized !== stripped) {
				dangerousLines.push({ lineNumber, text: stripped });
			}
		}

		if (dangerousLines.length < minDangerousLines) {
			continue;
		}

		const reportedLines = dangerousLines.slice(0, 5);
		const lineDetails = reportedLines
			.map((entry) => `  - Line ${entry.lineNumber}: ${entry.text.slice(0, 80)}`)
			.join("\n");
		const extra = dangerousLines.length > 5 ? `\n  ... and ${dangerousLines.length - 5} more lines` : "";

		findings.push(
			new FindingModel({
				id: generateFindingId("HOMOGLYPH_ATTACK", skillFile.relativePath),
				ruleId: "HOMOGLYPH_ATTACK",
				category: "obfuscation",
				severity: "HIGH",
				title: "Unicode homoglyph characters detected in code",
				description: `File '${skillFile.relativePath}' contains characters from mixed Unicode scripts that are visually identical to ASCII letters. This technique can bypass pattern-matching security rules.\n${lineDetails}${extra}`,
				filePath: skillFile.relativePath,
				lineNumber: reportedLines[0]?.lineNumber ?? null,
				remediation:
					"Replace all non-ASCII lookalike characters with their ASCII equivalents. All code should use standard Latin characters.",
				analyzer: "static",
				metadata: {
					affected_lines: dangerousLines.length,
					analysis_method: "confusable_homoglyphs",
				},
			}),
		);
	}

	return findings;
}

export function checkExternalTools(skill: Skill, policy: ScanPolicy): Finding[] {
	return [
		...checkPdfDocuments(skill, policy),
		...checkOfficeDocuments(skill, policy),
		...checkHomoglyphAttacks(skill, policy),
	];
}
