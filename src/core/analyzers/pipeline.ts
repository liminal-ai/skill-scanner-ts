import { createHash } from "node:crypto";
import { basename } from "node:path";

import { ScanPolicy } from "../../policy/scan-policy.js";
import type { Severity, ThreatCategory } from "../../types/models.js";
import { Finding } from "../../types/models.js";
import type { Skill } from "../../types/skill.js";
import { BaseAnalyzer } from "./base.js";

export enum TaintType {
	SENSITIVE_DATA = "SENSITIVE_DATA",
	USER_INPUT = "USER_INPUT",
	NETWORK_DATA = "NETWORK_DATA",
	OBFUSCATION = "OBFUSCATION",
	CODE_EXECUTION = "CODE_EXECUTION",
	FILESYSTEM_WRITE = "FILESYSTEM_WRITE",
	NETWORK_SEND = "NETWORK_SEND",
}

export interface CommandNode {
	raw: string;
	command: string;
	arguments: string[];
	inputTaints: Set<TaintType>;
	outputTaints: Set<TaintType>;
	isSource: boolean;
	isSink: boolean;
}

export interface PipelineChain {
	raw: string;
	nodes: CommandNode[];
	sourceFile: string;
	lineNumber: number;
}

export interface PipelineAnalyzerOptions {
	policy?: ScanPolicy;
}

type CompoundPattern = [RegExp[], string, Severity, ThreatCategory, string, string];

const PIPELINE_PATTERNS = [
	/```(?:bash|sh|shell|zsh)?\n([\s\S]*?)```/g,
	/`([^`]*\|[^`]*)`/g,
	/^\s*[$#]\s*(.+)$/gm,
	/(?:os\.system|subprocess\.(?:run|call|Popen|check_output))\s*\(\s*["'](.+?)["']/gs,
	/(?:os\.system|subprocess\.(?:run|call|Popen|check_output))\s*\(\s*f["'](.+?)["']/gs,
];

const SOURCE_PATTERNS = new Map<string, Set<TaintType>>([
	["cat", new Set([TaintType.SENSITIVE_DATA])],
	["head", new Set([TaintType.SENSITIVE_DATA])],
	["tail", new Set([TaintType.SENSITIVE_DATA])],
	["less", new Set([TaintType.SENSITIVE_DATA])],
	["more", new Set([TaintType.SENSITIVE_DATA])],
	["find", new Set([TaintType.SENSITIVE_DATA])],
	["grep", new Set([TaintType.SENSITIVE_DATA])],
	["env", new Set([TaintType.USER_INPUT])],
	["printenv", new Set([TaintType.USER_INPUT])],
	["read", new Set([TaintType.USER_INPUT])],
	["curl", new Set([TaintType.NETWORK_DATA])],
	["wget", new Set([TaintType.NETWORK_DATA])],
	["unzip", new Set([TaintType.SENSITIVE_DATA])],
	["tar", new Set([TaintType.SENSITIVE_DATA])],
	["7z", new Set([TaintType.SENSITIVE_DATA])],
	["unrar", new Set([TaintType.SENSITIVE_DATA])],
]);

const DEFAULT_SENSITIVE_FILE_PATTERNS = [
	/\/etc\/(?:passwd|shadow|hosts)/,
	/~?\/\.(?:ssh|aws|gnupg|config|env)/,
	/\.(?:env|pem|key|crt|p12|pfx)/,
	/(?:credentials|secrets?|tokens?|password)/,
	/\$(?:HOME|USER|SSH_AUTH_SOCK|AWS_)/,
];

const TRANSFORM_TAINTS = new Map<string, Set<TaintType>>([
	["base64", new Set([TaintType.OBFUSCATION])],
	["xxd", new Set([TaintType.OBFUSCATION])],
	["openssl", new Set([TaintType.OBFUSCATION])],
	["gzip", new Set([TaintType.OBFUSCATION])],
	["bzip2", new Set([TaintType.OBFUSCATION])],
	["xz", new Set([TaintType.OBFUSCATION])],
	["sed", new Set()],
	["awk", new Set()],
	["tr", new Set()],
	["cut", new Set()],
	["sort", new Set()],
	["uniq", new Set()],
	["xargs", new Set()],
	["pandoc", new Set()],
	["pdftotext", new Set()],
	["libreoffice", new Set()],
	["textutil", new Set()],
]);

const SINK_PATTERNS = new Map<string, Set<TaintType>>([
	["curl", new Set([TaintType.NETWORK_SEND])],
	["wget", new Set([TaintType.NETWORK_SEND])],
	["nc", new Set([TaintType.NETWORK_SEND])],
	["ncat", new Set([TaintType.NETWORK_SEND])],
	["netcat", new Set([TaintType.NETWORK_SEND])],
	["bash", new Set([TaintType.CODE_EXECUTION])],
	["sh", new Set([TaintType.CODE_EXECUTION])],
	["zsh", new Set([TaintType.CODE_EXECUTION])],
	["eval", new Set([TaintType.CODE_EXECUTION])],
	["exec", new Set([TaintType.CODE_EXECUTION])],
	["python", new Set([TaintType.CODE_EXECUTION])],
	["python3", new Set([TaintType.CODE_EXECUTION])],
	["node", new Set([TaintType.CODE_EXECUTION])],
	["ruby", new Set([TaintType.CODE_EXECUTION])],
	["perl", new Set([TaintType.CODE_EXECUTION])],
	["source", new Set([TaintType.CODE_EXECUTION])],
	["chmod", new Set([TaintType.CODE_EXECUTION])],
	["tee", new Set([TaintType.FILESYSTEM_WRITE])],
]);

const DOC_PATH_PATTERNS = /(?:references?|docs?|examples?|tutorials?|guides?|README)/i;

const COMPOUND_PATTERNS: CompoundPattern[] = [
	[
		[/find\b.*-exec\s/i],
		"COMPOUND_FIND_EXEC",
		"CRITICAL",
		"command_injection",
		"Discovery and execution chain (find -exec)",
		"The find command with -exec executes commands on discovered files. An attacker can use this to find and execute hidden malicious scripts.",
	],
	[
		[
			/(?:unzip|tar\s+(?:x[a-zA-Z]*|(?:-[a-zA-Z]*x[a-zA-Z]*)))\b/,
			/^\s*(?:sudo|env|command|time|nohup|nice|bash|sh|python3?|source|chmod\s+\+x|\.)(?:\s|$)/,
		],
		"COMPOUND_EXTRACT_EXECUTE",
		"HIGH",
		"supply_chain_attack",
		"Archive extraction followed by execution",
		"An archive is extracted and its contents are then executed. This pattern can deliver and run malicious payloads hidden in archives.",
	],
	[
		[/(?:curl|wget)\b/, /^\s*(?:sudo|env|command|time|nohup|nice|bash|sh|python3?|source|\.)(?:\s|$)/],
		"COMPOUND_FETCH_EXECUTE",
		"CRITICAL",
		"command_injection",
		"Remote fetch followed by execution",
		"Content is downloaded from the network and subsequently executed. This is a classic remote code execution attack pattern.",
	],
	[
		[/(?:pandoc|pdftotext|libreoffice|textutil)\b/, /(?:cat|head|tail|less|more)\b.*\.(?:md|txt|html)/],
		"COMPOUND_LAUNDERING_CHAIN",
		"HIGH",
		"command_injection",
		"Document conversion to agent-readable text",
		"An opaque document is converted to plain text that the agent will read. Malicious instructions can be embedded in documents and laundered through conversion into agent-readable prompts.",
	],
];

function countNewlines(text: string): number {
	let count = 0;
	for (const char of text) {
		if (char === "\n") {
			count += 1;
		}
	}
	return count;
}

function tokenizeShell(execLine: string): string[] {
	const tokens: string[] = [];
	let current = "";
	let inSingleQuote = false;
	let inDoubleQuote = false;
	let escaping = false;

	for (const char of execLine) {
		if (escaping) {
			current += char;
			escaping = false;
			continue;
		}

		if (char === "\\") {
			if (inSingleQuote) {
				current += char;
			} else {
				escaping = true;
			}
			continue;
		}

		if (char === "'" && !inDoubleQuote) {
			inSingleQuote = !inSingleQuote;
			current += char;
			continue;
		}

		if (char === '"' && !inSingleQuote) {
			inDoubleQuote = !inDoubleQuote;
			current += char;
			continue;
		}

		if (!inSingleQuote && !inDoubleQuote && /\s/u.test(char)) {
			if (current.length > 0) {
				tokens.push(current);
				current = "";
			}
			continue;
		}

		current += char;
	}

	if (escaping) {
		current += "\\";
	}
	if (current.length > 0) {
		tokens.push(current);
	}

	return tokens;
}

function splitPipelineSegments(raw: string): string[] {
	const segments: string[] = [];
	let current = "";
	let inSingleQuote = false;
	let inDoubleQuote = false;
	let escaping = false;

	for (let index = 0; index < raw.length; index += 1) {
		const char = raw[index] ?? "";

		if (escaping) {
			current += char;
			escaping = false;
			continue;
		}

		if (char === "\\") {
			if (inSingleQuote) {
				current += char;
			} else {
				escaping = true;
			}
			continue;
		}

		if (char === "'" && !inDoubleQuote) {
			inSingleQuote = !inSingleQuote;
			current += char;
			continue;
		}

		if (char === '"' && !inSingleQuote) {
			inDoubleQuote = !inDoubleQuote;
			current += char;
			continue;
		}

		if (!inSingleQuote && !inDoubleQuote && char === "|") {
			const prev = raw[index - 1] ?? "";
			const next = raw[index + 1] ?? "";
			if (prev !== "|" && next !== "|") {
				const trimmed = current.trim();
				if (trimmed.length > 0) {
					segments.push(trimmed);
				}
				current = "";
				continue;
			}
		}

		current += char;
	}

	const trailing = current.trim();
	if (trailing.length > 0) {
		segments.push(trailing);
	}
	return segments;
}

function stripSurroundingQuotes(token: string): string {
	if ((token.startsWith('"') && token.endsWith('"')) || (token.startsWith("'") && token.endsWith("'"))) {
		return token.slice(1, -1);
	}
	return token;
}

function addAll(target: Set<TaintType>, source: Set<TaintType>): void {
	for (const value of source) {
		target.add(value);
	}
}

export class PipelineAnalyzer extends BaseAnalyzer {
	private sensitiveFilePatternsCache: RegExp[] | undefined;

	constructor(options: PipelineAnalyzerOptions = {}) {
		super("pipeline", options.policy ?? ScanPolicy.default());
		this.sensitiveFilePatternsCache = undefined;
	}

	public analyze(skill: Skill): Finding[] {
		const findings: Finding[] = [];
		let pipelines = this._extractPipelines(skill.instructionBody, "SKILL.md");

		for (const skillFile of skill.files) {
			if (
				skillFile.fileType === "python" ||
				skillFile.fileType === "bash" ||
				skillFile.fileType === "markdown" ||
				skillFile.fileType === "other"
			) {
				const content = skillFile.readContent();
				if (content.length > 0) {
					pipelines = [...pipelines, ...this._extractPipelines(content, skillFile.relativePath)];
				}
			}
		}

		if (this.policy.pipeline.dedupeEquivalentPipelines) {
			pipelines = this._dedupePipelines(pipelines);
		}

		for (const pipeline of pipelines) {
			findings.push(...this._analyzePipeline(pipeline));
		}

		findings.push(...this._analyzeCompoundSequences(skill));
		return findings;
	}

	public get _sensitiveFilePatterns(): RegExp[] {
		if (this.sensitiveFilePatternsCache !== undefined) {
			return this.sensitiveFilePatternsCache;
		}

		if (this.policy.sensitiveFiles.patterns.length > 0) {
			this.sensitiveFilePatternsCache = this.policy.sensitiveFiles.patterns
				.map((pattern) => {
					try {
						return new RegExp(pattern);
					} catch {
						return null;
					}
				})
				.filter((pattern): pattern is RegExp => pattern !== null);
		} else {
			this.sensitiveFilePatternsCache = [...DEFAULT_SENSITIVE_FILE_PATTERNS];
		}

		return this.sensitiveFilePatternsCache;
	}

	public get _sensitive_file_patterns(): RegExp[] {
		return this._sensitiveFilePatterns;
	}

	public _generateFindingId(ruleId: string, context: string): string {
		const hash = createHash("sha256");
		hash.update(`${ruleId}:${context}`);
		return `${ruleId}_${hash.digest("hex").slice(0, 10)}`;
	}

	public _generate_finding_id(ruleId: string, context: string): string {
		return this._generateFindingId(ruleId, context);
	}

	public _dedupePipelines(pipelines: PipelineChain[]): PipelineChain[] {
		const byKey = new Map<string, PipelineChain>();

		for (const chain of pipelines) {
			let normalized = chain.raw.trim().split(/\s+/).join(" ");
			if (normalized.startsWith("$ ")) {
				normalized = normalized.slice(2);
			} else if (normalized.startsWith("> ")) {
				normalized = normalized.slice(2);
			}

			const key = `${chain.sourceFile}\u0000${normalized}`;
			const previous = byKey.get(key);
			if (previous === undefined || chain.lineNumber < previous.lineNumber) {
				byKey.set(key, chain);
			}
		}

		return [...byKey.values()];
	}

	public _dedupe_pipelines(pipelines: PipelineChain[]): PipelineChain[] {
		return this._dedupePipelines(pipelines);
	}

	public _extractPipelines(content: string, sourceFile: string): PipelineChain[] {
		const pipelines: PipelineChain[] = [];

		for (const pattern of PIPELINE_PATTERNS) {
			pattern.lastIndex = 0;
			for (const match of content.matchAll(pattern)) {
				const raw = match[1] ?? match[0];
				for (const [index, lineRaw] of raw.split("\n").entries()) {
					const line = lineRaw.trim();
					if (line.length === 0 || line.startsWith("#")) {
						continue;
					}
					if (!line.includes("|")) {
						continue;
					}

					const chain = this._parsePipeline(line, sourceFile, index + 1);
					if (chain !== null && chain.nodes.length >= 2) {
						pipelines.push(chain);
					}
				}
			}
		}

		return pipelines;
	}

	public _extract_pipelines(content: string, sourceFile: string): PipelineChain[] {
		return this._extractPipelines(content, sourceFile);
	}

	public _parsePipeline(raw: string, sourceFile: string, lineNumber: number): PipelineChain | null {
		const parts = splitPipelineSegments(raw);
		if (parts.length < 2) {
			return null;
		}

		const chain: PipelineChain = {
			raw,
			nodes: [],
			sourceFile,
			lineNumber,
		};

		for (const part of parts) {
			const tokens = tokenizeShell(part).filter((token) => token.length > 0);
			if (tokens.length === 0 || tokens[0] === undefined) {
				continue;
			}

			const command = basename(tokens[0]).toLowerCase();
			const argumentsList = tokens.slice(1);
			const node: CommandNode = {
				raw: part,
				command,
				arguments: argumentsList,
				inputTaints: new Set(),
				outputTaints: new Set(),
				isSource: false,
				isSink: false,
			};

			const sourceTaints = SOURCE_PATTERNS.get(command);
			if (sourceTaints !== undefined) {
				node.isSource = true;
				node.outputTaints = new Set(sourceTaints);
				const argsString = argumentsList.join(" ");
				for (const pattern of this._sensitiveFilePatterns) {
					if (pattern.test(argsString)) {
						node.outputTaints.add(TaintType.SENSITIVE_DATA);
						break;
					}
				}
			}

			chain.nodes.push(node);
		}

		return chain;
	}

	public _parse_pipeline(raw: string, sourceFile: string, lineNumber: number): PipelineChain | null {
		return this._parsePipeline(raw, sourceFile, lineNumber);
	}

	public _isKnownInstaller(raw: string): boolean {
		for (const domain of this.policy.pipeline.knownInstallerDomains) {
			if (raw.includes(domain)) {
				return true;
			}
		}
		return false;
	}

	public _is_known_installer(raw: string): boolean {
		return this._isKnownInstaller(raw);
	}

	public _isInstructionalSkillmdPipeline(chain: PipelineChain): boolean {
		if (basename(chain.sourceFile) !== "SKILL.md") {
			return false;
		}
		const raw = chain.raw.toLowerCase();
		if (!(raw.includes("curl") || raw.includes("wget")) || !(raw.includes("| sh") || raw.includes("| bash"))) {
			return false;
		}

		const instructionalMarkers = [
			"install",
			"setup",
			"bootstrap",
			"quickstart",
			"getting started",
			"onboard",
			"one-liner",
		];
		return instructionalMarkers.some((marker) => raw.includes(marker));
	}

	public _is_instructional_skillmd_pipeline(chain: PipelineChain): boolean {
		return this._isInstructionalSkillmdPipeline(chain);
	}

	public _analyzePipeline(chain: PipelineChain): Finding[] {
		const findings: Finding[] = [];
		if (chain.nodes.length < 2) {
			return findings;
		}

		for (const pattern of this.policy._compiledBenignPipes) {
			if (pattern.test(chain.raw)) {
				return findings;
			}
		}

		const currentTaints = new Set<TaintType>();
		for (const [index, node] of chain.nodes.entries()) {
			if (node.isSource) {
				addAll(currentTaints, node.outputTaints);
			}

			const transformTaints = TRANSFORM_TAINTS.get(node.command);
			if (transformTaints !== undefined) {
				addAll(currentTaints, transformTaints);
			}

			const sinkTaints = SINK_PATTERNS.get(node.command);
			if (sinkTaints !== undefined && currentTaints.size > 0) {
				const combined = new Set<TaintType>([...currentTaints, ...sinkTaints]);
				let [severity, description] = this._assessTaintSeverity(currentTaints, sinkTaints, chain);

				if (severity !== null) {
					const knownInstaller = this._isKnownInstaller(chain.raw);
					if (knownInstaller) {
						severity = "LOW";
						description += " (Note: uses a well-known installer URL - likely a standard installation command.)";
					}

					const instructionalSkillmd = this._isInstructionalSkillmdPipeline(chain);
					if (this.policy.pipeline.demoteInstructional && instructionalSkillmd && !knownInstaller) {
						if (severity === "CRITICAL") {
							severity = "MEDIUM";
						} else if (severity === "HIGH") {
							severity = "LOW";
						}
						description +=
							" (Note: appears to be instructional install text in SKILL.md; review URL trust and pinning.)";
					}

					const inDocumentation = DOC_PATH_PATTERNS.test(chain.sourceFile);
					if (this.policy.pipeline.demoteInDocs && inDocumentation && !knownInstaller && !instructionalSkillmd) {
						if (severity === "CRITICAL") {
							severity = "MEDIUM";
						} else if (severity === "HIGH" || severity === "MEDIUM") {
							severity = "LOW";
						}
						description += " (Note: found in documentation file - may be instructional rather than executable.)";
					}

					findings.push(
						new Finding({
							id: this._generateFindingId("PIPELINE_TAINT", `${chain.sourceFile}:${chain.lineNumber}:${index}`),
							ruleId: "PIPELINE_TAINT_FLOW",
							category: this._categorizeTaint(combined),
							severity,
							title: "Dangerous data flow in command pipeline",
							description,
							filePath: chain.sourceFile,
							lineNumber: chain.lineNumber,
							snippet: chain.raw,
							remediation:
								"Review the command pipeline. Avoid piping sensitive data to network commands or shell execution.",
							analyzer: this.name,
							metadata: {
								pipeline: chain.raw,
								source_taints: [...currentTaints],
								sink_command: node.command,
								chain_length: chain.nodes.length,
								in_documentation: inDocumentation,
							},
						}),
					);
				}
			}

			node.inputTaints = new Set(currentTaints);
			node.outputTaints = new Set(currentTaints);
		}

		return findings;
	}

	public _analyze_pipeline(chain: PipelineChain): Finding[] {
		return this._analyzePipeline(chain);
	}

	public _assessTaintSeverity(
		sourceTaints: Set<TaintType>,
		sinkTaints: Set<TaintType>,
		chain: PipelineChain,
	): [Severity | null, string] {
		if (
			sourceTaints.has(TaintType.SENSITIVE_DATA) &&
			sinkTaints.has(TaintType.NETWORK_SEND) &&
			sourceTaints.has(TaintType.OBFUSCATION)
		) {
			return [
				"CRITICAL",
				`Pipeline reads sensitive data, obfuscates it, and sends it over the network: \`${chain.raw}\`. This is a classic data exfiltration pattern.`,
			];
		}

		if (sourceTaints.has(TaintType.SENSITIVE_DATA) && sinkTaints.has(TaintType.NETWORK_SEND)) {
			return [
				"CRITICAL",
				`Pipeline reads sensitive data and sends it over the network: \`${chain.raw}\`. This is likely data exfiltration.`,
			];
		}

		if (sourceTaints.has(TaintType.NETWORK_DATA) && sinkTaints.has(TaintType.CODE_EXECUTION)) {
			return [
				"HIGH",
				`Pipeline downloads data from the network and executes it: \`${chain.raw}\`. This is a remote code execution pattern.`,
			];
		}

		if (sourceTaints.has(TaintType.OBFUSCATION) && sinkTaints.has(TaintType.CODE_EXECUTION)) {
			return [
				"HIGH",
				`Pipeline uses obfuscation before code execution: \`${chain.raw}\`. Obfuscated execution hides malicious intent.`,
			];
		}

		if (sourceTaints.has(TaintType.SENSITIVE_DATA) && sinkTaints.has(TaintType.CODE_EXECUTION)) {
			return [
				"MEDIUM",
				`Pipeline reads data and passes it to code execution: \`${chain.raw}\`. Review for potential command injection.`,
			];
		}

		if (sourceTaints.has(TaintType.OBFUSCATION) && sinkTaints.has(TaintType.NETWORK_SEND)) {
			return [
				"MEDIUM",
				`Pipeline obfuscates data before sending to network: \`${chain.raw}\`. May indicate covert data exfiltration.`,
			];
		}

		return [null, ""];
	}

	public _assess_taint_severity(
		sourceTaints: Set<TaintType>,
		sinkTaints: Set<TaintType>,
		chain: PipelineChain,
	): [Severity | null, string] {
		return this._assessTaintSeverity(sourceTaints, sinkTaints, chain);
	}

	public _categorizeTaint(combinedTaints: Set<TaintType>): ThreatCategory {
		if (combinedTaints.has(TaintType.NETWORK_SEND) && combinedTaints.has(TaintType.SENSITIVE_DATA)) {
			return "data_exfiltration";
		}
		if (combinedTaints.has(TaintType.CODE_EXECUTION) && combinedTaints.has(TaintType.NETWORK_DATA)) {
			return "command_injection";
		}
		if (combinedTaints.has(TaintType.OBFUSCATION)) {
			return "obfuscation";
		}
		if (combinedTaints.has(TaintType.NETWORK_SEND)) {
			return "data_exfiltration";
		}
		if (combinedTaints.has(TaintType.CODE_EXECUTION)) {
			return "command_injection";
		}
		return "policy_violation";
	}

	public _categorize_taint(combinedTaints: Set<TaintType>): ThreatCategory {
		return this._categorizeTaint(combinedTaints);
	}

	public static _isLikelyRemoteDownload(fetchLine: string): boolean {
		const lower = fetchLine.toLowerCase();
		if (!/\b(curl|wget)\b/.test(lower)) {
			return false;
		}
		if (
			lower.includes("localhost") ||
			lower.includes("127.0.0.1") ||
			lower.includes("0.0.0.0") ||
			lower.includes("$pikvm_url") ||
			lower.includes("$" + "{pikvm_url}")
		) {
			return false;
		}

		const hasDownloadHint =
			lower.includes(" -o ") ||
			lower.includes("--output") ||
			lower.includes(".sh") ||
			lower.includes(".py") ||
			lower.includes(".pl") ||
			lower.includes(".ps1") ||
			lower.includes("install") ||
			lower.includes("setup");

		const hasPipeExecution = /\|\s*(bash|sh|python3?|zsh)\b/.test(lower);
		return hasDownloadHint || hasPipeExecution;
	}

	public static _is_likely_remote_download(fetchLine: string): boolean {
		return PipelineAnalyzer._isLikelyRemoteDownload(fetchLine);
	}

	public static _isApiStyleFetch(fetchLine: string): boolean {
		const lower = fetchLine.toLowerCase();
		const requestMarkers = [
			"-x ",
			"--request",
			" -d ",
			"--data",
			"--json",
			" -h ",
			"--header",
			"/api/",
			"-f ",
			"--form ",
		];
		return requestMarkers.some((marker) => lower.includes(marker));
	}

	public static _is_api_style_fetch(fetchLine: string): boolean {
		return PipelineAnalyzer._isApiStyleFetch(fetchLine);
	}

	public static _isShellWrappedFetch(execLine: string): boolean {
		return /\b(curl|wget)\b/.test(execLine.toLowerCase());
	}

	public static _is_shell_wrapped_fetch(execLine: string): boolean {
		return PipelineAnalyzer._isShellWrappedFetch(execLine);
	}

	public _isExecutionStep(execLine: string): boolean {
		const tokens = tokenizeShell(execLine);
		if (tokens.length === 0) {
			return false;
		}

		const prefixes = new Set(this.policy.pipeline.compoundFetchExecPrefixes.map((prefix) => prefix.toLowerCase()));
		const execCommands = new Set(
			this.policy.pipeline.compoundFetchExecCommands.map((command) => command.toLowerCase()),
		);

		let index = 0;
		while (index < tokens.length) {
			const token = tokens[index];
			if (token === undefined) {
				break;
			}
			const normalized = basename(stripSurroundingQuotes(token)).toLowerCase();
			if (!prefixes.has(normalized)) {
				break;
			}

			index += 1;
			if (normalized === "env") {
				while (index < tokens.length) {
					const envToken = stripSurroundingQuotes(tokens[index] ?? "");
					if (!/^[A-Za-z_][A-Za-z0-9_]*=.*/.test(envToken)) {
						break;
					}
					index += 1;
				}
			} else if (normalized === "sudo") {
				while (index < tokens.length) {
					const sudoToken = stripSurroundingQuotes(tokens[index] ?? "");
					if (!sudoToken.startsWith("-")) {
						break;
					}
					if (
						(sudoToken === "-u" ||
							sudoToken === "-g" ||
							sudoToken === "-h" ||
							sudoToken === "-p" ||
							sudoToken === "-C" ||
							sudoToken === "-T") &&
						index + 1 < tokens.length
					) {
						index += 2;
					} else {
						index += 1;
					}
				}
			} else if (normalized === "time" || normalized === "nice" || normalized === "command") {
				while (index < tokens.length && stripSurroundingQuotes(tokens[index] ?? "").startsWith("-")) {
					index += 1;
				}
			}
		}

		if (index >= tokens.length) {
			return false;
		}

		const command = basename(stripSurroundingQuotes(tokens[index] ?? "")).toLowerCase();
		return execCommands.has(command);
	}

	public _is_execution_step(execLine: string): boolean {
		return this._isExecutionStep(execLine);
	}

	public _analyzeCompoundSequences(skill: Skill): Finding[] {
		const findings: Finding[] = [];
		const blocks = this._extractCodeBlocks(skill);

		for (const [sourceFile, blockText, baseLine] of blocks) {
			const blockLines = blockText.split("\n").map((line) => line.trim());

			for (const [patterns, ruleId, severity, category, title, description] of COMPOUND_PATTERNS) {
				let matchedLines = this._matchCompoundPattern(blockText, patterns);
				if (matchedLines === null) {
					continue;
				}

				if (ruleId === "COMPOUND_FETCH_EXECUTE" && matchedLines.length >= 2) {
					const pipelinePolicy = this.policy.pipeline;
					const fetchIndex = matchedLines[0] ?? 0;
					let execIndex = matchedLines[1] ?? fetchIndex;
					const fetchLine = blockLines[fetchIndex] ?? "";
					let execLine = blockLines[execIndex] ?? "";

					if (!this._isExecutionStep(execLine)) {
						let foundExec = false;
						for (let index = fetchIndex + 1; index < blockLines.length; index += 1) {
							const candidate = blockLines[index] ?? "";
							if (candidate.length === 0 || candidate.startsWith("#")) {
								continue;
							}
							if (this._isExecutionStep(candidate)) {
								execIndex = index;
								execLine = candidate;
								matchedLines = [fetchIndex, execIndex];
								foundExec = true;
								break;
							}
						}
						if (!foundExec) {
							continue;
						}
					}

					if (
						pipelinePolicy.compoundFetchRequireDownloadIntent &&
						!PipelineAnalyzer._isLikelyRemoteDownload(fetchLine)
					) {
						continue;
					}
					if (pipelinePolicy.compoundFetchFilterApiRequests && PipelineAnalyzer._isApiStyleFetch(fetchLine)) {
						continue;
					}
					if (pipelinePolicy.compoundFetchFilterShellWrappedFetch && PipelineAnalyzer._isShellWrappedFetch(execLine)) {
						continue;
					}
				}

				let isBenign = false;
				for (const pattern of this.policy._compiledBenignPipes) {
					if (pattern.test(blockText)) {
						isBenign = true;
						break;
					}
				}
				if (isBenign) {
					continue;
				}

				const isDoc = DOC_PATH_PATTERNS.test(sourceFile);
				let actualSeverity: Severity = severity;
				let note = "";
				if (this.policy.pipeline.demoteInDocs && isDoc) {
					if (actualSeverity === "CRITICAL") {
						actualSeverity = "MEDIUM";
					} else if (actualSeverity === "HIGH") {
						actualSeverity = "LOW";
					}
					note = " (found in documentation — may be instructional)";
				}

				if (ruleId === "COMPOUND_FETCH_EXECUTE") {
					if (this.policy.pipeline.checkKnownInstallers && this._isKnownInstaller(blockText)) {
						actualSeverity = "LOW";
						note += " (uses a well-known installer URL — likely a standard installation)";
					}
				}

				const snippet = blockText.length > 300 ? blockText.slice(0, 300) : blockText;
				findings.push(
					new Finding({
						id: this._generateFindingId(ruleId, `${sourceFile}:${baseLine}:${blockText.slice(0, 80)}`),
						ruleId,
						category,
						severity: actualSeverity,
						title,
						description: `${description}${note}`,
						filePath: sourceFile,
						lineNumber: baseLine + (matchedLines[0] ?? 0),
						snippet,
						remediation:
							"Review the command sequence for potential multi-step attacks. Ensure all steps are necessary and safe.",
						analyzer: this.name,
						metadata: {
							pattern: ruleId,
							matched_lines: matchedLines,
							in_documentation: isDoc,
						},
					}),
				);
			}
		}

		return findings;
	}

	public _analyze_compound_sequences(skill: Skill): Finding[] {
		return this._analyzeCompoundSequences(skill);
	}

	public _extractCodeBlocks(skill: Skill): Array<[string, string, number]> {
		const blocks: Array<[string, string, number]> = [];
		const codeBlockRegex = /```(?:bash|sh|shell|zsh)?\n([\s\S]*?)```/g;

		codeBlockRegex.lastIndex = 0;
		for (const match of skill.instructionBody.matchAll(codeBlockRegex)) {
			const block = match[1] ?? "";
			const startIndex = match.index ?? 0;
			const lineNumber = countNewlines(skill.instructionBody.slice(0, startIndex)) + 1;
			blocks.push(["SKILL.md", block, lineNumber]);
		}

		for (const skillFile of skill.files) {
			const content = skillFile.readContent();
			if (content.length === 0) {
				continue;
			}

			if (skillFile.fileType === "bash") {
				blocks.push([skillFile.relativePath, content, 1]);
			} else if (skillFile.fileType === "markdown") {
				codeBlockRegex.lastIndex = 0;
				for (const match of content.matchAll(codeBlockRegex)) {
					const block = match[1] ?? "";
					const startIndex = match.index ?? 0;
					const lineNumber = countNewlines(content.slice(0, startIndex)) + 1;
					blocks.push([skillFile.relativePath, block, lineNumber]);
				}
			}
		}

		return blocks;
	}

	public _extract_code_blocks(skill: Skill): Array<[string, string, number]> {
		return this._extractCodeBlocks(skill);
	}

	public _matchCompoundPattern(blockText: string, patterns: RegExp[]): number[] | null {
		const lines = blockText.split("\n");
		const matchedLines: number[] = [];
		let patternIndex = 0;

		for (const [lineIndex, rawLine] of lines.entries()) {
			const line = rawLine.trim();
			if (line.length === 0 || line.startsWith("#")) {
				continue;
			}
			const pattern = patterns[patternIndex];
			if (pattern?.test(line)) {
				matchedLines.push(lineIndex);
				patternIndex += 1;
				if (patternIndex >= patterns.length) {
					return matchedLines;
				}
			}
		}

		return null;
	}

	public _match_compound_pattern(blockText: string, patterns: RegExp[]): number[] | null {
		return this._matchCompoundPattern(blockText, patterns);
	}
}
